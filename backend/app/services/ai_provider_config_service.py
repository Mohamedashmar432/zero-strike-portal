"""Manages the multi-provider AIProviderConfig collection: CRUD, which one (if any) is
"active" (the one llm_client actually uses), and per-provider running usage/cost totals.

The provider API key lives in Azure Key Vault when AZURE_KEY_VAULT_URL is set (Mongo keeps only
the secret's name -- docs/KEYVAULT_BYOK.md). With the vault off, and for legacy rows not yet
migrated, it is Fernet-encrypted at rest via app.core.security (settings.oauth_encryption_key).
"""

from datetime import datetime, timezone

from beanie import PydanticObjectId
from beanie.operators import Inc, Set
from fastapi import HTTPException, status
from structlog import get_logger

from app.core import security
from app.core.repo_url import check_repo_url_syntax, resolve_vetted_ips
from app.models.ai_provider_config import NO_KEY_REQUIRED_PROVIDERS, AIProvider, AIProviderConfig
from app.models.ai_usage_event import AIUsageEvent
from app.services import ai_budget_service, report_template_service, secret_store, workspace_settings_service
from app.services.secret_store import SecretStoreError

logger = get_logger(__name__)

# Everything below is scoped: project_id=None is the portal-wide, admin-managed scope, and any
# other value is one project's own. The two never mix -- see resolve_failover_configs.


# Hosted (paid, first-party) providers only ever talk to their own API host. A base_url off that
# host would carry the provider API key to an arbitrary server, so it is rejected for every scope.
# Subdomains of a listed host are accepted. Self-hosted providers (NO_KEY_REQUIRED_PROVIDERS) are
# not pinned -- they are meant to point at the admin's own server. Docs: AI_BYOK_AND_ANALYTICS.md.
HOSTED_PROVIDER_HOSTS: dict[str, tuple[str, ...]] = {
    "anthropic": ("api.anthropic.com",),
    "openai": ("api.openai.com",),
    "kimi": ("api.moonshot.ai", "api.moonshot.cn"),
    "nvidia_nim": ("integrate.api.nvidia.com",),
    "openrouter": ("openrouter.ai",),
    "commandcode": ("api.commandcode.ai",),
    "groq": ("api.groq.com",),
    "gemini": ("generativelanguage.googleapis.com",),
    "deepseek": ("api.deepseek.com",),
}


def validate_base_url(base_url: str | None, provider: AIProvider, project_id: str | None = None) -> None:
    _validate_base_url(base_url, provider, project_id)


def _validate_base_url(base_url: str | None, provider: AIProvider, project_id: str | None = None) -> None:
    """A custom base_url is a server-side outbound HTTP target (see llm_client) -- vet it the
    same way cloud_scan_service vets repo_url, or a project owner could point a provider's
    backend at internal services / cloud metadata (SSRF). Only the portal-wide (admin-managed,
    project_id=None) lmstudio/custom provider is exempt: it is meant to point at a local or LAN
    runtime. A project's own provider is set by a project owner, not a portal admin, so it gets
    no exemption -- otherwise `custom` + http://127.0.0.1 reaches the backend's own network."""
    if not base_url or (project_id is None and provider in NO_KEY_REQUIRED_PROVIDERS):
        return
    try:
        parsed = check_repo_url_syntax(base_url)
        official = HOSTED_PROVIDER_HOSTS.get(provider)
        if official is not None:
            host = (parsed.hostname or "").lower()
            if not any(host == h or host.endswith("." + h) for h in official):
                raise ValueError(f"{provider} base_url must be on its official host ({', '.join(official)})")
        resolve_vetted_ips(parsed.hostname)
        # A keyed provider's API key travels to this host with every call; never over cleartext http.
        # Self-hosted providers (lmstudio, custom) send no real key, so plain http stays allowed there.
        if project_id is not None and provider not in NO_KEY_REQUIRED_PROVIDERS and parsed.scheme != "https":
            raise ValueError("this provider's base_url must use https")
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"base_url is invalid: {exc}")


async def byok_enabled() -> bool:
    """Whether the portal admin has switched on per-project bring-your-own-key."""
    return (await report_template_service.get_workspace_settings()).project_byok_enabled


async def set_byok_enabled(enabled: bool) -> bool:
    ws = await report_template_service.get_workspace_settings()
    ws.project_byok_enabled = enabled
    await ws.save()
    return ws.project_byok_enabled


async def require_provider_allowed(provider: str) -> None:
    """Refuse creating or activating a config for a provider the workspace policy disallows."""
    if not await workspace_settings_service.is_ai_provider_allowed(provider):
        allowed = await workspace_settings_service.allowed_ai_providers() or []
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"The AI provider '{provider}' is blocked by workspace policy. "
            f"Allowed providers: {', '.join(allowed)}.",
        )


async def list_configs(project_id: str | None = None) -> list[AIProviderConfig]:
    # -_id is a stable tiebreaker: two configs created in the same millisecond (coarse clock on
    # Windows) would otherwise order nondeterministically. ObjectIds are monotonic with insertion.
    return (
        await AIProviderConfig.find(AIProviderConfig.project_id == project_id)
        .sort("-created_at", "-_id")
        .to_list()
    )


async def get_config_or_404(config_id: str, project_id: str | None = None) -> AIProviderConfig:
    """Always pass the scope you expect. A config id alone is guessable/enumerable, so without the
    project_id check a member of project A could read or edit project B's provider -- including
    activating it, or wiping its key."""
    config = await AIProviderConfig.get(config_id)
    if config is None or config.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "AI provider config not found")
    return config


async def get_active_config(project_id: str | None = None) -> AIProviderConfig | None:
    return await AIProviderConfig.find_one(
        AIProviderConfig.is_active == True,  # noqa: E712
        AIProviderConfig.project_id == project_id,
    )


async def list_failover_configs(project_id: str | None = None) -> list[AIProviderConfig]:
    """The active provider first, then every other *ready* provider in the same scope as a
    fallback chain.

    Why: on free tiers a single provider hits a per-minute or per-day quota routinely (observed:
    Gemini's free tier is 20 requests/day), and with only the active config in play that takes the
    whole AI feature down while other configured keys sit idle. Callers walk this list on a transient
    failure -- see llm_client._with_failover.

    Order is deterministic (active, then list_configs' newest-first) so behaviour is reproducible and
    the active provider is always preferred rather than load-balanced away from.
    """
    configs = await list_configs(project_id)
    ready = [
        c
        for c in configs
        if await is_ready(c) and await workspace_settings_service.is_ai_provider_allowed(c.provider)
    ]
    active = [c for c in ready if c.is_active]
    return active + [c for c in ready if not c.is_active]


async def resolve_failover_configs(project_id: str | None) -> list[AIProviderConfig]:
    """The provider chain that should actually serve a call for `project_id` -- the single place
    the BYOK policy is decided, so llm_client doesn't have to know about it.

    BYOK off: the portal-wide chain, for every project. Unchanged from before BYOK existed.

    BYOK on: full isolation. A project runs *only* on its own configs -- never falling back to the
    portal key even when its own provider is down, because the whole point of BYOK is that a
    project's spend lands on the project's bill and nowhere else. A call with no project attribution
    (an admin-triggered one) has no key it is entitled to use, so it gets nothing rather than
    silently billing the portal.
    """
    if await byok_enabled():
        return await list_failover_configs(project_id) if project_id else []
    return await list_failover_configs(None)


async def resolve_active_config(project_id: str | None) -> AIProviderConfig | None:
    """The single config that would serve a call for `project_id`, under the same policy as
    resolve_failover_configs. Used for display and for the tool-capability gate."""
    if await byok_enabled():
        config = await get_active_config(project_id) if project_id else None
    else:
        config = await get_active_config(None)
    # A stored-but-disallowed provider is treated exactly like "no active provider".
    if config is not None and not await workspace_settings_service.is_ai_provider_allowed(config.provider):
        return None
    return config


async def ai_ready(project_id: str | None = None) -> bool:
    """Whether a call for this project would actually find a usable provider.

    Every "is AI available?" gate must use this rather than the bare is_ready(), which only ever
    looks at the portal-wide config: under BYOK that would report AI as unavailable for a project
    holding a perfectly good key of its own.

    Note it does NOT fall through to is_ready()'s no-argument behaviour when the scope resolves to
    nothing -- "this project has no provider" must stay false, not silently re-check the portal's.
    """
    config = await resolve_active_config(project_id)
    return config is not None and await is_ready(config)


def has_api_key(config: AIProviderConfig) -> bool:
    return bool(config.api_key_secret_name or config.api_key_encrypted)


async def get_api_key(config: AIProviderConfig) -> str | None:
    """Vault first, then the Fernet ciphertext (legacy rows and vault-off mode). Raises
    SecretStoreError if the vault cannot be read."""
    if config.api_key_secret_name:
        return await secret_store.get(config.api_key_secret_name)
    if config.api_key_encrypted:
        return security.decrypt_secret(config.api_key_encrypted)
    return None


async def _store_key(config: AIProviderConfig, api_key: str) -> None:
    """Persist `api_key` onto `config` (vault when configured, else Fernet). The caller saves the
    doc afterwards, so a vault failure leaves Mongo untouched."""
    if not secret_store.enabled():
        config.api_key_encrypted = security.encrypt_secret(api_key)
        return
    name = config.api_key_secret_name
    if name is None:
        # Imported here: workspace_settings_service pulls in modules that import this one.
        from app.services import workspace_settings_service

        project = await workspace_settings_service.load_project(config.project_id)
        name = secret_store.secret_name(str(config.id), project.name if project else None)
    tags = {
        "project_id": config.project_id or "",
        "config_id": str(config.id),
        "scope": "project" if config.project_id else "portal",
    }
    try:
        await secret_store.put(name, api_key, tags)
    except SecretStoreError as exc:
        logger.error("key vault write failed", config_id=str(config.id), error=str(exc))
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Key Vault unavailable — the API key was not saved."
        ) from exc
    config.api_key_secret_name = name
    config.api_key_encrypted = None


async def _drop_secret(name: str | None) -> None:
    """Best-effort soft delete after the doc no longer references the secret: an orphaned secret is
    harmless, a failed request is not."""
    if not name:
        return
    try:
        await secret_store.delete(name)
    except SecretStoreError as exc:
        logger.warning("key vault delete failed", secret_name=name, error=str(exc))


async def is_ready(config: AIProviderConfig | None = None) -> bool:
    """provider AND model_name AND (a resolvable key, or a provider that needs none) on the
    *active* config."""
    if config is None:
        config = await get_active_config()
    if config is None:
        return False
    if not config.provider or not config.model_name:
        return False
    if config.provider in NO_KEY_REQUIRED_PROVIDERS:
        return True
    return has_api_key(config)


async def create_config(
    *,
    name: str,
    provider: AIProvider,
    model_name: str | None,
    base_url: str | None,
    temperature: float,
    api_key: str | None,
    created_by: str | None,
    project_id: str | None = None,
    input_cost_per_million: float | None = None,
    output_cost_per_million: float | None = None,
) -> AIProviderConfig:
    """Auto-activates iff this scope was empty before the insert -- the first provider a project
    (or the portal) ever adds becomes active automatically; every subsequent one starts inactive."""
    _validate_base_url(base_url, provider, project_id)
    await require_provider_allowed(provider)
    was_empty = await AIProviderConfig.find(AIProviderConfig.project_id == project_id).count() == 0
    now = datetime.now(timezone.utc)
    config = AIProviderConfig(
        id=PydanticObjectId(),  # allocated up front: the secret name embeds it
        name=name,
        project_id=project_id,
        provider=provider,
        model_name=model_name,
        base_url=base_url,
        temperature=temperature,
        input_cost_per_million=input_cost_per_million,
        output_cost_per_million=output_cost_per_million,
        is_active=was_empty,
        created_at=now,
        updated_at=now,
        updated_by=created_by,
    )
    if api_key:
        await _store_key(config, api_key)
    await config.insert()
    return config


async def update_config(
    config_id: str,
    *,
    name: str,
    provider: AIProvider,
    model_name: str | None,
    base_url: str | None,
    temperature: float | None,
    api_key: str | None,
    clear_api_key: bool,
    updated_by: str | None,
    project_id: str | None = None,
    input_cost_per_million: float | None = None,
    output_cost_per_million: float | None = None,
) -> AIProviderConfig:
    """Applies the update payload's omitted-vs-clear api_key semantics:
    - api_key omitted (None) and clear_api_key falsy -> existing encrypted key untouched.
    - clear_api_key=True -> the key reference wiped (and its vault secret soft-deleted), regardless
      of an api_key also being sent.
    - api_key provided (non-empty) -> stored again, replacing whatever was there.

    Never touches is_active. Raises 400 if this config is currently active and the
    prospective (post-update) state would leave it not ready -- an admin editing the live
    active provider must not be able to silently break it.
    """
    _validate_base_url(base_url, provider, project_id)
    config = await get_config_or_404(config_id, project_id)
    if provider != config.provider:
        await require_provider_allowed(provider)
    config.name = name
    config.provider = provider
    config.model_name = model_name
    config.base_url = base_url
    if temperature is not None:
        config.temperature = temperature
    # Full replace like the other fields: the forms always send both, null meaning "use the map".
    config.input_cost_per_million = input_cost_per_million
    config.output_cost_per_million = output_cost_per_million

    old_secret_name = None
    if clear_api_key:
        old_secret_name = config.api_key_secret_name
        config.api_key_secret_name = None
        config.api_key_encrypted = None
    elif api_key:
        await _store_key(config, api_key)

    if config.is_active and not await is_ready(config):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "This provider is currently active and requires a model name and API key.",
        )

    config.updated_at = datetime.now(timezone.utc)
    config.updated_by = updated_by
    await config.save()
    await _drop_secret(old_secret_name)
    return config


async def delete_config(config_id: str, project_id: str | None = None) -> None:
    config = await get_config_or_404(config_id, project_id)
    await config.delete()
    await _drop_secret(config.api_key_secret_name)


async def set_active(config_id: str | None, project_id: str | None = None) -> AIProviderConfig | None:
    """Deactivates whichever provider is currently active *in this scope*, then (if config_id is
    given) activates that one. config_id=None deactivates everything in the scope -- turns AI off
    for the portal, or for that one project.

    Scoping the deactivation is what keeps the scopes independent: a project activating its own
    provider must not switch off the portal's, nor any other project's.

    Two sequential writes, not a transaction -- this is a rare single-actor action with
    no meaningful concurrency risk.
    """
    target = None
    if config_id is not None:
        # Refuse before deactivating anything, so a refused activation leaves the current one live.
        target = await get_config_or_404(config_id, project_id)
        await require_provider_allowed(target.provider)
    await AIProviderConfig.find(
        AIProviderConfig.is_active == True,  # noqa: E712
        AIProviderConfig.project_id == project_id,
    ).update(Set({AIProviderConfig.is_active: False}))
    if target is None:
        return None
    config = target
    config.is_active = True
    await config.save()
    return config


async def record_usage(
    config_id: str,
    *,
    success: bool,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    cost_usd: float = 0.0,
    cost_known: bool = True,
    provider: str | None = None,
    model_name: str | None = None,
    project_id: str | None = None,
    scan_id: str | None = None,
    feature: str = "unknown",
    duration_ms: int = 0,
    error_type: str | None = None,
    error_code: str | None = None,
    attempt: int = 1,
    failover_from: str | None = None,
    job_id: str | None = None,
    finding_id: str | None = None,
    cached_prompt_tokens: int = 0,
) -> None:
    """Atomic $inc so concurrent llm_client calls (analyze_findings_batch runs one call per
    rule_id group, gathered concurrently under a semaphore) against the same active
    provider never lose increments to a read-modify-write race.

    Also drops one AIUsageEvent per call -- *every* call, successful or not. Failures used to be
    dropped on the floor, which is precisely what made "why is AI broken for this project?"
    unanswerable: the only trace was an opaque bump of a global failed-requests counter."""
    now = datetime.now(timezone.utc)
    if success:
        inc = Inc(
            {
                AIProviderConfig.total_requests: 1,
                AIProviderConfig.total_prompt_tokens: prompt_tokens,
                AIProviderConfig.total_completion_tokens: completion_tokens,
                AIProviderConfig.total_cost_usd: cost_usd,
            }
        )
    else:
        inc = Inc(
            {
                AIProviderConfig.total_requests: 1,
                AIProviderConfig.total_failed_requests: 1,
            }
        )
    await AIProviderConfig.find_one(AIProviderConfig.id == PydanticObjectId(config_id)).update(
        inc, Set({AIProviderConfig.last_used_at: now})
    )

    await AIUsageEvent(
        project_id=project_id,
        scan_id=scan_id,
        config_id=str(config_id),
        scope="project" if project_id else "portal",
        provider=provider or "",
        model_name=model_name,
        feature=feature,
        status="success" if success else "failed",
        error_type=error_type,
        error_code=error_code,
        attempt=attempt,
        failover_from=failover_from,
        job_id=job_id,
        finding_id=finding_id,
        cached_prompt_tokens=cached_prompt_tokens,
        duration_ms=duration_ms,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cost_usd=cost_usd,
        cost_known=cost_known,
        created_at=now,
    ).insert()
    if success and project_id:
        await ai_budget_service.check_thresholds(project_id)


async def get_project_usage(project_id: str) -> dict:
    """Per-project token/cost totals summed from AIUsageEvent (the global AIProviderConfig
    totals can't be sliced per project) plus the active provider's identity for display."""
    cursor = AIUsageEvent.get_pymongo_collection().aggregate(
        [
            {"$match": {"project_id": project_id}},
            {
                "$group": {
                    "_id": None,
                    "total_requests": {"$sum": 1},
                    "total_prompt_tokens": {"$sum": "$prompt_tokens"},
                    "total_completion_tokens": {"$sum": "$completion_tokens"},
                    "total_cost_usd": {"$sum": "$cost_usd"},
                }
            },
        ]
    )
    rows = await cursor.to_list(length=1)
    agg = rows[0] if rows else {}

    # The head of the failover chain is what would actually serve a call (ready configs only).
    chain = await resolve_failover_configs(project_id)
    serving = chain[0] if chain else None
    return {
        "enabled": serving is not None,
        "active_provider": serving.provider if serving else None,
        "active_model": serving.model_name if serving else None,
        "total_requests": agg.get("total_requests", 0),
        "total_prompt_tokens": agg.get("total_prompt_tokens", 0),
        "total_completion_tokens": agg.get("total_completion_tokens", 0),
        "total_cost_usd": round(agg.get("total_cost_usd", 0.0), 6),
    }
