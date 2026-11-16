"""Thin wrapper over litellm.acompletion, backed by whichever AIProviderConfig applies to the
calling project (see ai_provider_config_service.resolve_failover_configs -- the portal-wide
active provider normally, or the project's own key under Project BYOK). litellm itself is
the provider abstraction (its model-string prefixes select anthropic/openai/lmstudio/
kimi/nvidia_nim/openrouter/custom) -- this module deliberately does not build a second
"provider adapter" interface on top of it.
"""

import asyncio
import json
import re
import time
from urllib.parse import urlparse
from contextlib import contextmanager
from contextvars import ContextVar

import litellm
import structlog
from pydantic import BaseModel

from app.core.config import settings
from app.core.repo_url import resolve_vetted_ips
from app.core.retry import retry_transient
from app.models.ai_provider_config import NO_KEY_REQUIRED_PROVIDERS, AIProvider
from app.services import ai_budget_service, ai_provider_config_service, pricing_service, workspace_settings_service
from app.services.secret_store import SecretStoreError

logger = structlog.get_logger(__name__)

# The job/finding the current LLM call belongs to. A ContextVar rather than another kwarg through
# every caller: asyncio copies it into each task, so concurrently drafted findings each carry their own.
_call_scope: ContextVar[dict] = ContextVar("llm_call_scope", default={})


@contextmanager
def call_scope(*, job_id: str | None = None, finding_id: str | None = None):
    scope = {**_call_scope.get(), **{k: v for k, v in (("job_id", job_id), ("finding_id", finding_id)) if v}}
    token = _call_scope.set(scope)
    try:
        yield
    finally:
        _call_scope.reset(token)

# litellm infers anthropic/openai from well-known bare model names (e.g. "claude-*"/"gpt-*"),
# but every other provider here needs to be told explicitly which backend to route to --
# either via litellm's own provider-prefix convention (nvidia_nim/openrouter are natively
# recognized) or by routing through litellm's generic OpenAI-compatible path (lmstudio/kimi/
# custom/commandcode all expose an OpenAI-compatible REST API, so litellm treats them as
# "openai" against a custom api_base). Without this, litellm raises "LLM Provider NOT
# provided" for a bare model name like "kimi-k2.6" -- it has no way to guess which backend
# that string belongs to.
#
# anthropic is in here too: litellm only infers it from model names in its own price map, so a
# newer or aliased id ("claude-3-5-sonnet-latest", a just-released model) fails with "LLM Provider
# NOT provided" -- which the connection test flattens to "check the provider, model and key".
_NATIVE_PREFIX_PROVIDERS = {"anthropic", "nvidia_nim", "openrouter", "groq", "gemini", "deepseek"}
_OPENAI_COMPATIBLE_PROVIDERS = {"lmstudio", "kimi", "custom", "commandcode"}
# Kimi/Moonshot's and Command Code's endpoints are fixed and well-known, so admins don't need
# to type them themselves (mirrors why they aren't in the frontend's SELF_HOSTED_PROVIDERS
# base_url-required list).
_DEFAULT_BASE_URLS = {
    "kimi": "https://api.moonshot.ai/v1",
    "commandcode": "https://api.commandcode.ai/provider/v1",
}
# The openai SDK (which litellm delegates every _OPENAI_COMPATIBLE_PROVIDERS_ call to) raises
# its own AuthenticationError if api_key is None/empty -- even for a self-hosted server (e.g.
# LM Studio) that never checks it. A placeholder gets the call to the actual server so any
# real auth failure comes back as a genuine upstream error instead of this client-side one.
_PLACEHOLDER_API_KEY = "not-needed"

# Only anthropic/openai reliably honor OpenAI's `response_format={"type":"json_object"}`. Local
# and OpenAI-compatible backends often 400 on it (e.g. LM Studio: "'response_format.type' must be
# 'json_schema' or 'text'"). For everyone else we rely on the prompt asking for JSON plus tolerant
# parsing (_extract_json) -- mirrors zero-strike-cli, which uses no response_format at all.
_JSON_OBJECT_PROVIDERS = {"anthropic", "openai"}

# Anthropic caches only prefixes it is told about; litellm injects the cache_control markers.
# OpenAI/Azure cache any stable >=1024-token prefix automatically, so they need nothing.
_CACHE_MARKER_PROVIDERS = {"anthropic"}


def _cache_kwargs(provider: str) -> dict:
    if provider not in _CACHE_MARKER_PROVIDERS:
        return {}
    # The system prompt (tools sit before it in Anthropic's prefix) and the newest message: every
    # agent turn then reads the previous turn's entire prefix from cache instead of paying for it again.
    return {
        "cache_control_injection_points": [
            {"location": "message", "role": "system"},
            {"location": "message", "index": -1},
        ]
    }


def _cached_tokens(usage) -> int:
    """litellm normalizes both OpenAI's cached_tokens and Anthropic's cache_read_input_tokens here."""
    details = getattr(usage, "prompt_tokens_details", None)
    return getattr(details, "cached_tokens", 0) or 0


def _extract_json(content: str) -> dict:
    """Best-effort JSON out of an LLM reply. Strips ```json / ``` fences, then takes the
    outermost {...} span (skips any prose the model added before/after), then json.loads.
    Raises LLMMalformedResponseError if nothing parseable is found -- the caller records the
    provider call as success regardless (it happened and was billed); only our parse failed."""
    text = content.strip()
    if text.startswith("```"):
        # drop the opening fence line (``` or ```json) and any trailing fence
        text = text.split("\n", 1)[1] if "\n" in text else ""
        if text.rstrip().endswith("```"):
            text = text.rstrip()[: -len("```")]
    start = text.find("{")
    end = text.rfind("}") + 1
    if start == -1 or end <= start:
        raise LLMMalformedResponseError(f"LLM response contained no JSON object: {content[:200]!r}")
    try:
        return json.loads(text[start:end])
    except json.JSONDecodeError as exc:
        raise LLMMalformedResponseError(f"LLM response was not valid JSON: {exc}") from exc


def _ensure_v1_suffix(base_url: str) -> str:
    """Self-hosted OpenAI-compatible servers (LM Studio, Ollama, vLLM, ...) all serve their
    API under /v1, but admins commonly copy just the host:port shown in their app's UI. litellm
    naively appends /chat/completions to whatever base_url it's given, so a missing /v1 hits
    the wrong path -- the server 404s with a plain-text body litellm can't parse as a normal
    OpenAI error, surfacing as an opaque "Error in response object". Idempotent."""
    trimmed = base_url.rstrip("/")
    return trimmed if trimmed.endswith("/v1") else f"{trimmed}/v1"


def _resolve_model_and_base(
    provider: AIProvider, model_name: str, base_url: str | None
) -> tuple[str, str | None]:
    """Maps (provider, model_name) to the litellm model string and effective api_base.
    Idempotent -- if the admin already typed the expected prefix themselves, it's left as-is."""
    if provider in _NATIVE_PREFIX_PROVIDERS:
        prefix = f"{provider}/"
        model = model_name if model_name.startswith(prefix) else prefix + model_name
        return model, base_url
    if provider in _OPENAI_COMPATIBLE_PROVIDERS:
        model = model_name if model_name.startswith("openai/") else f"openai/{model_name}"
        resolved_base = base_url or _DEFAULT_BASE_URLS.get(provider)
        return model, _ensure_v1_suffix(resolved_base) if resolved_base else resolved_base
    return model_name, base_url


def _resolve_api_key(provider: AIProvider, api_key: str | None) -> str | None:
    """Substitutes a placeholder only for providers that genuinely need no key -- a hosted
    provider (kimi/commandcode/anthropic/...) missing its key still gets None, so it fails
    with a real upstream 401 rather than silently pretending to be configured."""
    if api_key:
        return api_key
    if provider in NO_KEY_REQUIRED_PROVIDERS:
        return _PLACEHOLDER_API_KEY
    return api_key


async def load_api_key(config: ai_provider_config_service.AIProviderConfig) -> str | None:
    """The config's key, with a vault outage surfaced as transient so the call fails over to the
    next config in the same scope (never across scopes -- see resolve_failover_configs)."""
    try:
        return await ai_provider_config_service.get_api_key(config)
    except SecretStoreError as exc:
        raise LLMTransientError("The API key could not be read from Key Vault.") from exc


class LLMError(Exception):
    """Base class for all llm_client errors."""


class LLMNotConfiguredError(LLMError):
    """No AI provider is active/ready (see ai_provider_config_service.is_ready) --
    raised before any network call is attempted."""


class LLMTransientError(LLMError):
    """A retryable upstream failure (rate limit, connection, timeout, 5xx) that exhausted
    all retry attempts."""


class LLMPermanentError(LLMError):
    """A non-retryable upstream failure (auth, bad request, not found, permission denied) --
    raised immediately, without retrying."""


class LLMMalformedResponseError(LLMError):
    """The call succeeded but the response content was not valid JSON."""


async def vet_project_base_url(config) -> None:
    """Re-vet a PROJECT-owned provider's base_url right before it is used. The write-time check can
    be outlived by DNS (rebinding) and never ran on rows stored before it existed. The portal-wide
    provider (project_id None) is admin-managed and may legitimately point at localhost/LAN."""
    if not config.project_id or not config.base_url:
        return
    try:
        await asyncio.to_thread(resolve_vetted_ips, urlparse(config.base_url).hostname or "")
    except ValueError as exc:
        raise LLMPermanentError(f"base_url rejected: {exc}") from exc


# litellm exceptions worth retrying: transient upstream conditions that may clear on their own.
_TRANSIENT_EXCEPTIONS = (
    litellm.RateLimitError,
    litellm.APIConnectionError,
    litellm.Timeout,
    litellm.ServiceUnavailableError,
    litellm.InternalServerError,
)
# litellm exceptions that are deterministic -- retrying just wastes the caller's timeout budget.
_PERMANENT_EXCEPTIONS = (
    litellm.AuthenticationError,
    litellm.BadRequestError,
    litellm.NotFoundError,
    litellm.PermissionDeniedError,
)


# litellm exception class -> stored error_code, most specific first. ContextWindowExceededError
# subclasses BadRequestError, so order matters: a truthful "your prompt is too long for this
# model" must not be flattened into a generic "bad request" the user can do nothing with.
_ERROR_CODES: tuple[tuple[type[BaseException], str], ...] = (
    (litellm.ContextWindowExceededError, "context_length_exceeded"),
    (litellm.AuthenticationError, "auth_failed"),
    (litellm.PermissionDeniedError, "permission_denied"),
    (litellm.NotFoundError, "model_not_found"),
    (litellm.RateLimitError, "rate_limited"),
    (litellm.Timeout, "timeout"),
    (litellm.APIConnectionError, "connection_error"),
    (litellm.ServiceUnavailableError, "provider_unavailable"),
    (litellm.InternalServerError, "provider_unavailable"),
    (litellm.BadRequestError, "bad_request"),
    (LLMMalformedResponseError, "malformed_response"),
    (LLMNotConfiguredError, "not_configured"),
)


def classify_error(exc: BaseException) -> str:
    """Map an exception to one AIUsageEvent.error_code value.

    The point of this function is that `error_type` -- the exception class name we already
    stored -- cannot distinguish the three most common AI failures a user hits, because
    "invalid API key", "no such model" and "prompt exceeds the context window" are all
    LLMPermanentError. Each needs a different fix, and the raw provider message that would
    have said which is not storable (it can echo prompt content), so the distinction has to
    be made here, into a closed vocabulary. See docs/OBSERVABILITY_SCAN_AND_AI.md.

    Never raises: it runs on a failure path, and a bad classification must not replace the
    real error with a second one.
    """
    try:
        for exc_type, code in _ERROR_CODES:
            if isinstance(exc, exc_type):
                return code
    except Exception:  # pragma: no cover -- isinstance against a broken class object
        pass
    return "unknown"


@retry_transient(_TRANSIENT_EXCEPTIONS, max_attempts=3)
async def _call_acompletion(**kwargs):
    try:
        return await litellm.acompletion(**kwargs)
    except litellm.BadRequestError as exc:
        # Newer Anthropic models (e.g. Opus 5.5) 400 on any `temperature` ("is deprecated for this
        # model"). litellm's param tables lag new models, so retry once without it rather than
        # keeping a model list here.
        # Two wordings in the wild: Anthropic's "`temperature` is deprecated for this model" and
        # litellm's own pre-flight "does not support temperature=0.0. Only temperature=1 ...".
        if "temperature" in kwargs and "temperature" in str(exc).lower():
            kwargs.pop("temperature")
            return await litellm.acompletion(**kwargs)
        raise


def _ms(started: float) -> int:
    """Wall-clock for the whole attempt including retry backoff -- that is what a user waiting on
    an AI job actually experiences, so it's what the dashboard's latency should show."""
    return int((time.perf_counter() - started) * 1000)


async def _record_usage_safe(
    config,
    *,
    success: bool,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    cost_usd: float = 0.0,
    cost_known: bool = True,
    project_id: str | None = None,
    scan_id: str | None = None,
    feature: str = "unknown",
    duration_ms: int = 0,
    error_type: str | None = None,
    error_code: str | None = None,
    attempt: int = 1,
    failover_from: str | None = None,
    cached_prompt_tokens: int = 0,
) -> None:
    """Never lets a usage-write hiccup surface as an error -- by the time this is called the
    provider call itself has already succeeded or definitively failed, so a bookkeeping
    failure here must not change the outcome the caller sees."""
    try:
        await ai_provider_config_service.record_usage(
            str(config.id),
            success=success,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=cost_usd,
            cost_known=cost_known,
            provider=config.provider,
            model_name=config.model_name,
            project_id=project_id,
            scan_id=scan_id,
            feature=feature,
            duration_ms=duration_ms,
            error_type=error_type,
            error_code=error_code,
            attempt=attempt,
            failover_from=failover_from,
            cached_prompt_tokens=cached_prompt_tokens,
            job_id=_call_scope.get().get("job_id"),
            finding_id=_call_scope.get().get("finding_id"),
        )
    except Exception:
        logger.exception("failed to record llm usage", config_id=str(config.id), success=success)


async def _failover_candidates(
    tool_capable_only: bool = False,
    project_id: str | None = None,
) -> list["AIProviderConfig"]:  # noqa: F821 — annotation only, model imported lazily by the service
    """The provider chain to try, in order. Empty means nothing is configured/ready *for this
    caller* -- which under Project BYOK includes "this project brought no key of its own".
    The scope policy itself lives in ai_provider_config_service.resolve_failover_configs."""
    candidates = await ai_provider_config_service.resolve_failover_configs(project_id)
    if tool_capable_only:
        candidates = [c for c in candidates if c.provider in settings.remediation_tool_capable_providers]
    return candidates


async def _not_configured_error(project_id: str | None) -> "LLMNotConfiguredError":
    """Same condition, two very different fixes -- tell the user which one applies to them rather
    than making them guess at 'no AI provider is configured'."""
    if project_id and await ai_provider_config_service.byok_enabled():
        return LLMNotConfiguredError(
            "This project has no AI provider configured. Add one under Project → Settings → AI Provider."
        )
    allowed = await workspace_settings_service.allowed_ai_providers()
    if allowed is not None:
        return LLMNotConfiguredError(
            "No AI provider is configured and active that workspace policy allows "
            f"(allowed: {', '.join(allowed)})"
        )
    return LLMNotConfiguredError("No AI provider is configured and active")


async def get_completion(
    messages: list[dict],
    *,
    response_format_json: bool = True,
    max_tokens: int | None = None,
    project_id: str | None = None,
    scan_id: str | None = None,
    feature: str = "unknown",
) -> dict:
    """Returns the parsed-JSON response body, failing over across configured providers.

    Fails fast with LLMNotConfiguredError (no network call) if no provider is active/ready.
    Transient upstream failures are retried on the same provider (3 attempts, exponential backoff
    starting at 5s -- see app.core.retry.retry_transient) and then, if other ready providers are
    configured, the call is retried on the next one. Only *transient* failures fail over: a
    permanent error (bad key, malformed request) would fail identically everywhere and must stay
    visible to the admin rather than being masked by a fallback. A response that isn't valid JSON
    raises LLMMalformedResponseError (not retried -- the call itself already succeeded, and is
    recorded as such before the parse is attempted).
    """
    candidates = await _failover_candidates(project_id=project_id)
    if not candidates:
        raise await _not_configured_error(project_id)
    # Before any provider is called, so a refused call costs nothing.
    if project_id and (refusal := await ai_budget_service.hard_stop_reason(project_id)):
        raise LLMPermanentError(refusal)

    last_transient: LLMTransientError | None = None
    for index, config in enumerate(candidates):
        try:
            return await _completion_with_config(
                config,
                messages,
                response_format_json=response_format_json,
                max_tokens=max_tokens,
                project_id=project_id,
                scan_id=scan_id,
                feature=feature,
                attempt=index + 1,
                failover_from=candidates[index - 1].provider if index else None,
            )
        except LLMTransientError as exc:
            last_transient = exc
            remaining = candidates[index + 1 :]
            if remaining:
                logger.warning(
                    "provider unavailable; failing over to the next configured provider",
                    exhausted=config.provider,
                    next=remaining[0].provider,
                )
                continue
            raise
    raise last_transient  # unreachable: the loop either returns or raises


async def _completion_with_config(
    config,
    messages: list[dict],
    *,
    response_format_json: bool,
    max_tokens: int | None,
    project_id: str | None,
    scan_id: str | None,
    feature: str = "unknown",
    attempt: int = 1,
    failover_from: str | None = None,
) -> dict:
    """One completion attempt against one provider config. Usage is recorded against `config`, so a
    failed-over call bills the provider that actually served it."""
    await vet_project_base_url(config)
    model, api_base = _resolve_model_and_base(config.provider, config.model_name, config.base_url)
    api_key = _resolve_api_key(config.provider, await load_api_key(config))
    kwargs: dict = {
        "model": model,
        "messages": messages,
        "temperature": config.temperature,
        "api_key": api_key,
        "timeout": settings.ai_llm_request_timeout_seconds,
    }
    if api_base:
        kwargs["api_base"] = api_base
    kwargs.update(_cache_kwargs(config.provider))
    if max_tokens is not None:
        kwargs["max_tokens"] = max_tokens
    if response_format_json and config.provider in _JSON_OBJECT_PROVIDERS:
        kwargs["response_format"] = {"type": "json_object"}

    attribution = {
        "project_id": project_id,
        "scan_id": scan_id,
        "feature": feature,
        "attempt": attempt,
        "failover_from": failover_from,
    }
    started = time.perf_counter()
    try:
        response = await _call_acompletion(**kwargs)
    except _PERMANENT_EXCEPTIONS as exc:
        logger.warning("llm call failed permanently", error=str(exc))
        await _record_usage_safe(
            config, success=False, error_type="LLMPermanentError", duration_ms=_ms(started),
            error_code=classify_error(exc), **attribution
        )
        raise LLMPermanentError(str(exc)) from exc
    except _TRANSIENT_EXCEPTIONS as exc:
        logger.error("llm call exhausted retries", error=str(exc))
        await _record_usage_safe(
            config, success=False, error_type="LLMTransientError", duration_ms=_ms(started),
            error_code=classify_error(exc), **attribution
        )
        raise LLMTransientError(str(exc)) from exc
    except litellm.APIError as exc:
        # litellm raises the bare base APIError for statuses it doesn't map to a specific
        # subclass (e.g. a provider's 403 "upgrade_required"). Treat as permanent so the real
        # upstream message surfaces instead of escaping as an opaque 500 -- none of the mapped
        # exceptions above subclass APIError, so this never shadows them.
        logger.warning("llm call failed with unmapped api error", error=str(exc))
        await _record_usage_safe(
            config, success=False, error_type="LLMPermanentError", duration_ms=_ms(started),
            error_code=classify_error(exc), **attribution
        )
        raise LLMPermanentError(str(exc)) from exc
    duration_ms = _ms(started)

    usage = getattr(response, "usage", None)
    prompt_tokens = getattr(usage, "prompt_tokens", 0) or 0
    completion_tokens = getattr(usage, "completion_tokens", 0) or 0
    cost = pricing_service.cost_of(config, response, prompt_tokens, completion_tokens)

    # The provider call succeeded and was billed regardless of what we do with the content
    # below -- record success now, before attempting to parse it.
    await _record_usage_safe(
        config,
        success=True,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cached_prompt_tokens=_cached_tokens(usage),
        cost_usd=cost or 0.0,
        cost_known=cost is not None,
        duration_ms=duration_ms,
        **attribution,
    )

    content = response.choices[0].message.content or ""
    if getattr(response.choices[0], "finish_reason", None) == "length":
        # Cut off at max_tokens. Without this the caller sees "no JSON object: ''" (JSON mode can
        # return nothing at all for a truncated answer) and goes hunting for a provider problem.
        raise LLMMalformedResponseError(
            f"The model's answer was cut off at the {max_tokens}-token output limit; "
            "reduce the batch size or raise the limit."
        )
    return _extract_json(content)


class LLMToolCall(BaseModel):
    id: str
    name: str
    arguments: str  # raw JSON string exactly as the provider returned it (parsed by the caller)


class LLMToolResponse(BaseModel):
    """Provider-agnostic shape of one assistant turn in a tool-calling loop. Hides litellm's
    per-provider message.tool_calls differences (Anthropic vs OpenAI, None vs [], parallel calls)
    from ai_remediation_agent."""

    content: str | None = None
    tool_calls: list[LLMToolCall] = []
    finish_reason: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0


async def active_provider_supports_tools(project_id: str | None = None) -> bool:
    """Whether the AI provider that would serve `project_id` may drive the tool-calling remediation
    agent. Authoritative gate is the admin-tunable settings.remediation_tool_capable_providers
    allowlist -- litellm's supports_function_calling() is unreliable for the OpenAI-compatible-routed
    providers (kimi etc.), and a provider that accepts `tools` but silently emits prose is caught
    anyway by the agent loop's repeated-invalid fail-fast (see ai_remediation_agent).

    Takes project_id because under BYOK the answer differs per project -- one project's key may be
    Anthropic and another's LM Studio."""
    config = await ai_provider_config_service.resolve_active_config(project_id)
    if config is None or not await ai_provider_config_service.is_ready(config):
        return False
    return config.provider in settings.remediation_tool_capable_providers


def _recover_rejected_tool_name(exc: Exception) -> LLMToolResponse | None:
    """Observed live against Groq hosting openai/gpt-oss-120b: the model sometimes emits its
    final answer as a tool call under a synthetic name (seen: "json") instead of one of the
    declared tools, and Groq's API rejects the WHOLE request with a 400 for calling an
    undeclared tool -- even though the error body's `failed_generation` field carries the
    exact well-formed tool-call the model intended. Without this, that's a silent false
    negative: a valid answer (e.g. a real patch) is discarded and the caller sees no tool
    call at all. Recovers it as a normal single-tool-call response under whatever name the
    model used; ai_remediation_agent decides whether that name's arguments match a tool it
    recognizes. Best-effort and narrowly scoped to this exact error shape -- any failure to
    parse falls through to the original error untouched."""
    text = str(exc)
    if "attempted to call tool" not in text:
        return None
    try:
        outer = _extract_json(text)
        inner = json.loads(outer["error"]["failed_generation"])
        name = inner.get("name")
        arguments = inner.get("arguments")
        if not name or arguments is None:
            return None
        return LLMToolResponse(
            content=None,
            tool_calls=[LLMToolCall(id="recovered-0", name=name, arguments=json.dumps(arguments))],
            finish_reason="tool_calls",
        )
    except Exception:
        return None


def _normalize_tool_calls(message) -> list[LLMToolCall]:
    raw = getattr(message, "tool_calls", None) or []
    calls: list[LLMToolCall] = []
    for tc in raw:
        fn = getattr(tc, "function", None)
        name = getattr(fn, "name", None)
        args = getattr(fn, "arguments", None)
        if name is None:
            continue
        calls.append(LLMToolCall(id=getattr(tc, "id", "") or "", name=name, arguments=args or "{}"))
    return calls


async def get_tool_completion(
    messages: list[dict],
    *,
    tools: list[dict],
    tool_choice: str | dict = "auto",
    max_tokens: int | None = None,
    project_id: str | None = None,
    scan_id: str | None = None,
    feature: str = "unknown",
) -> LLMToolResponse:
    """One tool-calling turn, failing over across configured providers. Same config resolution,
    error taxonomy, retry, and usage accounting as get_completion -- but returns the raw assistant
    message (content + normalized tool_calls) instead of parsed JSON, and never sets response_format
    (json_object + tools conflict on several providers). Callers should preflight
    active_provider_supports_tools() so a non-tool provider fails as a clean 409, not mid-loop.

    Failover here is restricted to tool-capable providers: dropping an agent turn onto a provider
    that ignores `tools` would return prose and burn the loop's invalid-step budget instead of
    helping. If the active provider is the only tool-capable one, behaviour is unchanged.
    """
    candidates = await _failover_candidates(tool_capable_only=True, project_id=project_id)
    if not candidates:
        raise await _not_configured_error(project_id)
    # Before any provider is called, so a refused call costs nothing.
    if project_id and (refusal := await ai_budget_service.hard_stop_reason(project_id)):
        raise LLMPermanentError(refusal)

    last_transient: LLMTransientError | None = None
    for index, config in enumerate(candidates):
        try:
            return await _tool_completion_with_config(
                config, messages, tools=tools, tool_choice=tool_choice,
                max_tokens=max_tokens, project_id=project_id, scan_id=scan_id, feature=feature,
                attempt=index + 1,
                failover_from=candidates[index - 1].provider if index else None,
            )
        except LLMTransientError as exc:
            last_transient = exc
            remaining = candidates[index + 1 :]
            if remaining:
                logger.warning(
                    "tool provider unavailable; failing over",
                    exhausted=config.provider, next=remaining[0].provider,
                )
                continue
            raise
    raise last_transient  # unreachable


async def _tool_completion_with_config(
    config,
    messages: list[dict],
    *,
    tools: list[dict],
    tool_choice: str | dict,
    max_tokens: int | None,
    project_id: str | None,
    scan_id: str | None,
    feature: str = "unknown",
    attempt: int = 1,
    failover_from: str | None = None,
) -> LLMToolResponse:
    """One tool-calling attempt against one provider config."""
    await vet_project_base_url(config)
    model, api_base = _resolve_model_and_base(config.provider, config.model_name, config.base_url)
    api_key = _resolve_api_key(config.provider, await load_api_key(config))
    kwargs: dict = {
        "model": model,
        "messages": messages,
        "temperature": config.temperature,
        "api_key": api_key,
        "tools": tools,
        "tool_choice": tool_choice,
        "timeout": settings.remediation_llm_request_timeout_seconds,
    }
    if api_base:
        kwargs["api_base"] = api_base
    kwargs.update(_cache_kwargs(config.provider))
    if max_tokens is not None:
        kwargs["max_tokens"] = max_tokens

    attribution = {
        "project_id": project_id,
        "scan_id": scan_id,
        "feature": feature,
        "attempt": attempt,
        "failover_from": failover_from,
    }
    started = time.perf_counter()
    try:
        response = await _call_acompletion(**kwargs)
    except _PERMANENT_EXCEPTIONS as exc:
        recovered = _recover_rejected_tool_name(exc)
        await _record_usage_safe(
            config, success=False, error_type="LLMPermanentError", duration_ms=_ms(started),
            error_code=classify_error(exc), **attribution
        )
        if recovered is not None:
            logger.warning("recovered a tool call from a rejected-tool-name error", error=str(exc)[:300])
            return recovered
        logger.warning("llm tool call failed permanently", error=str(exc))
        raise LLMPermanentError(str(exc)) from exc
    except _TRANSIENT_EXCEPTIONS as exc:
        logger.error("llm tool call exhausted retries", error=str(exc))
        await _record_usage_safe(
            config, success=False, error_type="LLMTransientError", duration_ms=_ms(started),
            error_code=classify_error(exc), **attribution
        )
        raise LLMTransientError(str(exc)) from exc
    except litellm.APIError as exc:
        logger.warning("llm tool call failed with unmapped api error", error=str(exc))
        await _record_usage_safe(
            config, success=False, error_type="LLMPermanentError", duration_ms=_ms(started),
            error_code=classify_error(exc), **attribution
        )
        raise LLMPermanentError(str(exc)) from exc

    usage = getattr(response, "usage", None)
    prompt_tokens = getattr(usage, "prompt_tokens", 0) or 0
    completion_tokens = getattr(usage, "completion_tokens", 0) or 0
    cost = pricing_service.cost_of(config, response, prompt_tokens, completion_tokens)
    await _record_usage_safe(
        config,
        success=True,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cached_prompt_tokens=_cached_tokens(usage),
        cost_usd=cost or 0.0,
        cost_known=cost is not None,
        duration_ms=_ms(started),
        **attribution,
    )

    choice = response.choices[0]
    message = choice.message
    return LLMToolResponse(
        content=getattr(message, "content", None),
        tool_calls=_normalize_tool_calls(message),
        finish_reason=getattr(choice, "finish_reason", None),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )


OPAQUE_CONNECTION_FAILURE = (
    "The connection test failed. Check the base URL, model id and API key, then try again."
)


def connection_error_message(exc: Exception, *, opaque: bool = False) -> str:
    """A connection test is someone typing credentials and pressing a button, so the answer has to
    read as a verdict on what they typed. Returning str(exc) puts litellm's exception repr, the
    provider's raw JSON error body and a request id in a toast, which tells a project owner nothing
    about which field is wrong. The raw text is still preserved in the audit record.

    `opaque` is for a test aimed at a caller-chosen host (a project's custom base_url): there, "the
    key works but the model name is wrong" / "rate limited" / "rejected the key" each prove the target
    answered, which turns the button into a reachability probe for any public host. One fixed message
    for every failure removes that signal.
    """
    if isinstance(exc, LLMNotConfiguredError):
        return "Pick a provider and model before testing the connection."
    if opaque:
        return OPAQUE_CONNECTION_FAILURE
    lowered = str(exc).lower()
    if "authentication" in lowered or "invalid x-api-key" in lowered or "401" in lowered:
        return "The provider rejected this API key. Check the key and try again."
    # "not exist" also covers OpenAI's "does not exist"; DeepSeek instead answers with
    # "The supported API model names are X, Y, and Z, but you passed <what you typed>".
    # Without that last clause a mistyped model (e.g. a stray "openai/" prefix on a
    # deepseek config) fell through to the generic "check the provider, model and key",
    # which points at three fields when the provider already told us it was the model.
    if (
        "not found" in lowered
        or "404" in lowered
        or "not exist" in lowered
        or "model names are" in lowered
    ):
        return "The key works, but the provider doesn't recognise this model name. Check the model id."
    if "rate limit" in lowered or "429" in lowered or "quota" in lowered:
        return "The provider is rate-limiting or out of quota for this key. Try again later."
    if isinstance(exc, LLMTransientError):
        return "Couldn't reach the provider. Check the base URL and network, then try again."
    if "credit balance" in lowered:
        return "The provider says this account has no credit left. Add credit and try again."
    # Fixed "pong" prompt and the provider masks keys in its errors, so its one-line reason is safe
    # to show -- and it is the only thing that tells a person *which* field to fix.
    reason = re.search(r'"message"\s*:\s*"([^"]{1,200})"', str(exc))
    detail = f" Provider said: {reason.group(1)}" if reason else ""
    return f"The provider rejected the request. Check the provider, model and key.{detail}"


async def test_connection(
    *,
    provider: AIProvider,
    model_name: str,
    api_key: str | None,
    base_url: str | None,
    temperature: float = 0.0,
) -> None:
    """Pings the given provider/model/key directly, bypassing get_active_config/is_ready/
    record_usage entirely -- a test ping (whether for a draft, never-saved config or an
    existing stored one) must never count toward that provider's usage totals.
    """
    model, api_base = _resolve_model_and_base(provider, model_name, base_url)
    kwargs: dict = {
        "model": model,
        "messages": [{"role": "user", "content": "Reply with the single word: pong"}],
        "temperature": temperature,
        "api_key": _resolve_api_key(provider, api_key),
        "max_tokens": 5,
        "timeout": settings.ai_llm_request_timeout_seconds,
    }
    if api_base:
        kwargs["api_base"] = api_base

    try:
        await _call_acompletion(**kwargs)
    except _PERMANENT_EXCEPTIONS as exc:
        raise LLMPermanentError(str(exc)) from exc
    except _TRANSIENT_EXCEPTIONS as exc:
        raise LLMTransientError(str(exc)) from exc
    except litellm.APIError as exc:
        # See get_completion: unmapped base APIError (e.g. a 403 "upgrade_required") -> permanent,
        # so the test surfaces the real reason rather than a raw 500.
        raise LLMPermanentError(str(exc)) from exc


# Providers the model dropdown is offered for, as litellm names them in its price map. The portal
# stores the id the provider's own API expects; _resolve_model_and_base re-adds litellm's routing
# prefix at call time, so the prefix litellm keys some of these under is stripped here.
_CATALOG_PROVIDERS = ("anthropic", "openai", "gemini", "groq", "openrouter", "deepseek")


# Entries the price map files under mode "chat" that are classifiers, tool-use stubs or media
# models -- selecting one for security analysis would only ever fail.
_NOT_A_CHAT_PICK = re.compile(r"guard|safeguard|computer-use|robotics|deep-research|realtime|lyria|container|tts|image")


def model_catalog() -> dict[str, list[str]]:
    """Chat models per provider, from litellm's price map (so it moves with the daily price
    refresh instead of a list someone has to remember to edit). A provider with no entry here
    (custom, commandcode) takes a typed model id."""
    out: dict[str, set[str]] = {p: set() for p in _CATALOG_PROVIDERS}
    for key, info in litellm.model_cost.items():
        provider = info.get("litellm_provider")
        if provider not in out or info.get("mode") != "chat":
            continue
        model = key.removeprefix(f"{provider}/")
        # Fine-tune stubs and ":batch"/":free"-style routing variants are not ids a person picks.
        if model.startswith("ft:") or ":" in model or _NOT_A_CHAT_PICK.search(model):
            continue
        out[provider].add(model)
    return {p: sorted(ms) for p, ms in out.items()}
