import secrets
import warnings
from typing import Literal

from cryptography.fernet import Fernet
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_JWT_SECRET_LENGTH = 32
# The only hosts the live dependency alerts may read from (docs/LIVE_DEPENDENCY_ALERTS.md). Both are
# overridable for a local stub, but only in development: see production_secret_problems.
DEFAULT_ADVISORY_FEED_BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com/"
DEFAULT_OSV_API_BASE_URL = "https://api.osv.dev/"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", secrets_dir="/run/secrets")

    # Fails closed: a deploy that forgets APP_ENV is treated as production and must supply real
    # secrets. Only a developer's .env (and the test conftest) opts into "development".
    app_env: Literal["development", "production"] = "production"

    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db_name: str = "zerostrike"

    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 15
    # A browser session's absolute lifetime, fixed at sign-in and carried through every rotation, so
    # an active session still ends. "Remember me" gets the days; an unticked sign-in gets the hours.
    refresh_token_ttl_days: int = 7
    session_refresh_ttl_hours: int = 12

    cors_origins: list[str] = ["http://localhost:3000"]

    # Server-side (cloud) scan execution. The scanner runs as a subprocess — no Docker at runtime.
    # Point scanner_binary_path at a local `zerostrike`/`zerostrike.exe` (dev) or the container binary.
    scanner_binary_path: str = "zerostrike"
    # Directory of the scanner's built-in rule YAML (its internal/rules/data). Read-only data, never
    # code: the Scan Engine page lists every built-in rule from it, not just those that have fired.
    # Unset or missing => only rules with findings are listed. The container image sets it.
    scanner_rules_dir: str | None = None
    # Which scanner build is baked into this image, stamped from the Dockerfile's SCANNER_REF at
    # build time and reported by /health. Exists because "is the binary present" (which is all
    # /health used to answer) cannot tell you it is ten releases old and missing every large-repo
    # fix -- which is exactly how a v0.24.0 engine ran in production unnoticed. The binary itself
    # cannot answer this: the build sets no version ldflag, so `zerostrike --version` says "dev".
    scanner_build_ref: str = "unknown"
    # How many published versions of the scanner binary the portal keeps per (os, arch). The GitHub
    # Release is the permanent source, so the portal's mirror only needs the newest; each version is
    # ~20MB x 5 platforms in GridFS, which is what ran a 512MB Atlas M0 cluster into its cap.
    # Floored at 1 in code: 0 would prune the binary that was just published.
    scanner_binary_retention_count: int = 1
    scan_timeout_seconds: int = 900
    # An accepted risk lapses after this many days unless the approving admin chose another (1-365).
    risk_acceptance_default_expiry_days: int = 90
    max_concurrent_cloud_scans: int = 2
    # Cloud scans a project may start per calendar month (UTC) unless an admin overrides it on the
    # project (docs/PROJECT_INSIGHTS_AND_CLOUD_SCAN_QUOTA.md). CI/CD scans are never counted.
    cloud_scan_monthly_limit_default: int = 30
    # Caps scanner goroutine parallelism (default is NumCPU). Two concurrent cloud scans each
    # spawning NumCPU workers can push peak memory past a constrained container's limit and get
    # SIGKILL'd by the OOM killer ("scanner exited -9") on large/vendor-heavy repos. Lower this
    # if that still happens on your deployment's container size; raise it if scans are slow and
    # memory headroom is available.
    scanner_max_workers: int = 2
    # Cross-file taint analysis is the scanner's default (`--cross-file on`). Set false to pass
    # `--cross-file off` on every cloud scan, e.g. when a container is too small for the extra
    # pass on large repos (env SCANNER_CROSS_FILE=false).
    scanner_cross_file: bool = True
    clone_workdir_path: str = ""  # empty => OS temp dir/zs-clones (cross-platform)
    # Disk safety for clones (docs/CLONE_LIFECYCLE_AND_SCAN_REUSE.md). Refuse to start a clone when the
    # workdir volume has less than this free; 0 disables the check.
    clone_min_free_mb: int = 1024
    # Fail a scan whose clone (working tree + .git) exceeds this size, before the scanner reads it;
    # 0 disables. There is deliberately no partial-clone blob filter: checkout fetches the blobs anyway.
    clone_max_repo_mb: int = 2048

    # Mongo-backed cloud-scan queue (see scan_queue_service).
    queue_poll_interval_seconds: int = 5
    queue_stuck_multiplier: int = 3  # a "running" scan idle longer than this * scan_timeout_seconds is reaped
    # A CI/CD scan still pending/running with no update for this long is marked failed (the pipeline was
    # cancelled or died before uploading). A late upload still completes it. 0 disables.
    cicd_scan_timeout_minutes: int = 120

    # AI analysis (see ai_job_queue_service / ai_analysis_service) — mirrors the cloud-scan queue's
    # Mongo-backed claim/reap pattern, just bounded by different concurrency/timeout knobs since an
    # AI job is an LLM call, not a clone+scan subprocess.
    max_concurrent_ai_jobs: int = 3
    ai_job_timeout_seconds: int = 300
    ai_queue_stuck_multiplier: int = 3
    # Per-attempt cap passed to litellm.acompletion — without this, a hung/slow provider
    # connection blocks the request indefinitely (litellm/httpx default to no timeout).
    # A 6000-token answer takes ~70s at hosted-model speeds (~90 tok/s), so 60s timed out the tail.
    ai_llm_request_timeout_seconds: int = 120
    # Bounds concurrent per-rule-group LLM calls within a single job (ai_analysis_service).
    ai_analysis_concurrency: int = 3
    # Caps how many of a scan's findings (sorted by priority_score desc) get analyzed per scan-level job.
    ai_analysis_max_findings_per_scan: int = 200
    # A rule_id group is chunked into batches of this many findings per LLM call so a huge group
    # (a rule firing across hundreds of files) doesn't overflow a small local model's context.
    # Smaller for local providers — shorter prompt = faster, more reliable local response (mirrors
    # zero-strike-cli's SecurityAgentRunner batch sizing).
    ai_analysis_local_batch_size: int = 8
    # Each rule group needs ~500 output tokens from a hosted model (measured on Claude: 8 groups
    # already overran 4000), so a batch of 40 can never fit in one answer. Keep batches small enough
    # that the answer fits under ai_analysis_max_output_tokens within the request timeout.
    ai_analysis_cloud_batch_size: int = 6
    # Caps the LLM's output on an enrichment call so a small local model doesn't run past its own
    # (often tiny) default output limit mid-JSON and truncate the response — the root cause of
    # findings silently going un-enriched. Generous: one enrichment object per rule in a batch.
    ai_analysis_max_output_tokens: int = 6000
    # Providers served by a local, resource-constrained runtime (LM Studio / a custom self-hosted
    # endpoint) — get the smaller batch size above.
    ai_analysis_local_providers: set[str] = {"lmstudio", "custom"}

    # AI Auto-Fix / remediation (see ai_remediation_service / ai_remediation_apply_service, docs/AI_AUTOFIX_DESIGN.md).
    # A third Mongo-backed queue peer of the scan + AI-analysis queues; heavier than analysis (a
    # multi-step tool-calling loop, plus a clone + double scan on apply), so its own conservative knobs.
    max_concurrent_remediation_jobs: int = 1
    remediation_job_timeout_seconds: int = 600  # whole-job wall clock; the reap window uses this * multiplier
    remediation_queue_stuck_multiplier: int = 3
    # Agent loop bounds (per finding). Any exhaustion yields a can_fix=False proposal, never a job failure.
    remediation_agent_max_steps: int = 12  # tool-call iterations
    remediation_agent_token_budget: int = 60000  # cumulative prompt+completion per finding run
    remediation_agent_wall_clock_seconds: int = 300  # per agent run; > retry envelope (3 x 90s) so failover can happen
    remediation_max_invalid_steps: int = 2  # consecutive no-tool/bad-arg responses before fail-fast
    remediation_max_findings_per_job: int = 20
    # Findings drafted at once within one job. Each is an independent read-only agent run over the
    # same clone; 2 halves a job's wall clock without tripping provider rate limits on small plans.
    remediation_findings_concurrency: int = 2
    # Only can_fix=True AND confidence_score >= this surfaces as actionable (CLI parity, gate at read time).
    remediation_confidence_threshold: float = 80.0
    remediation_max_file_bytes: int = 60_000  # read_file cap (~15k tokens); larger files -> read_excerpt
    remediation_max_excerpt_lines: int = 400
    remediation_llm_request_timeout_seconds: int = 90  # per acompletion; tool calls run longer than analysis
    remediation_max_output_tokens: int = 4000  # per-call max_tokens
    # Providers whose tool-calling is reliable enough to drive the agent. Excludes lmstudio/custom
    # (local models routinely ignore `tools` and just emit prose). The trigger 409s if the active
    # provider isn't here or litellm.supports_function_calling() is False for its model.
    remediation_tool_capable_providers: set[str] = {
        "anthropic",
        "openai",
        "openrouter",
        "groq",
        "kimi",
        "nvidia_nim",
        "gemini",
        "deepseek",
    }
    # Post-draft critique pass (remediation_critic.py): one extra JSON completion per *fixable*
    # finding that reviews the drafted patch before a human sees it. Deterministic triage already
    # removed the hopeless findings, so this only costs on drafts worth reviewing. Kill switch:
    # setting this False leaves the pipeline exactly as it was pre-critic.
    remediation_critic_enabled: bool = True
    # A "revise" verdict feeds the critic's issues back through the agent's existing revision_note
    # channel. 1 keeps the worst-case per-finding cost bounded at two agent runs; the per-finding
    # wall clock (remediation_agent_wall_clock_seconds) still applies to each run separately.
    remediation_critic_max_redrafts: int = 1
    remediation_critic_max_output_tokens: int = 2000  # a verdict + a few bullets, not code
    # Skip the critique for a dependency-bump patch: the whole change is one version string in a
    # manifest, and the target version comes from the scanner's advisory data rather than the
    # model's imagination — so there is no drafted *logic* for a reviewer to be skeptical about.
    # SCA findings are typically the most numerous class, so this is where the pass costs most and
    # buys least. The deterministic apply gate (baseline scan -> patch -> re-scan) still runs, as
    # does human approval. Set False to critique every fixable draft.
    remediation_critic_skip_dependency_bumps: bool = True

    # Compliance audits (compliance_queue_service / compliance_audit_service). A fourth
    # Mongo-backed queue peer. Cheap by default — the control evaluation is a pure in-memory
    # pass over the project's findings; only the optional AI narrative costs anything, which
    # is why the concurrency here is higher than remediation's.
    max_concurrent_compliance_audits: int = 2
    compliance_audit_timeout_seconds: int = 300
    compliance_queue_stuck_multiplier: int = 3
    # Caps the evidence set pulled into memory for one audit (findings sorted by
    # priority_score desc). A project with more matching findings than this still gets an
    # accurate pass/fail — the highest-priority evidence is what drives it — but the audit is
    # flagged findings_truncated so the UI can say so rather than implying full coverage.
    compliance_max_findings: int = 5000
    # Per-control evidence rows persisted on the audit document. The exact match count is
    # kept separately (evidence_total), so this only bounds document size, not correctness.
    compliance_max_evidence_per_control: int = 25
    # One narrative call per framework covers its failing/partial controls; this bounds that
    # call's output. Explanations + remediation prose, no code.
    compliance_ai_max_output_tokens: int = 3000
    # Controls sent to the LLM in one framework's narrative call. Beyond this the remainder
    # keep their deterministic rationale with no AI prose (never a job failure).
    compliance_ai_max_controls_per_call: int = 25

    # Release signal for the Broadcast center (services/broadcast_service.py). The release pipeline bakes the
    # git tag into the image (Dockerfile ARG PORTAL_VERSION); a change of major or minor makes an admin DRAFT,
    # never a send. "0.0.0-dev" (unset) is a version like any other: no draft until it is bumped.
    portal_version: str = "0.0.0-dev"
    # Email broadcast worker throughput: deliveries claimed per tick, and the portal-wide cap per minute.
    broadcast_email_batch_size: int = 20
    broadcast_email_per_minute: int = 60
    # Safety: in development only a "test" audience may be approved. Live audiences need this explicit flag.
    broadcast_allow_live_in_dev: bool = False

    # Admin MCP server mounted at /mcp (docs/ADMIN_MCP.md). Kill switch: False leaves /mcp unmounted.
    mcp_enabled: bool = True

    # Live dependency advisory alerts (services/live_alert_service.py, docs/LIVE_DEPENDENCY_ALERTS.md).
    # advisory_watch_enabled is the environment kill switch; the admin toggle lives on WorkspaceSettings.
    advisory_watch_enabled: bool = True
    advisory_watch_interval_minutes: int = 60  # floored at 15 in code: OSV is a shared public service
    advisory_max_age_hours: int = 72  # an advisory published longer ago than this is never "new"
    advisory_catchup_hours: int = 72  # after downtime, look back at most this far (the rest is a recorded gap)
    # Rows modified in the last few minutes are left for the next run, so a record still propagating
    # to the feed is never skipped by a cursor that already moved past it.
    advisory_settle_minutes: int = 10
    advisory_max_records_per_run: int = 1000
    advisory_feed_unreachable_alert_hours: int = 6
    live_alert_inventory_max_age_days: int = 180  # an inventory from a scan older than this is ignored
    # Where the feed and the OSV API are read from. The SSRF guard: a production process refuses to
    # boot with anything but the defaults (production_secret_problems); only development may point
    # these at a local stub.
    advisory_feed_base_url: str = DEFAULT_ADVISORY_FEED_BASE_URL
    osv_api_base_url: str = DEFAULT_OSV_API_BASE_URL

    # GitHub/Azure DevOps OAuth repo import (connections.py, connection_service.py).
    github_client_id: str = ""
    github_client_secret: str = ""
    azure_devops_client_id: str = ""
    azure_devops_client_secret: str = ""
    # Fernet key for encrypting OAuth tokens, repo PATs and AI provider keys at rest. Required in
    # production (see production_secret_problems); there is deliberately no default. Generate with
    # `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
    oauth_encryption_key: str = ""
    # Decrypt-only keys kept during a rotation (scripts/rotate_encryption_key.py), newest first.
    oauth_encryption_key_previous: list[str] = []
    azure_key_vault_url: str = ""  # empty = AI provider keys stay Fernet-encrypted in Mongo
    backend_public_url: str = "http://localhost:8000"  # used to build each provider's redirect_uri
    frontend_origin: str = "http://localhost:3000"  # where /connections/{provider}/callback redirects to
    # DEFAULT allowed signup/invite domains, used only until a portal admin sets the list in
    # Settings (WorkspaceSettings.signup_allowed_domains). A typo'd domain ("thinkbirgde.in") once
    # registered fine and silently missed its project invite.
    # Env: SIGNUP_ALLOWED_EMAIL_DOMAINS='["a.com","b.com"]'; [] (with no allowed emails) = open.
    signup_allowed_email_domains: list[str] = ["thinkbridge.in", "thinkbridge.com"]

    # SMTP (email_service) — used by the forgot-password flow to send reset links. Empty smtp_host
    # (the dev default) means email_service.send_email() logs a warning and no-ops instead of trying
    # to connect, so local/dev works without SMTP configured.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    smtp_from_address: str = "noreply@zerostrike.dev"

    # Password reset tokens (auth_service.request_password_reset / reset_password).
    password_reset_token_ttl_minutes: int = 5
    # How long past revocation/expiry a refresh token record is kept before pruning
    # (auth_service._prune_refresh_tokens) — bounds unbounded growth of User.refresh_tokens.
    refresh_token_retention_days: int = 7

    # Number of reverse proxies in front of the app that append to X-Forwarded-For. 0 = use
    # the socket peer and ignore the header. See app.core.rate_limit.client_ip.
    trusted_proxy_hops: int = 0

    # Multi-replica safety (docs/RESILIENCE_AND_DR.md). Off = per-process drain lock, rate limits and
    # alert dedupe, exact on one replica. On = Mongo-backed (`locks`, `rate_limits`, `dedupe_keys`).
    distributed_locks_enabled: bool = False

    # In-memory sliding-window rate limits (app.core.rate_limit) for auth endpoints.
    rate_limit_login_max_attempts: int = 10
    rate_limit_login_window_seconds: int = 60
    # Account-wide login bucket keyed on the email alone, so rotating source IPs cannot
    # multiply the guess budget against one account.
    rate_limit_login_account_max_attempts: int = 20
    rate_limit_login_account_window_seconds: int = 900
    # MFA code checks: failures per user, and any attempt per IP, inside the window.
    rate_limit_mfa_user_max_failures: int = 5
    rate_limit_mfa_ip_max_attempts: int = 20
    rate_limit_mfa_window_seconds: int = 300
    rate_limit_register_max_attempts: int = 5
    rate_limit_register_window_seconds: int = 60
    rate_limit_forgot_password_max_attempts: int = 5
    rate_limit_forgot_password_window_seconds: int = 300
    # Per client IP across all addresses, and failed /apikeys/validate attempts per IP (a CI fleet
    # behind one NAT is why the latter counts failures only).
    rate_limit_forgot_password_ip_max_attempts: int = 20
    rate_limit_apikey_validate_max_failures: int = 20
    rate_limit_apikey_validate_window_seconds: int = 300
    # Repo Sync does a network round trip (git ls-remote) per request, so it is limited per user.
    rate_limit_repo_sync_max_attempts: int = 10
    rate_limit_repo_sync_window_seconds: int = 60

    @model_validator(mode="after")
    def _enforce_secrets(self) -> "Settings":
        if self.app_env == "production":
            problems = production_secret_problems(self)
            if problems:
                raise ValueError("Refusing to start in production: " + "; ".join(problems))
            return self
        if not self.jwt_secret:
            self.jwt_secret = secrets.token_urlsafe(48)
            warnings.warn(
                "JWT_SECRET is empty: using a random per-process secret (tokens die on restart).",
                stacklevel=2,
            )
        if not self.oauth_encryption_key:
            warnings.warn(
                "OAUTH_ENCRYPTION_KEY is empty: encrypting stored secrets will fail until it is set.",
                stacklevel=2,
            )
        return self


def _valid_fernet_key(key: str) -> bool:
    try:
        Fernet(key.encode())
    except Exception:  # noqa: BLE001 - any construction failure means the key is unusable
        return False
    return True


def production_secret_problems(s: Settings) -> list[str]:
    """Names (never values) of the required secrets that are missing or malformed."""
    problems: list[str] = []
    if len(s.jwt_secret) < MIN_JWT_SECRET_LENGTH:
        problems.append(f"JWT_SECRET must be set to at least {MIN_JWT_SECRET_LENGTH} characters")
    if not s.oauth_encryption_key or not _valid_fernet_key(s.oauth_encryption_key):
        problems.append("OAUTH_ENCRYPTION_KEY must be set to a valid Fernet key")
    for i, key in enumerate(s.oauth_encryption_key_previous):
        if not _valid_fernet_key(key):
            problems.append(f"OAUTH_ENCRYPTION_KEY_PREVIOUS entry {i} is not a valid Fernet key")
    if s.advisory_feed_base_url.rstrip("/") != DEFAULT_ADVISORY_FEED_BASE_URL.rstrip("/"):
        problems.append("ADVISORY_FEED_BASE_URL may only be overridden when APP_ENV=development")
    if s.osv_api_base_url.rstrip("/") != DEFAULT_OSV_API_BASE_URL.rstrip("/"):
        problems.append("OSV_API_BASE_URL may only be overridden when APP_ENV=development")
    return problems


settings = Settings()
