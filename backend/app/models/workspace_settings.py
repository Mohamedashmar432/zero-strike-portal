from datetime import datetime, timezone
from typing import Literal

from beanie import Document
from pydantic import BaseModel, Field

ReportTemplate = Literal["standard", "executive"]
# Lowest advisory severity that raises a live dependency alert (an admin can also turn them off outright
# with `live_alerts_enabled`, so "off" is only a project-level choice).
LiveAlertSeverity = Literal["critical", "high", "medium"]
AuditScope = Literal["latest", "history"]
ReviewMode = Literal["post_review", "pre_approval", "off"]


class RiskAcceptanceWindows(BaseModel):
    """Remediation window in days by finding severity, fixed at request time. Defaults follow CISA BOD 19-02
    (critical 15, high 30) and FedRAMP's legacy POA&M timeframes (moderate 90, low 180); info and unknown
    severities use `low`. Admin-editable policy, each 1..365 and none above `risk_acceptance_max_days`."""

    critical: int = 15
    high: int = 30
    medium: int = 90
    low: int = 180


class WorkspaceSettings(Document):
    """Singleton — at most one document ever exists (see workspace_settings_service, which
    creates it lazily on first read). Workspace-wide defaults that apply to every project
    unless that project sets its own override.

    Every field here that a project may override has a nullable twin on Project, where
    `None` means inherit. The pairing is resolved in exactly one place per policy area
    (workspace_settings_service.effective_*), never re-derived at a call site.
    """

    # Only "executive" is offered now; "standard" stays in the Literal so older documents still load.
    default_report_template: ReportTemplate = "executive"

    # "Project BYOK": when True, each project brings its own AI provider + key and is fully
    # isolated -- a project's key serves only that project and never falls back to the
    # portal-wide provider, and a project without one has AI disabled entirely. When False
    # (the default) every project shares the admin's portal-wide provider, as it always has.
    # Read through ai_provider_config_service.byok_enabled(); enforced in
    # ai_provider_config_service.resolve_failover_configs().
    project_byok_enabled: bool = False

    # Admin allowlist of AI provider identifiers (AIProvider in models/ai_provider_config.py) that
    # may serve a call. None = unrestricted (the default, and the behaviour before this existed);
    # an empty list is never stored (rejected at the API) because it would silently mean "AI off".
    # Enforced at call time by ai_provider_config_service.resolve_*; the rule lives in
    # workspace_settings_service.is_ai_provider_allowed. Stored configs are never deleted by it.
    allowed_ai_providers: list[str] | None = None

    # Finding review policy (docs/FINDING_REVIEW.md). True (the default): a member's false positive /
    # accepted-risk request stays pending until a portal admin accepts it. False: it is accepted the
    # moment it is made, so it stops blocking CI on the next scan. Exemption policy, so admin-only with
    # no project twin. Read by finding_review_service.request_review only; flipping it never touches
    # requests already pending or exemptions already accepted.
    finding_review_required: bool = True
    # The same switch for accepted-risk requests (any finding kind), independent of the one above, which
    # now governs false positives only. Seeded from finding_review_required at startup when absent
    # (finding_review_service.migrate_risk_review_toggle) so an upgrade never loosens review. Also defaults
    # on; see review_defaults_v2_applied.
    risk_acceptance_review_required: bool = True
    # Marker for finding_review_service.migrate_review_defaults_v2: the one-time flip of both switches
    # from the old default (off) to on for existing workspaces. Absent on stored documents until it runs.
    review_defaults_v2_applied: bool = False

    # Review modes (docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md) replace the two switches above, which
    # stay stored only so migrate_review_modes_v3 can read them; nothing else does. post_review: the request is
    # exempt at once (status "provisional") and an admin confirms after the fact. pre_approval: it waits as
    # "pending" and blocks CI until an admin decides. off: it is its own acceptance. Admin-only, no project
    # twin; changing a mode never rewrites existing reviews.
    false_positive_review_mode: ReviewMode = "post_review"
    risk_acceptance_review_mode: ReviewMode = "pre_approval"
    # No single grant (initial window or extension) may end more than this many days from now (1..365).
    # New-workspace default 180; a stored value is never raised. Lowering it never touches existing rows.
    risk_acceptance_max_days: int = 180
    risk_acceptance_windows: RiskAcceptanceWindows = Field(default_factory=RiskAcceptanceWindows)
    # Markers for finding_review_service.migrate_risk_windows_v1 / migrate_risk_eta_backfill_v1.
    risk_windows_v1_applied: bool = False
    risk_eta_backfill_v1_at: datetime | None = None
    # Marker for finding_review_service.migrate_review_modes_v3.
    review_modes_v3_applied: bool = False

    # Privacy: when True, alert and risk-acknowledgement emails carry a portal link and never a PDF/CSV
    # attachment (so no report content reaches the SMTP provider). Admin-only; a project may only tighten
    # it (Project.alert_emails_link_only). Resolved by workspace_settings_service.effective_alert_email_policy.
    alert_emails_link_only: bool = False

    # User MCP (/mcp/user, docs/USER_MCP_OAUTH.md) kill switch, admin-only. Off (the default): every
    # non-admin is refused at consent and on each MCP request with a temporary-maintenance message;
    # portal admins are never refused. Checked per request, so flipping it takes effect at once.
    user_mcp_enabled: bool = False

    # Security: when True, an admin who has not enrolled in MFA is flagged `mfa_enrollment_required` on
    # login and the UI sends them to enrol. It never blocks sign-in (default off, so nobody is locked out).
    mfa_required_for_admins: bool = False

    # --- live dependency alerts (docs/LIVE_DEPENDENCY_ALERTS.md) ---------------
    # Alert a project when a newly published advisory affects a package in its dependency inventory.
    # Alerting policy, so admin-only; a project may only tighten the severity (Project.live_alert_min_severity).
    # Resolved by workspace_settings_service.effective_live_alert_policy.
    live_alerts_enabled: bool = True
    live_alerts_min_severity: LiveAlertSeverity = "high"
    # Report malicious-package (MAL-*) advisories, always rated critical.
    live_alerts_include_malicious: bool = True

    # --- scan defaults -------------------------------------------------------
    # These three were hardcoded into the scanner argv in cloud_scan_service. The defaults
    # below are those hardcoded values, so an existing workspace behaves identically until
    # an admin actually changes one.
    scan_enable_secrets: bool = True
    scan_enable_sca: bool = True
    scan_enable_framework_checks: bool = True
    # Workspace-wide extra exclusions for cloud scans (on top of the built-in defaults); a project
    # adds its own, never removes these. See workspace_settings_service.effective_scan_exclude_dirs.
    scan_exclude_dirs: list[str] = Field(default_factory=list)

    # --- stored-data privacy ---------------------------------------------------
    # Pattern-based PII redaction (email, SSN, Luhn-valid card, formatted phone) of evidence snippets
    # and the stored raw report. Admin-only, no project twin. Not a guarantee.
    redact_pii_in_stored_snippets: bool = False

    # --- compliance policy ---------------------------------------------------
    # Frameworks a project is assessed against by default; pre-selects the audit wizard.
    # Empty means "no default" -- the wizard then pre-selects every supported framework, as
    # it does today. Validated against SUPPORTED_FRAMEWORK_KEYS at the API layer.
    compliance_frameworks: list[str] = Field(default_factory=list)
    # Which findings count as evidence. "latest" is only each repo's most recent completed
    # scan (current posture); "history" is every finding ever ingested, including ones from
    # superseded scans. Used by every audit, hand-started or automatic -- it replaced the
    # question the old three-step wizard asked at run time.
    compliance_audit_scope: AuditScope = "latest"
    # Whether a hand-started audit also pays for the LLM narrative pass. Spend-bearing, so it
    # has NO project twin: it stays admin-owned, same rule as the auto-fix allowance. Verdicts
    # are always deterministic -- the narrative only writes prose for already-failing controls.
    compliance_audit_ai_narrative: bool = False
    # Run an audit automatically when a scan completes. Deterministic depth only (no LLM
    # call), so switching this on can never produce unbudgeted AI spend.
    compliance_auto_audit_on_scan: bool = False
    # Completed audits older than this are reaped by compliance_queue_service.poll_loop.
    # None = keep forever (today's behaviour).
    compliance_evidence_retention_days: int | None = None

    # --- data retention (docs/RETENTION_AND_OFFBOARDING.md) ----------------------
    # None = keep forever (the default; nothing is ever swept unless an admin opts in). Completed scans
    # older than this lose their raw report and per-scan findings; Vulnerability rows, the audit log and
    # each project's latest scan are never touched. Admin-only; a project may set a SHORTER value.
    retention_scan_days: int | None = None
    # Only the heavy Report.raw_json / raw_html blobs; findings and vulnerabilities stay.
    retention_report_raw_days: int | None = None

    # --- signup approval -----------------------------------------------------
    # When on, a new registration is `pending` until an admin approves it. Only enforced while
    # an approved admin exists (auth_service.register), so the very first account can still
    # be created and promoted.
    signup_requires_approval: bool = False
    # Admins who receive the "new signup request" email. Empty = every active admin.
    signup_notify_admin_ids: list[str] = Field(default_factory=list)
    # Who may register or be invited. None = never configured -> settings.signup_allowed_email_domains.
    # Both empty = open; otherwise domain match OR exact address (auth_service.is_email_allowed).
    signup_allowed_domains: list[str] | None = None
    signup_allowed_emails: list[str] = Field(default_factory=list)
    # Admin overrides of the signup emails: {template_key: {"subject": ..., "body": ...}}.
    # A missing key means the built-in default (core.email_templates).
    email_templates: dict[str, dict[str, str]] = Field(default_factory=dict)

    # --- scan engine ---------------------------------------------------------
    # A rule is flagged Noisy when it has at least this many false-positive tags AND at least this
    # share of its findings tagged. Both must hold; crossing them notifies admins once per rule.
    noisy_rule_min_fp_tags: int = 5
    noisy_rule_min_fp_percent: int = 40

    # --- global alert channel ------------------------------------------------
    # Webhook that receives every admin-audience notification (signups, scanner health, quota
    # requests, ...). Encrypted at rest; the URL is a bearer secret and is never returned.
    alert_webhook_enc: str | None = None
    alert_webhook_enabled: bool = False

    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str | None = None

    class Settings:
        name = "workspace_settings"
