import re

from email_validator import EmailNotValidError, validate_email
from pydantic import BaseModel, Field, field_validator

from app.core import email_templates
from app.core.compliance_catalog import SUPPORTED_FRAMEWORK_KEYS
from app.models.workspace_settings import AuditScope, ReviewMode, RiskAcceptanceWindows

_DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def _validate_frameworks(v: list[str] | None) -> list[str] | None:
    """Reject frameworks the evaluator refuses to run.

    Storing an unsupported key would let a project's saved policy pre-select a framework
    that the audit endpoint then rejects at trigger time -- config that cannot be acted on.
    """
    if v is None:
        return v
    bad = [k for k in v if k not in SUPPORTED_FRAMEWORK_KEYS]
    if bad:
        raise ValueError(
            f"Not available yet: {sorted(bad)}. Supported: {sorted(SUPPORTED_FRAMEWORK_KEYS)}."
        )
    return list(dict.fromkeys(v))  # dedupe, preserve order


MAX_EXCLUDE_DIRS = 50
MAX_EXCLUDE_DIR_LEN = 200
# Simple names or relative paths only: letters, digits and . _ - plus / between segments. No glob
# metacharacters, no spaces/quotes/backslashes, nothing that could be read as a flag or a path escape.
_EXCLUDE_DIR_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*$")


def _validate_exclude_dirs(v: list[str] | None) -> list[str]:
    """Normalise and validate scan exclusion entries; None (an explicit clear) becomes []."""
    if v is None:
        return []
    cleaned = [d.strip().rstrip("/") if isinstance(d, str) else d for d in v]
    cleaned = [d for d in cleaned if d != ""]
    cleaned = list(dict.fromkeys(cleaned))
    if len(cleaned) > MAX_EXCLUDE_DIRS:
        raise ValueError(f"At most {MAX_EXCLUDE_DIRS} excluded directories")
    for d in cleaned:
        if len(d) > MAX_EXCLUDE_DIR_LEN:
            raise ValueError(f"Excluded directory too long (max {MAX_EXCLUDE_DIR_LEN} characters)")
        if ".." in d.split("/") or d.startswith(".."):
            raise ValueError(f"'..' is not allowed: {d!r}")
        if not _EXCLUDE_DIR_RE.fullmatch(d):
            raise ValueError(
                f"Invalid directory {d!r}: use plain names or relative paths "
                "(letters, digits, . _ - and /), no absolute paths or wildcards"
            )
    return cleaned


class WorkspaceSettingsResponse(BaseModel):
    default_report_template: str
    project_byok_enabled: bool
    #: Derived, read-only (mode != "off"): kept so old clients and the admin MCP runtime-config read do not break.
    finding_review_required: bool
    risk_acceptance_review_required: bool
    false_positive_review_mode: ReviewMode
    risk_acceptance_review_mode: ReviewMode
    risk_acceptance_max_days: int
    risk_acceptance_windows: RiskAcceptanceWindows = RiskAcceptanceWindows()
    alert_emails_link_only: bool
    mfa_required_for_admins: bool
    user_mcp_enabled: bool = False
    scan_enable_secrets: bool
    scan_enable_sca: bool
    scan_enable_framework_checks: bool
    scan_exclude_dirs: list[str] = []
    redact_pii_in_stored_snippets: bool = False
    compliance_frameworks: list[str]
    compliance_audit_scope: AuditScope
    compliance_audit_ai_narrative: bool
    compliance_auto_audit_on_scan: bool
    compliance_evidence_retention_days: int | None
    retention_scan_days: int | None = None
    retention_report_raw_days: int | None = None
    signup_requires_approval: bool
    signup_notify_admin_ids: list[str]
    # Effective list (the env default until an admin sets one).
    # None for non-admins: the sign-up allowlist is visible to portal admins only.
    signup_allowed_domains: list[str] | None = None
    signup_allowed_domains_is_default: bool | None = None
    signup_allowed_emails: list[str] | None = None


class EmailTemplateOut(BaseModel):
    key: str
    label: str
    description: str
    placeholders: list[str]
    default_subject: str
    default_body: str
    # The admin's override, or None when the built-in default is in use.
    subject: str | None
    body: str | None


class EmailTemplateUpdateRequest(BaseModel):
    """Both fields null/blank resets the template to its default."""

    subject: str | None = Field(default=None, max_length=email_templates.SUBJECT_MAX)
    body: str | None = Field(default=None, max_length=email_templates.BODY_MAX)


class RiskAcceptanceWindowsUpdate(BaseModel):
    """Per-severity windows; each 1..365 (the cross-field rules against the maximum live in the router,
    because the maximum may be in the same request or already stored)."""

    critical: int = Field(ge=1, le=365)
    high: int = Field(ge=1, le=365)
    medium: int = Field(ge=1, le=365)
    low: int = Field(ge=1, le=365)


class WorkspaceSettingsUpdateRequest(BaseModel):
    """All fields optional — a PUT patches only what it sends (exclude_unset in the router).

    `default_report_template` and `project_byok_enabled` are deliberately absent: they are
    owned by /report-templates/settings and /ai-settings respectively, and a second writer
    for the same field is how two screens end up disagreeing.
    """

    scan_enable_secrets: bool | None = None
    scan_enable_sca: bool | None = None
    scan_enable_framework_checks: bool | None = None
    scan_exclude_dirs: list[str] | None = None
    # Privacy policy, admin-only, no project twin. Pattern-based; not a guarantee.
    redact_pii_in_stored_snippets: bool | None = None
    compliance_frameworks: list[str] | None = None
    compliance_audit_scope: AuditScope | None = None
    # Spend-bearing, so it lives here (admin-only) and has no project twin.
    compliance_audit_ai_narrative: bool | None = None
    compliance_auto_audit_on_scan: bool | None = None
    # 0 is not "keep forever" -- null is. A 0-day retention would reap an audit the moment
    # it completed, which is never what someone means.
    compliance_evidence_retention_days: int | None = Field(default=None, ge=1, le=3650)
    # Retention (None = keep forever). 30 days is the floor so a typo cannot wipe recent scans.
    retention_scan_days: int | None = Field(default=None, ge=30, le=3650)
    retention_report_raw_days: int | None = Field(default=None, ge=30, le=3650)
    signup_requires_approval: bool | None = None
    # Exemption policy, so admin-only with no project twin. The old on/off booleans are no longer accepted.
    false_positive_review_mode: ReviewMode | None = None
    risk_acceptance_review_mode: ReviewMode | None = None
    risk_acceptance_max_days: int | None = Field(default=None, ge=1, le=365)
    risk_acceptance_windows: RiskAcceptanceWindowsUpdate | None = None
    # Privacy policy, admin-only; a project may only tighten it via /projects/{id}/policy.
    alert_emails_link_only: bool | None = None
    mfa_required_for_admins: bool | None = None
    user_mcp_enabled: bool | None = None
    # Checked against real active admins in the router (needs the database).
    signup_notify_admin_ids: list[str] | None = None
    signup_allowed_domains: list[str] | None = Field(default=None, max_length=100)
    signup_allowed_emails: list[str] | None = Field(default=None, max_length=500)

    @field_validator("signup_allowed_domains")
    @classmethod
    def _check_domains(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        out = []
        for raw in v:
            d = raw.strip().lower().removeprefix("@")
            if not _DOMAIN_RE.match(d):
                raise ValueError(f"Invalid domain: {raw.strip()[:100]}")
            out.append(d)
        return list(dict.fromkeys(out))

    @field_validator("signup_allowed_emails")
    @classmethod
    def _check_emails(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        out = []
        for raw in v:
            e = raw.strip().lower()
            try:
                validate_email(e, check_deliverability=False)
            except EmailNotValidError:
                raise ValueError(f"Invalid email address: {raw.strip()[:100]}") from None
            out.append(e)
        return list(dict.fromkeys(out))

    _check_frameworks = field_validator("compliance_frameworks")(_validate_frameworks)
    _check_exclude_dirs = field_validator("scan_exclude_dirs")(_validate_exclude_dirs)


class ProjectPolicyResponse(BaseModel):
    """A project's own overrides plus what they currently resolve to.

    Both halves are returned together so the UI can render "Inherited (SOC 2)" vs
    "Overridden here" without a second request and without re-deriving the precedence
    rules in TypeScript.
    """

    # raw overrides — None means inherit
    scan_enable_secrets: bool | None
    scan_enable_sca: bool | None
    scan_enable_framework_checks: bool | None
    compliance_frameworks: list[str] | None
    compliance_audit_scope: AuditScope | None
    compliance_auto_audit_on_scan: bool | None
    compliance_evidence_retention_days: int | None
    retention_scan_days: int | None = None
    effective_retention_scan_days: int | None = None
    legal_hold: bool = False
    auto_fix_enabled: bool | None
    auto_fix_confidence_threshold: float | None
    report_template: str | None
    alert_emails_link_only: bool | None = None
    # This project's own extra exclusions (add-only), and the full extra list in force
    # (workspace + project; the built-in defaults are always on top of both).
    scan_exclude_dirs: list[str] = []
    effective_scan_exclude_dirs: list[str] = []
    workspace_scan_exclude_dirs: list[str] = []

    # resolved values, after workspace defaults and the tighten-only rule
    effective_scan_enable_secrets: bool
    effective_scan_enable_sca: bool
    effective_scan_enable_framework_checks: bool
    effective_compliance_frameworks: list[str]
    effective_compliance_audit_scope: AuditScope
    #: Workspace-owned; shown read-only on the project surface so it is clear why an audit
    #: does or does not include AI prose.
    effective_compliance_audit_ai_narrative: bool
    effective_compliance_auto_audit_on_scan: bool
    effective_compliance_evidence_retention_days: int | None
    effective_auto_fix_enabled: bool
    effective_auto_fix_confidence_threshold: float
    effective_report_template: str
    effective_alert_emails_link_only: bool = False

    # workspace values, so the UI can name what is being inherited from
    workspace_auto_fix_enabled: bool
    workspace_auto_fix_confidence_threshold: float

    can_manage: bool


class ProjectPolicyUpdateRequest(BaseModel):
    """Every field is nullable-and-optional, which means two distinct things:
    absent = leave as-is, explicit null = clear the override and go back to inheriting.
    """

    scan_enable_secrets: bool | None = None
    scan_enable_sca: bool | None = None
    scan_enable_framework_checks: bool | None = None
    compliance_frameworks: list[str] | None = None
    compliance_audit_scope: AuditScope | None = None
    compliance_auto_audit_on_scan: bool | None = None
    compliance_evidence_retention_days: int | None = Field(default=None, ge=1, le=3650)
    retention_scan_days: int | None = Field(default=None, ge=30, le=3650)
    auto_fix_enabled: bool | None = None
    auto_fix_confidence_threshold: float | None = Field(default=None, ge=0, le=100)
    alert_emails_link_only: bool | None = None
    scan_exclude_dirs: list[str] | None = None

    _check_frameworks = field_validator("compliance_frameworks")(_validate_frameworks)
    _check_exclude_dirs = field_validator("scan_exclude_dirs")(_validate_exclude_dirs)
