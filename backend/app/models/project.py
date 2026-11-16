from datetime import datetime
from typing import Literal

from beanie import Document, Indexed
from pydantic import Field
from pymongo import IndexModel


class Project(Document):
    name: Indexed(str)  # type: ignore[valid-type]
    description: str | None = None
    owner_id: Indexed(str)  # type: ignore[valid-type]
    is_archived: bool = False
    scan_count: int = 0
    last_scan_at: datetime | None = None
    # Denormalized findings rollup, maintained by report_ingestion_service.ingest (delta on every
    # (re)scan) so the projects-list / project-detail stats don't re-aggregate the whole findings
    # collection per request. keys: critical/high/medium/low/info.
    total_findings: int = 0
    finding_severity_counts: dict[str, int] = Field(default_factory=dict)
    # None = inherit the workspace-wide default (see report_template_service, added in a
    # later task).
    report_template: Literal["standard", "executive"] | None = None
    # What the CI/CD pipeline snippet fails on. Seeds the ZEROSTRIKE_FAIL_ON line the portal
    # generates; the pipeline file itself stays the source of truth once copied.
    cicd_fail_on: Literal["none", "critical", "high"] = "high"

    # Admin-set monthly cloud-scan limit; None = settings.cloud_scan_monthly_limit_default.
    cloud_scan_monthly_limit: int | None = None

    # --- policy overrides ----------------------------------------------------
    # Every field below is None-means-inherit, twinned with a WorkspaceSettings field and
    # resolved by workspace_settings_service.effective_*. A project owner may set these;
    # the service enforces that an override can only ever tighten the workspace policy.
    scan_enable_secrets: bool | None = None
    scan_enable_sca: bool | None = None
    scan_enable_framework_checks: bool | None = None
    # Extra directory names/relative paths excluded from cloud scans. Add-only: unioned with the
    # built-in defaults and the workspace list by effective_scan_exclude_dirs; empty = nothing extra.
    scan_exclude_dirs: list[str] = []
    compliance_frameworks: list[str] | None = None
    compliance_audit_scope: Literal["latest", "history"] | None = None
    compliance_auto_audit_on_scan: bool | None = None
    compliance_evidence_retention_days: int | None = None
    # Retention twin: a project may only SHORTEN the workspace value (effective_retention_policy takes the min).
    retention_scan_days: int | None = None
    # Admin-set. While true the retention sweeper skips this project and purge/delete refuse without force.
    legal_hold: bool = False
    # No twin for compliance_audit_ai_narrative on purpose: it authorises LLM spend, so it
    # stays workspace-only under require_admin.
    # Auto-fix: a project may switch it off, and may raise the confidence threshold. It can
    # neither switch it on against a workspace-wide disable nor lower the threshold --
    # enforced in effective_remediation_policy, not here.
    auto_fix_enabled: bool | None = None
    auto_fix_confidence_threshold: float | None = None

    # Link-only alert emails: None = inherit. True forces link-only; False never loosens a workspace True
    # (effective_alert_email_policy enforces that at read time).
    alert_emails_link_only: bool | None = None

    # Live dependency alerts: None = inherit the workspace minimum. "off" silences them for this project.
    # A project may only tighten the workspace floor; effective_live_alert_policy enforces that at read time.
    live_alert_min_severity: Literal["critical", "high", "medium", "off"] | None = None

    # AI budget (docs/AI_PRICING_AND_BUDGETS.md). Limits are per calendar month (UTC); None = no
    # limit. A project limit can only add a stop, never grant spend, so owners/admins set it.
    ai_budget_usd_monthly: float | None = None
    ai_budget_tokens_monthly: int | None = None
    ai_budget_alert_percent: int = 80
    ai_budget_hard_stop: bool = False
    # "YYYY-MM:<metric>:<threshold>" keys already alerted, so each threshold emails once a month.
    ai_budget_alerts_sent: list[str] = []

    # --- alert channels (services/alert_service.py) --------------------------
    # Teams-style incoming webhook (the URL is a bearer secret, so it is stored encrypted and never
    # returned) plus up to three alert mailboxes. `alert_triggers` is the on/off set of what fires.
    alert_webhook_enc: str | None = None
    alert_webhook_enabled: bool = False
    alert_email_enabled: bool = False
    alert_emails: list[str] = []
    alert_triggers: list[str] = ["critical", "high", "vulnerable_package"]

    created_at: datetime
    updated_at: datetime

    class Settings:
        name = "projects"
        indexes = [IndexModel([("owner_id", 1), ("is_archived", 1)])]  # standard list-view filter
