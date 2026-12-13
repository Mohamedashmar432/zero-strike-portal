from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.models.scan import ScanStatus, ScanType
from app.schemas.dashboard import SeverityCounts


class ProjectCreateRequest(BaseModel):
    name: str
    description: str | None = None


class ProjectUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    is_archived: bool | None = None
    # "inherit" clears the override (stored as None); None here means "not provided in
    # this patch", distinguishing "don't touch" from "explicitly clear."
    # Executive is the only template still offered; "standard" is refused (422).
    report_template: Literal["inherit", "executive"] | None = None
    cicd_fail_on: Literal["none", "critical", "high"] | None = None


class ScanStatusCounts(BaseModel):
    pending: int = 0
    queued: int = 0
    running: int = 0
    completed: int = 0
    failed: int = 0


class ProjectStatsItem(BaseModel):
    project_id: str
    # All-time volume: every finding ever ingested, summed across scans. A repo scanned ten
    # times contributes ten times over, so this is history, never current exposure. Kept for
    # compatibility; the UI shows current_findings instead.
    total_findings: int
    findings_by_severity: SeverityCounts
    # Current exposure: the newest completed scan per repo scope.
    current_findings: int = 0
    current_findings_by_severity: SeverityCounts = SeverityCounts()
    scan_status_counts: ScanStatusCounts
    risk_repo_count: int
    total_repo_count: int


class ProjectStatsResponse(BaseModel):
    items: dict[str, ProjectStatsItem]


class ScanHistoryItem(BaseModel):
    scan_id: str
    status: ScanStatus
    created_at: datetime
    completed_at: datetime | None
    total_findings: int
    findings_by_severity: SeverityCounts
    # Optional context for the History timeline — populated by scan-activity, left None by the
    # older per-repo scan-history endpoint.
    scan_type: ScanType | None = None
    scanned_by: str | None = None
    triggered_by: str | None = None
    branch: str | None = None
    git_commit: str | None = None
    ci_provider: str | None = None
    ci_build_number: str | None = None
    ci_build_url: str | None = None


class ProjectScanHistoryItem(ScanHistoryItem):
    repo_id: str | None = None  # None = the scan matches no connected repo ("unlinked")
    repo_label: str | None = None
    repo_url: str | None = None


class ProjectScanHistoryResponse(BaseModel):
    items: list[ProjectScanHistoryItem]
    total: int
    page: int
    page_size: int


class OwaspSummaryResponse(BaseModel):
    project_id: str
    project_repo_id: str | None
    by_owasp: dict[str, int]


class RepoScanGroup(BaseModel):
    repo_id: str | None  # None for the synthetic "Unlinked scans" group
    repo_label: str
    provider: str | None
    scans: list[ScanHistoryItem]  # newest -> oldest


class ProjectScanActivityResponse(BaseModel):
    repos: list[RepoScanGroup]
    # Live posture: sum of each repo's most recent COMPLETED scan, NOT the all-time total.
    current_findings: SeverityCounts
    current_findings_total: int


class ProjectAiUsageResponse(BaseModel):
    enabled: bool
    active_provider: str | None
    active_model: str | None
    total_requests: int
    total_prompt_tokens: int
    total_completion_tokens: int
    total_cost_usd: float


class CloudScanQuota(BaseModel):
    used: int
    limit: int
    remaining: int
    period_start: datetime
    resets_at: datetime
    is_default: bool


class ProjectResponse(BaseModel):
    id: str
    name: str
    description: str | None
    owner_id: str
    is_archived: bool
    scan_count: int
    last_scan_at: datetime | None
    report_template: Literal["standard", "executive"] | None
    cicd_fail_on: Literal["none", "critical", "high"] = "high"
    legal_hold: bool = False
    created_at: datetime
    updated_at: datetime
    my_role: Literal["owner", "collaborator", "viewer", "admin", "auditor"]
    # Populated only on GET /projects/{id} (via project_stats_service) — None on the list/
    # create/update responses, which don't attach per-project aggregates to avoid N+1
    # queries; the projects list page uses the batched GET /projects/stats instead.
    total_findings: int | None = None
    findings_by_severity: SeverityCounts | None = None
    scan_status_counts: ScanStatusCounts | None = None
    risk_repo_count: int | None = None
    total_repo_count: int | None = None
    # Populated on GET /projects/{id} and the list (one grouped query); None on create/update.
    cloud_scan_quota: CloudScanQuota | None = None
