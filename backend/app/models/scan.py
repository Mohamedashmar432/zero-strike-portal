from datetime import datetime
from typing import Literal

from beanie import Document
from pymongo import IndexModel

# Single source of truth for the status enum — import this everywhere a Scan status
# is typed (schemas, etc.) instead of repeating the Literal, which used to drift.
ScanStatus = Literal["pending", "queued", "running", "completed", "failed"]
ScanType = Literal["cloud", "cicd"]
# Classic (visual-designer) Azure DevOps pipelines are stored as "azure_pipelines" too.
CiProvider = Literal["github_actions", "gitlab_ci", "azure_pipelines"]

# Observability-only sub-phase of status="running" for a cloud scan (see Scan.stage), in order:
#   validating -> cloning -> scanning -> ingesting
# Mirrors RemediationJob.stage, including the rule that nothing may gate logic on it.
ScanStage = Literal["validating", "cloning", "scanning", "ingesting"]


class Scan(Document):
    project_id: str
    api_key_id: str | None = None
    scan_type: ScanType
    triggered_by: Literal["cli", "ci", "cloud", "manual", "sync"] = "cli"
    status: ScanStatus = "pending"
    scanner_version: str | None = None
    hostname: str | None = None
    git_commit: str | None = None
    branch: str | None = None
    scan_label: str | None = None
    repo_url: str | None = None
    # Set at creation for cloud scans started from a connected repo (see ProjectRepo).
    # None for local/CI scans and for cloud scans started from a hand-pasted repo_url —
    # historical scans predating this field are also None; aggregations fall back to
    # matching on repo_url for those.
    project_repo_id: str | None = None
    # Transient: only set while status="queued" (cloud scans), cleared atomically at claim time.
    repo_token: str | None = None
    # Transient, same lifecycle as repo_token. GitHub's git-over-HTTPS backend only accepts Basic
    # auth for token clones (PAT or OAuth token as the password) -- Bearer gets a silent "invalid
    # credentials" rejection -- so every GitHub-sourced token uses "basic". "bearer" is for Azure
    # DevOps OAuth (AAD) tokens; Azure DevOps PATs also use "basic".
    repo_token_auth_scheme: Literal["bearer", "basic"] = "bearer"
    ci_provider: CiProvider | None = None
    # CI build identity, set by scanners that report it (triggered_by="ci"); None otherwise.
    ci_build_id: str | None = None
    ci_build_number: str | None = None
    ci_build_url: str | None = None
    created_by: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    # Set by retention_service when this scan's raw report and per-scan findings were swept.
    data_swept_at: datetime | None = None
    error_message: str | None = None
    # The raw text of a portal-side failure (binary path, disk, unexpected exception). `error_message` then
    # holds a generic line the project may see; this is served to portal admins only (ScanResponse).
    admin_error_detail: str | None = None
    # Coarse phase within status="running" -- cloud scans only, and advisory ONLY. The queue
    # claims and reaps on `status` (app.core.job_queue), so this must never be branched on; it
    # exists because a scan sitting "running" for 20 minutes previously said nothing about
    # whether it was cloning a 3GB repo or the scanner was wedged, which left diagnosing a
    # stuck scan to re-reading the source (see docs/OBSERVABILITY_SCAN_AND_AI.md).
    stage: ScanStage | None = None
    # When the current stage began. Kept as its own field rather than derived from started_at so
    # "cloning for 22 minutes" is directly readable, and because each stage write also touches
    # updated_at -- which is what turns the reaper's staleness window into a real progress
    # heartbeat instead of just "was claimed a long time ago".
    stage_started_at: datetime | None = None
    # Reap-then-retry escalation (see app.core.job_queue.reap_stuck): a scan stuck
    # "running" past the crash-recovery window is requeued if retry_count+1 < max_attempts,
    # otherwise terminally failed. Defaults preserve the original always-terminal reap
    # behavior for cloud scans (0+1 is never < 1). NOTE: repo_token is cleared at the
    # first claim (see scan_queue_service._claim_next) and never restored, so raising
    # max_attempts above 1 for a token-authenticated repo would make a retried attempt
    # clone without auth — fine for public repos, not yet solved for private ones.
    # Rule pack (see models/scan_engine.py) the scan ran under, stamped at ingest; None = no pack
    # published yet / scan predates the engine room. suppressed_count is the findings stored but not
    # counted (false-positive verdict or retired rule); custom_rules_ran says whether portal custom
    # rules were passed to the scanner (cloud scans only - CI binaries do not see them in v1).
    rule_pack_version: int | None = None
    suppressed_count: int = 0
    custom_rules_ran: bool = False
    retry_count: int = 0
    max_attempts: int = 1
    # True for a cloud scan the portal itself failed (scanner binary missing, reaped after a worker
    # crash): it does not count against the project's monthly cloud-scan limit.
    quota_exempt: bool = False
    # Set once when the `pipeline.upload_stalled` alert fired for this scan (atomic claim, so it is
    # sent once across restarts and replicas).
    stalled_alerted_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    class Settings:
        name = "scans"
        indexes = [
            IndexModel([("project_id", 1), ("started_at", -1)]),
            IndexModel([("status", 1)]),
            IndexModel([("status", 1), ("created_at", 1)]),  # oldest-queued claim query
            IndexModel([("project_id", 1), ("created_at", -1)]),
            IndexModel([("project_id", 1), ("scan_type", 1)]),
            IndexModel([("project_repo_id", 1), ("created_at", 1)]),
            # scans-list filter (project_id [+status]) + sort (-created_at) in one index
            IndexModel([("project_id", 1), ("status", 1), ("created_at", -1)]),
            # scanner_status_service.queue_status: (status, scan_type[, updated_at])
            IndexModel([("status", 1), ("scan_type", 1), ("updated_at", 1)]),
        ]
