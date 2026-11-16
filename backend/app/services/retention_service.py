"""Configurable data retention (docs/RETENTION_AND_OFFBOARDING.md).

Opt-in: with no retention configured nothing is deleted. `sweep()` rides the scan queue's poll_loop
(via `tick()`), works in bounded batches and never raises.

Swept: for a completed scan older than the project's effective `retention_scan_days`, its per-scan
`Finding` rows and its `Report`'s raw JSON/HTML; for a report older than `retention_report_raw_days`,
only the raw blobs.

Never touched: AuditLog and the system-log TTL collections, `Vulnerability` documents, the latest
completed scan of each repo scope (the project's current state), any scan that backs an accepted
finding review (`current_scan_id` / `first_seen_scan_id`), and every project under legal hold.
"""

import time
from datetime import datetime, timedelta, timezone

import structlog

from app.models.finding import Finding
from app.models.project import Project
from app.models.report import Report
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.services import audit_service, workspace_settings_service

logger = structlog.get_logger(__name__)

BATCH_SIZE = 200
_TICK_INTERVAL = 3600.0
_last_tick: float | None = None


async def _protected_scan_ids(project_id: str) -> set[str]:
    """Scans that must survive any sweep for this project."""
    protected: set[str] = set()
    completed = await Scan.find(Scan.project_id == project_id, Scan.status == "completed").to_list()
    newest: dict[object, Scan] = {}
    for scan in completed:
        # The unlinked bucket (no project_repo_id) is split by repo_url so two hand-pasted repos each keep theirs.
        key = scan.project_repo_id or ("url", scan.repo_url)
        stamp = scan.completed_at or scan.created_at
        best = newest.get(key)
        if best is None or stamp > (best.completed_at or best.created_at):
            newest[key] = scan
    protected.update(str(s.id) for s in newest.values())
    reviewed = await Vulnerability.find({"project_id": project_id, "review.status": "accepted"}).to_list()
    for vuln in reviewed:
        protected.update(i for i in (vuln.current_scan_id, vuln.first_seen_scan_id) if i)
    return protected


async def sweep(*, batch_size: int = BATCH_SIZE, now: datetime | None = None) -> dict[str, int]:
    """One bounded pass. `batch_size` caps the scans and reports handled; returns counts."""
    now = now or datetime.now(timezone.utc)
    counts = {"scans_swept": 0, "findings_deleted": 0, "reports_stripped": 0}
    budget = batch_size
    for project in await Project.find(Project.legal_hold != True).to_list():  # noqa: E712
        if budget <= 0:
            break
        policy = await workspace_settings_service.effective_retention_policy(project)
        if policy.scan_days is None and policy.report_raw_days is None:
            continue
        pid = str(project.id)
        protected = await _protected_scan_ids(pid)

        if policy.scan_days is not None:
            cutoff = now - timedelta(days=policy.scan_days)
            candidates = await Scan.find(
                {"project_id": pid, "status": "completed", "completed_at": {"$lt": cutoff}, "data_swept_at": None}
            ).sort("completed_at").to_list()
            for scan in candidates:
                sid = str(scan.id)
                if sid in protected:
                    continue
                if budget <= 0:
                    break
                budget -= 1
                finding_filter = {"scan_id": sid}
                counts["findings_deleted"] += await Finding.find(finding_filter).count()
                await Finding.find(finding_filter).delete()
                report = await Report.find_one(Report.scan_id == sid)
                if report is not None and (report.raw_json is not None or report.raw_html is not None):
                    report.raw_json = None
                    report.raw_html = None
                    await report.save()
                    counts["reports_stripped"] += 1
                scan.data_swept_at = now
                await scan.save()
                counts["scans_swept"] += 1

        if policy.report_raw_days is not None and budget > 0:
            cutoff = now - timedelta(days=policy.report_raw_days)
            reports = await Report.find(
                {"project_id": pid, "json_uploaded_at": {"$lt": cutoff},
                 "$or": [{"raw_json": {"$ne": None}}, {"raw_html": {"$ne": None}}]}
            ).sort("json_uploaded_at").limit(budget).to_list()
            for report in reports:
                if report.scan_id in protected:
                    continue
                budget -= 1
                report.raw_json = None
                report.raw_html = None
                await report.save()
                counts["reports_stripped"] += 1

    if any(counts.values()):
        # Counts only, never content. System actor: no person did this.
        await audit_service.record("Retention Sweep", actor_type="system", target_type="retention", metadata=counts)
    return counts


async def tick() -> None:
    """Called from the scan queue's poll loop (every few seconds); sweeps at most once an hour."""
    global _last_tick
    now = time.monotonic()
    if _last_tick is not None and now - _last_tick < _TICK_INTERVAL:
        return
    _last_tick = now
    try:
        await sweep()
    except Exception:
        logger.warning("retention sweep failed", exc_info=True)
