"""Admin deletion of one scan (docs/SCAN_TIMEOUT_AND_ADMIN_DELETE.md).

Removes the scan and everything that exists only because of it: its Report, its Finding rows and the
scan-scoped AI artifacts. It does not touch what is keyed across scans: comments (by vulnerability),
AI finding insights (by fingerprint), compliance audits (historical evidence) and the audit log.

Vulnerabilities span scans, so they are repaired rather than deleted with it: one whose latest
finding came from this scan is repointed at its newest remaining finding. One with no finding left
anywhere is deleted, unless it carries a review or comments -- an accepted exemption must outlive
the scan that first reported it, and a discussion is not the scan's to delete.
"""

from bson import ObjectId
from fastapi import HTTPException, status

from app.models.ai_analysis_job import AIAnalysisJob
from app.models.ai_fix_proposal import AIFixProposal
from app.models.ai_remediation_job import RemediationJob
from app.models.ai_scan_insight import AIScanInsight
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.fix_conversation import FixConversation
from app.models.project import Project
from app.models.report import Report
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability

_ACTIVE = ["queued", "running"]


async def delete_scan(scan: Scan) -> dict[str, int]:
    """Delete `scan` and its own data. Raises 409 when deleting it now would race live work."""
    sid = str(scan.id)
    project = await Project.get(scan.project_id) if scan.project_id else None
    if project is not None and project.legal_hold:
        raise HTTPException(status.HTTP_409_CONFLICT, "This project is under legal hold; lift it before deleting scans")
    # A worker that is still writing would recreate what we delete (or push a PR for a scan that is gone).
    if scan.scan_type == "cloud" and scan.status == "running":
        raise HTTPException(status.HTTP_409_CONFLICT, "This scan is running; wait for it to finish or time out")
    if await RemediationJob.find({"scan_id": sid, "status": {"$in": _ACTIVE}}).count():
        raise HTTPException(status.HTTP_409_CONFLICT, "An Auto-Fix job is working on this scan; wait for it to finish")

    findings = await Finding.find(Finding.scan_id == sid).to_list()
    finding_ids = {str(f.id) for f in findings}
    vuln_ids = {f.vulnerability_id for f in findings if f.vulnerability_id}

    counts = {"findings": len(findings)}
    await Finding.find(Finding.scan_id == sid).delete()
    for name, model in (
        ("reports", Report),
        ("ai_scan_insights", AIScanInsight),
        ("ai_analysis_jobs", AIAnalysisJob),
        ("fix_proposals", AIFixProposal),
        ("fix_conversations", FixConversation),
        ("remediation_jobs", RemediationJob),
    ):
        result = await model.find({"scan_id": sid}).delete()
        counts[name] = result.deleted_count if result else 0

    counts["vulnerabilities_repointed"] = counts["vulnerabilities_deleted"] = 0
    # Every vulnerability this scan touched: by its findings, or by a pointer at the scan or its findings.
    affected = await Vulnerability.find(
        {
            "$or": [
                {"_id": {"$in": _object_ids(vuln_ids)}},
                {"current_scan_id": sid},
                {"latest_finding_id": {"$in": list(finding_ids)}},
            ]
        }
    ).to_list()
    for vuln in affected:
        vid = str(vuln.id)
        newest = await Finding.find(Finding.vulnerability_id == vid).sort("-created_at").first_or_none()
        if newest is not None:
            if vuln.latest_finding_id in finding_ids or vuln.current_scan_id == sid:
                vuln.latest_finding_id = str(newest.id)
                vuln.current_scan_id = newest.scan_id
                await vuln.save()
                counts["vulnerabilities_repointed"] += 1
            continue
        if vuln.review is None and not await FindingComment.find(FindingComment.vulnerability_id == vid).count():
            await vuln.delete()
            counts["vulnerabilities_deleted"] += 1
        else:
            vuln.latest_finding_id = None
            vuln.current_scan_id = None
            await vuln.save()
            counts["vulnerabilities_repointed"] += 1

    await scan.delete()
    return counts


def _object_ids(ids: set[str]) -> list[ObjectId]:
    return [ObjectId(i) for i in ids if ObjectId.is_valid(i)]
