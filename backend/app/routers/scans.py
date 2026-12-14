from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response, status

from app.core.deps import get_current_user, require_admin
from app.models.finding import NOT_SUPPRESSED, Finding
from app.models.report import Report
from app.models.scan import Scan
from app.models.user import User
from app.schemas.common import Page
from app.schemas.dashboard import SeverityCounts
from app.schemas.report import FindingResponse, ReportResponse
from app.schemas.scan import ScanCreateRequest, ScanCreateResponse, ScanResponse
from app.services import (
    ai_analysis_service,
    audit_service,
    connection_service,
    pdf_report_service,
    project_repo_service,
    project_service,
    project_stats_service,
    repo_sync_service,
    report_template_service,
    scan_deletion_service,
    scan_queue_service,
    scan_service,
)

router = APIRouter(tags=["scans"])


def _to_finding_response(f: Finding) -> FindingResponse:
    return FindingResponse(
        id=str(f.id),
        scan_id=f.scan_id,
        project_id=f.project_id,
        project_repo_id=f.project_repo_id,
        finding_id=f.finding_id,
        fingerprint=f.fingerprint,
        vulnerability_id=f.vulnerability_id,
        rule_id=f.rule_id,
        rule_name=f.rule_name,
        category=f.category,
        severity=f.severity,
        confidence=f.confidence,
        priority_score=f.priority_score,
        priority_tier=f.priority_tier,
        message=f.message,
        location=f.location,
        language=f.language,
        evidence=f.evidence,
        cwe=f.cwe,
        owasp=f.owasp,
        references=f.references,
        metadata=f.metadata,
        kind=f.kind,
        secret=f.secret,
        dependency=f.dependency,
        config=f.config,
        rationale=f.rationale,
        remediation=f.remediation,
        taint_context=f.taint_context,
        suppressed=f.suppressed,
        suppressed_reason=f.suppressed_reason,
        created_at=f.created_at,
    )


def _to_response(
    scan: Scan,
    ai: ai_analysis_service.ScanAiStatus | None = None,
    severity: SeverityCounts | None = None,
    *,
    is_admin: bool = False,
) -> ScanResponse:
    return ScanResponse(
        id=str(scan.id),
        project_id=scan.project_id,
        scan_type=scan.scan_type,
        triggered_by=scan.triggered_by,
        status=scan.status,
        api_key_id=scan.api_key_id,
        scanner_version=scan.scanner_version,
        hostname=scan.hostname,
        git_commit=scan.git_commit,
        branch=scan.branch,
        scan_label=scan.scan_label,
        repo_url=scan.repo_url,
        project_repo_id=scan.project_repo_id,
        ci_provider=scan.ci_provider,
        ci_build_id=scan.ci_build_id,
        ci_build_number=scan.ci_build_number,
        ci_build_url=scan.ci_build_url,
        created_by=scan.created_by,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_message=scan.error_message,
        admin_error_detail=scan.admin_error_detail if is_admin else None,
        stage=scan.stage,
        stage_started_at=scan.stage_started_at,
        created_at=scan.created_at,
        updated_at=scan.updated_at,
        ai_analysis_status=ai.status if ai else None,
        ai_analysis_started_at=ai.started_at if ai else None,
        ai_analysis_progress_completed=ai.progress_completed if ai else 0,
        ai_analysis_progress_total=ai.progress_total if ai else 0,
        findings_by_severity=severity,
        rule_pack_version=scan.rule_pack_version,
        suppressed_count=scan.suppressed_count,
        custom_rules_ran=scan.custom_rules_ran,
    )


@router.post(
    "/projects/{project_id}/scans", response_model=ScanCreateResponse, status_code=status.HTTP_201_CREATED
)
async def create_scan(
    project_id: str,
    payload: ScanCreateRequest,
    background: BackgroundTasks,
    response: Response,
    user: User = Depends(get_current_user),
):
    # CI/CD scans are created by the scanner itself via API key (POST /api/v1/scans);
    # the UI shows setup instructions for those. Only cloud scans are created + executed here.
    if payload.scan_type != "cloud":
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "CI/CD scans are created by the scanner via API key; use the setup instructions.",
        )
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    if project.is_archived:
        raise HTTPException(status.HTTP_409_CONFLICT, "Project is archived")

    project_repo_id = payload.project_repo_id
    if not project_repo_id and payload.repo_url:
        # A pasted URL naming a repo already connected to this project (".git", trailing "/" and
        # host case aside) IS that repo: link it and take the same path, or it lands as "Unlinked"
        # beside its own repo. Another branch than the one the connection tracks stays ad hoc.
        match = await project_repo_service.find_repo_by_url(project_id, payload.repo_url)
        if match and (not payload.branch or payload.branch == match.selected_branch):
            project_repo_id = str(match.id)

    if project_repo_id:
        # A connected repo goes through Repo Sync's entry point (lease, active-scan check,
        # ls-remote, up-to-date short circuit), so "New scan" and "Sync" cannot disagree or race.
        project_repo = await project_repo_service.get_project_repo_or_404(project_id, project_repo_id)
        result = await repo_sync_service.sync_repo(
            project, project_repo, user, force=payload.force, scan_label=payload.scan_label, triggered_by="cloud"
        )
        scan_id = result.scan_id or result.last_scan_id
        scan = await scan_service.get_scan_or_404(scan_id) if scan_id else None
        if scan is None:  # unreachable: every outcome carries a scan id
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Scan could not be resolved")
        if result.outcome == "scan_queued":
            # Attempt to start immediately if capacity is free; the poll loop is the backstop.
            background.add_task(scan_queue_service.drain_queue)
        else:
            response.status_code = status.HTTP_200_OK  # nothing was created
        return ScanCreateResponse(
            **_to_response(scan).model_dump(), outcome=result.outcome, remote_head_sha=result.remote_head_sha
        )

    repo_url = payload.repo_url
    repo_token = payload.repo_token
    repo_token_auth_scheme = "bearer"
    if payload.connection_id:
        repo_token, conn_provider = await connection_service.get_decrypted_token(payload.connection_id, user)
        # GitHub's git-over-HTTPS backend rejects Bearer even for OAuth tokens; Azure DevOps OAuth
        # (AAD) tokens are the one case that actually wants Bearer.
        repo_token_auth_scheme = "basic" if conn_provider == "github" else "bearer"

    if not repo_url:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "repo_url or project_repo_id is required")

    # Ad-hoc scans have no lease or head check, but two live scans of one repo+branch are always waste.
    duplicate = await Scan.find(
        Scan.project_id == project_id,
        {"repo_url": project_repo_service.repo_url_regex(repo_url)},
        Scan.branch == payload.branch,
        {"status": {"$in": ["queued", "running"]}},
    ).first_or_none()
    if duplicate:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"A scan of this repository and branch is already {duplicate.status} (scan {duplicate.id})",
        )

    scan = await scan_service.enqueue_repo_scan(
        project,
        user,
        repo_url=repo_url,
        branch=payload.branch,
        repo_token=repo_token,
        repo_token_auth_scheme=repo_token_auth_scheme,
        project_repo_id=None,
        scan_label=payload.scan_label,
    )
    # Attempt to start immediately if capacity is free; the poll loop is the backstop otherwise.
    background.add_task(scan_queue_service.drain_queue)
    return ScanCreateResponse(**_to_response(scan).model_dump())


@router.get("/projects/{project_id}/scans", response_model=Page)
async def list_scans(
    project_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: str | None = Query(None, alias="status"),
    scan_type: str | None = Query(None),
    user: User = Depends(get_current_user),
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)

    criteria = [Scan.project_id == project_id]
    if status_filter:
        criteria.append(Scan.status == status_filter)
    if scan_type:
        criteria.append(Scan.scan_type == scan_type)

    query = Scan.find(*criteria)
    total = await query.count()
    scans = await query.sort("-created_at").skip((page - 1) * page_size).limit(page_size).to_list()
    ai_status = await ai_analysis_service.latest_scan_ai_status([str(s.id) for s in scans])
    severity = await project_stats_service.get_severity_by_scan_ids([str(s.id) for s in scans])
    is_admin = user.role == "admin"
    items = [_to_response(s, ai_status.get(str(s.id)), severity.get(str(s.id)), is_admin=is_admin) for s in scans]
    return Page(items=items, total=total, page=page, page_size=page_size)


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, user: User = Depends(get_current_user)):
    scan = await scan_service.get_scan_or_404(scan_id)
    await project_service.require_member(scan.project_id, user)
    ai_status = await ai_analysis_service.latest_scan_ai_status([str(scan.id)])
    # The list endpoint has always passed severity counts; this one didn't, so scan detail's
    # severity tiles read zero for every scan while the findings table below them listed the
    # very findings they were counting.
    severity = await project_stats_service.get_severity_by_scan_ids([str(scan.id)])
    return _to_response(
        scan, ai_status.get(str(scan.id)), severity.get(str(scan.id)), is_admin=user.role == "admin"
    )


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(scan_id: str, user: User = Depends(require_admin)):
    """Portal admins only: remove one scan in any state (a stuck pending CI/CD scan, a test run, ...)."""
    scan = await scan_service.get_scan_or_404(scan_id)
    counts = await scan_deletion_service.delete_scan(scan)
    await audit_service.record(
        "Scan Deleted",
        actor_user_id=str(user.id),
        project_id=scan.project_id,
        target_type="scan",
        target_id=scan_id,
        metadata={"status": scan.status, "scan_type": scan.scan_type, "branch": scan.branch, **counts},
    )


@router.get("/scans/{scan_id}/report", response_model=ReportResponse)
async def get_scan_report(scan_id: str, user: User = Depends(get_current_user)):
    scan = await scan_service.get_scan_or_404(scan_id)
    await project_service.require_member(scan.project_id, user)
    # Exclude raw_json (the full report blob, up to ~10 MB) — this metadata response never uses it.
    # raw_html is kept only for the html_available presence check (null for cloud scans).
    doc = await Report.get_pymongo_collection().find_one({"scan_id": scan_id}, {"raw_json": 0})
    if not doc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No report for this scan yet")
    return ReportResponse(
        scan_id=doc["scan_id"],
        project_id=doc["project_id"],
        scanner_scan_id=doc.get("scanner_scan_id"),
        scanner_version=doc.get("scanner_version"),
        started_at=doc.get("started_at"),
        duration_ms=doc.get("duration_ms"),
        root_path=doc.get("root_path"),
        git_commit=doc.get("git_commit"),
        branch=doc.get("branch"),
        hostname=doc.get("hostname"),
        stats=doc["stats"],
        diagnostics=doc.get("diagnostics", []),
        frameworks=doc.get("frameworks", []),
        html_available=doc.get("raw_html") is not None,
        generated_at=doc["generated_at"],
    )


@router.get("/scans/{scan_id}/report/pdf")
async def get_scan_report_pdf(scan_id: str, user: User = Depends(get_current_user)):
    scan = await scan_service.get_scan_or_404(scan_id)
    await project_service.require_member(scan.project_id, user)
    report = await Report.find_one(Report.scan_id == scan_id)
    if not report:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No report for this scan yet")

    project = await project_service.get_project_or_404(scan.project_id)
    template = await report_template_service.get_effective_template(project)
    findings = await Finding.find(Finding.scan_id == scan_id, NOT_SUPPRESSED).to_list()
    pdf_bytes = await pdf_report_service.render_scan_report_pdf(scan, report, findings, template, project.name)
    filename = pdf_report_service.build_report_filename(scan, report, project.name)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/scans/{scan_id}/findings", response_model=Page)
async def list_scan_findings(
    scan_id: str,
    severity: str | None = Query(None),
    kind: str | None = Query(None),
    owasp: str | None = Query(None),
    priority: str | None = Query(None),
    suppressed: bool = Query(False, description="true lists only the suppressed findings"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: User = Depends(get_current_user),
):
    scan = await scan_service.get_scan_or_404(scan_id)
    await project_service.require_member(scan.project_id, user)

    criteria: list = [Finding.scan_id == scan_id, {"suppressed": True} if suppressed else NOT_SUPPRESSED]
    if severity:
        criteria.append(Finding.severity == severity)
    if kind:
        criteria.append(Finding.kind == kind)
    if owasp:
        criteria.append(Finding.owasp == owasp)
    if priority:
        criteria.append(Finding.priority_tier == priority)

    query = Finding.find(*criteria)
    total = await query.count()
    findings = await query.skip((page - 1) * page_size).limit(page_size).to_list()
    return Page(
        items=[_to_finding_response(f) for f in findings], total=total, page=page, page_size=page_size
    )
