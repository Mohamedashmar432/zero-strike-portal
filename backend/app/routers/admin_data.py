"""Portal data management -- what a portal admin needs to clear out test/demo data.

Router-level require_admin (as in admin_ai_analytics): nothing here is meaningful to a
non-admin, since every operation spans projects the caller may not be a member of.
"""

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.deps import require_admin
from app.core.rate_limit import client_ip
from app.models.project import Project
from app.models.user import User
from app.schemas.data_management import (
    DataStatsResponse,
    PurgeRequest,
    PurgeResponse,
    ReapResponse,
)
from app.services import audit_service, data_management_service, project_export_service, scan_queue_service

router = APIRouter(prefix="/admin/data", tags=["admin"], dependencies=[Depends(require_admin)])


@router.get("/stats", response_model=DataStatsResponse)
async def get_data_stats(project_id: str | None = Query(None, description="Scope counts to one project")):
    return DataStatsResponse(
        project_id=project_id,
        categories=await data_management_service.get_stats(project_id),
    )


async def _enforce_offboarding_guards(payload: PurgeRequest, expanded: list[str]) -> None:
    """Legal hold first, then the export requirement for destroying projects. Both 409 before any delete."""
    if expanded == ["audit_log"]:
        return  # the audit log is not project data
    scope: dict = {}
    if payload.project_id:
        if not ObjectId.is_valid(payload.project_id):
            return  # matches nothing
        scope = {"_id": ObjectId(payload.project_id)}
    projects = await Project.find(scope).to_list()
    held = [str(p.id) for p in projects if p.legal_hold]
    if held and not payload.force:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Under legal hold: {', '.join(held[:5])}. Lift the hold, or repeat with force=true (audited).",
        )
    if "projects" in expanded and not payload.skip_export:
        missing = [str(p.id) for p in projects if not await project_export_service.has_recent_export(str(p.id))]
        if missing:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"Export project data first (valid 24h) or pass skip_export=true. Missing export: {', '.join(missing[:5])}",
            )


@router.post("/purge", response_model=PurgeResponse)
async def purge_data(payload: PurgeRequest, request: Request, admin: User = Depends(require_admin)):
    known = {c.key for c in data_management_service.CATEGORIES}
    unknown = sorted(set(payload.categories) - known)
    if unknown:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Unknown categories: {', '.join(unknown)}")

    expanded = data_management_service.expand(payload.categories)
    await _enforce_offboarding_guards(payload, expanded)
    deleted = await data_management_service.purge(payload.categories, project_id=payload.project_id)

    # Recorded *after* the wipe on purpose -- purging the audit log would otherwise erase
    # the record of the purge itself.
    await audit_service.record(
        "admin.data.purge",
        actor_user_id=str(admin.id),
        project_id=payload.project_id,
        target_type="portal_data",
        metadata={
            "categories": expanded,
            "deleted": deleted,
            **({"skip_export": True} if payload.skip_export else {}),
            **({"force": True} if payload.force else {}),
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return PurgeResponse(
        categories=expanded, deleted=deleted, total_deleted=sum(deleted.values())
    )


@router.post("/reap-stuck-scans", response_model=ReapResponse)
async def reap_stuck_scans():
    """Manually run the reaper the queue poll loop runs on a timer -- for when a scan is
    wedged in `running` and the admin does not want to wait out the timeout window."""
    await scan_queue_service.reap_stuck_scans()
    return ReapResponse(reaped=True)
