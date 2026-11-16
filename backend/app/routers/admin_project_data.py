"""Per-project admin data operations: offboarding export and legal hold (docs/RETENTION_AND_OFFBOARDING.md)."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel

from app.core.deps import require_admin
from app.core.rate_limit import client_ip
from app.models.user import User
from app.services import audit_service, project_export_service, project_service

router = APIRouter(prefix="/admin/projects", tags=["admin"], dependencies=[Depends(require_admin)])


class LegalHoldRequest(BaseModel):
    legal_hold: bool


class LegalHoldResponse(BaseModel):
    project_id: str
    legal_hold: bool


@router.get("/{project_id}/export")
async def export_project(project_id: str, request: Request, admin: User = Depends(require_admin)):
    project = await project_service.get_project_or_404(project_id)
    try:
        body, manifest = await project_export_service.export_zip(project)
    except project_export_service.ExportTooLarge:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            "Project data exceeds the export size limit; contact the platform team for a bulk export.",
        )
    await audit_service.record(
        project_export_service.EXPORT_ACTION,
        actor_user_id=str(admin.id),
        project_id=project_id,
        target_type="project",
        target_id=project_id,
        metadata={n: f["records"] for n, f in manifest["files"].items()},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return Response(
        content=body,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="project-{project_id}-export.zip"'},
    )


@router.put("/{project_id}/legal-hold", response_model=LegalHoldResponse)
async def set_legal_hold(project_id: str, payload: LegalHoldRequest, admin: User = Depends(require_admin)):
    project = await project_service.get_project_or_404(project_id)
    project.legal_hold = payload.legal_hold
    await project.save()
    await audit_service.record(
        "Project Legal Hold Set" if payload.legal_hold else "Project Legal Hold Cleared",
        actor_user_id=str(admin.id),
        project_id=project_id,
        target_type="project",
        target_id=project_id,
        metadata={"legal_hold": payload.legal_hold},
    )
    return LegalHoldResponse(project_id=project_id, legal_hold=project.legal_hold)
