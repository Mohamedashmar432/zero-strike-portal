"""The conversation between a requester and portal admins on an exemption request
(docs/FINDING_REVIEW.md). Reads are open to every project member, viewers included; posting is
member-guarded (a viewer is refused by default) and then limited to the requester and portal admins."""

from beanie import PydanticObjectId
from fastapi import APIRouter, Depends, HTTPException, status

from app.core.deps import get_current_user
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.schemas.review_thread import ExtensionRequestIn, ExtensionRequestOut, ReviewMessageIn, ReviewThreadOut
from app.services import finding_review_service, project_service, review_thread_service

router = APIRouter(tags=["finding-reviews"])


async def _vuln_or_404(project_id: str, vulnerability_id: str) -> Vulnerability:
    v = await Vulnerability.get(vulnerability_id) if PydanticObjectId.is_valid(vulnerability_id) else None
    if v is None or v.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vulnerability not found")
    return v


@router.get(
    "/projects/{project_id}/vulnerabilities/{vulnerability_id}/review/thread", response_model=ReviewThreadOut
)
async def get_review_thread(project_id: str, vulnerability_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await review_thread_service.thread(await _vuln_or_404(project_id, vulnerability_id), user)


@router.post(
    "/projects/{project_id}/vulnerabilities/{vulnerability_id}/review/messages",
    response_model=ReviewThreadOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_review_message(
    project_id: str, vulnerability_id: str, payload: ReviewMessageIn, user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await review_thread_service.post(await _vuln_or_404(project_id, vulnerability_id), user, payload.body)


@router.post(
    "/projects/{project_id}/vulnerabilities/{vulnerability_id}/review/extension",
    response_model=ExtensionRequestOut,
    status_code=status.HTTP_201_CREATED,
)
async def request_review_extension(
    project_id: str, vulnerability_id: str, payload: ExtensionRequestIn, user: User = Depends(get_current_user)
):
    """Ask for more time on an accepted risk (the requester, a project owner or a portal admin). Decided by a
    portal admin in the review queue; until then the end date does not move."""
    from app.routers.vulnerabilities import _email_map, _emails_for, _max_days, _review_out

    await project_service.get_project_or_404(project_id)
    role = await project_service.require_member(project_id, user)
    vuln = await finding_review_service.request_extension(
        await _vuln_or_404(project_id, vulnerability_id), user, role, payload.days, payload.justification
    )
    thread = await review_thread_service.thread(vuln, user)
    emails = await _email_map(_emails_for([vuln]))
    review = _review_out(vuln, emails, await finding_review_service.review_people([vuln]), await _max_days())
    return ExtensionRequestOut(**thread.model_dump(), review=review)
