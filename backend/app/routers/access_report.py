"""Per-project access report (docs/ROLES_AND_ACCESS.md): who can reach a project, how they got there, when
they were last active and what credentials exist. Counts and dates only -- never key material."""

import csv
import io
from datetime import datetime, timezone

from beanie import PydanticObjectId
from beanie.operators import In
from fastapi import APIRouter, Depends, Query, Response

from app.core.deps import get_current_user
from app.models.api_key import ApiKey
from app.models.mcp_oauth import OAuthGrant
from app.models.project_member import ProjectMember
from app.models.user import User
from app.models.user_activity_day import UserActivityDay
from app.schemas.access_report import AccessReportApiKeys, AccessReportMember, AccessReportResponse
from app.services import audit_service, project_service

router = APIRouter(tags=["access-report"])


async def _build(project_id: str) -> AccessReportResponse:
    project = await project_service.get_project_or_404(project_id)
    members = await ProjectMember.find(ProjectMember.project_id == project_id).to_list()
    ids = {m.user_id for m in members if m.user_id} | {m.invited_by for m in members}
    users = (
        {str(u.id): u for u in await User.find(In(User.id, [PydanticObjectId(i) for i in ids])).to_list()}
        if ids
        else {}
    )
    keys = await ApiKey.find(ApiKey.project_id == project_id).to_list()
    now = datetime.now(timezone.utc)

    rows: list[AccessReportMember] = []
    for m in members:
        uid = m.user_id
        last_day = None
        grants = 0
        if uid:
            day = await UserActivityDay.find_one(
                UserActivityDay.user_id == uid, UserActivityDay.project_ids == project_id,
                sort=[("day", -1)],
            )
            last_day = day.day if day else None
            grants = await OAuthGrant.find(OAuthGrant.user_id == uid, OAuthGrant.revoked_at == None).count()  # noqa: E711
        inviter = users.get(m.invited_by)
        rows.append(
            AccessReportMember(
                member_id=str(m.id),
                user_id=uid,
                email=m.invited_email,
                name=users[uid].name if uid in users else None,
                role=m.role,
                status="accepted" if m.accepted_at else "pending",
                joined_via="self" if uid and m.invited_by == uid else "invited",
                invited_by_email=inviter.email if inviter else None,
                invited_at=m.invited_at,
                accepted_at=m.accepted_at,
                last_activity_day=last_day,
                api_keys_created=sum(1 for k in keys if uid and k.created_by == uid),
                active_oauth_grants=grants,
            )
        )
    used = [k.last_used_at for k in keys if k.last_used_at]
    active = sum(1 for k in keys if k.revoked_at is None and _aware(k.expires_at) > now)
    return AccessReportResponse(
        project_id=project_id,
        project_name=project.name,
        generated_at=now,
        members=rows,
        api_keys=AccessReportApiKeys(total=len(keys), active=active, last_used_at=max(used) if used else None),
    )


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cell(value) -> str:
    text = "" if value is None else str(value)
    # Spreadsheet formula injection: an email or name beginning with = + - @ would execute on open.
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def _csv(report: AccessReportResponse) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["email", "name", "role", "status", "joined_via", "invited_by", "invited_at", "accepted_at",
                "last_activity_day", "api_keys_created", "active_oauth_grants"])
    for m in report.members:
        w.writerow([_cell(x) for x in (m.email, m.name, m.role, m.status, m.joined_via, m.invited_by_email,
                                       m.invited_at.isoformat(), m.accepted_at.isoformat() if m.accepted_at else "",
                                       m.last_activity_day, m.api_keys_created, m.active_oauth_grants)])
    return out.getvalue()


@router.get("/projects/{project_id}/access-report", response_model=AccessReportResponse)
async def get_access_report(
    project_id: str,
    format: str = Query("json", pattern="^(json|csv)$"),
    user: User = Depends(get_current_user),
):
    await project_service.get_project_or_404(project_id)
    # An auditor reads any project's report (read-only role); everyone else must own it or be a portal admin.
    if user.role != "auditor":
        await project_service.require_owner_or_admin(project_id, user)
    report = await _build(project_id)
    await audit_service.record(
        "Access Report Viewed", actor_user_id=str(user.id), project_id=project_id,
        metadata={"format": format, "member_count": len(report.members)},
    )
    if format == "csv":
        return Response(
            _csv(report), media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="access-report-{project_id}.csv"'},
        )
    return report
