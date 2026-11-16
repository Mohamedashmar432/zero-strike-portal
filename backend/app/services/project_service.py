from fastapi import HTTPException, status

from app.core import request_context
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.user import User
from app.services import activity_service, data_management_service


async def get_membership(project_id: str, user_id: str) -> ProjectMember | None:
    return await ProjectMember.find_one(
        ProjectMember.project_id == project_id, ProjectMember.user_id == user_id
    )


async def role_in_project(project_id: str, user: User) -> str | None:
    """Returns "admin" for platform admins, else the membership role, else None."""
    if user.role == "admin":
        return "admin"
    membership = await get_membership(project_id, str(user.id))
    return membership.role if membership else None


async def _count_activity(project_id: str, user: User, role: str) -> None:
    """Record that `user` acted in `project_id` *as a member*. A portal admin resolves to "admin"
    without a membership lookup, so they are counted only when a real membership exists -- viewing
    someone else's project is not being one of its users. The lookup runs once per day, because
    `already_seen` short-circuits it."""
    uid = str(user.id)
    if activity_service.already_seen(uid, project_id):
        return
    if role == "admin" and await get_membership(project_id, uid) is None:
        return
    await activity_service.touch(uid, project_id)


async def require_member(project_id: str, user: User, *, allow_viewer: bool | None = None) -> str:
    """Any member. The read-only `viewer` role is DEFAULT-DENY for anything that is not a safe request:
    `allow_viewer=None` lets a viewer through only on GET/HEAD (taken from the request), so a new
    mutating route that calls this cannot silently admit viewers. `True` always admits (leaving a
    project), `False` always refuses (reads a viewer must not see, e.g. API key metadata)."""
    role = await role_in_project(project_id, user)
    if role is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not a member of this project")
    if role == "viewer":
        permitted = request_context.request_is_read_only() if allow_viewer is None else allow_viewer
        if not permitted:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Viewers have read-only access to this project")
    await _count_activity(project_id, user, role)
    return role


async def require_member_or_auditor(project_id: str, user: User) -> str:
    """Compliance audit READS only: a member as usual, or a portal auditor (read-only, no membership
    needed). An auditor on a non-safe request falls through to `require_member` and is refused."""
    if user.role == "auditor" and request_context.request_is_read_only():
        return "auditor"
    return await require_member(project_id, user)


async def require_owner_or_admin(project_id: str, user: User) -> str:
    role = await role_in_project(project_id, user)
    if role not in ("owner", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Owner or admin privileges required")
    await _count_activity(project_id, user, role)
    return role


async def get_project_or_404(project_id: str) -> Project:
    project = await Project.get(project_id)
    if not project:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


async def delete_project_cascade(project: Project) -> None:
    """Delegates to data_management_service so the collection list lives in exactly one
    place. Hand-maintaining it here had already drifted -- project repos, AI insights, fix
    proposals, remediation jobs and finding comments were left orphaned in Mongo."""
    await data_management_service.purge_project(str(project.id))
