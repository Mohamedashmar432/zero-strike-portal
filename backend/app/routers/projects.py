import re
from datetime import datetime, timezone

from beanie import PydanticObjectId
from beanie.operators import In
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response, status

from app.core import security
from app.core.deps import get_current_user
from app.models.api_key import ApiKey
from app.models.audit_log import AuditLog
from app.models.project import Project
from app.models.scan import ScanStatus, ScanType
from app.models.project_member import ProjectMember
from app.models.project_repo import ProjectRepo
from app.models.user import User
from app.schemas.ai_analytics import AiAnalyticsResponse, AiUsageEventPage
from app.schemas.ai_provider_config import (
    AIBudgetResponse,
    AIBudgetUpdateRequest,
    AIProviderConfigCreateRequest,
    AIProviderConfigResponse,
    AIProviderConfigUpdateRequest,
    AIProviderTestResponse,
)
from app.schemas.audit_log import AuditLogResponse
from app.schemas.common import Page
from app.schemas.project import (
    CloudScanQuota,
    OwaspSummaryResponse,
    ProjectAiUsageResponse,
    ProjectCreateRequest,
    ProjectResponse,
    ProjectScanActivityResponse,
    ProjectScanHistoryResponse,
    ProjectStatsItem,
    ProjectStatsResponse,
    ProjectUpdateRequest,
    ScanHistoryItem,
)
from app.schemas.project_member import MemberInviteRequest, MemberResponse, MemberRoleUpdateRequest
from app.schemas.project_repo import (
    ProjectRepoCreateRequest,
    ProjectRepoReauthRequest,
    ProjectRepoResponse,
    ProjectRepoUpdateRequest,
    PrStatusRefreshResponse,
    RepoSyncRequest,
    RepoSyncResponse,
)
from app.services import (
    ai_analytics_service,
    ai_budget_service,
    ai_provider_config_service,
    audit_service,
    auth_service,
    cloud_scan_quota_service,
    llm_client,
    pr_status_service,
    project_repo_service,
    project_service,
    project_stats_service,
    repo_sync_service,
    scan_queue_service,
    workspace_settings_service,
)

router = APIRouter(prefix="/projects", tags=["projects"])


def _to_project_response(
    project: Project,
    my_role: str,
    stats: ProjectStatsItem | None = None,
    quota: CloudScanQuota | None = None,
) -> ProjectResponse:
    return ProjectResponse(
        id=str(project.id),
        name=project.name,
        description=project.description,
        owner_id=project.owner_id,
        is_archived=project.is_archived,
        scan_count=project.scan_count,
        last_scan_at=project.last_scan_at,
        report_template=project.report_template,
        cicd_fail_on=project.cicd_fail_on,
        legal_hold=project.legal_hold,
        created_at=project.created_at,
        updated_at=project.updated_at,
        my_role=my_role,
        total_findings=stats.total_findings if stats else None,
        findings_by_severity=stats.findings_by_severity if stats else None,
        scan_status_counts=stats.scan_status_counts if stats else None,
        risk_repo_count=stats.risk_repo_count if stats else None,
        total_repo_count=stats.total_repo_count if stats else None,
        cloud_scan_quota=quota,
    )


def _to_project_repo_response(
    repo: ProjectRepo,
    overview: repo_sync_service.SyncOverview | None = None,
    prs: pr_status_service.RepoPrCounts | None = None,
) -> ProjectRepoResponse:
    sync = (
        {
            "scanned_commit": overview.scanned_commit,
            "scanned_branch": overview.scanned_branch,
            "last_synced_at": overview.last_synced_at,
            "active_scan_id": overview.active_scan_id,
            "sync_state": overview.sync_state,
        }
        if overview
        else {}
    )
    return ProjectRepoResponse(
        remote_head_sha=repo.remote_head_sha,
        last_sync_error=repo.last_sync_error,
        **sync,
        autofix_open_prs=prs.open_prs if prs else 0,
        autofix_merged_since_sync=prs.merged_since_sync if prs else 0,
        id=str(repo.id),
        project_id=repo.project_id,
        provider=repo.provider,
        organization=repo.organization,
        ado_project=repo.ado_project,
        repo_full_name=repo.repo_full_name,
        clone_url=repo.clone_url,
        selected_branch=repo.selected_branch,
        label=repo.label,
        created_at=repo.created_at,
    )


def _to_member_response(member: ProjectMember, name: str | None) -> MemberResponse:
    return MemberResponse(
        id=str(member.id),
        project_id=member.project_id,
        user_id=member.user_id,
        invited_email=member.invited_email,
        name=name,
        role=member.role,
        status="accepted" if member.accepted_at else "pending",
        invited_by=member.invited_by,
        invited_at=member.invited_at,
        accepted_at=member.accepted_at,
    )


@router.post("", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
async def create_project(payload: ProjectCreateRequest, user: User = Depends(get_current_user)):
    if user.role == "auditor":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Auditors have read-only access")
    now = datetime.now(timezone.utc)
    project = Project(
        name=payload.name,
        description=payload.description,
        owner_id=str(user.id),
        created_at=now,
        updated_at=now,
    )
    await project.insert()
    await ProjectMember(
        project_id=str(project.id),
        user_id=str(user.id),
        invited_email=user.email,
        role="owner",
        invited_by=str(user.id),
        invited_at=now,
        accepted_at=now,
    ).insert()
    await audit_service.record(
        "Project Created", actor_user_id=str(user.id), project_id=str(project.id), metadata={"name": project.name}
    )
    return _to_project_response(project, "owner")


@router.get("", response_model=Page)
async def list_projects(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
):
    if user.role in ("admin", "auditor"):  # an auditor reads every project's list entry, read-only
        total = await Project.count()
        # Newest first: unsorted, a new project fell onto a page the list UI never requests.
        projects = (
            await Project.find_all().sort(-Project.id).skip((page - 1) * page_size).limit(page_size).to_list()
        )
        quotas = await cloud_scan_quota_service.usage_many(projects)
        items = [_to_project_response(p, user.role if user.role == "auditor" else "admin", quota=quotas[str(p.id)]) for p in projects]
        return Page(items=items, total=total, page=page, page_size=page_size)

    memberships = await ProjectMember.find(ProjectMember.user_id == str(user.id)).to_list()
    role_by_project = {m.project_id: m.role for m in memberships}
    total = len(role_by_project)
    project_ids = sorted(role_by_project, reverse=True)[(page - 1) * page_size : (page - 1) * page_size + page_size]
    object_ids = [PydanticObjectId(pid) for pid in project_ids]
    projects = await Project.find(In(Project.id, object_ids)).sort(-Project.id).to_list() if object_ids else []
    quotas = await cloud_scan_quota_service.usage_many(projects)
    items = [_to_project_response(p, role_by_project[str(p.id)], quota=quotas[str(p.id)]) for p in projects]
    return Page(items=items, total=total, page=page, page_size=page_size)


@router.get("/stats", response_model=ProjectStatsResponse)
async def get_projects_stats(
    project_ids: list[str] | None = Query(None), user: User = Depends(get_current_user)
):
    # Registered before GET /{project_id} — FastAPI matches same-segment-count routes in
    # registration order, so this would otherwise be swallowed by /{project_id} with
    # project_id="stats" and 404 on the ObjectId parse.
    return ProjectStatsResponse(items=await project_stats_service.get_projects_stats(user, project_ids))


@router.get("/{project_id}", response_model=ProjectResponse)
async def get_project(project_id: str, user: User = Depends(get_current_user)):
    project = await project_service.get_project_or_404(project_id)
    role = await project_service.require_member(project_id, user)
    stats = await project_stats_service.get_projects_stats(user, [project_id])
    quota = await cloud_scan_quota_service.usage(project)
    return _to_project_response(project, role, stats.get(project_id), quota)


@router.patch("/{project_id}", response_model=ProjectResponse)
async def update_project(
    project_id: str, payload: ProjectUpdateRequest, user: User = Depends(get_current_user)
):
    project = await project_service.get_project_or_404(project_id)
    role = await project_service.require_owner_or_admin(project_id, user)
    if payload.name is not None:
        project.name = payload.name
    if payload.description is not None:
        project.description = payload.description
    if payload.is_archived is not None:
        project.is_archived = payload.is_archived
    if payload.report_template is not None:
        project.report_template = None if payload.report_template == "inherit" else payload.report_template
    if payload.cicd_fail_on is not None:
        project.cicd_fail_on = payload.cicd_fail_on
    project.updated_at = datetime.now(timezone.utc)
    await project.save()
    await audit_service.record(
        "Project Updated", actor_user_id=str(user.id), project_id=project_id, metadata={"name": project.name}
    )
    return _to_project_response(project, role)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(project_id: str, user: User = Depends(get_current_user)):
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    if project.legal_hold:
        raise HTTPException(status.HTTP_409_CONFLICT, "This project is under legal hold; an admin must lift it first")
    await audit_service.record(
        "Project Deleted", actor_user_id=str(user.id), project_id=project_id, metadata={"name": project.name}
    )
    await project_service.delete_project_cascade(project)


@router.post("/{project_id}/members", response_model=MemberResponse, status_code=status.HTTP_201_CREATED)
async def invite_member(
    project_id: str,
    payload: MemberInviteRequest,
    background: BackgroundTasks,
    user: User = Depends(get_current_user),
):
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    await auth_service.require_allowed_email(payload.email)

    if await ProjectMember.find_one(
        ProjectMember.project_id == project_id, ProjectMember.invited_email == payload.email
    ):
        raise HTTPException(status.HTTP_409_CONFLICT, "Already a member of this project")

    invitee = await User.find_one(User.email == payload.email)
    now = datetime.now(timezone.utc)
    # Only a pending invite (no account yet) needs a claim token: an invite that already matched
    # an existing user is accepted immediately against that user's id, no registration involved.
    raw_token = security.generate_reset_token()[0] if invitee is None else None
    member = ProjectMember(
        project_id=project_id,
        user_id=str(invitee.id) if invitee else None,
        invited_email=payload.email,
        role=payload.role,
        invited_by=str(user.id),
        invited_at=now,
        accepted_at=now if invitee else None,
        invite_token_hash=security.hash_token(raw_token) if raw_token else None,
    )
    await member.insert()
    await audit_service.record(
        "User Invited",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="user",
        target_id=str(invitee.id) if invitee else None,
        metadata={"email": payload.email, "role": payload.role, "matched_existing_user": invitee is not None,
                  "status": "accepted" if invitee else "pending", "member_id": str(member.id)},
    )
    background.add_task(
        auth_service.send_project_invite, payload.email, user.name, project, invitee is not None, raw_token
    )
    return _to_member_response(member, invitee.name if invitee else None)


@router.get("/{project_id}/members", response_model=list[MemberResponse])
async def list_members(project_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)

    members = await ProjectMember.find(ProjectMember.project_id == project_id).to_list()
    user_ids = [PydanticObjectId(m.user_id) for m in members if m.user_id]
    users_by_id = {str(u.id): u for u in await User.find(In(User.id, user_ids)).to_list()} if user_ids else {}
    return [_to_member_response(m, users_by_id[m.user_id].name if m.user_id in users_by_id else None) for m in members]


@router.delete("/{project_id}/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(project_id: str, member_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    # allow_viewer: a viewer may leave a project; removing anyone else is still refused below.
    role = await project_service.require_member(project_id, user, allow_viewer=True)

    member = await ProjectMember.get(member_id)
    if not member or member.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
    if member.role == "owner":
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot remove the project owner")

    is_self = member.user_id == str(user.id)
    if not is_self and role not in ("owner", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Owner or admin privileges required")

    await member.delete()
    if member.user_id:
        now = datetime.now(timezone.utc)
        await ApiKey.find(
            ApiKey.project_id == project_id,
            ApiKey.created_by == member.user_id,
            ApiKey.revoked_at == None,  # noqa: E711
        ).update({"$set": {"revoked_at": now}})
    await audit_service.record(
        "Member Removed",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="user",
        target_id=member.user_id,
        metadata={"role": member.role, "email": member.invited_email,
                  "status": "accepted" if member.accepted_at else "pending"},
    )


@router.patch("/{project_id}/members/{member_id}", response_model=MemberResponse)
async def update_member_role(
    project_id: str, member_id: str, payload: MemberRoleUpdateRequest, user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)

    member = await ProjectMember.get(member_id)
    if not member or member.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")

    if member.role == "owner" and payload.role != "owner":
        owner_count = await ProjectMember.find(
            ProjectMember.project_id == project_id, ProjectMember.role == "owner"
        ).count()
        if owner_count <= 1:
            raise HTTPException(status.HTTP_409_CONFLICT, "Cannot demote the last owner")

    demoting_owner = member.role == "owner" and payload.role != "owner"
    member.role = payload.role
    await member.save()
    if demoting_owner:
        # Race guard: the pre-check above is read-then-write, so two concurrent demotions can
        # both pass it. Recount after saving and undo ours if no owner is left.
        if await ProjectMember.find(
            ProjectMember.project_id == project_id, ProjectMember.role == "owner"
        ).count() == 0:
            member.role = "owner"
            await member.save()
            raise HTTPException(status.HTTP_409_CONFLICT, "Cannot demote the last owner")
    await audit_service.record(
        "Member Role Updated",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="user",
        target_id=member.user_id,
        metadata={"role": member.role, "email": member.invited_email,
                  "status": "accepted" if member.accepted_at else "pending"},
    )
    invitee = await User.get(member.user_id) if member.user_id else None
    return _to_member_response(member, invitee.name if invitee else None)


async def _repo_responses(project_id: str, repos: list[ProjectRepo]) -> dict[str, ProjectRepoResponse]:
    """Sync state + auto-fix PR counts for a project's repos, one path for list and single-repo reads."""
    all_repos = await project_repo_service.list_repos(project_id)
    overviews = await repo_sync_service.sync_overviews(project_id, all_repos)
    prs = await pr_status_service.repo_pr_counts(
        project_id, all_repos, {k: o.last_synced_at for k, o in overviews.items()}
    )
    return {
        str(r.id): _to_project_repo_response(r, overviews.get(str(r.id)), prs.get(str(r.id))) for r in repos
    }


async def _repo_response_with_sync(repo: ProjectRepo) -> ProjectRepoResponse:
    """Same sync_state path as the list endpoint, so single-repo responses never say 'unknown'."""
    return (await _repo_responses(repo.project_id, [repo]))[str(repo.id)]


@router.get("/{project_id}/repos", response_model=list[ProjectRepoResponse])
async def list_project_repos(project_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    repos = await project_repo_service.list_repos(project_id)
    responses = await _repo_responses(project_id, repos)
    return [responses[str(r.id)] for r in repos]


@router.post("/{project_id}/repos", response_model=ProjectRepoResponse, status_code=status.HTTP_201_CREATED)
async def add_project_repo(
    project_id: str, payload: ProjectRepoCreateRequest, user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    repo = await project_repo_service.add_repo(project_id, payload, user)
    await audit_service.record(
        "Project Repo Connected",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="project_repo",
        target_id=str(repo.id),
        metadata={"provider": repo.provider, "repo_full_name": repo.repo_full_name},
    )
    return await _repo_response_with_sync(repo)


@router.patch("/{project_id}/repos/{repo_id}", response_model=ProjectRepoResponse)
async def update_project_repo(
    project_id: str, repo_id: str, payload: ProjectRepoUpdateRequest, user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    repo = await project_repo_service.update_branch(project_id, repo_id, payload.selected_branch)
    return await _repo_response_with_sync(repo)


@router.delete("/{project_id}/repos/{repo_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_project_repo(project_id: str, repo_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    await project_repo_service.remove_repo(project_id, repo_id)
    await audit_service.record(
        "Project Repo Removed",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="project_repo",
        target_id=repo_id,
    )


@router.post("/{project_id}/repos/{repo_id}/reauth", response_model=ProjectRepoResponse)
async def reauth_project_repo(
    project_id: str, repo_id: str, payload: ProjectRepoReauthRequest, user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    repo = await project_repo_service.reauth_repo(project_id, repo_id, payload.pat)
    await audit_service.record(
        "Project Repo Re-authenticated",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="project_repo",
        target_id=repo_id,
    )
    return await _repo_response_with_sync(repo)


@router.post("/{project_id}/repos/{repo_id}/sync", response_model=RepoSyncResponse)
async def sync_project_repo(
    project_id: str,
    repo_id: str,
    response: Response,
    background: BackgroundTasks,
    payload: RepoSyncRequest | None = None,
    user: User = Depends(get_current_user),
):
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    if project.is_archived:
        raise HTTPException(status.HTTP_409_CONFLICT, "Project is archived")
    repo = await project_repo_service.get_project_repo_or_404(project_id, repo_id)
    result = await repo_sync_service.sync_repo(project, repo, user, force=bool(payload and payload.force))
    if result.outcome == "scan_queued":
        response.status_code = status.HTTP_202_ACCEPTED
        background.add_task(scan_queue_service.drain_queue)
    return RepoSyncResponse(
        outcome=result.outcome,
        scan_id=result.scan_id,
        remote_head_sha=result.remote_head_sha,
        repo=await _repo_response_with_sync(result.repo),
    )


@router.post("/{project_id}/repos/{repo_id}/pr-status/refresh", response_model=PrStatusRefreshResponse)
async def refresh_repo_pr_status(project_id: str, repo_id: str, user: User = Depends(get_current_user)):
    """Re-read the state of this repo's open auto-fix PRs from the provider (also done on every
    Sync). Read-only against the provider and the project, so members may call it on an archived
    project too. Provider failures come back in `errors`, never as a non-2xx."""
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    repo = await project_repo_service.get_project_repo_or_404(project_id, repo_id)
    # No rate limit: a PR read in the last minute is not re-read (pr_status_service._RECHECK_AFTER),
    # so a reload-happy Repos tab costs Mongo reads, not provider calls.
    result = await pr_status_service.refresh_repo_prs(project_id, repo, actor_user_id=str(user.id))
    return PrStatusRefreshResponse(
        checked=result.checked,
        open=result.open,
        merged=result.merged,
        closed=result.closed,
        newly_merged=result.newly_merged,
        errors=result.errors,
        repo=await _repo_response_with_sync(repo),
    )


@router.get("/{project_id}/repos/{repo_id}/scan-history", response_model=list[ScanHistoryItem])
async def get_repo_scan_history(
    project_id: str, repo_id: str, limit: int = Query(30, ge=1, le=200), user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await project_stats_service.get_repo_scan_history(project_id, repo_id, limit)


@router.get("/{project_id}/owasp-summary", response_model=OwaspSummaryResponse)
async def get_project_owasp_summary(
    project_id: str, project_repo_id: str | None = Query(None), user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    by_owasp = await project_stats_service.get_owasp_summary(project_id, project_repo_id)
    return OwaspSummaryResponse(project_id=project_id, project_repo_id=project_repo_id, by_owasp=by_owasp)


@router.get("/{project_id}/scan-activity", response_model=ProjectScanActivityResponse)
async def get_project_scan_activity(project_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await project_stats_service.get_project_scan_activity(project_id)


@router.get("/{project_id}/scan-history", response_model=ProjectScanHistoryResponse)
async def get_project_scan_history(
    project_id: str,
    repo_id: str | None = Query(None, description="A connected repo id, or 'unlinked'"),
    since: datetime | None = Query(None, description="created_at >= since"),
    until: datetime | None = Query(None, description="created_at < until"),
    status: ScanStatus | None = Query(None),
    scan_type: ScanType | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
):
    """The project's full scan history, filtered and paged on the server; `total` is the true count."""
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await project_stats_service.get_project_scan_history(
        project_id, repo_id=repo_id, since=since, until=until, status=status, scan_type=scan_type,
        page=page, page_size=page_size,
    )


@router.get("/{project_id}/audit-log", response_model=Page)
async def get_project_audit_log(
    project_id: str,
    action_prefix: str | None = Query(None, description="Case-sensitive prefix match on action"),
    target_type: str | None = Query(None),
    actor_user_id: str | None = Query(None),
    since: datetime | None = Query(None),
    until: datetime | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: User = Depends(get_current_user),
):
    """Every member's operational traceability for their own project -- unlike the admin-only
    /audit-logs surface, this is member-gated rather than admin-gated, since anyone working in
    the project needs to see what changed here. The `project_id` equality filter below is what
    keeps this from ever leaking another project's rows or the portal-wide (project_id=None)
    admin actions -- there is no branch that could accidentally widen it.

    Server-side `.skip()/.limit()` with a separate `.count()`, deliberately not the admin
    endpoint's load-the-whole-window-into-memory approach (see its own docstring admitting
    that doesn't scale) -- a long-lived project's history has no bounded window here.
    """
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)

    criteria: list = [AuditLog.project_id == project_id]
    if action_prefix:
        criteria.append({"action": {"$regex": f"^{re.escape(action_prefix)}"}})
    if target_type:
        criteria.append(AuditLog.target_type == target_type)
    if actor_user_id:
        criteria.append(AuditLog.actor_user_id == actor_user_id)
    if since:
        criteria.append(AuditLog.created_at >= since)
    if until:
        criteria.append(AuditLog.created_at <= until)

    query = AuditLog.find(*criteria)
    total = await query.count()
    logs = (
        await query.sort(-AuditLog.created_at)
        .skip((page - 1) * page_size)
        .limit(page_size)
        .to_list()
    )

    actor_ids = {log.actor_user_id for log in logs if log.actor_user_id}
    actor_oids = [PydanticObjectId(i) for i in actor_ids if PydanticObjectId.is_valid(i)]
    actors = (
        {str(u.id): u.email for u in await User.find(In(User.id, actor_oids)).to_list()}
        if actor_oids
        else {}
    )

    items = [
        AuditLogResponse(
            id=str(log.id),
            actor_type=log.actor_type,
            actor_user_id=log.actor_user_id,
            actor_email=actors.get(log.actor_user_id or ""),
            action=log.action,
            category=audit_service.classify(log.action, log.project_id),
            target_type=log.target_type,
            target_id=log.target_id,
            project_id=log.project_id,
            metadata=log.metadata,
            ip_address=log.ip_address,
            created_at=log.created_at,
        )
        for log in logs
    ]
    return Page(items=items, total=total, page=page, page_size=page_size)


@router.get("/{project_id}/ai-usage", response_model=ProjectAiUsageResponse)
async def get_project_ai_usage(project_id: str, user: User = Depends(get_current_user)):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return ProjectAiUsageResponse(**await ai_provider_config_service.get_project_usage(project_id))


async def _budget_response(project) -> AIBudgetResponse:
    usage = await ai_budget_service.month_to_date(str(project.id))
    return AIBudgetResponse(
        usd_monthly=project.ai_budget_usd_monthly,
        tokens_monthly=project.ai_budget_tokens_monthly,
        alert_percent=project.ai_budget_alert_percent,
        hard_stop=project.ai_budget_hard_stop,
        period_start=usage["period_start"],
        used_usd=usage["cost_usd"],
        used_tokens=usage["tokens"],
        requests=usage["requests"],
        unpriced_requests=usage["unpriced_requests"],
    )


@router.get("/{project_id}/ai-budget", response_model=AIBudgetResponse)
async def get_project_ai_budget(project_id: str, user: User = Depends(get_current_user)):
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await _budget_response(project)


@router.put("/{project_id}/ai-budget", response_model=AIBudgetResponse)
async def update_project_ai_budget(
    project_id: str, payload: AIBudgetUpdateRequest, user: User = Depends(get_current_user)
):
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    project.ai_budget_usd_monthly = payload.usd_monthly
    project.ai_budget_tokens_monthly = payload.tokens_monthly
    project.ai_budget_alert_percent = payload.alert_percent
    project.ai_budget_hard_stop = payload.hard_stop
    # New limits re-arm this month's alerts: 80% of a raised budget is a new event worth sending.
    project.ai_budget_alerts_sent = []
    project.updated_at = datetime.now(timezone.utc)
    await project.save()
    await audit_service.record(
        "AI Budget Updated",
        actor_user_id=str(user.id),
        project_id=project_id,
        metadata=payload.model_dump(),
    )
    # The usage may already be past a new, lower threshold -- say so now, not on the next call.
    await ai_budget_service.check_thresholds(project_id)
    return await _budget_response(project)


# --- per-project AI usage analytics (readable by any member) ------------------------------


@router.get("/{project_id}/ai-analytics", response_model=AiAnalyticsResponse)
async def get_project_ai_analytics(
    project_id: str, days: int = Query(30, ge=1, le=365), user: User = Depends(get_current_user)
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await ai_analytics_service.get_analytics(project_id=project_id, days=days)


@router.get("/{project_id}/ai-events", response_model=AiUsageEventPage)
async def list_project_ai_events(
    project_id: str,
    days: int = Query(30, ge=1, le=365),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    feature: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status", pattern="^(success|failed)$"),
    user: User = Depends(get_current_user),
):
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    return await ai_analytics_service.list_events(
        project_id=project_id,
        page=page,
        page_size=page_size,
        days=days,
        feature=feature,
        status=status_filter,
    )


# --- per-project AI provider (BYOK) -------------------------------------------------------
#
# Same service, same schemas and the same encryption as the admin's portal-wide providers -- the
# only difference is that every call is scoped to this project_id, so a config created here can
# never be seen, used or edited from another project. See ai_provider_config_service.


async def _require_byok(project_id: str, user: User) -> None:
    """Owner-or-admin, and only while the portal admin has BYOK switched on. Order matters: check
    membership first so a non-member learns nothing about the workspace's BYOK setting."""
    await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)
    if not await ai_provider_config_service.byok_enabled():
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Project BYOK is disabled by the portal administrator.",
        )


@router.get("/{project_id}/ai-provider", response_model=list[AIProviderConfigResponse])
async def list_project_ai_providers(project_id: str, user: User = Depends(get_current_user)):
    """Readable by any member -- the response carries has_api_key, never the key itself, and a
    collaborator seeing which model their findings are analysed by is useful, not sensitive."""
    await project_service.get_project_or_404(project_id)
    await project_service.require_member(project_id, user)
    configs = await ai_provider_config_service.list_configs(project_id)
    allowed = await workspace_settings_service.allowed_ai_providers()
    return [AIProviderConfigResponse.from_config(c, allowed) for c in configs]


@router.post(
    "/{project_id}/ai-provider",
    response_model=AIProviderConfigResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_project_ai_provider(
    project_id: str, payload: AIProviderConfigCreateRequest, user: User = Depends(get_current_user)
):
    await _require_byok(project_id, user)
    config = await ai_provider_config_service.create_config(
        name=payload.name,
        provider=payload.provider,
        model_name=payload.model_name,
        base_url=payload.base_url,
        temperature=payload.temperature,
        input_cost_per_million=payload.input_cost_per_million,
        output_cost_per_million=payload.output_cost_per_million,
        api_key=payload.api_key,
        created_by=str(user.id),
        project_id=project_id,
    )
    await audit_service.record(
        "Project AI Provider Added",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="ai_provider_config",
        target_id=str(config.id),
        metadata={"project_id": project_id, "provider": config.provider, "name": config.name},
    )
    return AIProviderConfigResponse.from_config(config)


@router.put("/{project_id}/ai-provider/{config_id}", response_model=AIProviderConfigResponse)
async def update_project_ai_provider(
    project_id: str,
    config_id: str,
    payload: AIProviderConfigUpdateRequest,
    user: User = Depends(get_current_user),
):
    await _require_byok(project_id, user)
    config = await ai_provider_config_service.update_config(
        config_id,
        name=payload.name,
        provider=payload.provider,
        model_name=payload.model_name,
        base_url=payload.base_url,
        temperature=payload.temperature,
        input_cost_per_million=payload.input_cost_per_million,
        output_cost_per_million=payload.output_cost_per_million,
        api_key=payload.api_key,
        clear_api_key=payload.clear_api_key,
        updated_by=str(user.id),
        project_id=project_id,
    )
    await audit_service.record(
        "Project AI Provider Updated",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="ai_provider_config",
        target_id=str(config.id),
        metadata={"project_id": project_id, "provider": config.provider, "name": config.name},
    )
    return AIProviderConfigResponse.from_config(config)


@router.delete("/{project_id}/ai-provider/{config_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project_ai_provider(
    project_id: str, config_id: str, user: User = Depends(get_current_user)
):
    await _require_byok(project_id, user)
    config = await ai_provider_config_service.get_config_or_404(config_id, project_id)
    await ai_provider_config_service.delete_config(config_id, project_id)
    await audit_service.record(
        "Project AI Provider Removed",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="ai_provider_config",
        target_id=str(config.id),
        metadata={"project_id": project_id, "provider": config.provider, "name": config.name},
    )


@router.post(
    "/{project_id}/ai-provider/{config_id}/activate", response_model=list[AIProviderConfigResponse]
)
async def activate_project_ai_provider(
    project_id: str, config_id: str, user: User = Depends(get_current_user)
):
    await _require_byok(project_id, user)
    config = await ai_provider_config_service.set_active(config_id, project_id)
    await audit_service.record(
        "Project AI Provider Activated",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="ai_provider_config",
        target_id=str(config.id),
        metadata={"project_id": project_id, "provider": config.provider},
    )
    configs = await ai_provider_config_service.list_configs(project_id)
    allowed = await workspace_settings_service.allowed_ai_providers()
    return [AIProviderConfigResponse.from_config(c, allowed) for c in configs]


@router.post("/{project_id}/ai-provider/{config_id}/test", response_model=AIProviderTestResponse)
async def test_project_ai_provider(
    project_id: str, config_id: str, user: User = Depends(get_current_user)
):
    await _require_byok(project_id, user)
    config = await ai_provider_config_service.get_config_or_404(config_id, project_id)
    try:
        await llm_client.vet_project_base_url(config)
        await llm_client.test_connection(
            provider=config.provider,
            model_name=config.model_name,
            api_key=await llm_client.load_api_key(config),
            base_url=config.base_url,
            temperature=config.temperature,
        )
    except llm_client.LLMError as exc:
        # Raw text goes to the audit record only -- the caller gets a verdict they can act on.
        await audit_service.record(
            "Project AI Provider Test Connection Failed",
            actor_user_id=str(user.id),
            project_id=project_id,
            target_type="ai_provider_config",
            target_id=str(config.id),
            metadata={"project_id": project_id, "provider": config.provider, "error": str(exc)},
        )
        # A project owner chose this host, so any distinguishing answer would make the test a probe
        # for it; see connection_error_message(opaque=...).
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            llm_client.connection_error_message(exc, opaque=bool(config.base_url)),
        ) from exc
    return AIProviderTestResponse(message="Connection successful")
