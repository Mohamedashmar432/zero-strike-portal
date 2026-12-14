"""Workspace defaults (portal admin) and per-project policy overrides (project owner).

Two routers, deliberately split by principal:

- `router` — /workspace-settings, portal admin only for writes. Any signed-in user may read
  it, because a project owner cannot decide what to override without seeing what they are
  inheriting from.
- `project_router` — /projects/{id}/policy, readable by any member, writable by the project
  owner (or a portal admin). The tighten-only rule lives in workspace_settings_service, not
  here, so it holds for every reader of the resolved policy and not just for this endpoint.
"""

import asyncio

import structlog
from fastapi import APIRouter, Depends, HTTPException, status

from app.core import email_templates
from app.core.config import settings
from app.core.deps import get_current_user, require_admin
from app.models.project import Project
from app.models.user import User
from app.models.workspace_settings import RiskAcceptanceWindows, WorkspaceSettings
from app.schemas.common import MessageResponse
from app.schemas.workspace_settings import (
    EmailTemplateOut,
    EmailTemplateUpdateRequest,
    ProjectPolicyResponse,
    ProjectPolicyUpdateRequest,
    WorkspaceSettingsResponse,
    WorkspaceSettingsUpdateRequest,
)
from app.services import audit_service, email_service, project_service, workspace_settings_service

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/workspace-settings", tags=["workspace-settings"])
project_router = APIRouter(tags=["workspace-settings"])


def _to_response(ws: WorkspaceSettings, *, is_admin: bool = True) -> WorkspaceSettingsResponse:
    return WorkspaceSettingsResponse(
        default_report_template=ws.default_report_template,
        project_byok_enabled=ws.project_byok_enabled,
        finding_review_required=ws.false_positive_review_mode != "off",
        risk_acceptance_review_required=ws.risk_acceptance_review_mode != "off",
        false_positive_review_mode=ws.false_positive_review_mode,
        risk_acceptance_review_mode=ws.risk_acceptance_review_mode,
        risk_acceptance_max_days=ws.risk_acceptance_max_days,
        risk_acceptance_windows=ws.risk_acceptance_windows,
        alert_emails_link_only=ws.alert_emails_link_only,
        mfa_required_for_admins=ws.mfa_required_for_admins,
        user_mcp_enabled=ws.user_mcp_enabled,
        scan_enable_secrets=ws.scan_enable_secrets,
        scan_enable_sca=ws.scan_enable_sca,
        scan_enable_framework_checks=ws.scan_enable_framework_checks,
        scan_exclude_dirs=ws.scan_exclude_dirs,
        redact_pii_in_stored_snippets=ws.redact_pii_in_stored_snippets,
        compliance_frameworks=ws.compliance_frameworks,
        compliance_audit_scope=ws.compliance_audit_scope,
        compliance_audit_ai_narrative=ws.compliance_audit_ai_narrative,
        compliance_auto_audit_on_scan=ws.compliance_auto_audit_on_scan,
        compliance_evidence_retention_days=ws.compliance_evidence_retention_days,
        retention_scan_days=ws.retention_scan_days,
        retention_report_raw_days=ws.retention_report_raw_days,
        signup_requires_approval=ws.signup_requires_approval,
        signup_notify_admin_ids=ws.signup_notify_admin_ids,
        # The sign-up allowlist is admin-only; everyone else gets None (hidden), never a list.
        signup_allowed_domains=(
            (settings.signup_allowed_email_domains if ws.signup_allowed_domains is None else ws.signup_allowed_domains)
            if is_admin
            else None
        ),
        signup_allowed_domains_is_default=(ws.signup_allowed_domains is None) if is_admin else None,
        signup_allowed_emails=ws.signup_allowed_emails if is_admin else None,
    )


@router.get("", response_model=WorkspaceSettingsResponse)
async def get_workspace_settings(user: User = Depends(get_current_user)):
    """Readable by any signed-in user — a project owner needs to see what they inherit."""
    return _to_response(await workspace_settings_service.get_workspace_settings(), is_admin=user.role == "admin")


@router.put("", response_model=WorkspaceSettingsResponse)
async def update_workspace_settings(
    payload: WorkspaceSettingsUpdateRequest, user: User = Depends(require_admin)
):
    changed = payload.model_dump(exclude_unset=True)
    if "signup_requires_approval" in changed and changed["signup_requires_approval"] is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "signup_requires_approval must be true or false"
        )
    for flag in (
        "false_positive_review_mode",
        "risk_acceptance_review_mode",
        "risk_acceptance_max_days",
        "risk_acceptance_windows",
        "alert_emails_link_only",
        "mfa_required_for_admins",
        "redact_pii_in_stored_snippets",
        "user_mcp_enabled",
    ):
        if flag in changed and changed[flag] is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"{flag} must not be null")
    if "risk_acceptance_windows" in changed or "risk_acceptance_max_days" in changed:
        current = await workspace_settings_service.get_workspace_settings()
        windows = changed.get("risk_acceptance_windows") or current.risk_acceptance_windows.model_dump()
        max_days = changed.get("risk_acceptance_max_days") or current.risk_acceptance_max_days
        if max(windows.values()) > max_days:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"A severity window cannot be longer than the maximum ({max_days} days).",
            )
        if not (windows["critical"] <= windows["high"] <= windows["medium"] <= windows["low"]):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Critical cannot be longer than High, High than Medium, or Medium than Low.",
            )
        if "risk_acceptance_windows" in changed:
            changed["risk_acceptance_windows"] = RiskAcceptanceWindows(**windows)
    if "signup_allowed_emails" in changed and changed["signup_allowed_emails"] is None:
        changed["signup_allowed_emails"] = []
    if "signup_notify_admin_ids" in changed:
        if changed["signup_notify_admin_ids"] is None:
            changed["signup_notify_admin_ids"] = []
        ids = changed["signup_notify_admin_ids"] = list(dict.fromkeys(changed["signup_notify_admin_ids"]))
        admins = await User.find(User.role == "admin", User.is_active == True).to_list()  # noqa: E712
        if set(ids) - {str(a.id) for a in admins}:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Signup reviewers must be active admins"
            )
    ws = await workspace_settings_service.update_workspace_settings(
        updated_by=str(user.id), **changed
    )
    await audit_service.record(
        "Workspace Settings Updated",
        actor_user_id=str(user.id),
        target_type="workspace_settings",
        metadata=changed,
    )
    return _to_response(ws)


# --- email templates (portal admin) ------------------------------------------

_SAMPLE = {
    "name": "Alex Sample",
    "email": "alex.sample@example.com",
    "action_url": "https://portal.example.com/admin/users?status=pending",
    "reason": "Reason: Please request access through your team lead.",
    "inviter": "Sam Owner",
    "project": "Sample Project",
}


def _template_out(t: email_templates.EmailTemplate, overrides: dict) -> EmailTemplateOut:
    custom = overrides.get(t.key) or {}
    return EmailTemplateOut(
        key=t.key,
        label=t.label,
        description=t.description,
        placeholders=list(t.placeholders),
        default_subject=t.subject,
        default_body=t.body,
        subject=custom.get("subject"),
        body=custom.get("body"),
    )


def _template_or_404(key: str) -> email_templates.EmailTemplate:
    t = email_templates.BY_KEY.get(key)
    if t is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown email template")
    return t


@router.get("/email-templates", response_model=list[EmailTemplateOut])
async def list_email_templates(user: User = Depends(require_admin)):
    ws = await workspace_settings_service.get_workspace_settings()
    return [_template_out(t, ws.email_templates) for t in email_templates.TEMPLATES]


@router.put("/email-templates/{key}", response_model=EmailTemplateOut)
async def update_email_template(
    key: str, payload: EmailTemplateUpdateRequest, user: User = Depends(require_admin)
):
    t = _template_or_404(key)
    subject = (payload.subject or "").strip()
    body = (payload.body or "").strip()
    bad = email_templates.unknown_placeholders(key, subject, body)
    if bad:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"Unknown placeholder(s): {', '.join('{' + b + '}' for b in bad)}. "
            f"Available: {', '.join('{' + p + '}' for p in t.placeholders)}",
        )
    ws = await workspace_settings_service.get_workspace_settings()
    overrides = dict(ws.email_templates)
    if subject or body:
        overrides[key] = {k: v for k, v in (("subject", subject), ("body", body)) if v}
    else:
        overrides.pop(key, None)  # blank = reset to default
    ws = await workspace_settings_service.update_workspace_settings(
        updated_by=str(user.id), email_templates=overrides
    )
    await audit_service.record(
        "Email Template Updated",
        actor_user_id=str(user.id),
        target_type="email_template",
        target_id=key,
        metadata={"reset": key not in overrides},
    )
    return _template_out(t, ws.email_templates)


@router.post("/email-templates/{key}/test", response_model=MessageResponse)
async def send_test_email(key: str, user: User = Depends(require_admin)):
    """Render the template with sample data and mail it to the calling admin. Doubles as the
    SMTP check: unlike a real notification, a failure is reported instead of swallowed."""
    _template_or_404(key)
    if not settings.smtp_host:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Email delivery is not configured (SMTP_HOST is empty)"
        )
    ws = await workspace_settings_service.get_workspace_settings()
    subject, text, html = email_templates.render(key, ws.email_templates, _SAMPLE)
    try:
        await asyncio.to_thread(
            email_service.send_email, user.email, f"[Test] {subject}", text, html
        )
    except Exception:
        logger.exception("test email failed")
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            "The mail server rejected the message; check the server log",
        )
    return MessageResponse(message=f"Test email sent to {user.email}")


async def _policy_response(project: Project, *, can_manage: bool) -> ProjectPolicyResponse:
    scan = await workspace_settings_service.effective_scan_options(project)
    compliance = await workspace_settings_service.effective_compliance_policy(project)
    remediation = await workspace_settings_service.effective_remediation_policy(project)
    workspace_remediation = await workspace_settings_service.effective_remediation_policy(None)
    template = await workspace_settings_service.effective_report_template(project)
    alert_email = await workspace_settings_service.effective_alert_email_policy(project)
    ws = await workspace_settings_service.get_workspace_settings()
    return ProjectPolicyResponse(
        scan_exclude_dirs=project.scan_exclude_dirs,
        effective_scan_exclude_dirs=await workspace_settings_service.effective_scan_exclude_dirs(project),
        workspace_scan_exclude_dirs=ws.scan_exclude_dirs,
        alert_emails_link_only=project.alert_emails_link_only,
        effective_alert_emails_link_only=alert_email.link_only,
        scan_enable_secrets=project.scan_enable_secrets,
        scan_enable_sca=project.scan_enable_sca,
        scan_enable_framework_checks=project.scan_enable_framework_checks,
        compliance_frameworks=project.compliance_frameworks,
        compliance_audit_scope=project.compliance_audit_scope,
        compliance_auto_audit_on_scan=project.compliance_auto_audit_on_scan,
        compliance_evidence_retention_days=project.compliance_evidence_retention_days,
        retention_scan_days=project.retention_scan_days,
        effective_retention_scan_days=(await workspace_settings_service.effective_retention_policy(project)).scan_days,
        legal_hold=project.legal_hold,
        auto_fix_enabled=project.auto_fix_enabled,
        auto_fix_confidence_threshold=project.auto_fix_confidence_threshold,
        report_template=project.report_template,
        effective_scan_enable_secrets=scan.enable_secrets,
        effective_scan_enable_sca=scan.enable_sca,
        effective_scan_enable_framework_checks=scan.enable_framework_checks,
        effective_compliance_frameworks=compliance.frameworks,
        effective_compliance_audit_scope=compliance.audit_scope,
        effective_compliance_audit_ai_narrative=compliance.audit_ai_narrative,
        effective_compliance_auto_audit_on_scan=compliance.auto_audit_on_scan,
        effective_compliance_evidence_retention_days=compliance.evidence_retention_days,
        effective_auto_fix_enabled=remediation.enabled,
        effective_auto_fix_confidence_threshold=remediation.confidence_threshold,
        effective_report_template=template,
        workspace_auto_fix_enabled=workspace_remediation.enabled,
        workspace_auto_fix_confidence_threshold=workspace_remediation.confidence_threshold,
        can_manage=can_manage,
    )


@project_router.get("/projects/{project_id}/policy", response_model=ProjectPolicyResponse)
async def get_project_policy(project_id: str, user: User = Depends(get_current_user)):
    project = await project_service.get_project_or_404(project_id)
    role = await project_service.require_member(project_id, user)
    return await _policy_response(project, can_manage=role in ("owner", "admin"))


@project_router.put("/projects/{project_id}/policy", response_model=ProjectPolicyResponse)
async def update_project_policy(
    project_id: str, payload: ProjectPolicyUpdateRequest, user: User = Depends(get_current_user)
):
    project = await project_service.get_project_or_404(project_id)
    await project_service.require_owner_or_admin(project_id, user)

    # exclude_unset, not exclude_none: an explicit null here means "stop overriding, go back
    # to inheriting", which is a real edit and must not be dropped as if it were absent.
    changed = payload.model_dump(exclude_unset=True)
    for field, value in changed.items():
        setattr(project, field, value)
    await project.save()

    await audit_service.record(
        "Project Policy Updated",
        actor_user_id=str(user.id),
        project_id=project_id,
        target_type="project_policy",
        target_id=project_id,
        metadata=changed,
    )
    return await _policy_response(project, can_manage=True)
