import asyncio
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import structlog
from fastapi import BackgroundTasks, HTTPException, status

from app.core import email_templates, security
from app.core.config import settings
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.user import RefreshTokenRecord, User
from app.services import audit_service, email_service, notification_service, workspace_settings_service

logger = structlog.get_logger(__name__)


class AuthError(HTTPException):
    def __init__(self, detail: str):
        super().__init__(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


NOT_ALLOWED_DETAIL = "This email address is not allowed to register. Contact your portal administrator."


def is_email_allowed(email: str, domains: list[str], emails: list[str]) -> bool:
    """The signup allowlist rule. Both lists empty = open; otherwise the address's domain must be in
    `domains` OR the full address in `emails` (so clearing the domains while emails are set never
    opens the portal). Case-insensitive."""
    domains = [d.lower() for d in domains]
    emails = [e.lower() for e in emails]
    if not domains and not emails:
        return True
    address = email.strip().lower()
    return address.rsplit("@", 1)[-1] in domains or address in emails


async def require_allowed_email(email: str) -> None:
    """422 unless the address passes the admin-managed allowlist (falls back to the env default
    domains until an admin sets them). Never reveals the allowlist."""
    ws = await workspace_settings_service.get_workspace_settings()
    domains = (
        ws.signup_allowed_domains
        if ws.signup_allowed_domains is not None
        else settings.signup_allowed_email_domains
    )
    if is_email_allowed(email, domains, ws.signup_allowed_emails):
        return
    # Generic on purpose: the allowlist (domains and addresses) is visible to portal admins only.
    raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, NOT_ALLOWED_DETAIL)


class EmailAlreadyRegistered(Exception):
    """Internal signal only. The router answers it exactly like a successful signup (see
    `decoy_signup_response`) so the endpoint cannot be used to learn which addresses have accounts."""


async def new_signup_status() -> str:
    return "pending" if await _approval_required() else "approved"


async def send_already_registered_notice(email: str) -> None:
    """Tell the address's real owner that someone tried to sign up with it -- the only place that fact
    is disclosed, since the HTTP response must look identical to a fresh signup. Run as a background
    task; never raises."""
    try:
        text = (
            "Someone tried to create a thinkShield account with this email address, but one already "
            f"exists.\n\nIf it was you, sign in or reset your password at {settings.frontend_origin}/login. "
            "If it was not, you can ignore this message; your account is unchanged."
        )
        await asyncio.to_thread(email_service.send_email, email, "thinkShield sign-up attempt", text)
    except Exception:
        logger.exception("already-registered notice failed")


async def register(email: str, password: str, name: str, invite_token: str | None = None) -> User:
    await require_allowed_email(email)
    if await User.find_one(User.email == email):
        # Hash anyway: skipping bcrypt here would make "exists" measurably faster than "new".
        await asyncio.to_thread(security.hash_password, password)
        raise EmailAlreadyRegistered
    now = datetime.now(timezone.utc)
    user = User(
        email=email,
        password_hash=security.hash_password(password),
        name=name,
        approval_status=await new_signup_status(),
        created_at=now,
        updated_at=now,
    )
    await user.insert()
    await link_pending_invites(user, via="register", invite_token=invite_token)
    return user


async def link_pending_invites(user: User, via: str, invite_token: str | None = None) -> list[str]:
    """Attach a still-pending invite for this user's email to the account; returns the project
    ids linked.

    Registration is never proof of mailbox ownership on its own (an allowed-domain address is
    enough to register, not to receive mail there), so a pending invite (no `user_id` set yet)
    can only be claimed by presenting the one-time token from its invite email — matching on
    `invited_email` alone would let anyone who registers first with a victim's address steal
    their pending invites. An invite that already resolved to an existing user at invite time
    (`invite_token_hash` is None) carries no such risk and was already linked then; there is
    nothing left to claim on login.
    """
    if not invite_token:
        return []
    token_hash = security.hash_token(invite_token)
    member = await ProjectMember.find_one(
        ProjectMember.invited_email == user.email,
        ProjectMember.user_id == None,  # noqa: E711
        ProjectMember.invite_token_hash == token_hash,
    )
    if member is None:
        return []
    now = datetime.now(timezone.utc)
    member.user_id = str(user.id)
    member.accepted_at = now
    member.invite_token_hash = None
    await member.save()
    await audit_service.record(
        "Invite Accepted",
        actor_user_id=str(user.id),
        project_id=member.project_id,
        target_type="user",
        target_id=str(user.id),
        metadata={"email": user.email, "via": via, "role": member.role, "member_id": str(member.id)},
    )
    logger.info("invite_linked", user_id=str(user.id), project_id=member.project_id, via=via)
    return [member.project_id]


async def _approval_required() -> bool:
    """Signup approval is on AND there is an admin who can grant it.

    Without the second condition the first registration on a fresh deployment would create a
    pending account with nobody able to approve it, and the portal could never be bootstrapped.
    """
    ws = await workspace_settings_service.get_workspace_settings()
    if not ws.signup_requires_approval:
        return False
    return await User.find_one(
        User.role == "admin", User.is_active == True, User.approval_status == "approved"  # noqa: E712
    ) is not None


PENDING_MESSAGE = (
    "Your account is awaiting administrator approval. "
    "You will receive an email once your access has been reviewed."
)
REJECTED_MESSAGE = (
    "Your access request was not approved. Please contact your administrator for assistance."
)


def approval_block(user: User) -> HTTPException | None:
    """The 403 to raise for an account that has not been approved, or None if it has."""
    if user.approval_status == "pending":
        return HTTPException(status.HTTP_403_FORBIDDEN, PENDING_MESSAGE)
    if user.approval_status == "rejected":
        return HTTPException(status.HTTP_403_FORBIDDEN, REJECTED_MESSAGE)
    return None


async def authenticate(email: str, password: str) -> User:
    user = await User.find_one(User.email == email)
    if not user or not security.verify_password(password, user.password_hash):
        await audit_service.record(
            "Login Failed",
            actor_user_id=str(user.id) if user else None,
            metadata={"email": email, "reason": "unknown_email" if not user else "bad_password"},
        )
        raise AuthError("Invalid email or password")
    if not user.is_active:
        raise AuthError("Account is disabled")
    # After the password check, so the status is only ever shown to someone who knows the
    # password and a stranger cannot probe which addresses are awaiting approval.
    if (blocked := approval_block(user)) is not None:
        raise blocked
    return user


# --- signup approval ---------------------------------------------------------


async def _send_template(
    to: str, key: str, values: dict[str, str], context: str = "signup decision"
) -> None:
    """Send one templated email. Never raises: the approval decision is already saved."""
    try:
        ws = await workspace_settings_service.get_workspace_settings()
        subject, text, html = email_templates.render(key, ws.email_templates, values)
        await asyncio.to_thread(email_service.send_email, to, subject, text, html)
    except Exception as exc:
        logger.exception("signup email failed", template=key)
        await notification_service.report_email_failure(context, exc)


async def send_welcome_email(user: User) -> None:
    """Welcome an open-signup (auto-approved) user. Run as a background task; never raises."""
    await _send_template(
        user.email,
        "signup_welcome",
        {"name": user.name, "action_url": f"{settings.frontend_origin}/login"},
        context="welcome",
    )


async def send_project_invite(
    email: str, inviter: str, project: Project, existing: bool, invite_token: str | None = None
) -> None:
    """Tell the invitee about a project invite. An existing account already has access, so the
    link opens the project; otherwise it goes to registration carrying `invite_token` (see
    `register`/`link_pending_invites`), which is what proves the registrant actually received
    this email rather than merely typing a matching address. Run as a background task; never
    raises."""
    origin = settings.frontend_origin
    if existing:
        action_url = f"{origin}/projects/{project.id}"
    else:
        action_url = f"{origin}/register?invite_token={invite_token}&email={quote(email)}"
    await _send_template(
        email,
        "project_invite_existing" if existing else "project_invite_new",
        {
            "inviter": inviter,
            "project": project.name,
            "action_url": action_url,
        },
        context="project invite",
    )


async def announce_signup(user: User) -> None:
    """Tell the chosen reviewers a signup is waiting. Falls back to every active admin when
    no reviewers are chosen (or the chosen ones are gone), so a request is never unseen."""
    ws = await workspace_settings_service.get_workspace_settings()
    chosen = set(ws.signup_notify_admin_ids)
    admins = await User.find(User.role == "admin", User.is_active == True).to_list()  # noqa: E712
    reviewers = [str(a.id) for a in admins if str(a.id) in chosen]
    url = f"{settings.frontend_origin}/admin/users?status=pending"
    subject, text, html = email_templates.render(
        "signup_requested",
        ws.email_templates,
        {"name": user.name, "email": user.email, "action_url": url},
    )
    await notification_service.notify(
        "user.signup_requested",
        title=f"Access request from {user.name}",
        body=f"{user.name} ({user.email}) is waiting for approval.",
        link="/admin/users?status=pending",
        severity="warning",
        only_user_ids=reviewers or None,
        email_message=(subject, text, html),
    )


async def approve_user(user: User) -> bool:
    """pending/rejected -> approved. Returns False (and sends nothing) if already approved,
    so a double click cannot email the applicant twice."""
    if user.approval_status == "approved":
        return False
    user.approval_status = "approved"
    user.rejection_reason = None
    user.updated_at = datetime.now(timezone.utc)
    await user.save()
    return True


async def reject_user(user: User, reason: str | None) -> bool:
    """pending -> rejected. Returns False if it was already rejected (idempotent)."""
    if user.approval_status == "rejected":
        return False
    user.approval_status = "rejected"
    user.rejection_reason = reason or None
    user.updated_at = datetime.now(timezone.utc)
    await user.save()
    return True


async def send_decision_email(user: User) -> None:
    """Email the applicant the outcome. Run as a background task: an SMTP handshake can take
    many seconds and the admin's click must not wait on it."""
    if user.approval_status == "approved":
        await _send_template(
            user.email,
            "signup_approved",
            {"name": user.name, "action_url": f"{settings.frontend_origin}/login"},
        )
    else:
        reason = user.rejection_reason
        await _send_template(
            user.email,
            "signup_rejected",
            {"name": user.name, "reason": f"Reason: {reason}" if reason else ""},
        )


def _prune_refresh_tokens(user: User) -> None:
    """Drop old revoked/expired refresh-token records so the list doesn't grow forever.

    Keeps any record that is still active (unrevoked and unexpired) regardless of age;
    only drops records that are revoked or expired AND older than the retention cutoff.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.refresh_token_retention_days)

    def _keep(record: RefreshTokenRecord) -> bool:
        if record.revoked_at is not None and record.revoked_at.replace(tzinfo=timezone.utc) < cutoff:
            return False
        if record.expires_at.replace(tzinfo=timezone.utc) < cutoff:
            return False
        return True

    user.refresh_tokens = [r for r in user.refresh_tokens if _keep(r)]


def _revoke_all_refresh_tokens(user: User, now: datetime) -> None:
    """Revoke (never delete) every not-yet-revoked refresh token record on `user`.

    Shared by the reuse-detected branch of refresh_token_pair and the
    change_password/reset_password "invalidate all sessions" step.
    """
    for record in user.refresh_tokens:
        record.revoked_at = record.revoked_at or now
        record.ended_at = record.ended_at or now


async def issue_token_pair(
    user: User,
    *,
    remember_me: bool = False,
    expires_at: datetime | None = None,
    user_agent: str | None = None,
    ip: str | None = None,
) -> tuple[str, str, int]:
    """A sign-in passes `remember_me`; a rotation passes the old record's `expires_at`, so the
    session's lifetime is fixed at sign-in and refreshing can never extend it."""
    _prune_refresh_tokens(user)
    if expires_at is None:
        ttl = (
            timedelta(days=settings.refresh_token_ttl_days)
            if remember_me
            else timedelta(hours=settings.session_refresh_ttl_hours)
        )
        expires_at = datetime.now(timezone.utc) + ttl
    refresh_token, jti, expires_at = security.create_refresh_token(str(user.id), expires_at)
    access_token = security.create_access_token(str(user.id), user.role, sid=jti)
    user.refresh_tokens.append(
        RefreshTokenRecord(
            jti=jti,
            token_hash=security.hash_token(refresh_token),
            issued_at=datetime.now(timezone.utc),
            expires_at=expires_at,
            user_agent=user_agent,
            ip=ip,
        )
    )
    await user.save()
    return access_token, refresh_token, settings.access_token_ttl_minutes * 60


async def refresh_token_pair(
    refresh_token: str, *, user_agent: str | None = None, ip: str | None = None
) -> tuple[str, str, int]:
    try:
        claims = security.decode_token(refresh_token)
    except security.JWTError:
        raise AuthError("Invalid refresh token")
    if claims.get("type") != "refresh":
        raise AuthError("Invalid refresh token")

    user = await User.get(claims["sub"])
    if not user:
        raise AuthError("Invalid refresh token")

    presented_hash = security.hash_token(refresh_token)
    record = next((r for r in user.refresh_tokens if r.jti == claims["jti"]), None)
    if record is None or record.token_hash != presented_hash:
        raise AuthError("Invalid refresh token")

    if record.revoked_at is not None:
        # Reuse of an already-rotated token: treat as theft, revoke everything.
        _revoke_all_refresh_tokens(user, datetime.now(timezone.utc))
        await user.save()
        raise AuthError("Refresh token reuse detected — all sessions revoked")

    if record.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise AuthError("Refresh token expired")

    now = datetime.now(timezone.utc)
    record.revoked_at = now
    # Capped so a session issued under an older, longer TTL still ends within today's maximum.
    expires_at = min(
        record.expires_at.replace(tzinfo=timezone.utc), now + timedelta(days=settings.refresh_token_ttl_days)
    )
    return await issue_token_pair(user, expires_at=expires_at, user_agent=user_agent, ip=ip)


async def logout(refresh_token: str) -> str | None:
    """Returns the user id that was logged out, or None if the token was already invalid."""
    try:
        claims = security.decode_token(refresh_token)
    except security.JWTError:
        return None
    user = await User.get(claims.get("sub", ""))
    if not user:
        return None
    record = next((r for r in user.refresh_tokens if r.jti == claims.get("jti")), None)
    if record and record.ended_at is None:
        now = datetime.now(timezone.utc)
        record.revoked_at = record.revoked_at or now
        record.ended_at = now
        await user.save()
    return str(user.id)


async def change_password(user: User, current_password: str, new_password: str) -> None:
    """Verify the current password, set the new one, and revoke every existing session.

    Revoking all refresh tokens forces re-authentication everywhere else the account is
    logged in — the same treatment as a detected refresh-token-reuse (theft) event, since a
    password change is exactly the point a compromised session should be kicked out.
    """
    if not security.verify_password(current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")

    now = datetime.now(timezone.utc)
    user.password_hash = security.hash_password(new_password)
    _revoke_all_refresh_tokens(user, now)
    user.updated_at = now
    await user.save()


async def request_password_reset(email: str, background: BackgroundTasks) -> None:
    """Anti-enumeration: always returns silently regardless of whether the email exists/is active.

    Callers (the router) must always show the same generic success message no matter what
    this function does internally. The token write and SMTP send run after the response, so a
    known address does not take measurably longer than an unknown one.
    """
    user = await User.find_one(User.email == email)
    if user is None or not user.is_active:
        # No email stored: the address belongs to whoever typed it, not to an account.
        await audit_service.record("Password Reset Requested For Unknown Account", actor_type="anonymous")
        return
    await audit_service.record(
        "Password Reset Requested",
        actor_user_id=str(user.id),
        target_type="user",
        target_id=str(user.id),
    )
    background.add_task(_issue_and_send_reset, user)


async def _issue_and_send_reset(user: User) -> None:
    try:
        raw, token_hash = security.generate_reset_token()
        user.password_reset_token_hash = token_hash
        user.password_reset_expires_at = datetime.now(timezone.utc) + timedelta(
            minutes=settings.password_reset_token_ttl_minutes
        )
        await user.save()

        reset_url = f"{settings.frontend_origin}/reset-password?token={raw}"
        await asyncio.to_thread(
            email_service.send_password_reset_email,
            user.email,
            reset_url,
            settings.password_reset_token_ttl_minutes,
        )
    except Exception as exc:
        logger.exception("Failed to send password reset email", user_id=str(user.id))
        await audit_service.record(
            "Password Reset Email Failed",
            actor_type="system",
            target_id=str(user.id),
            metadata={"error": type(exc).__name__},
        )
        await notification_service.report_email_failure("password reset", exc)


async def reset_password(token: str, new_password: str) -> User:
    """Consume a password-reset token: verify it, set the new password, and revoke all sessions.

    Single-use by construction — both password_reset_token_hash and password_reset_expires_at
    are cleared on success, so a second attempt with the same token always falls into the
    "invalid or expired" branch below. Returns the affected user so the caller (the router) can
    record an audit log entry for this account-recovery event.
    """
    token_hash = security.hash_token(token)
    user = await User.find_one(User.password_reset_token_hash == token_hash)

    # Two messages, one status: a token that matches a stored hash but is past its expiry is the
    # person's own link going stale, which they can act on ("request a new one"). Telling it apart
    # from an unknown/used token reveals nothing -- the token is a 256-bit secret only they hold.
    if user is None or user.password_reset_expires_at is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This reset link is invalid or has already been used.")
    if user.password_reset_expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"This reset link has expired. Links are valid for {settings.password_reset_token_ttl_minutes} "
            "minutes - please request a new one.",
        )

    now = datetime.now(timezone.utc)
    user.password_hash = security.hash_password(new_password)
    user.password_reset_token_hash = None
    user.password_reset_expires_at = None
    _revoke_all_refresh_tokens(user, now)
    user.updated_at = now
    await user.save()
    return user
