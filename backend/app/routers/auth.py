from datetime import datetime, timezone

from bson import ObjectId
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, status

from app.core import rate_limit, security
from app.core.config import settings
from app.core.deps import get_current_user
from app.core.rate_limit import client_ip
from app.models.user import User
from app.schemas.mfa import MfaRequiredResponse
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TokenPairResponse,
    RegisterResponse,
    UserResponse,
)
from app.schemas.common import MessageResponse
from app.services import audit_service, auth_service, mfa_service

router = APIRouter(prefix="/auth", tags=["auth"])


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=str(user.id), email=user.email, name=user.name, role=user.role,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        approval_status=user.approval_status,
        rejection_reason=user.rejection_reason,
    )


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, request: Request, background: BackgroundTasks):
    await rate_limit.aenforce(
        f"register:{client_ip(request)}",
        settings.rate_limit_register_max_attempts,
        settings.rate_limit_register_window_seconds,
    )
    try:
        user = await auth_service.register(payload.email, payload.password, payload.name, payload.invite_token)
    except auth_service.EmailAlreadyRegistered:
        # Same status, same body shape as a real signup: the response must not reveal that the address
        # has an account. The owner is told by email instead; the attempt is audited.
        background.add_task(auth_service.send_already_registered_notice, payload.email)
        await audit_service.record(
            "Register Rejected", ip_address=client_ip(request), metadata={"reason": "email_exists"}
        )
        return RegisterResponse(
            id=str(ObjectId()), email=payload.email, name=payload.name, role="user",
            approval_status=await auth_service.new_signup_status(),
        )
    await audit_service.record(
        "register",
        actor_user_id=str(user.id),
        metadata={"email": user.email, "approval_status": user.approval_status},
    )
    if user.approval_status == "pending":
        await auth_service.announce_signup(user)
    if user.approval_status == "approved":
        background.add_task(auth_service.send_welcome_email, user)
    return RegisterResponse(**_to_user_response(user).model_dump())


@router.post("/login", response_model=TokenPairResponse | MfaRequiredResponse)
async def login(payload: LoginRequest, request: Request):
    await rate_limit.aenforce(
        f"login:{client_ip(request)}:{payload.email.strip().lower()}",
        settings.rate_limit_login_max_attempts,
        settings.rate_limit_login_window_seconds,
    )
    # Account-wide bucket is keyed on email alone (no auth required to hit it), so an anonymous
    # attacker spraying wrong passwords from many IPs could otherwise lock the real user out of
    # their own account for the whole window. Only a FAILED attempt counts against it, and it's
    # checked (not just incremented) before the failure is recorded, so a request with the
    # correct password still succeeds even once the bucket is full.
    account_key = f"login-account:{payload.email.strip().lower()}"
    account_window = settings.rate_limit_login_account_window_seconds
    account_ok = await rate_limit.apeek_ok(
        account_key, settings.rate_limit_login_account_max_attempts, account_window
    )
    try:
        user = await auth_service.authenticate(payload.email, payload.password)
    except auth_service.AuthError:
        await rate_limit.arecord_failure(account_key, account_window)
        if not account_ok:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, try again later")
        raise
    if user.mfa_enabled:
        # Password is right but no session exists yet: hand back a 5-minute step-up token only.
        return MfaRequiredResponse(
            mfa_token=security.create_mfa_token(str(user.id), remember_me=payload.remember_me)
        )
    access_token, refresh_token, expires_in = await auth_service.issue_token_pair(
        user,
        remember_me=payload.remember_me,
        user_agent=request.headers.get("user-agent"),
        ip=client_ip(request),
    )
    user.last_login_at = datetime.now(timezone.utc)
    await user.save()
    await audit_service.record(
        "login", actor_user_id=str(user.id), ip_address=client_ip(request), metadata={"email": user.email}
    )
    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
        mfa_enrollment_required=await mfa_service.enrollment_required(user),
    )


@router.post("/refresh", response_model=TokenPairResponse)
async def refresh(payload: RefreshRequest, request: Request):
    access_token, refresh_token, expires_in = await auth_service.refresh_token_pair(
        payload.refresh_token,
        user_agent=request.headers.get("user-agent"),
        ip=client_ip(request),
    )
    return TokenPairResponse(access_token=access_token, refresh_token=refresh_token, expires_in=expires_in)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(payload: LogoutRequest):
    user_id = await auth_service.logout(payload.refresh_token)
    if user_id:
        await audit_service.record("logout", actor_user_id=user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserResponse)
async def me(user: User = Depends(get_current_user)):
    resp = _to_user_response(user)
    resp.mfa_enrollment_required = await mfa_service.enrollment_required(user)
    return resp


@router.post("/forgot-password", response_model=MessageResponse)
async def forgot_password(payload: ForgotPasswordRequest, request: Request, background: BackgroundTasks):
    email = payload.email.strip().lower()
    # Three buckets: a caller flooding the endpoint (any addresses), a caller hammering one address,
    # and an address mailed by many callers (rotating IPs) -- the old ip+address key covered none
    # of the first or last, so distinct addresses or distinct IPs sailed through.
    for key, cap in (
        (f"forgot-password:ip:{client_ip(request)}", settings.rate_limit_forgot_password_ip_max_attempts),
        (f"forgot-password:{client_ip(request)}:{email}", settings.rate_limit_forgot_password_max_attempts),
        (f"forgot-password:email:{email}", settings.rate_limit_forgot_password_max_attempts),
    ):
        await rate_limit.aenforce(key, cap, settings.rate_limit_forgot_password_window_seconds)
    await auth_service.request_password_reset(payload.email, background)
    # Always the same message/status — must not reveal whether the email is registered.
    return MessageResponse(message="If that email is registered, a reset link has been sent.")


@router.post("/reset-password", response_model=MessageResponse)
async def reset_password(payload: ResetPasswordRequest):
    user = await auth_service.reset_password(payload.token, payload.new_password)
    await audit_service.record("password_reset", actor_user_id=str(user.id))
    return MessageResponse(message="Password has been reset. Please sign in.")
