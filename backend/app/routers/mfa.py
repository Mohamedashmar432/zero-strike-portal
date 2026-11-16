"""TOTP MFA endpoints (docs/MFA.md). Authenticated routes use the normal JWT user; /auth/mfa/verify is the
second half of sign-in and is authorised by the short-lived `mfa` token instead."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core import security
from app.core.deps import get_current_user, require_admin
from app.core.rate_limit import client_ip
from app.models.user import User
from app.schemas.auth import TokenPairResponse
from app.schemas.common import MessageResponse
from app.schemas.mfa import (
    MfaCodeRequest,
    MfaDisableRequest,
    MfaEnrollResponse,
    MfaRecoveryCodesResponse,
    MfaStatusResponse,
    MfaVerifyRequest,
)
from app.services import audit_service, auth_service, mfa_service

router = APIRouter(prefix="/auth/mfa", tags=["mfa"])
admin_router = APIRouter(prefix="/admin/users", tags=["mfa"])

_BAD_VERIFY = "Invalid or expired verification"


@router.get("/status", response_model=MfaStatusResponse)
async def mfa_status(user: User = Depends(get_current_user)):
    return MfaStatusResponse(
        enabled=user.mfa_enabled,
        pending_enrolment=bool(user.mfa_secret_enc) and not user.mfa_enabled,
        enrolled_at=user.mfa_enrolled_at.isoformat() if user.mfa_enrolled_at else None,
        recovery_codes_remaining=len(user.mfa_recovery_hashes),
        enrollment_required=await mfa_service.enrollment_required(user),
    )


@router.post("/enroll", response_model=MfaEnrollResponse)
async def enroll(request: Request, user: User = Depends(get_current_user)):
    if user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already enabled; disable it first")
    secret, uri = mfa_service.begin_enrolment(user)
    await user.save()
    await audit_service.record("MFA Enrolled", actor_user_id=str(user.id), ip_address=client_ip(request))
    return MfaEnrollResponse(secret=secret, otpauth_uri=uri)


@router.post("/activate", response_model=MfaRecoveryCodesResponse)
async def activate(payload: MfaCodeRequest, request: Request, user: User = Depends(get_current_user)):
    if user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already enabled")
    if not user.mfa_secret_enc:
        raise HTTPException(status.HTTP_409_CONFLICT, "Start enrolment first")
    ip = client_ip(request)
    await mfa_service.check_second_factor(
        user, code=payload.code, recovery_code=None, ip=ip, allow_recovery=False
    )
    raw, hashes = mfa_service.generate_recovery_codes()
    mfa_service.activate(user, hashes)
    await user.save()
    await audit_service.record("MFA Activated", actor_user_id=str(user.id), ip_address=ip)
    return MfaRecoveryCodesResponse(recovery_codes=raw)


@router.post("/disable", response_model=MessageResponse)
async def disable(payload: MfaDisableRequest, request: Request, user: User = Depends(get_current_user)):
    if not user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is not enabled")
    ip = client_ip(request)
    if await mfa_service.user_locked(str(user.id)):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, try again later")
    if not security.verify_password(payload.password, user.password_hash):
        await mfa_service.record_user_failure(str(user.id))
        await audit_service.record(
            "MFA Verify Failed", actor_user_id=str(user.id), ip_address=ip, metadata={"used": "password"}
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid password or verification code")
    await mfa_service.check_second_factor(
        user, code=payload.code, recovery_code=payload.recovery_code, ip=ip
    )
    mfa_service.clear_mfa(user)
    await user.save()
    await audit_service.record("MFA Disabled", actor_user_id=str(user.id), ip_address=ip)
    return MessageResponse(message="MFA disabled.")


@router.post("/recovery-codes/regenerate", response_model=MfaRecoveryCodesResponse)
async def regenerate_recovery_codes(
    payload: MfaCodeRequest, request: Request, user: User = Depends(get_current_user)
):
    if not user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is not enabled")
    ip = client_ip(request)
    await mfa_service.check_second_factor(
        user, code=payload.code, recovery_code=None, ip=ip, allow_recovery=False
    )
    raw, hashes = mfa_service.generate_recovery_codes()
    user.mfa_recovery_hashes = hashes  # the old set stops working at once
    await user.save()
    await audit_service.record("MFA Recovery Codes Regenerated", actor_user_id=str(user.id), ip_address=ip)
    return MfaRecoveryCodesResponse(recovery_codes=raw)


@router.post("/verify", response_model=TokenPairResponse)
async def verify(payload: MfaVerifyRequest, request: Request):
    ip = client_ip(request)
    await mfa_service.enforce_ip(ip)
    try:
        claims = security.decode_token(payload.mfa_token)
    except security.JWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _BAD_VERIFY)
    if claims.get("type") != "mfa":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _BAD_VERIFY)
    user = await User.get(claims["sub"])
    if not user or not user.is_active or not user.mfa_enabled or user.approval_status != "approved":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _BAD_VERIFY)
    method = await mfa_service.check_second_factor(
        user, code=payload.code, recovery_code=payload.recovery_code, ip=ip
    )
    if method == "recovery":
        await audit_service.record(
            "MFA Recovery Code Used",
            actor_user_id=str(user.id),
            ip_address=ip,
            metadata={"remaining": len(user.mfa_recovery_hashes)},
        )
    access_token, refresh_token, expires_in = await auth_service.issue_token_pair(
        user,
        remember_me=bool(claims.get("remember_me")),
        user_agent=request.headers.get("user-agent"),
        ip=ip,
    )
    user.last_login_at = datetime.now(timezone.utc)
    await user.save()
    await audit_service.record(
        "login", actor_user_id=str(user.id), ip_address=ip, metadata={"email": user.email, "mfa": method}
    )
    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
        mfa_enrollment_required=await mfa_service.enrollment_required(user),
    )


@admin_router.post("/{user_id}/mfa/reset", response_model=MessageResponse)
async def admin_reset_mfa(user_id: str, request: Request, admin: User = Depends(require_admin)):
    """For a user who lost their device and recovery codes. Returns them to not-enrolled."""
    if user_id == str(admin.id):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Admins cannot reset their own MFA")
    try:
        target = await User.get(user_id)
    except Exception:
        target = None
    if not target:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    was_enabled = target.mfa_enabled
    mfa_service.clear_mfa(target)
    await target.save()
    await audit_service.record(
        "MFA Reset By Admin",
        actor_user_id=str(admin.id),
        target_type="user",
        target_id=str(target.id),
        ip_address=client_ip(request),
        metadata={"was_enabled": was_enabled},
    )
    return MessageResponse(message="MFA reset. The user can enrol again.")
