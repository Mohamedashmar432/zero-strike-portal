"""TOTP MFA with single-use recovery codes (docs/MFA.md).

The secret is encrypted at rest with `security.encrypt_secret` (the same Fernet key as webhook URLs and
OAuth tokens). Recovery codes are stored as sha256 hashes and consumed on use. A TOTP time-step is
accepted at most once per user (`mfa_last_used_step`), so a sniffed code cannot be replayed.
"""

import hmac
import secrets
import time
from datetime import datetime, timezone

import pyotp
from fastapi import HTTPException, status

from app.core import rate_limit, security
from app.core.config import settings
from app.models.user import User
from app.services import audit_service, workspace_settings_service

ISSUER = "thinkShield"
RECOVERY_CODE_COUNT = 10
_STEP_SECONDS = 30
_WINDOW = 1  # accept the previous, current and next step: tolerates clock drift between phone and server


def _normalise_recovery(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch.isalnum())


def _recovery_hash(code: str) -> str:
    return security.hash_token(_normalise_recovery(code))


def generate_recovery_codes() -> tuple[list[str], list[str]]:
    """(raw codes shown once, their hashes). 64 bits each: they are stored unsalted, so they need enough
    entropy that a leaked hash list cannot be brute-forced."""
    raw = []
    for _ in range(RECOVERY_CODE_COUNT):
        h = secrets.token_hex(8)
        raw.append("-".join(h[i : i + 4] for i in range(0, 16, 4)))
    return raw, [_recovery_hash(c) for c in raw]


def begin_enrolment(user: User) -> tuple[str, str]:
    """Creates (or replaces a still-pending) secret. Returns (secret, otpauth URI)."""
    secret = pyotp.random_base32()
    user.mfa_secret_enc = security.encrypt_secret(secret)
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=ISSUER)
    return secret, uri


def _current_step() -> int:
    return int(time.time()) // _STEP_SECONDS


def _matching_step(user: User, code: str) -> int | None:
    """The time-step `code` is valid for, or None. Every candidate step is compared (no early exit),
    in constant time."""
    if not user.mfa_secret_enc:
        return None
    candidate = "".join(ch for ch in code if ch.isdigit())
    totp = pyotp.TOTP(security.decrypt_secret(user.mfa_secret_enc))
    now = _current_step()
    found: int | None = None
    for step in range(now - _WINDOW, now + _WINDOW + 1):
        expected = totp.at(step * _STEP_SECONDS)
        if hmac.compare_digest(expected.encode(), candidate.encode()) and found is None:
            found = step
    return found


async def verify_totp(user: User, code: str) -> bool:
    """True once per time-step: a code already accepted (or any older step) is refused. The step is
    claimed with a conditional update, so two concurrent requests cannot both spend it."""
    step = _matching_step(user, code)
    if step is None:
        return False
    if user.mfa_last_used_step is not None and step <= user.mfa_last_used_step:
        return False
    claimed = await User.find_one(
        {"_id": user.id, "$or": [{"mfa_last_used_step": None}, {"mfa_last_used_step": {"$lt": step}}]}
    ).update({"$set": {"mfa_last_used_step": step}})
    if not claimed or getattr(claimed, "modified_count", 1) < 1:
        return False
    user.mfa_last_used_step = step
    return True


def consume_recovery_code(user: User, code: str) -> bool:
    """Removes the matching hash in memory; the caller saves. Compares against every stored hash."""
    candidate = _recovery_hash(code)
    match: str | None = None
    for stored in user.mfa_recovery_hashes:
        if hmac.compare_digest(stored.encode(), candidate.encode()) and match is None:
            match = stored
    if match is None:
        return False
    user.mfa_recovery_hashes = [h for h in user.mfa_recovery_hashes if h != match]
    return True


async def enrollment_required(user: User) -> bool:
    """Admin without MFA while the workspace asks for it. Informational: sign-in is never blocked."""
    if user.role != "admin" or user.mfa_enabled:
        return False
    ws = await workspace_settings_service.get_workspace_settings()
    return bool(ws.mfa_required_for_admins)


# --- rate limiting -----------------------------------------------------------


def _user_key(user_id: str) -> str:
    return f"mfa-user:{user_id}"


async def enforce_ip(ip: str) -> None:
    await rate_limit.aenforce(f"mfa-ip:{ip}", settings.rate_limit_mfa_ip_max_attempts, settings.rate_limit_mfa_window_seconds)


async def user_locked(user_id: str) -> bool:
    return not await rate_limit.apeek_ok(
        _user_key(user_id), settings.rate_limit_mfa_user_max_failures, settings.rate_limit_mfa_window_seconds
    )


async def record_user_failure(user_id: str) -> None:
    await rate_limit.arecord_failure(_user_key(user_id), settings.rate_limit_mfa_window_seconds)


async def check_second_factor(
    user: User, *, code: str | None, recovery_code: str | None, ip: str | None, allow_recovery: bool = True
) -> str:
    """Validates a TOTP code or recovery code for `user`. Returns "totp" or "recovery"; raises 401 (wrong)
    or 429 (locked). Never says which factor was wrong or whether the account exists. Caller saves `user`."""
    if await user_locked(str(user.id)):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, try again later")
    method: str | None = None
    if code and await verify_totp(user, code):
        method = "totp"
    elif recovery_code and allow_recovery and consume_recovery_code(user, recovery_code):
        method = "recovery"
    if method is None:
        await record_user_failure(str(user.id))
        await audit_service.record(
            "MFA Verify Failed",
            actor_user_id=str(user.id),
            ip_address=ip,
            metadata={"used": "recovery_code" if recovery_code and not code else "code"},
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid verification code")
    return method


def clear_mfa(user: User) -> None:
    user.mfa_enabled = False
    user.mfa_secret_enc = None
    user.mfa_recovery_hashes = []
    user.mfa_enrolled_at = None
    user.mfa_last_used_step = None


def activate(user: User, recovery_hashes: list[str]) -> None:
    user.mfa_enabled = True
    user.mfa_recovery_hashes = recovery_hashes
    user.mfa_enrolled_at = datetime.now(timezone.utc)
