from datetime import datetime
from typing import Literal

from beanie import Document, Indexed
from pydantic import BaseModel
from pymongo import IndexModel


class RefreshTokenRecord(BaseModel):
    jti: str
    token_hash: str
    issued_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    # Set when the session itself was ended (logout, password change, theft detection), as opposed to
    # `revoked_at`, which rotation also sets. Access tokens issued under this session stop working at once.
    ended_at: datetime | None = None
    user_agent: str | None = None
    ip: str | None = None


class User(Document):
    email: Indexed(str, unique=True)
    password_hash: str
    name: str
    role: Literal["admin", "user", "auditor"] = "user"
    is_active: bool = True
    # Signup gate, separate from `is_active` on purpose: "disabled" is an admin switching a
    # live account off, "pending"/"rejected" is someone who was never let in. One flag for both
    # would let the Enable toggle silently approve a signup. Existing documents have no value
    # and read back as "approved", so turning the gate on never locks anyone out.
    approval_status: Literal["approved", "pending", "rejected"] = "approved"
    rejection_reason: str | None = None
    refresh_tokens: list[RefreshTokenRecord] = []
    # Event keys (app.core.notification_events) this user wants delivered each way.
    # `None` means "never set a preference" and resolves to the catalog defaults at read
    # time — distinct from `[]`, which is someone who deliberately unsubscribed from
    # everything. Collapsing the two would silently re-subscribe them on the next default
    # change.
    notify_in_app: list[str] | None = None
    notify_email: list[str] | None = None
    password_reset_token_hash: str | None = None
    password_reset_expires_at: datetime | None = None
    # TOTP MFA (docs/MFA.md). `mfa_secret_enc` is Fernet-encrypted (security.encrypt_secret) and is set
    # while enrolment is still PENDING too, so `mfa_enabled` -- not the secret's presence -- is what
    # means "this account is protected". Recovery codes are stored as sha256 hashes, single use.
    mfa_enabled: bool = False
    mfa_secret_enc: str | None = None
    mfa_recovery_hashes: list[str] = []
    mfa_enrolled_at: datetime | None = None
    # Highest TOTP time-step already accepted, so the same code cannot be replayed inside its window.
    mfa_last_used_step: int | None = None
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None = None
    # Last authenticated request, day-granular (activity_service.touch is throttled to once a day).
    last_seen_at: datetime | None = None

    class Settings:
        name = "users"
        indexes = [IndexModel([("password_reset_token_hash", 1)], sparse=True)]
