import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
import jwt
from jwt import PyJWTError as JWTError

from app.core.config import settings

_BCRYPT_MAX_BYTES = 72  # bcrypt silently ignores/rejects input beyond this


def validate_password_bytes(password: str) -> str:
    """Pydantic validator: bcrypt only uses the first 72 bytes, so refuse longer input
    rather than silently truncating it. Not applied to login (existing hashes stay valid)."""
    if len(password.encode()) > _BCRYPT_MAX_BYTES:
        raise ValueError(f"Password must be at most {_BCRYPT_MAX_BYTES} bytes")
    return password


def hash_password(password: str) -> str:
    truncated = password.encode()[:_BCRYPT_MAX_BYTES]
    return bcrypt.hashpw(truncated, bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    truncated = password.encode()[:_BCRYPT_MAX_BYTES]
    return bcrypt.checkpw(truncated, password_hash.encode())


def _encode(claims: dict) -> str:
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_access_token(user_id: str, role: str, sid: str | None = None) -> str:
    """`sid` is the jti of the refresh token this access token was issued alongside -- the session it
    belongs to. `get_current_user` looks it up so logout / password change end the access token too,
    rather than letting it live out its TTL."""
    now = datetime.now(timezone.utc)
    claims = {
        "sub": user_id,
        "role": role,
        "sid": sid,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_ttl_minutes),
        "type": "access",
    }
    return _encode(claims)


def create_refresh_token(user_id: str, expires_at: datetime) -> tuple[str, str, datetime]:
    """Returns (token, jti, expires_at) — caller persists jti/hash on the user document."""
    now = datetime.now(timezone.utc)
    jti = str(uuid.uuid4())
    claims = {"sub": user_id, "jti": jti, "iat": now, "exp": expires_at, "type": "refresh"}
    return _encode(claims), jti, expires_at


MFA_TOKEN_TTL_MINUTES = 5


def create_mfa_token(user_id: str, remember_me: bool = False) -> str:
    """Short-lived proof that the password step passed, redeemable only at /auth/mfa/verify. Its `type`
    is `mfa`, so get_current_user (which demands `access`) and the refresh flow (`refresh`) refuse it."""
    now = datetime.now(timezone.utc)
    claims = {
        "sub": user_id,
        "remember_me": remember_me,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(minutes=MFA_TOKEN_TTL_MINUTES),
        "type": "mfa",
    }
    return _encode(claims)


def decode_token(token: str) -> dict:
    """Raises JWTError on invalid/expired token — caller translates to 401."""
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


def hash_token(raw: str) -> str:
    """Used for both refresh tokens and API keys — sha256 hex, never store the raw value."""
    return hashlib.sha256(raw.encode()).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """Returns (raw_token, prefix_for_display, sha256_hash) — raw_token is shown to the user exactly once."""
    raw = f"zst_live_{secrets.token_urlsafe(32)}"
    prefix = raw[:12]
    return raw, prefix, hash_token(raw)


def generate_reset_token() -> tuple[str, str]:
    """Returns (raw_token, sha256_hash) — mirrors generate_api_key() but no display-prefix needed."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def _fernets() -> list[Fernet]:
    if not settings.oauth_encryption_key:
        raise RuntimeError("OAUTH_ENCRYPTION_KEY is not set; stored secrets cannot be encrypted or decrypted")
    keys = [settings.oauth_encryption_key, *settings.oauth_encryption_key_previous]
    return [Fernet(k.encode()) for k in keys]


def encrypt_secret(raw: str) -> str:
    """Symmetric encryption for values that must be decrypted for reuse (OAuth access/refresh
    tokens) — unlike API keys/refresh tokens, which only need one-way hash comparison."""
    return _fernets()[0].encrypt(raw.encode()).decode()


def decrypt_secret(token: str) -> str:
    """Tries the current key, then each previous (rotation) key."""
    return MultiFernet(_fernets()).decrypt(token.encode()).decode()


def create_oauth_state_token(user_id: str, provider: str) -> tuple[str, str]:
    """Returns (state_jwt, jti). The jti is also stashed in a short-lived cookie by the caller so the
    callback can verify the browser completing it is the one that started it (see connections.py)."""
    now = datetime.now(timezone.utc)
    jti = str(uuid.uuid4())
    claims = {
        "sub": user_id,
        "provider": provider,
        "jti": jti,
        "iat": now,
        "exp": now + timedelta(minutes=10),
        "type": "oauth_state",
    }
    return _encode(claims), jti


__all__ = [
    "JWTError",
    "InvalidToken",
    "hash_password",
    "verify_password",
    "create_access_token",
    "create_refresh_token",
    "decode_token",
    "hash_token",
    "generate_api_key",
    "generate_reset_token",
    "encrypt_secret",
    "decrypt_secret",
    "create_oauth_state_token",
]
