import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import settings

# Argon2id password hasher (OWASP-recommended Argon2id variant)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

JWT_ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    if not password_hash:
        return False
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_temporary_credential() -> str:
    """Generate a high-entropy one-time temporary enrollment credential."""
    return secrets.token_urlsafe(24)


def hash_enrollment_token(token: str) -> str:
    """Compute SHA-256 hex digest of a temporary enrollment credential."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_enrollment_token(token: str, expected_hash: str | None) -> bool:
    """Constant-time verification of a temporary enrollment credential."""
    if not expected_hash:
        return False
    candidate_hash = hash_enrollment_token(token)
    return secrets.compare_digest(candidate_hash, expected_hash)


def create_access_token(
    *,
    user_id: str,
    role: str,
    session_id: str,
    expires_delta: timedelta | None = None,
) -> tuple[str, datetime]:
    """Create a signed JWT session token and return (token, expires_at)."""
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.access_token_expire_minutes))
    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "jti": session_id,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=JWT_ALGORITHM)
    return token, expire


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a signed JWT session token."""
    return jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[JWT_ALGORITHM],
        options={"require": ["sub", "role", "jti", "exp", "iat"]},
    )
