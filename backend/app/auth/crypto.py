"""Local Argon2id password hashing and HS256 JWT management."""

import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.core.errors import AuthenticationError

_PASSWORD_HASHER = PasswordHasher()
_JWT_ALGORITHM = "HS256"
_MIN_KEY_LEN = 32


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against its Argon2id hash."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def load_or_create_jwt_secret(keys_dir: Path, configured_secret: str | None) -> str:
    """Resolve the JWT signing key without using hardcoded fallback secrets."""
    if configured_secret is not None:
        if len(configured_secret) < _MIN_KEY_LEN:
            raise ValueError("SECPLATFORM_JWT_SECRET must be at least 32 characters.")
        return configured_secret

    keys_dir.mkdir(parents=True, exist_ok=True)
    key_file = keys_dir / "jwt_signing.key"
    if key_file.exists():
        existing = key_file.read_text(encoding="utf-8").strip()
        if len(existing) >= _MIN_KEY_LEN:
            return existing

    generated = secrets.token_urlsafe(48)
    key_file.write_text(generated, encoding="utf-8")
    if os.name == "posix":
        os.chmod(key_file, 0o600)
    return generated


def create_access_token(
    *,
    subject_user_id: str,
    username: str,
    role: str,
    secret: str,
    ttl_minutes: int,
) -> tuple[str, int]:
    """Create a signed short-lived JWT access token and return (token, expires_in_sec)."""
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=ttl_minutes)
    payload: dict[str, Any] = {
        "sub": subject_user_id,
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
        "jti": secrets.token_hex(16),
    }
    token = jwt.encode(payload, secret, algorithm=_JWT_ALGORITHM)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str, secret: str) -> dict[str, Any]:
    """Decode and validate a signed JWT access token."""
    try:
        decoded = jwt.decode(
            token,
            secret,
            algorithms=[_JWT_ALGORITHM],
            options={"require": ["sub", "exp", "iat", "role", "username"]},
        )
        return dict(decoded)
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Session token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid authentication token.") from exc
