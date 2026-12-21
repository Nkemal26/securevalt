import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import jwt
from fastapi import HTTPException, status

from app.core.config import get_settings


def create_access_token(
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    email: str,
    platform_role: str,
) -> tuple[str, int]:
    """Creates a short-lived signed JWT access token bound to a specific user_sessions row."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    exp = now + expires_delta

    payload: Dict[str, Any] = {
        "sub": str(user_id),
        "sid": str(session_id),
        "email": email,
        "role": platform_role,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, int(expires_delta.total_seconds())


def create_mfa_challenge_token(
    *,
    user_id: uuid.UUID,
    device_name: str | None = None,
    device_fingerprint: str | None = None,
) -> str:
    """Creates a 5-minute scoped JWT strictly for completing an MFA login challenge."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=5)
    payload: Dict[str, Any] = {
        "sub": str(user_id),
        "type": "mfa_pending",
        "device_name": device_name,
        "device_fingerprint": device_fingerprint,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_token(token: str, *, expected_type: str) -> Dict[str, Any]:
    """Validates JWT signature, expiry, and expected token type."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        ) from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token",
        ) from exc

    if payload.get("type") != expected_type:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token scope",
        )
    return payload
