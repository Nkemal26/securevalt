import hmac
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple
from urllib.parse import urlparse

import pyotp
from fastapi import HTTPException, status
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.iam import AuthToken, LoginHistory, MfaMethod, User, UserSession
from app.security.crypto_utils import (
    b64url_decode,
    consume_recovery_code,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_opaque_token,
    generate_recovery_codes,
    hash_password,
    sha256_hex,
    verify_password,
    verify_webauthn_assertion,
)
from app.security.tokens import (
    create_access_token,
    create_mfa_challenge_token,
    decode_token,
)

logger = logging.getLogger("securevault.auth")

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _dev_token_allowed() -> bool:
    settings = get_settings()
    return settings.app_env in {"development", "test", "testing"}


def _rp_id_from_frontend_url() -> str:
    settings = get_settings()
    parsed = urlparse(settings.frontend_url)
    return parsed.hostname or "localhost"


def _evaluate_login_risk(
    db: Session,
    *,
    user: User,
    ip_address: Optional[str],
    user_agent: Optional[str],
) -> Tuple[int, List[str]]:
    """Computes a transparent, explainable login risk score from real login history."""
    risk_score = 0
    factors: List[str] = []

    recent_successes = db.execute(
        select(LoginHistory)
        .where(
            LoginHistory.user_id == user.id,
            LoginHistory.outcome == "success",
        )
        .order_by(desc(LoginHistory.created_at))
        .limit(20)
    ).scalars().all()

    if recent_successes:
        known_ips = {ev.ip_address for ev in recent_successes if ev.ip_address}
        known_uas = {ev.user_agent for ev in recent_successes if ev.user_agent}

        if ip_address and known_ips and ip_address not in known_ips:
            risk_score += 35
            factors.append("new_ip_address")

            last_ev = recent_successes[0]
            if last_ev.created_at and (utcnow() - last_ev.created_at) < timedelta(minutes=10):
                risk_score += 40
                factors.append("rapid_ip_change")

        if user_agent and known_uas and user_agent not in known_uas:
            risk_score += 20
            factors.append("new_user_agent")

    if user.failed_login_count >= 2:
        risk_score += 25
        factors.append("prior_failed_attempts")

    return min(100, risk_score), factors


def _record_login_event(
    db: Session,
    *,
    user_id: Optional[uuid.UUID],
    attempted_email: str,
    event_type: str,
    outcome: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
    device_fingerprint: Optional[str] = None,
    failure_reason: Optional[str] = None,
    risk_score: int = 0,
    risk_factors: Optional[List[str]] = None,
) -> LoginHistory:
    factors = risk_factors or []
    event = LoginHistory(
        user_id=user_id,
        attempted_email=attempted_email,
        event_type=event_type,
        outcome=outcome,
        failure_reason=failure_reason,
        ip_address=ip_address,
        user_agent=user_agent,
        device_fingerprint=device_fingerprint,
        is_suspicious=risk_score >= 40,
        risk_score=risk_score,
        risk_factors_json=factors,
    )
    db.add(event)
    return event


def _issue_session_tokens(
    db: Session,
    *,
    user: User,
    ip_address: Optional[str],
    user_agent: Optional[str],
    device_name: Optional[str],
    device_fingerprint: Optional[str],
) -> Tuple[UserSession, str, str, int]:
    settings = get_settings()
    raw_refresh = generate_opaque_token(48)
    now = utcnow()
    session = UserSession(
        user_id=user.id,
        token_family_id=uuid.uuid4(),
        refresh_token_hash=sha256_hex(raw_refresh),
        device_name=device_name,
        device_fingerprint=device_fingerprint,
        ip_address=ip_address,
        user_agent=user_agent,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        last_seen_at=now,
    )
    db.add(session)
    db.flush()

    access_token, expires_in = create_access_token(
        user_id=user.id,
        session_id=session.id,
        email=user.email,
        platform_role=user.platform_role,
    )
    return session, access_token, raw_refresh, expires_in


def register_user(
    db: Session,
    *,
    email: str,
    password: str,
    full_name: str,
    account_type: str,
    kdf_salt_b64: Optional[str],
    kdf_params_json: dict,
    public_identity_key_ed25519: Optional[str],
    public_exchange_key_x25519: Optional[str],
) -> Tuple[User, Optional[str]]:
    normalized = _normalize_email(email)
    existing = db.execute(select(User).where(User.email == normalized)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    user = User(
        email=normalized,
        password_hash=hash_password(password),
        full_name=full_name.strip(),
        account_type=account_type,
        kdf_salt_b64=kdf_salt_b64,
        kdf_params_json=kdf_params_json,
        public_identity_key_ed25519=public_identity_key_ed25519,
        public_exchange_key_x25519=public_exchange_key_x25519,
    )
    db.add(user)
    db.flush()

    raw_verify_token = generate_opaque_token(32)
    token_row = AuthToken(
        user_id=user.id,
        purpose="email_verify",
        token_hash=sha256_hex(raw_verify_token),
        expires_at=utcnow() + timedelta(hours=24),
    )
    db.add(token_row)
    db.commit()
    db.refresh(user)

    return user, (raw_verify_token if _dev_token_allowed() else None)


def verify_email_token(db: Session, *, token: str) -> User:
    token_hash = sha256_hex(token)
    now = utcnow()
    row = db.execute(
        select(AuthToken).where(
            AuthToken.token_hash == token_hash,
            AuthToken.purpose == "email_verify",
        )
    ).scalar_one_or_none()

    if row is None or row.used_at is not None or row.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired email verification token",
        )

    user = db.execute(select(User).where(User.id == row.user_id)).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    row.used_at = now
    user.email_verified_at = now
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
    device_name: Optional[str],
    device_fingerprint: Optional[str],
) -> dict:
    normalized = _normalize_email(email)
    now = utcnow()
    user = db.execute(select(User).where(User.email == normalized)).scalar_one_or_none()

    if user is None:
        _record_login_event(
            db,
            user_id=None,
            attempted_email=normalized,
            event_type="login",
            outcome="failure",
            failure_reason="invalid_credentials",
            ip_address=ip_address,
            user_agent=user_agent,
            device_fingerprint=device_fingerprint,
            risk_score=15,
            risk_factors=["unknown_account"],
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if user.is_suspended:
        _record_login_event(
            db,
            user_id=user.id,
            attempted_email=normalized,
            event_type="login",
            outcome="denied",
            failure_reason="account_suspended",
            ip_address=ip_address,
            user_agent=user_agent,
            device_fingerprint=device_fingerprint,
            risk_score=70,
            risk_factors=["suspended_account_attempt"],
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended",
        )

    if user.locked_until and user.locked_until > now:
        _record_login_event(
            db,
            user_id=user.id,
            attempted_email=normalized,
            event_type="login",
            outcome="denied",
            failure_reason="account_locked",
            ip_address=ip_address,
            user_agent=user_agent,
            device_fingerprint=device_fingerprint,
            risk_score=65,
            risk_factors=["locked_account_attempt"],
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed login attempts",
        )

    valid, needs_rehash = verify_password(user.password_hash, password)
    if not valid:
        user.failed_login_count += 1
        factors = ["invalid_password"]
        risk = 20
        if user.failed_login_count >= MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            factors.append("brute_force_lockout")
            risk = 80
        _record_login_event(
            db,
            user_id=user.id,
            attempted_email=normalized,
            event_type="login",
            outcome="failure",
            failure_reason="invalid_credentials",
            ip_address=ip_address,
            user_agent=user_agent,
            device_fingerprint=device_fingerprint,
            risk_score=risk,
            risk_factors=factors,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if needs_rehash:
        user.password_hash = hash_password(password)

    risk_score, risk_factors = _evaluate_login_risk(
        db, user=user, ip_address=ip_address, user_agent=user_agent
    )

    if user.mfa_enabled:
        verified_methods = db.execute(
            select(MfaMethod.method_type)
            .where(MfaMethod.user_id == user.id, MfaMethod.is_verified.is_(True))
            .distinct()
        ).scalars().all()
        challenge_token = create_mfa_challenge_token(
            user_id=user.id,
            device_name=device_name,
            device_fingerprint=device_fingerprint,
        )
        _record_login_event(
            db,
            user_id=user.id,
            attempted_email=normalized,
            event_type="login_mfa_challenge",
            outcome="mfa_required",
            ip_address=ip_address,
            user_agent=user_agent,
            device_fingerprint=device_fingerprint,
            risk_score=risk_score,
            risk_factors=risk_factors,
        )
        db.commit()
        return {
            "mfa_required": True,
            "mfa_challenge_token": challenge_token,
            "available_mfa_methods": list(verified_methods),
            "suspicious_login_detected": risk_score >= 40,
            "risk_factors": risk_factors,
        }

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip_address

    session, access_token, raw_refresh, expires_in = _issue_session_tokens(
        db,
        user=user,
        ip_address=ip_address,
        user_agent=user_agent,
        device_name=device_name,
        device_fingerprint=device_fingerprint,
    )
    _record_login_event(
        db,
        user_id=user.id,
        attempted_email=normalized,
        event_type="login",
        outcome="success",
        ip_address=ip_address,
        user_agent=user_agent,
        device_fingerprint=device_fingerprint,
        risk_score=risk_score,
        risk_factors=risk_factors,
    )
    db.commit()
    db.refresh(user)

    return {
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
        "session_id": session.id,
        "suspicious_login_detected": risk_score >= 40,
        "risk_factors": risk_factors,
        "user": user,
    }


def setup_totp_for_user(db: Session, *, user: User) -> Tuple[MfaMethod, str, str]:
    secret = pyotp.random_base32()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=user.email, issuer_name="SecureVault"
    )
    encrypted = encrypt_mfa_secret(secret)

    # Remove any prior unverified TOTP setup attempts
    unverified = db.execute(
        select(MfaMethod).where(
            MfaMethod.user_id == user.id,
            MfaMethod.method_type == "totp",
            MfaMethod.is_verified.is_(False),
        )
    ).scalars().all()
    for stale in unverified:
        db.delete(stale)

    method = MfaMethod(
        user_id=user.id,
        method_type="totp",
        label="Authenticator App (TOTP)",
        secret_payload_json=encrypted,
        is_verified=False,
        is_primary=True,
    )
    db.add(method)
    db.commit()
    db.refresh(method)
    return method, secret, uri


def verify_totp_setup(
    db: Session, *, user: User, method_id: uuid.UUID, code: str
) -> List[str]:
    method = db.execute(
        select(MfaMethod).where(
            MfaMethod.id == method_id,
            MfaMethod.user_id == user.id,
            MfaMethod.method_type == "totp",
        )
    ).scalar_one_or_none()
    if method is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="TOTP setup record not found"
        )

    secret = decrypt_mfa_secret(method.secret_payload_json)
    totp = pyotp.TOTP(secret)
    if not totp.verify(code.strip(), valid_window=1):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code"
        )

    method.is_verified = True
    method.last_used_at = utcnow()
    user.mfa_enabled = True

    # Generate fresh single-use recovery codes if none exist yet
    existing_recovery = db.execute(
        select(MfaMethod).where(
            MfaMethod.user_id == user.id,
            MfaMethod.method_type == "recovery_codes",
        )
    ).scalar_one_or_none()

    plaintext_codes, stored_records = generate_recovery_codes(10)
    if existing_recovery:
        existing_recovery.secret_payload_json = {"codes": stored_records}
        existing_recovery.is_verified = True
    else:
        db.add(
            MfaMethod(
                user_id=user.id,
                method_type="recovery_codes",
                label="Single-Use Recovery Codes",
                secret_payload_json={"codes": stored_records},
                is_verified=True,
                is_primary=False,
            )
        )

    db.commit()
    return plaintext_codes


def verify_mfa_login_challenge(
    db: Session,
    *,
    mfa_challenge_token: str,
    method: str,
    code: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
) -> dict:
    payload = decode_token(mfa_challenge_token, expected_type="mfa_pending")
    user_id = uuid.UUID(str(payload["sub"]))
    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None or user.is_suspended or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid account")

    now = utcnow()
    verified = False

    if method == "totp":
        totp_method = db.execute(
            select(MfaMethod).where(
                MfaMethod.user_id == user.id,
                MfaMethod.method_type == "totp",
                MfaMethod.is_verified.is_(True),
            )
        ).scalar_one_or_none()
        if totp_method is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="TOTP MFA is not enabled"
            )
        secret = decrypt_mfa_secret(totp_method.secret_payload_json)
        if pyotp.TOTP(secret).verify(code.strip(), valid_window=1):
            verified = True
            totp_method.last_used_at = now
    elif method == "recovery_code":
        rec_method = db.execute(
            select(MfaMethod).where(
                MfaMethod.user_id == user.id,
                MfaMethod.method_type == "recovery_codes",
                MfaMethod.is_verified.is_(True),
            )
        ).scalar_one_or_none()
        if rec_method is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Recovery codes are not configured",
            )
        records = rec_method.secret_payload_json.get("codes", [])
        ok, updated_records = consume_recovery_code(code, records)
        if ok:
            verified = True
            rec_method.secret_payload_json = {"codes": updated_records}
            rec_method.last_used_at = now

    if not verified:
        _record_login_event(
            db,
            user_id=user.id,
            attempted_email=user.email,
            event_type="mfa_verify",
            outcome="failure",
            failure_reason=f"invalid_{method}",
            ip_address=ip_address,
            user_agent=user_agent,
            risk_score=50,
            risk_factors=["mfa_verification_failed"],
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA verification code",
        )

    risk_score, risk_factors = _evaluate_login_risk(
        db, user=user, ip_address=ip_address, user_agent=user_agent
    )
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip_address

    session, access_token, raw_refresh, expires_in = _issue_session_tokens(
        db,
        user=user,
        ip_address=ip_address,
        user_agent=user_agent,
        device_name=payload.get("device_name"),
        device_fingerprint=payload.get("device_fingerprint"),
    )
    _record_login_event(
        db,
        user_id=user.id,
        attempted_email=user.email,
        event_type="mfa_verify",
        outcome="success",
        ip_address=ip_address,
        user_agent=user_agent,
        device_fingerprint=payload.get("device_fingerprint"),
        risk_score=risk_score,
        risk_factors=risk_factors,
    )
    db.commit()
    db.refresh(user)

    return {
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
        "session_id": session.id,
        "suspicious_login_detected": risk_score >= 40,
        "risk_factors": risk_factors,
        "user": user,
    }


def create_webauthn_register_options(db: Session, *, user: User) -> dict:
    challenge = generate_opaque_token(32)
    db.add(
        AuthToken(
            user_id=user.id,
            purpose="webauthn_register",
            token_hash=sha256_hex(challenge),
            expires_at=utcnow() + timedelta(minutes=5),
        )
    )
    db.commit()
    return {
        "challenge": challenge,
        "rp_id": _rp_id_from_frontend_url(),
        "rp_name": "SecureVault",
        "user_id": str(user.id),
        "user_email": user.email,
        "user_display_name": user.full_name,
        "timeout_ms": 300000,
    }


def verify_webauthn_registration(
    db: Session,
    *,
    user: User,
    label: str,
    credential_id: str,
    public_key_spki_b64: str,
    client_data_json_b64: str,
    sign_count: int,
) -> MfaMethod:
    settings = get_settings()
    try:
        client_data = json.loads(b64url_decode(client_data_json_b64).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed clientDataJSON"
        ) from exc

    if client_data.get("type") != "webauthn.create":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid WebAuthn registration type"
        )
    origin = str(client_data.get("origin", ""))
    if settings.cors_origin_list and origin not in settings.cors_origin_list:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="WebAuthn origin not allowed"
        )

    challenge = str(client_data.get("challenge", ""))
    now = utcnow()
    challenge_row = db.execute(
        select(AuthToken).where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == "webauthn_register",
            AuthToken.token_hash == sha256_hex(challenge),
        )
    ).scalar_one_or_none()
    if challenge_row is None or challenge_row.used_at is not None or challenge_row.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired WebAuthn registration challenge",
        )

    existing_cred = db.execute(
        select(MfaMethod).where(MfaMethod.credential_id == credential_id)
    ).scalar_one_or_none()
    if existing_cred is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Passkey credential ID is already registered",
        )

    challenge_row.used_at = now
    method = MfaMethod(
        user_id=user.id,
        method_type="webauthn",
        label=label,
        credential_id=credential_id,
        secret_payload_json={"public_key_spki_b64": public_key_spki_b64},
        sign_count=sign_count,
        is_verified=True,
        is_primary=False,
    )
    user.mfa_enabled = True
    db.add(method)
    db.commit()
    db.refresh(method)
    return method


def create_webauthn_auth_options(db: Session, *, mfa_challenge_token: str) -> dict:
    payload = decode_token(mfa_challenge_token, expected_type="mfa_pending")
    user_id = uuid.UUID(str(payload["sub"]))
    creds = db.execute(
        select(MfaMethod).where(
            MfaMethod.user_id == user_id,
            MfaMethod.method_type == "webauthn",
            MfaMethod.is_verified.is_(True),
        )
    ).scalars().all()
    if not creds:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No verified Passkey/WebAuthn credentials found",
        )

    challenge = generate_opaque_token(32)
    db.add(
        AuthToken(
            user_id=user_id,
            purpose="webauthn_auth",
            token_hash=sha256_hex(challenge),
            expires_at=utcnow() + timedelta(minutes=5),
        )
    )
    db.commit()
    return {
        "challenge": challenge,
        "rp_id": _rp_id_from_frontend_url(),
        "allow_credential_ids": [c.credential_id for c in creds if c.credential_id],
        "timeout_ms": 300000,
    }


def verify_webauthn_authentication(
    db: Session,
    *,
    mfa_challenge_token: str,
    credential_id: str,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
) -> dict:
    settings = get_settings()
    payload = decode_token(mfa_challenge_token, expected_type="mfa_pending")
    user_id = uuid.UUID(str(payload["sub"]))
    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None or user.is_suspended or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid account")

    method = db.execute(
        select(MfaMethod).where(
            MfaMethod.user_id == user.id,
            MfaMethod.method_type == "webauthn",
            MfaMethod.credential_id == credential_id,
            MfaMethod.is_verified.is_(True),
        )
    ).scalar_one_or_none()
    if method is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown Passkey credential"
        )

    try:
        client_data = json.loads(b64url_decode(client_data_json_b64).decode("utf-8"))
        challenge = str(client_data.get("challenge", ""))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed clientDataJSON"
        ) from exc

    now = utcnow()
    challenge_row = db.execute(
        select(AuthToken).where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == "webauthn_auth",
            AuthToken.token_hash == sha256_hex(challenge),
        )
    ).scalar_one_or_none()
    if challenge_row is None or challenge_row.used_at is not None or challenge_row.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired WebAuthn authentication challenge",
        )

    ok, new_sign_count, reason = verify_webauthn_assertion(
        public_key_spki_b64=str(method.secret_payload_json.get("public_key_spki_b64", "")),
        client_data_json_b64=client_data_json_b64,
        authenticator_data_b64=authenticator_data_b64,
        signature_b64=signature_b64,
        expected_challenge=challenge,
        allowed_origins=settings.cors_origin_list,
        expected_rp_id=_rp_id_from_frontend_url(),
        previous_sign_count=method.sign_count,
    )
    if not ok:
        _record_login_event(
            db,
            user_id=user.id,
            attempted_email=user.email,
            event_type="webauthn_verify",
            outcome="failure",
            failure_reason=reason,
            ip_address=ip_address,
            user_agent=user_agent,
            risk_score=60,
            risk_factors=["webauthn_assertion_failed"],
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=reason)

    challenge_row.used_at = now
    method.sign_count = new_sign_count
    method.last_used_at = now
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip_address

    risk_score, risk_factors = _evaluate_login_risk(
        db, user=user, ip_address=ip_address, user_agent=user_agent
    )
    session, access_token, raw_refresh, expires_in = _issue_session_tokens(
        db,
        user=user,
        ip_address=ip_address,
        user_agent=user_agent,
        device_name=payload.get("device_name"),
        device_fingerprint=payload.get("device_fingerprint"),
    )
    _record_login_event(
        db,
        user_id=user.id,
        attempted_email=user.email,
        event_type="webauthn_verify",
        outcome="success",
        ip_address=ip_address,
        user_agent=user_agent,
        device_fingerprint=payload.get("device_fingerprint"),
        risk_score=risk_score,
        risk_factors=risk_factors,
    )
    db.commit()
    db.refresh(user)

    return {
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
        "session_id": session.id,
        "suspicious_login_detected": risk_score >= 40,
        "risk_factors": risk_factors,
        "user": user,
    }


def rotate_refresh_token(
    db: Session,
    *,
    refresh_token: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
) -> dict:
    """
    Rotates an active refresh token. If an already-rotated token is replayed,
    revokes the entire token family immediately and logs a high-risk security event.
    """
    incoming_hash = sha256_hex(refresh_token)
    now = utcnow()

    session = db.execute(
        select(UserSession).where(UserSession.refresh_token_hash == incoming_hash)
    ).scalar_one_or_none()

    if session is None:
        # Check for refresh-token reuse attack against previous_refresh_token_hash
        reused = db.execute(
            select(UserSession).where(
                UserSession.previous_refresh_token_hash == incoming_hash
            )
        ).scalar_one_or_none()
        if reused is not None:
            db.execute(
                update(UserSession)
                .where(UserSession.token_family_id == reused.token_family_id)
                .values(
                    is_revoked=True,
                    revoked_at=now,
                    revoked_reason="refresh_token_reuse_detected",
                )
            )
            user = db.execute(
                select(User).where(User.id == reused.user_id)
            ).scalar_one_or_none()
            _record_login_event(
                db,
                user_id=reused.user_id,
                attempted_email=user.email if user else "unknown",
                event_type="refresh_token_reuse",
                outcome="denied",
                failure_reason="refresh_token_replay_attack",
                ip_address=ip_address,
                user_agent=user_agent,
                risk_score=95,
                risk_factors=["refresh_token_reuse", "token_family_revoked"],
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token reuse detected. Session family has been revoked.",
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    if session.is_revoked or session.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is revoked or expired",
        )

    user = db.execute(select(User).where(User.id == session.user_id)).scalar_one_or_none()
    if user is None or not user.is_active or user.is_suspended:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or suspended",
        )

    settings = get_settings()
    new_raw_refresh = generate_opaque_token(48)
    session.previous_refresh_token_hash = session.refresh_token_hash
    session.refresh_token_hash = sha256_hex(new_raw_refresh)
    session.rotation_count += 1
    session.last_seen_at = now
    session.expires_at = now + timedelta(days=settings.refresh_token_expire_days)
    if ip_address:
        session.ip_address = ip_address

    access_token, expires_in = create_access_token(
        user_id=user.id,
        session_id=session.id,
        email=user.email,
        platform_role=user.platform_role,
    )
    db.commit()
    db.refresh(user)

    return {
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": new_raw_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
        "session_id": session.id,
        "user": user,
    }


def request_password_reset(db: Session, *, email: str) -> Optional[str]:
    normalized = _normalize_email(email)
    user = db.execute(select(User).where(User.email == normalized)).scalar_one_or_none()
    if user is None or not user.is_active:
        return None

    raw_token = generate_opaque_token(32)
    db.add(
        AuthToken(
            user_id=user.id,
            purpose="password_reset",
            token_hash=sha256_hex(raw_token),
            expires_at=utcnow() + timedelta(minutes=30),
        )
    )
    db.commit()
    return raw_token if _dev_token_allowed() else None


def confirm_password_reset(
    db: Session,
    *,
    token: str,
    new_password: str,
    new_kdf_salt_b64: Optional[str],
    new_kdf_params_json: Optional[dict],
) -> None:
    now = utcnow()
    row = db.execute(
        select(AuthToken).where(
            AuthToken.token_hash == sha256_hex(token),
            AuthToken.purpose == "password_reset",
        )
    ).scalar_one_or_none()
    if row is None or row.used_at is not None or row.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token",
        )

    user = db.execute(select(User).where(User.id == row.user_id)).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    row.used_at = now
    user.password_hash = hash_password(new_password)
    user.failed_login_count = 0
    user.locked_until = None
    if new_kdf_salt_b64 is not None:
        user.kdf_salt_b64 = new_kdf_salt_b64
    if new_kdf_params_json is not None:
        user.kdf_params_json = new_kdf_params_json

    # Revoke all active sessions on password reset
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_at=now, revoked_reason="password_reset")
    )
    db.commit()


def change_password(
    db: Session,
    *,
    user: User,
    current_session_id: uuid.UUID,
    current_password: str,
    new_password: str,
    new_kdf_salt_b64: Optional[str],
    new_kdf_params_json: Optional[dict],
) -> None:
    valid, _ = verify_password(user.password_hash, current_password)
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect",
        )
    if hmac.compare_digest(current_password, new_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from current password",
        )

    now = utcnow()
    user.password_hash = hash_password(new_password)
    if new_kdf_salt_b64 is not None:
        user.kdf_salt_b64 = new_kdf_salt_b64
    if new_kdf_params_json is not None:
        user.kdf_params_json = new_kdf_params_json

    # Revoke all OTHER active sessions
    db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.id != current_session_id,
            UserSession.is_revoked.is_(False),
        )
        .values(is_revoked=True, revoked_at=now, revoked_reason="password_changed")
    )
    db.commit()


def suspend_user_account(
    db: Session, *, target_user_id: uuid.UUID, reason: str, actor_user: User
) -> User:
    if target_user_id == actor_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot suspend their own account",
        )
    user = db.execute(select(User).where(User.id == target_user_id)).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    now = utcnow()
    user.is_suspended = True
    user.suspension_reason = reason
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_at=now, revoked_reason="account_suspended")
    )
    db.commit()
    db.refresh(user)
    return user


def unsuspend_user_account(db: Session, *, target_user_id: uuid.UUID) -> User:
    user = db.execute(select(User).where(User.id == target_user_id)).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user.is_suspended = False
    user.suspension_reason = None
    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    db.refresh(user)
    return user
