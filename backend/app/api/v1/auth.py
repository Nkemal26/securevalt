import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.iam import MfaMethod, UserSession
from app.schemas.iam import (
    ChangePasswordRequest,
    LoginRequest,
    MessageResponse,
    MfaLoginVerifyRequest,
    MfaMethodPublic,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PasswordResetRequestResponse,
    RefreshTokenRequest,
    RegisterRequest,
    RegisterResponse,
    SessionPublic,
    TokenPairResponse,
    TotpSetupResponse,
    TotpVerifySetupRequest,
    TotpVerifySetupResponse,
    UserPublic,
    VerifyEmailRequest,
    WebAuthnAuthOptionsRequest,
    WebAuthnAuthOptionsResponse,
    WebAuthnAuthVerifyRequest,
    WebAuthnRegisterOptionsRequest,
    WebAuthnRegisterOptionsResponse,
    WebAuthnRegisterVerifyRequest,
)
from app.security.crypto_utils import generate_recovery_codes
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rate_limiter import get_client_ip, rate_limit_auth
from app.services import auth_service

router = APIRouter(prefix="/auth", tags=["Authentication & MFA"])


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_auth)],
)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> RegisterResponse:
    user, dev_token = auth_service.register_user(
        db,
        email=str(payload.email),
        password=payload.password,
        full_name=payload.full_name,
        account_type=payload.account_type,
        kdf_salt_b64=payload.kdf_salt_b64,
        kdf_params_json=payload.kdf_params_json,
        public_identity_key_ed25519=payload.public_identity_key_ed25519,
        public_exchange_key_x25519=payload.public_exchange_key_x25519,
    )
    return RegisterResponse(
        user=UserPublic.model_validate(user),
        email_verification_required=True,
        message="Account created. Please verify your email address.",
        dev_verification_token=dev_token,
    )


@router.post("/verify-email", response_model=UserPublic)
def verify_email(payload: VerifyEmailRequest, db: Session = Depends(get_db)) -> UserPublic:
    user = auth_service.verify_email_token(db, token=payload.token)
    return UserPublic.model_validate(user)


@router.post(
    "/login",
    response_model=TokenPairResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def login(
    payload: LoginRequest, request: Request, db: Session = Depends(get_db)
) -> TokenPairResponse:
    result = auth_service.authenticate_user(
        db,
        email=str(payload.email),
        password=payload.password,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        device_name=payload.device_name,
        device_fingerprint=payload.device_fingerprint,
    )
    if result.get("user") is not None:
        result["user"] = UserPublic.model_validate(result["user"])
    return TokenPairResponse(**result)


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def refresh_tokens(
    payload: RefreshTokenRequest, request: Request, db: Session = Depends(get_db)
) -> TokenPairResponse:
    result = auth_service.rotate_refresh_token(
        db,
        refresh_token=payload.refresh_token,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    result["user"] = UserPublic.model_validate(result["user"])
    return TokenPairResponse(**result)


@router.post("/logout", response_model=MessageResponse)
def logout(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> MessageResponse:
    ctx.session.is_revoked = True
    ctx.session.revoked_at = datetime.now(timezone.utc)
    ctx.session.revoked_reason = "user_logout"
    db.commit()
    return MessageResponse(message="Session revoked successfully")


@router.post("/logout-all", response_model=MessageResponse)
def logout_all_sessions(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> MessageResponse:
    now = datetime.now(timezone.utc)
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == ctx.user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_at=now, revoked_reason="user_logout_all")
    )
    db.commit()
    return MessageResponse(message="All sessions revoked successfully")


@router.get("/sessions", response_model=List[SessionPublic])
def list_sessions(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> List[SessionPublic]:
    rows = db.execute(
        select(UserSession)
        .where(UserSession.user_id == ctx.user.id)
        .order_by(desc(UserSession.created_at))
        .limit(50)
    ).scalars().all()
    return [
        SessionPublic(
            **SessionPublic.model_validate(r).model_dump(exclude={"is_current"}),
            is_current=(r.id == ctx.session.id),
        )
        for r in rows
    ]


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
def revoke_session(
    session_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    target = db.execute(
        select(UserSession).where(
            UserSession.id == session_id, UserSession.user_id == ctx.user.id
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Session not found"
        )
    target.is_revoked = True
    target.revoked_at = datetime.now(timezone.utc)
    target.revoked_reason = "revoked_by_user"
    db.commit()
    return MessageResponse(message="Session revoked")


@router.post("/mfa/totp/setup", response_model=TotpSetupResponse)
def mfa_totp_setup(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> TotpSetupResponse:
    method, secret, uri = auth_service.setup_totp_for_user(db, user=ctx.user)
    return TotpSetupResponse(
        method_id=method.id, secret=secret, provisioning_uri=uri
    )


@router.post("/mfa/totp/verify-setup", response_model=TotpVerifySetupResponse)
def mfa_totp_verify_setup(
    payload: TotpVerifySetupRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> TotpVerifySetupResponse:
    codes = auth_service.verify_totp_setup(
        db, user=ctx.user, method_id=payload.method_id, code=payload.code
    )
    return TotpVerifySetupResponse(
        mfa_enabled=True,
        recovery_codes=codes,
        message="TOTP MFA enabled. Save these recovery codes offline; they will not be shown again.",
    )


@router.post(
    "/mfa/verify",
    response_model=TokenPairResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def mfa_verify_login(
    payload: MfaLoginVerifyRequest, request: Request, db: Session = Depends(get_db)
) -> TokenPairResponse:
    result = auth_service.verify_mfa_login_challenge(
        db,
        mfa_challenge_token=payload.mfa_challenge_token,
        method=payload.method,
        code=payload.code,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    result["user"] = UserPublic.model_validate(result["user"])
    return TokenPairResponse(**result)


@router.post("/mfa/recovery-codes/regenerate", response_model=TotpVerifySetupResponse)
def regenerate_recovery_codes(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> TotpVerifySetupResponse:
    if not ctx.user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enable MFA before regenerating recovery codes",
        )
    plaintext_codes, stored_records = generate_recovery_codes(10)
    existing = db.execute(
        select(MfaMethod).where(
            MfaMethod.user_id == ctx.user.id,
            MfaMethod.method_type == "recovery_codes",
        )
    ).scalar_one_or_none()
    if existing:
        existing.secret_payload_json = {"codes": stored_records}
    else:
        db.add(
            MfaMethod(
                user_id=ctx.user.id,
                method_type="recovery_codes",
                label="Single-Use Recovery Codes",
                secret_payload_json={"codes": stored_records},
                is_verified=True,
                is_primary=False,
            )
        )
    db.commit()
    return TotpVerifySetupResponse(
        mfa_enabled=True,
        recovery_codes=plaintext_codes,
        message="New single-use recovery codes generated. Previous recovery codes are invalidated.",
    )


@router.post(
    "/mfa/webauthn/register/options", response_model=WebAuthnRegisterOptionsResponse
)
def webauthn_register_options(
    _payload: WebAuthnRegisterOptionsRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> WebAuthnRegisterOptionsResponse:
    opts = auth_service.create_webauthn_register_options(db, user=ctx.user)
    return WebAuthnRegisterOptionsResponse(**opts)


@router.post(
    "/mfa/webauthn/register/verify",
    response_model=MfaMethodPublic,
    status_code=status.HTTP_201_CREATED,
)
def webauthn_register_verify(
    payload: WebAuthnRegisterVerifyRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MfaMethodPublic:
    method = auth_service.verify_webauthn_registration(
        db,
        user=ctx.user,
        label=payload.label,
        credential_id=payload.credential_id,
        public_key_spki_b64=payload.public_key_spki_b64,
        client_data_json_b64=payload.client_data_json_b64,
        sign_count=payload.sign_count,
    )
    return MfaMethodPublic.model_validate(method)


@router.post(
    "/mfa/webauthn/authenticate/options",
    response_model=WebAuthnAuthOptionsResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def webauthn_auth_options(
    payload: WebAuthnAuthOptionsRequest, db: Session = Depends(get_db)
) -> WebAuthnAuthOptionsResponse:
    opts = auth_service.create_webauthn_auth_options(
        db, mfa_challenge_token=payload.mfa_challenge_token
    )
    return WebAuthnAuthOptionsResponse(**opts)


@router.post(
    "/mfa/webauthn/authenticate/verify",
    response_model=TokenPairResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def webauthn_auth_verify(
    payload: WebAuthnAuthVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    result = auth_service.verify_webauthn_authentication(
        db,
        mfa_challenge_token=payload.mfa_challenge_token,
        credential_id=payload.credential_id,
        client_data_json_b64=payload.client_data_json_b64,
        authenticator_data_b64=payload.authenticator_data_b64,
        signature_b64=payload.signature_b64,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    result["user"] = UserPublic.model_validate(result["user"])
    return TokenPairResponse(**result)


@router.get("/mfa/methods", response_model=List[MfaMethodPublic])
def list_mfa_methods(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> List[MfaMethodPublic]:
    rows = db.execute(
        select(MfaMethod)
        .where(MfaMethod.user_id == ctx.user.id, MfaMethod.is_verified.is_(True))
        .order_by(MfaMethod.created_at)
    ).scalars().all()
    results: List[MfaMethodPublic] = []
    for row in rows:
        remaining = None
        if row.method_type == "recovery_codes":
            codes = row.secret_payload_json.get("codes", [])
            remaining = sum(1 for c in codes if not c.get("used"))
        item = MfaMethodPublic.model_validate(row)
        item.remaining_recovery_codes = remaining
        results.append(item)
    return results


@router.delete("/mfa/methods/{method_id}", response_model=MessageResponse)
def delete_mfa_method(
    method_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    target = db.execute(
        select(MfaMethod).where(
            MfaMethod.id == method_id, MfaMethod.user_id == ctx.user.id
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="MFA method not found"
        )
    db.delete(target)
    db.flush()

    remaining_factors = db.execute(
        select(MfaMethod).where(
            MfaMethod.user_id == ctx.user.id,
            MfaMethod.is_verified.is_(True),
            MfaMethod.method_type.in_(["totp", "webauthn"]),
        )
    ).scalars().all()
    if not remaining_factors:
        ctx.user.mfa_enabled = False
    db.commit()
    return MessageResponse(message="MFA method removed")


@router.post(
    "/password-reset/request",
    response_model=PasswordResetRequestResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def password_reset_request(
    payload: PasswordResetRequest, db: Session = Depends(get_db)
) -> PasswordResetRequestResponse:
    dev_token = auth_service.request_password_reset(db, email=str(payload.email))
    return PasswordResetRequestResponse(
        message="If an account matches this email, password reset instructions have been issued.",
        dev_reset_token=dev_token,
    )


@router.post(
    "/password-reset/confirm",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def password_reset_confirm(
    payload: PasswordResetConfirmRequest, db: Session = Depends(get_db)
) -> MessageResponse:
    auth_service.confirm_password_reset(
        db,
        token=payload.token,
        new_password=payload.new_password,
        new_kdf_salt_b64=payload.new_kdf_salt_b64,
        new_kdf_params_json=payload.new_kdf_params_json,
    )
    return MessageResponse(
        message="Password reset successfully. All previous sessions have been revoked."
    )


@router.post("/change-password", response_model=MessageResponse)
def change_password(
    payload: ChangePasswordRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    auth_service.change_password(
        db,
        user=ctx.user,
        current_session_id=ctx.session.id,
        current_password=payload.current_password,
        new_password=payload.new_password,
        new_kdf_salt_b64=payload.new_kdf_salt_b64,
        new_kdf_params_json=payload.new_kdf_params_json,
    )
    return MessageResponse(
        message="Password updated successfully. All other sessions have been revoked."
    )
