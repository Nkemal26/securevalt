import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


def _validate_password_strength(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must be at least 12 characters long")
    has_upper = any(c.isupper() for c in value)
    has_lower = any(c.islower() for c in value)
    has_digit = any(c.isdigit() for c in value)
    has_symbol = any(not c.isalnum() for c in value)
    if not (has_upper and has_lower and has_digit and has_symbol):
        raise ValueError(
            "Password must include uppercase, lowercase, numeric, and special characters"
        )
    return value


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field(min_length=2, max_length=160)
    account_type: Literal["individual", "organization_member"] = "individual"
    kdf_salt_b64: Optional[str] = Field(default=None, max_length=128)
    kdf_params_json: Dict[str, Any] = Field(default_factory=dict)
    public_identity_key_ed25519: Optional[str] = None
    public_exchange_key_x25519: Optional[str] = None

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return _validate_password_strength(v)


class UserPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    account_type: str
    platform_role: str
    email_verified_at: Optional[datetime]
    is_active: bool
    is_suspended: bool
    mfa_enabled: bool
    kdf_salt_b64: Optional[str]
    kdf_params_json: Dict[str, Any]
    public_identity_key_ed25519: Optional[str]
    public_exchange_key_x25519: Optional[str]
    last_login_at: Optional[datetime]
    created_at: datetime


class RegisterResponse(BaseModel):
    user: UserPublic
    email_verification_required: bool = True
    message: str
    # Returned strictly in non-production environments when SMTP is unconfigured
    dev_verification_token: Optional[str] = None


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    device_name: Optional[str] = Field(default=None, max_length=128)
    device_fingerprint: Optional[str] = Field(default=None, max_length=128)


class TokenPairResponse(BaseModel):
    mfa_required: bool = False
    access_token: Optional[str] = None
    refresh_token: Optional[str] = None
    token_type: str = "bearer"
    expires_in: Optional[int] = None
    session_id: Optional[uuid.UUID] = None
    mfa_challenge_token: Optional[str] = None
    available_mfa_methods: List[str] = Field(default_factory=list)
    suspicious_login_detected: bool = False
    risk_factors: List[str] = Field(default_factory=list)
    user: Optional[UserPublic] = None


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=16, max_length=512)


class TotpSetupResponse(BaseModel):
    method_id: uuid.UUID
    secret: str
    provisioning_uri: str
    issuer: str = "SecureVault"


class TotpVerifySetupRequest(BaseModel):
    method_id: uuid.UUID
    code: str = Field(min_length=6, max_length=8)


class TotpVerifySetupResponse(BaseModel):
    mfa_enabled: bool
    recovery_codes: List[str]
    message: str


class MfaLoginVerifyRequest(BaseModel):
    mfa_challenge_token: str = Field(min_length=16)
    method: Literal["totp", "recovery_code"] = "totp"
    code: str = Field(min_length=6, max_length=32)


class WebAuthnRegisterOptionsRequest(BaseModel):
    label: str = Field(default="Security Key / Passkey", min_length=1, max_length=120)


class WebAuthnRegisterOptionsResponse(BaseModel):
    challenge: str
    rp_id: str
    rp_name: str
    user_id: str
    user_email: str
    user_display_name: str
    timeout_ms: int = 300000


class WebAuthnRegisterVerifyRequest(BaseModel):
    label: str = Field(default="Security Key / Passkey", min_length=1, max_length=120)
    credential_id: str = Field(min_length=8, max_length=256)
    public_key_spki_b64: str = Field(min_length=16, max_length=2048)
    client_data_json_b64: str = Field(min_length=16)
    sign_count: int = Field(default=0, ge=0)


class WebAuthnAuthOptionsRequest(BaseModel):
    mfa_challenge_token: str = Field(min_length=16)


class WebAuthnAuthOptionsResponse(BaseModel):
    challenge: str
    rp_id: str
    allow_credential_ids: List[str]
    timeout_ms: int = 300000


class WebAuthnAuthVerifyRequest(BaseModel):
    mfa_challenge_token: str = Field(min_length=16)
    credential_id: str = Field(min_length=8, max_length=256)
    client_data_json_b64: str = Field(min_length=16)
    authenticator_data_b64: str = Field(min_length=16)
    signature_b64: str = Field(min_length=16)


class MfaMethodPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    method_type: str
    label: str
    is_verified: bool
    is_primary: bool
    last_used_at: Optional[datetime]
    created_at: datetime
    remaining_recovery_codes: Optional[int] = None


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetRequestResponse(BaseModel):
    message: str
    dev_reset_token: Optional[str] = None


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)
    new_kdf_salt_b64: Optional[str] = Field(default=None, max_length=128)
    new_kdf_params_json: Optional[Dict[str, Any]] = None

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return _validate_password_strength(v)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)
    new_kdf_salt_b64: Optional[str] = Field(default=None, max_length=128)
    new_kdf_params_json: Optional[Dict[str, Any]] = None

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return _validate_password_strength(v)


class SessionPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_name: Optional[str]
    device_fingerprint: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    is_revoked: bool
    revoked_reason: Optional[str]
    rotation_count: int
    expires_at: datetime
    last_seen_at: datetime
    created_at: datetime
    is_current: bool = False


class LoginHistoryPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    attempted_email: str
    event_type: str
    outcome: str
    failure_reason: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    is_suspicious: bool
    risk_score: int
    risk_factors_json: List[str]
    created_at: datetime


class UserProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=160)
    public_identity_key_ed25519: Optional[str] = None
    public_exchange_key_x25519: Optional[str] = None


class SuspendUserRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


class MessageResponse(BaseModel):
    message: str
