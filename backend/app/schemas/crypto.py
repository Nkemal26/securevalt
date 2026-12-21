import base64
import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _validate_96bit_nonce(value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("nonce_b64 must be valid Base64") from exc
    if len(raw) != 12:
        raise ValueError("AES-256-GCM nonce must be exactly 96 bits (12 bytes)")
    return value


def _validate_kdf_params(params: Dict[str, Any]) -> Dict[str, Any]:
    kdf = str(params.get("kdf", "Argon2id"))
    if kdf == "Argon2id":
        mem = int(params.get("memory_cost_kib", 0))
        t = int(params.get("time_cost", 0))
        if mem < 32768 or t < 2:
            raise ValueError(
                "Argon2id KDF parameters below security floor (min memory_cost_kib=32768, time_cost=2)"
            )
    elif kdf == "PBKDF2-SHA256":
        iters = int(params.get("iterations", 0))
        if iters < 310000:
            raise ValueError(
                "PBKDF2-SHA256 iterations below OWASP security floor (min 310000)"
            )
    else:
        raise ValueError("Unsupported KDF algorithm (downgrade rejected)")
    return params


class KeyEnvelopeInput(BaseModel):
    recipient_type: Literal["user", "device", "organization_recovery", "share"]
    recipient_id: uuid.UUID
    wrapping_algorithm: Literal["AES-256-GCM", "X25519-HKDF-AES-256-GCM"]
    ephemeral_public_key_b64: Optional[str] = None
    nonce_b64: str = Field(min_length=16, max_length=64)
    wrapped_key_ciphertext_b64: str = Field(min_length=24)
    aad_b64: str = Field(min_length=4)

    @field_validator("nonce_b64")
    @classmethod
    def check_nonce(cls, v: str) -> str:
        return _validate_96bit_nonce(v)


class VaultInitializeRequest(BaseModel):
    kdf_salt_b64: str = Field(min_length=16, max_length=128)
    kdf_params_json: Dict[str, Any]
    umk_fingerprint_sha256: str = Field(min_length=64, max_length=64)
    umk_password_envelope: KeyEnvelopeInput
    public_identity_key_ed25519: Optional[str] = None
    public_exchange_key_x25519: Optional[str] = None
    recovery_kdf_salt_b64: str = Field(min_length=16, max_length=128)
    recovery_kdf_params_json: Dict[str, Any]
    recovery_wrapped_master_key_b64: str = Field(min_length=24)
    recovery_nonce_b64: str = Field(min_length=16, max_length=64)
    recovery_aad_b64: str = Field(min_length=4)
    recovery_key_commitment_hash: str = Field(min_length=64, max_length=64)

    @field_validator("kdf_params_json", "recovery_kdf_params_json")
    @classmethod
    def check_kdf(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        return _validate_kdf_params(v)

    @field_validator("recovery_nonce_b64")
    @classmethod
    def check_rec_nonce(cls, v: str) -> str:
        return _validate_96bit_nonce(v)


class KeyEnvelopePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    key_metadata_id: uuid.UUID
    recipient_type: str
    recipient_id: uuid.UUID
    wrapping_algorithm: str
    ephemeral_public_key_b64: Optional[str]
    nonce_b64: str
    wrapped_key_ciphertext_b64: str
    aad_b64: str
    key_version: int
    is_revoked: bool
    created_at: datetime


class EncryptionKeyMetadataPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_user_id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    key_scope: str
    algorithm: str
    protocol_version: str
    key_version: int
    status: str
    public_key_b64: Optional[str]
    key_fingerprint_sha256: str
    created_at: datetime
    rotated_at: Optional[datetime]
    envelopes: List[KeyEnvelopePublic] = Field(default_factory=list)


class RecoveryCredentialPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    recovery_type: str
    kdf_salt_b64: str
    kdf_params_json: Dict[str, Any]
    wrapped_master_key_b64: str
    nonce_b64: str
    aad_b64: str
    key_commitment_hash: str
    is_active: bool
    created_at: datetime
    last_verified_at: Optional[datetime]


class VaultBootstrapResponse(BaseModel):
    initialized: bool
    kdf_salt_b64: Optional[str] = None
    kdf_params_json: Dict[str, Any] = Field(default_factory=dict)
    public_identity_key_ed25519: Optional[str] = None
    public_exchange_key_x25519: Optional[str] = None
    umk_metadata: Optional[EncryptionKeyMetadataPublic] = None
    recovery_credential: Optional[RecoveryCredentialPublic] = None


class CreateKeyWithEnvelopesRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    key_scope: Literal["file_dek", "org_recovery", "device_key", "user_asymmetric"]
    algorithm: Literal["AES-256-GCM", "X25519", "Ed25519"] = "AES-256-GCM"
    public_key_b64: Optional[str] = None
    key_fingerprint_sha256: str = Field(min_length=64, max_length=64)
    envelopes: List[KeyEnvelopeInput] = Field(min_length=1)


class RotateKeyRequest(BaseModel):
    new_key_version: int = Field(ge=2)
    new_key_fingerprint_sha256: str = Field(min_length=64, max_length=64)
    new_envelopes: List[KeyEnvelopeInput] = Field(min_length=1)


class VerifyRecoveryCommitmentRequest(BaseModel):
    key_commitment_hash: str = Field(min_length=64, max_length=64)
