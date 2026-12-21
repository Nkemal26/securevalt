import hmac
import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, selectinload

from app.core.database import get_db
from app.models.crypto import EncryptionKeyMetadata, KeyEnvelope, RecoveryCredential
from app.schemas.crypto import (
    CreateKeyWithEnvelopesRequest,
    EncryptionKeyMetadataPublic,
    RecoveryCredentialPublic,
    RotateKeyRequest,
    VaultBootstrapResponse,
    VaultInitializeRequest,
    VerifyRecoveryCommitmentRequest,
)
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import require_org_access

router = APIRouter(prefix="/keys", tags=["Zero-Knowledge Key Management"])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@router.post(
    "/vault/initialize",
    response_model=VaultBootstrapResponse,
    status_code=status.HTTP_201_CREATED,
)
def initialize_vault(
    payload: VaultInitializeRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultBootstrapResponse:
    """
    Stores client-generated zero-knowledge vault metadata, password-wrapped UMK envelope,
    and recovery-key-wrapped UMK bundle. Never accepts plaintext keys.
    """
    existing = db.execute(
        select(EncryptionKeyMetadata).where(
            EncryptionKeyMetadata.owner_user_id == ctx.user.id,
            EncryptionKeyMetadata.organization_id.is_(None),
            EncryptionKeyMetadata.key_scope == "user_kek",
            EncryptionKeyMetadata.status == "active",
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Zero-knowledge vault is already initialized for this user",
        )

    user = ctx.user
    user.kdf_salt_b64 = payload.kdf_salt_b64
    user.kdf_params_json = payload.kdf_params_json
    if payload.public_identity_key_ed25519:
        user.public_identity_key_ed25519 = payload.public_identity_key_ed25519
    if payload.public_exchange_key_x25519:
        user.public_exchange_key_x25519 = payload.public_exchange_key_x25519

    umk_meta = EncryptionKeyMetadata(
        owner_user_id=user.id,
        organization_id=None,
        key_scope="user_kek",
        algorithm="AES-256-GCM",
        protocol_version="SV-ZK-V1",
        key_version=1,
        status="active",
        key_fingerprint_sha256=payload.umk_fingerprint_sha256,
    )
    db.add(umk_meta)
    db.flush()

    env_in = payload.umk_password_envelope
    env = KeyEnvelope(
        key_metadata_id=umk_meta.id,
        recipient_type="user",
        recipient_id=user.id,
        wrapping_algorithm=env_in.wrapping_algorithm,
        ephemeral_public_key_b64=env_in.ephemeral_public_key_b64,
        nonce_b64=env_in.nonce_b64,
        wrapped_key_ciphertext_b64=env_in.wrapped_key_ciphertext_b64,
        aad_b64=env_in.aad_b64,
        key_version=1,
    )
    db.add(env)

    rec = RecoveryCredential(
        user_id=user.id,
        organization_id=None,
        recovery_type="personal_recovery_key",
        kdf_salt_b64=payload.recovery_kdf_salt_b64,
        kdf_params_json=payload.recovery_kdf_params_json,
        wrapped_master_key_b64=payload.recovery_wrapped_master_key_b64,
        nonce_b64=payload.recovery_nonce_b64,
        aad_b64=payload.recovery_aad_b64,
        key_commitment_hash=payload.recovery_key_commitment_hash,
        is_active=True,
    )
    db.add(rec)
    db.flush()

    umk_meta.envelopes = [env]
    result = VaultBootstrapResponse(
        initialized=True,
        kdf_salt_b64=user.kdf_salt_b64,
        kdf_params_json=user.kdf_params_json,
        public_identity_key_ed25519=user.public_identity_key_ed25519,
        public_exchange_key_x25519=user.public_exchange_key_x25519,
        umk_metadata=EncryptionKeyMetadataPublic.model_validate(umk_meta),
        recovery_credential=RecoveryCredentialPublic.model_validate(rec),
    )
    db.commit()
    return result


@router.get("/vault/bootstrap", response_model=VaultBootstrapResponse)
def get_vault_bootstrap(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultBootstrapResponse:
    umk_meta = db.execute(
        select(EncryptionKeyMetadata)
        .options(selectinload(EncryptionKeyMetadata.envelopes))
        .where(
            EncryptionKeyMetadata.owner_user_id == ctx.user.id,
            EncryptionKeyMetadata.organization_id.is_(None),
            EncryptionKeyMetadata.key_scope == "user_kek",
            EncryptionKeyMetadata.status == "active",
        )
    ).scalar_one_or_none()

    if umk_meta is None:
        return VaultBootstrapResponse(initialized=False)

    rec = db.execute(
        select(RecoveryCredential)
        .where(
            RecoveryCredential.user_id == ctx.user.id,
            RecoveryCredential.is_active.is_(True),
        )
        .order_by(desc(RecoveryCredential.created_at))
        .limit(1)
    ).scalar_one_or_none()

    return VaultBootstrapResponse(
        initialized=True,
        kdf_salt_b64=ctx.user.kdf_salt_b64,
        kdf_params_json=ctx.user.kdf_params_json,
        public_identity_key_ed25519=ctx.user.public_identity_key_ed25519,
        public_exchange_key_x25519=ctx.user.public_exchange_key_x25519,
        umk_metadata=EncryptionKeyMetadataPublic.model_validate(umk_meta),
        recovery_credential=RecoveryCredentialPublic.model_validate(rec) if rec else None,
    )


@router.post(
    "/envelopes",
    response_model=EncryptionKeyMetadataPublic,
    status_code=status.HTTP_201_CREATED,
)
def register_key_and_envelopes(
    payload: CreateKeyWithEnvelopesRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> EncryptionKeyMetadataPublic:
    if payload.organization_id is not None:
        require_org_access(db, user=ctx.user, organization_id=payload.organization_id)

    key_meta = EncryptionKeyMetadata(
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        key_scope=payload.key_scope,
        algorithm=payload.algorithm,
        protocol_version="SV-ZK-V1",
        key_version=1,
        status="active",
        public_key_b64=payload.public_key_b64,
        key_fingerprint_sha256=payload.key_fingerprint_sha256,
    )
    db.add(key_meta)
    db.flush()

    created_envelopes: List[KeyEnvelope] = []
    for env_in in payload.envelopes:
        env = KeyEnvelope(
            key_metadata_id=key_meta.id,
            recipient_type=env_in.recipient_type,
            recipient_id=env_in.recipient_id,
            wrapping_algorithm=env_in.wrapping_algorithm,
            ephemeral_public_key_b64=env_in.ephemeral_public_key_b64,
            nonce_b64=env_in.nonce_b64,
            wrapped_key_ciphertext_b64=env_in.wrapped_key_ciphertext_b64,
            aad_b64=env_in.aad_b64,
            key_version=1,
        )
        db.add(env)
        created_envelopes.append(env)

    db.flush()
    key_meta.envelopes = created_envelopes
    out = EncryptionKeyMetadataPublic.model_validate(key_meta)
    db.commit()
    return out


@router.get("", response_model=List[EncryptionKeyMetadataPublic])
def list_my_keys(
    organization_id: uuid.UUID | None = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[EncryptionKeyMetadataPublic]:
    if organization_id is not None:
        require_org_access(db, user=ctx.user, organization_id=organization_id)
        stmt = (
            select(EncryptionKeyMetadata)
            .options(selectinload(EncryptionKeyMetadata.envelopes))
            .where(EncryptionKeyMetadata.organization_id == organization_id)
            .order_by(desc(EncryptionKeyMetadata.created_at))
            .limit(100)
        )
    else:
        stmt = (
            select(EncryptionKeyMetadata)
            .options(selectinload(EncryptionKeyMetadata.envelopes))
            .where(
                EncryptionKeyMetadata.owner_user_id == ctx.user.id,
                EncryptionKeyMetadata.organization_id.is_(None),
            )
            .order_by(desc(EncryptionKeyMetadata.created_at))
            .limit(100)
        )
    rows = db.execute(stmt).scalars().all()
    return [EncryptionKeyMetadataPublic.model_validate(r) for r in rows]


@router.post("/{key_id}/rotate", response_model=EncryptionKeyMetadataPublic)
def rotate_key(
    key_id: uuid.UUID,
    payload: RotateKeyRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> EncryptionKeyMetadataPublic:
    key_meta = db.execute(
        select(EncryptionKeyMetadata)
        .options(selectinload(EncryptionKeyMetadata.envelopes))
        .where(
            EncryptionKeyMetadata.id == key_id,
            EncryptionKeyMetadata.owner_user_id == ctx.user.id,
        )
    ).scalar_one_or_none()
    if key_meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Key metadata not found")

    if payload.new_key_version <= key_meta.key_version:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key version downgrade rejected: new_key_version must exceed current version",
        )

    now = utcnow()
    for old_env in key_meta.envelopes:
        old_env.is_revoked = True

    key_meta.key_version = payload.new_key_version
    key_meta.key_fingerprint_sha256 = payload.new_key_fingerprint_sha256
    key_meta.rotated_at = now

    new_envs: List[KeyEnvelope] = []
    for env_in in payload.new_envelopes:
        env = KeyEnvelope(
            key_metadata_id=key_meta.id,
            recipient_type=env_in.recipient_type,
            recipient_id=env_in.recipient_id,
            wrapping_algorithm=env_in.wrapping_algorithm,
            ephemeral_public_key_b64=env_in.ephemeral_public_key_b64,
            nonce_b64=env_in.nonce_b64,
            wrapped_key_ciphertext_b64=env_in.wrapped_key_ciphertext_b64,
            aad_b64=env_in.aad_b64,
            key_version=payload.new_key_version,
        )
        db.add(env)
        new_envs.append(env)

    db.flush()
    out = EncryptionKeyMetadataPublic.model_validate(key_meta)
    db.commit()
    return out


@router.post("/recovery/verify", response_model=RecoveryCredentialPublic)
def verify_recovery_commitment(
    payload: VerifyRecoveryCommitmentRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> RecoveryCredentialPublic:
    """Verifies client-computed recovery key commitment hash without ever receiving the recovery key."""
    rec = db.execute(
        select(RecoveryCredential)
        .where(
            RecoveryCredential.user_id == ctx.user.id,
            RecoveryCredential.is_active.is_(True),
        )
        .order_by(desc(RecoveryCredential.created_at))
        .limit(1)
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No active recovery credential found"
        )
    if not hmac.compare_digest(rec.key_commitment_hash, payload.key_commitment_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Recovery key commitment verification failed",
        )
    rec.last_verified_at = utcnow()
    db.flush()
    out = RecoveryCredentialPublic.model_validate(rec)
    db.commit()
    return out
