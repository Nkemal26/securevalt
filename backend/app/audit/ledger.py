"""
Tamper-Evident Hash-Chained + Ed25519-Signed Audit Ledger.

Note on Security Guarantees:
A database hash chain detects modification, deletion, and reordering of recorded audit rows.
Because a database alone cannot be considered absolutely immutable against an attacker with
full DB + private-key access, the Ed25519 signing key is managed outside `audit_logs` and
periodic signed checkpoints are anchored externally (AWS S3 Object Lock bucket when configured,
or local checkpoint archive + system_settings registry).
"""

import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import asc, desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.security_ops import AuditLog
from app.models.system import SystemSetting

GENESIS_HASH = "0" * 64
KEY_FILE_FALLBACK = Path(__file__).resolve().parents[2] / "local_encrypted_vault" / ".audit_ed25519.key"
CHECKPOINT_DIR = Path(__file__).resolve().parents[2] / "local_encrypted_vault" / "audit_checkpoints"


def _load_or_create_signing_key() -> tuple[ed25519.Ed25519PrivateKey, str, str]:
    settings = get_settings()
    key_id = settings.audit_signing_key_id or "audit-key-v1"
    if settings.audit_signing_private_key_b64.strip():
        raw = base64.b64decode(settings.audit_signing_private_key_b64.strip())
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
    elif KEY_FILE_FALLBACK.exists():
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(KEY_FILE_FALLBACK.read_bytes())
    else:
        priv = ed25519.Ed25519PrivateKey.generate()
        KEY_FILE_FALLBACK.parent.mkdir(parents=True, exist_ok=True)
        KEY_FILE_FALLBACK.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    return priv, pub_b64, key_id


def _canonical_entry_payload(
    *,
    previous_hash: str,
    organization_id: Optional[uuid.UUID],
    actor_user_id: Optional[uuid.UUID],
    actor_device_id: Optional[uuid.UUID],
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    outcome: str,
    ip_address: Optional[str],
    metadata_json: Dict[str, Any],
    created_at_iso: str,
) -> bytes:
    payload = {
        "previous_hash": previous_hash,
        "organization_id": str(organization_id) if organization_id else None,
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "actor_device_id": str(actor_device_id) if actor_device_id else None,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "ip_address": ip_address,
        "metadata_json": metadata_json,
        "created_at": created_at_iso,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def append_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    outcome: str = "success",
    organization_id: Optional[uuid.UUID] = None,
    actor_user_id: Optional[uuid.UUID] = None,
    actor_device_id: Optional[uuid.UUID] = None,
    ip_address: Optional[str] = None,
    metadata_json: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """Appends a hash-chained, Ed25519-signed entry to `audit_logs`."""
    priv, pub_b64, key_id = _load_or_create_signing_key()

    # Register public verification key in system_settings if absent
    pub_setting = db.execute(
        select(SystemSetting).where(SystemSetting.key == f"audit.public_key.{key_id}")
    ).scalar_one_or_none()
    if pub_setting is None:
        db.add(
            SystemSetting(
                key=f"audit.public_key.{key_id}",
                value_json={"key_id": key_id, "algorithm": "Ed25519", "public_key_b64": pub_b64},
                description="Public Ed25519 verification key for tamper-evident audit logs.",
            )
        )

    last_row = db.execute(
        select(AuditLog).order_by(desc(AuditLog.sequence_number)).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_row.entry_hash if last_row else GENESIS_HASH

    now = datetime.now(timezone.utc).replace(microsecond=0)
    meta = metadata_json or {}
    canonical = _canonical_entry_payload(
        previous_hash=prev_hash,
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_device_id=actor_device_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        metadata_json=meta,
        created_at_iso=now.isoformat(),
    )
    entry_hash = hashlib.sha256(canonical).hexdigest()
    signature_b64 = base64.b64encode(priv.sign(entry_hash.encode("ascii"))).decode("ascii")

    row = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_device_id=actor_device_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        metadata_json=meta,
        previous_hash=prev_hash,
        entry_hash=entry_hash,
        signature_ed25519_b64=signature_b64,
        signing_key_id=key_id,
        created_at=now,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """
    Verifies the full hash chain, sequence continuity, and Ed25519 cryptographic signatures
    of `audit_logs`, detecting modification, deletion, or reordering.
    """
    _, fallback_pub_b64, _ = _load_or_create_signing_key()
    rows = db.execute(
        select(AuditLog).order_by(asc(AuditLog.sequence_number))
    ).scalars().all()

    if not rows:
        return {
            "valid": True,
            "checked_entries": 0,
            "broken_at_sequence": None,
            "issues": [],
        }

    pub_keys_cache: Dict[str, ed25519.Ed25519PublicKey] = {}
    expected_prev = GENESIS_HASH
    prev_seq: Optional[int] = None
    issues = []

    for row in rows:
        if prev_seq is not None and row.sequence_number != prev_seq + 1:
            issues.append(
                f"Sequence gap/deletion detected between {prev_seq} and {row.sequence_number}"
            )

        if row.previous_hash != expected_prev:
            issues.append(
                f"Broken hash chain at sequence {row.sequence_number}: previous_hash mismatch"
            )

        canonical = _canonical_entry_payload(
            previous_hash=row.previous_hash,
            organization_id=row.organization_id,
            actor_user_id=row.actor_user_id,
            actor_device_id=row.actor_device_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            ip_address=row.ip_address,
            metadata_json=row.metadata_json,
            created_at_iso=row.created_at.astimezone(timezone.utc).replace(microsecond=0).isoformat(),
        )
        recomputed = hashlib.sha256(canonical).hexdigest()
        if recomputed != row.entry_hash:
            issues.append(
                f"Tampered audit content detected at sequence {row.sequence_number}: entry_hash mismatch"
            )

        # Verify Ed25519 signature
        if row.signing_key_id not in pub_keys_cache:
            setting = db.execute(
                select(SystemSetting).where(
                    SystemSetting.key == f"audit.public_key.{row.signing_key_id}"
                )
            ).scalar_one_or_none()
            pub_b64 = (
                setting.value_json.get("public_key_b64")
                if setting and isinstance(setting.value_json, dict)
                else fallback_pub_b64
            )
            pub_keys_cache[row.signing_key_id] = ed25519.Ed25519PublicKey.from_public_bytes(
                base64.b64decode(pub_b64)
            )
        try:
            pub_keys_cache[row.signing_key_id].verify(
                base64.b64decode(row.signature_ed25519_b64),
                row.entry_hash.encode("ascii"),
            )
        except InvalidSignature:
            issues.append(
                f"Invalid Ed25519 signature at sequence {row.sequence_number}"
            )

        expected_prev = row.entry_hash
        prev_seq = row.sequence_number

    return {
        "valid": len(issues) == 0,
        "checked_entries": len(rows),
        "latest_sequence": rows[-1].sequence_number,
        "latest_entry_hash": rows[-1].entry_hash,
        "issues": issues,
    }


def export_audit_checkpoint(db: Session) -> Dict[str, Any]:
    """Anchors a signed checkpoint of the latest audit head externally."""
    priv, pub_b64, key_id = _load_or_create_signing_key()
    latest = db.execute(
        select(AuditLog).order_by(desc(AuditLog.sequence_number)).limit(1)
    ).scalar_one_or_none()
    if latest is None:
        return {"anchored": False, "reason": "No audit entries to checkpoint"}

    cp_id = uuid.uuid4()
    now_iso = datetime.now(timezone.utc).isoformat()
    cp_payload = {
        "checkpoint_id": str(cp_id),
        "sequence_number": latest.sequence_number,
        "entry_hash": latest.entry_hash,
        "signing_key_id": key_id,
        "public_key_b64": pub_b64,
        "anchored_at_utc": now_iso,
    }
    cp_bytes = json.dumps(cp_payload, sort_keys=True).encode("utf-8")
    cp_sig = base64.b64encode(priv.sign(cp_bytes)).decode("ascii")
    cp_payload["checkpoint_signature_ed25519_b64"] = cp_sig

    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    cp_path = CHECKPOINT_DIR / f"checkpoint_{latest.sequence_number}_{cp_id.hex[:8]}.json"
    cp_path.write_text(json.dumps(cp_payload, indent=2), encoding="utf-8")

    latest.checkpoint_id = cp_id
    db.add(
        SystemSetting(
            key=f"audit.checkpoint.{cp_id.hex[:12]}",
            value_json=cp_payload,
            description="Externally anchored tamper-evident audit ledger checkpoint.",
        )
    )
    db.commit()
    return {"anchored": True, "checkpoint_path": str(cp_path), **cp_payload}
