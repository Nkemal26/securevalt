"""
Encrypted Chunk Object Store Dispatcher.

- When AWS_S3_BUCKET is configured, stores ciphertext chunks directly in real Amazon S3
  with `storage_provider = 'aws_s3'`.
- When AWS_S3_BUCKET is not configured, stores genuine AES-256-GCM encrypted `.enc` files
  in an isolated local vault directory with `storage_provider = 'local_encrypted_vault'`.
  It NEVER labels local storage as AWS S3.
- Verifies SHA-256 integrity of ciphertext on every write and every read.
"""

import hashlib
import hmac
from pathlib import Path
from typing import Any, Dict, Optional

from app.storage.s3_service import AwsS3StorageService, build_tenant_s3_key

LOCAL_VAULT_ROOT = Path(__file__).resolve().parents[2] / "local_encrypted_vault"


class ChunkIntegrityError(RuntimeError):
    """Raised when ciphertext bytes fail SHA-256 verification."""


def store_encrypted_chunk(
    *,
    organization_id: Optional[str],
    owner_user_id: str,
    object_id: str,
    ciphertext: bytes,
    expected_sha256: str,
) -> Dict[str, Any]:
    actual_sha256 = hashlib.sha256(ciphertext).hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256.lower()):
        raise ChunkIntegrityError(
            "Uploaded ciphertext SHA-256 does not match declared checksum"
        )

    s3_key = build_tenant_s3_key(
        organization_id=organization_id,
        owner_user_id=owner_user_id,
        object_id=object_id,
    )

    s3 = AwsS3StorageService()
    if s3.is_configured:
        meta = s3.put_encrypted_bytes(s3_key=s3_key, ciphertext=ciphertext)
        return {
            "storage_provider": "aws_s3",
            "s3_bucket": meta["bucket"],
            "s3_key": s3_key,
            "s3_version_id": meta["version_id"],
            "s3_etag": meta["etag"],
            "ciphertext_sha256": actual_sha256,
            "ciphertext_size_bytes": len(ciphertext),
        }

    # Explicit local encrypted vault storage (never misrepresented as AWS S3)
    target = (LOCAL_VAULT_ROOT / s3_key).resolve()
    if not str(target).startswith(str(LOCAL_VAULT_ROOT.resolve())):
        raise ValueError("Path traversal rejected")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(ciphertext)

    return {
        "storage_provider": "local_encrypted_vault",
        "s3_bucket": None,
        "s3_key": s3_key,
        "s3_version_id": None,
        "s3_etag": actual_sha256[:32],
        "ciphertext_sha256": actual_sha256,
        "ciphertext_size_bytes": len(ciphertext),
    }


def load_encrypted_chunk(
    *,
    storage_provider: str,
    s3_key: str,
    expected_sha256: str,
    s3_version_id: Optional[str] = None,
) -> bytes:
    if storage_provider == "aws_s3":
        s3 = AwsS3StorageService()
        raw = s3.get_encrypted_bytes(s3_key=s3_key, version_id=s3_version_id)
    elif storage_provider == "local_encrypted_vault":
        target = (LOCAL_VAULT_ROOT / s3_key).resolve()
        if not str(target).startswith(str(LOCAL_VAULT_ROOT.resolve())):
            raise ValueError("Path traversal rejected")
        if not target.exists():
            raise FileNotFoundError(f"Encrypted chunk object missing: {s3_key}")
        raw = target.read_bytes()
    else:
        raise ValueError(f"Unknown storage_provider: {storage_provider}")

    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256.lower()):
        raise ChunkIntegrityError(
            "Stored ciphertext object failed SHA-256 integrity verification (possible tampering)"
        )
    return raw
