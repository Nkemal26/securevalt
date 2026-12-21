import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
from typing import Any, Dict, List, Optional, Tuple

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

# OWASP-aligned Argon2id parameters
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

MFA_AAD = b"SV-MFA-TOTP-V1"


def hash_password(password: str) -> str:
    """Hashes a password or client-derived auth verifier with Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> Tuple[bool, bool]:
    """Verifies an Argon2id password hash. Returns (is_valid, needs_rehash)."""
    try:
        valid = _password_hasher.verify(password_hash, password)
        needs_rehash = _password_hasher.check_needs_rehash(password_hash)
        return valid, needs_rehash
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def _derive_mfa_aes_key() -> bytes:
    settings = get_settings()
    raw = (settings.mfa_encryption_key or settings.jwt_secret_key).encode("utf-8")
    return hashlib.sha256(b"SV-MFA-KEY-DERIVE-V1:" + raw).digest()


def encrypt_mfa_secret(secret_plaintext: str) -> Dict[str, str]:
    """Encrypts a TOTP seed at rest using AES-256-GCM with a fresh 96-bit nonce."""
    key = _derive_mfa_aes_key()
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, secret_plaintext.encode("utf-8"), MFA_AAD)
    return {
        "alg": "AES-256-GCM",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_mfa_secret(payload: Dict[str, Any]) -> str:
    """Decrypts an AES-256-GCM encrypted TOTP seed."""
    key = _derive_mfa_aes_key()
    nonce = base64.b64decode(payload["nonce_b64"])
    ciphertext = base64.b64decode(payload["ciphertext_b64"])
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, MFA_AAD)
    return plaintext.decode("utf-8")


def generate_recovery_codes(count: int = 10) -> Tuple[List[str], List[Dict[str, Any]]]:
    """
    Generates single-use recovery codes (XXXX-XXXX-XXXX) and stores only salted SHA-256 hashes.
    """
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plaintext_codes: List[str] = []
    stored_records: List[Dict[str, Any]] = []

    for _ in range(count):
        parts = [
            "".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)
        ]
        code = "-".join(parts)
        salt = secrets.token_hex(16)
        digest = hashlib.sha256(f"{salt}:{code}".encode("utf-8")).hexdigest()
        plaintext_codes.append(code)
        stored_records.append({"salt": salt, "hash": digest, "used": False})

    return plaintext_codes, stored_records


def consume_recovery_code(
    candidate_code: str, records: List[Dict[str, Any]]
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Constant-time verification of a recovery code; marks matching entry used."""
    normalized = candidate_code.strip().upper()
    updated = [dict(item) for item in records]
    matched_index: Optional[int] = None

    for idx, item in enumerate(updated):
        if item.get("used"):
            continue
        salt = str(item.get("salt", ""))
        expected = str(item.get("hash", ""))
        candidate_digest = hashlib.sha256(f"{salt}:{normalized}".encode("utf-8")).hexdigest()
        if hmac.compare_digest(candidate_digest, expected):
            matched_index = idx
            break

    if matched_index is None:
        return False, records

    updated[matched_index]["used"] = True
    return True, updated


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def verify_webauthn_assertion(
    *,
    public_key_spki_b64: str,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
    expected_challenge: str,
    allowed_origins: List[str],
    expected_rp_id: str,
    previous_sign_count: int,
) -> Tuple[bool, int, str]:
    """
    Verifies a FIDO2/WebAuthn assertion cryptographically:
    - clientDataJSON type, challenge (constant-time), and origin
    - authenticatorData RP ID SHA-256 hash, User Presence bit, and monotonic signCount
    - ECDSA P-256 (SHA-256) or Ed25519 signature over authData || SHA256(clientDataJSON)
    """
    try:
        client_data_bytes = b64url_decode(client_data_json_b64)
        client_data = json.loads(client_data_bytes.decode("utf-8"))
        auth_data = b64url_decode(authenticator_data_b64)
        signature = b64url_decode(signature_b64)
    except Exception:  # noqa: BLE001
        return False, previous_sign_count, "Malformed WebAuthn encoding"

    if client_data.get("type") != "webauthn.get":
        return False, previous_sign_count, "Invalid WebAuthn clientData type"

    challenge = str(client_data.get("challenge", ""))
    if not hmac.compare_digest(challenge, expected_challenge):
        return False, previous_sign_count, "WebAuthn challenge mismatch"

    origin = str(client_data.get("origin", ""))
    if allowed_origins and origin not in allowed_origins:
        return False, previous_sign_count, "WebAuthn origin not allowed"

    if len(auth_data) < 37:
        return False, previous_sign_count, "Invalid authenticatorData length"

    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_rp_hash):
        return False, previous_sign_count, "RP ID hash mismatch"

    flags = auth_data[32]
    user_present = bool(flags & 0x01)
    if not user_present:
        return False, previous_sign_count, "User presence flag not set"

    sign_count = struct.unpack(">I", auth_data[33:37])[0]
    if previous_sign_count > 0 and sign_count <= previous_sign_count:
        return False, previous_sign_count, "Authenticator signCount replay detected"

    signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()

    try:
        pub_key_der = b64url_decode(public_key_spki_b64)
        pub_key = serialization.load_der_public_key(pub_key_der)
        if isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub_key, ed25519.Ed25519PublicKey):
            pub_key.verify(signature, signed_payload)
        else:
            return False, previous_sign_count, "Unsupported WebAuthn public key algorithm"
    except InvalidSignature:
        return False, previous_sign_count, "Invalid WebAuthn cryptographic signature"
    except Exception:  # noqa: BLE001
        return False, previous_sign_count, "Failed to parse WebAuthn public key"

    return True, sign_count, "ok"
