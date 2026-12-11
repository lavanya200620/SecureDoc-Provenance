import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import settings


@dataclass(frozen=True)
class GeneratedIdentityKeys:
    """Public identity keys, encrypted private key bundle, and fingerprint."""

    signing_public_key: str
    encryption_public_key: str
    encrypted_private_keys: str
    key_fingerprint: str


@dataclass(frozen=True)
class EncryptedDocumentResult:
    ciphertext: bytes
    nonce_b64: str
    document_aad: str
    encrypted_sha256_hash: str


@dataclass(frozen=True)
class WrappedDekEnvelopeResult:
    ephemeral_public_key_b64: str
    wrap_nonce_b64: str
    wrapped_dek_b64: str
    envelope_aad: str


def _derive_key_wrapping_key() -> bytes:
    """Derive a 256-bit AES-GCM key from the configured key encryption secret."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"maritime-provenance-guard-identity-kek-v1",
        info=b"user-identity-private-keys",
    )
    return hkdf.derive(settings.key_encryption_secret.encode("utf-8"))


def generate_recipient_identity_keys() -> GeneratedIdentityKeys:
    """Generate Ed25519 signing + X25519 encryption keypairs using PyCA cryptography.

    Private keys are immediately encrypted at rest with AES-256-GCM and never
    returned in plaintext from API endpoints.
    """
    signing_priv = Ed25519PrivateKey.generate()
    encryption_priv = X25519PrivateKey.generate()

    signing_pub_raw = signing_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    encryption_pub_raw = encryption_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    signing_pub_b64 = base64.b64encode(signing_pub_raw).decode("ascii")
    encryption_pub_b64 = base64.b64encode(encryption_pub_raw).decode("ascii")

    fingerprint = hashlib.sha256(
        f"{signing_pub_b64}:{encryption_pub_b64}".encode("ascii")
    ).hexdigest()

    signing_priv_raw = signing_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    encryption_priv_raw = encryption_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    bundle_plaintext = json.dumps(
        {
            "ed25519": base64.b64encode(signing_priv_raw).decode("ascii"),
            "x25519": base64.b64encode(encryption_priv_raw).decode("ascii"),
        },
        separators=(",", ":"),
    ).encode("utf-8")

    nonce = os.urandom(12)
    aesgcm = AESGCM(_derive_key_wrapping_key())
    ciphertext = aesgcm.encrypt(nonce, bundle_plaintext, fingerprint.encode("ascii"))

    encrypted_bundle = json.dumps(
        {
            "v": 1,
            "alg": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        },
        separators=(",", ":"),
    )

    return GeneratedIdentityKeys(
        signing_public_key=signing_pub_b64,
        encryption_public_key=encryption_pub_b64,
        encrypted_private_keys=encrypted_bundle,
        key_fingerprint=fingerprint,
    )


def encrypt_document_bytes(
    plaintext: bytes,
    *,
    document_id: str,
    document_code: str,
    sha256_hash: str,
    original_filename: str,
    file_extension: str,
) -> tuple[bytes, EncryptedDocumentResult]:
    """Encrypt document bytes with a fresh 256-bit DEK and 96-bit nonce using AES-256-GCM.

    Returns (dek_bytes, EncryptedDocumentResult). Caller must discard dek_bytes after
    wrapping for authorized recipients and never persist it in plaintext.
    """
    dek = os.urandom(32)
    nonce = os.urandom(12)
    document_aad = json.dumps(
        {
            "v": 1,
            "document_id": document_id,
            "document_code": document_code,
            "sha256_hash": sha256_hash,
            "original_filename": original_filename,
            "file_extension": file_extension,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, document_aad.encode("utf-8"))
    encrypted_sha256 = hashlib.sha256(ciphertext).hexdigest()

    return dek, EncryptedDocumentResult(
        ciphertext=ciphertext,
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        document_aad=document_aad,
        encrypted_sha256_hash=encrypted_sha256,
    )


def wrap_dek_for_recipient(
    dek: bytes,
    *,
    recipient_encryption_public_key_b64: str,
    document_id: str,
    document_code: str,
    recipient_id: str,
    organization_id: str | None = None,
    key_id: str | None = None,
    key_version: int | None = None,
) -> WrappedDekEnvelopeResult:
    """Protect a 256-bit DEK for a recipient using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM."""
    recipient_pub_raw = base64.b64decode(recipient_encryption_public_key_b64)
    recipient_pub = X25519PublicKey.from_public_bytes(recipient_pub_raw)

    ephemeral_priv = X25519PrivateKey.generate()
    ephemeral_pub_raw = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared_secret = ephemeral_priv.exchange(recipient_pub)

    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=ephemeral_pub_raw,
        info=f"maritime-provenance-guard:dek-wrap:v1:{document_id}:{recipient_id}".encode(
            "utf-8"
        ),
    ).derive(shared_secret)

    wrap_nonce = os.urandom(12)
    aad_payload: dict[str, str | int] = {
        "v": 1,
        "document_id": document_id,
        "document_code": document_code,
        "recipient_id": recipient_id,
    }
    if organization_id is not None:
        aad_payload["organization_id"] = organization_id
    if key_id is not None:
        aad_payload["key_id"] = key_id
    if key_version is not None:
        aad_payload["key_version"] = key_version

    envelope_aad = json.dumps(
        aad_payload,
        separators=(",", ":"),
        sort_keys=True,
    )
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, envelope_aad.encode("utf-8"))

    return WrappedDekEnvelopeResult(
        ephemeral_public_key_b64=base64.b64encode(ephemeral_pub_raw).decode("ascii"),
        wrap_nonce_b64=base64.b64encode(wrap_nonce).decode("ascii"),
        wrapped_dek_b64=base64.b64encode(wrapped_dek).decode("ascii"),
        envelope_aad=envelope_aad,
    )


def unwrap_dek_for_recipient(
    *,
    recipient_x25519_private_key_b64: str,
    document_id: str,
    recipient_id: str,
    ephemeral_public_key_b64: str,
    wrap_nonce_b64: str,
    wrapped_dek_b64: str,
    envelope_aad: str,
) -> bytes:
    """Recover a 256-bit DEK using recipient X25519 private key, HKDF-SHA256, and AES-256-GCM."""
    try:
        aad_obj = json.loads(envelope_aad)
    except Exception as exc:
        raise ValueError("Invalid envelope AAD metadata.") from exc
    if isinstance(aad_obj, dict):
        if aad_obj.get("document_id") and aad_obj.get("document_id") != document_id:
            raise ValueError("Envelope AAD document_id mismatch.")
        if aad_obj.get("recipient_id") and aad_obj.get("recipient_id") != recipient_id:
            raise ValueError("Envelope AAD recipient_id mismatch.")

    priv = X25519PrivateKey.from_private_bytes(base64.b64decode(recipient_x25519_private_key_b64))
    eph_pub_raw = base64.b64decode(ephemeral_public_key_b64)
    eph_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)

    shared_secret = priv.exchange(eph_pub)
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=f"maritime-provenance-guard:dek-wrap:v1:{document_id}:{recipient_id}".encode(
            "utf-8"
        ),
    ).derive(shared_secret)

    return AESGCM(kek).decrypt(
        base64.b64decode(wrap_nonce_b64),
        base64.b64decode(wrapped_dek_b64),
        envelope_aad.encode("utf-8"),
    )


def decrypt_document_package_offline(
    *,
    recipient_x25519_private_key_b64: str,
    document_id: str,
    recipient_id: str,
    ephemeral_public_key_b64: str,
    wrap_nonce_b64: str,
    wrapped_dek_b64: str,
    envelope_aad: str,
    ciphertext_b64: str,
    encryption_nonce_b64: str,
    document_aad: str,
    expected_sha256: str,
) -> bytes:
    """Offline/client-side decryption & SHA-256 verification helper (never called with user keys on API)."""
    dek = unwrap_dek_for_recipient(
        recipient_x25519_private_key_b64=recipient_x25519_private_key_b64,
        document_id=document_id,
        recipient_id=recipient_id,
        ephemeral_public_key_b64=ephemeral_public_key_b64,
        wrap_nonce_b64=wrap_nonce_b64,
        wrapped_dek_b64=wrapped_dek_b64,
        envelope_aad=envelope_aad,
    )
    plaintext = AESGCM(dek).decrypt(
        base64.b64decode(encryption_nonce_b64),
        base64.b64decode(ciphertext_b64),
        document_aad.encode("utf-8"),
    )

    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    if not secrets.compare_digest(actual_sha256, expected_sha256):
        raise ValueError("Decrypted document SHA-256 hash mismatch.")
    return plaintext


def can_unwrap_encrypted_user_key(
    *,
    encrypted_private_keys_json: str,
    key_fingerprint: str,
) -> bool:
    """Verify whether a server-managed encrypted key bundle can be decrypted with the active KEK."""
    try:
        bundle_meta = json.loads(encrypted_private_keys_json)
        nonce = base64.b64decode(bundle_meta["nonce"])
        ciphertext = base64.b64decode(bundle_meta["ciphertext"])
        aesgcm = AESGCM(_derive_key_wrapping_key())
        plaintext = aesgcm.decrypt(nonce, ciphertext, key_fingerprint.encode("ascii"))
        keys_dict = json.loads(plaintext.decode("utf-8"))
        return bool(keys_dict.get("ed25519"))
    except (InvalidTag, KeyError, ValueError, TypeError):
        return False


def sign_with_encrypted_user_key(
    *,
    encrypted_private_keys_json: str,
    key_fingerprint: str,
    message_bytes: bytes,
) -> str:
    """Unwrap an officer's server-managed Ed25519 key in memory, sign message, and discard key."""
    bundle_meta = json.loads(encrypted_private_keys_json)
    nonce = base64.b64decode(bundle_meta["nonce"])
    ciphertext = base64.b64decode(bundle_meta["ciphertext"])
    aesgcm = AESGCM(_derive_key_wrapping_key())
    plaintext = aesgcm.decrypt(nonce, ciphertext, key_fingerprint.encode("ascii"))
    keys_dict = json.loads(plaintext.decode("utf-8"))
    ed25519_raw = base64.b64decode(keys_dict["ed25519"])
    priv = Ed25519PrivateKey.from_private_bytes(ed25519_raw)
    signature = priv.sign(message_bytes)
    return base64.b64encode(signature).decode("ascii")


def verify_ed25519_signature(
    *,
    signing_public_key_b64: str,
    message_bytes: bytes,
    signature_b64: str,
) -> bool:
    """Verify an Ed25519 signature against a Base64-encoded 32-byte public key."""
    try:
        pub_raw = base64.b64decode(signing_public_key_b64, validate=True)
        sig_raw = base64.b64decode(signature_b64, validate=True)
        if len(pub_raw) != 32 or len(sig_raw) != 64:
            return False
        pub = Ed25519PublicKey.from_public_bytes(pub_raw)
        pub.verify(sig_raw, message_bytes)
        return True
    except (InvalidSignature, ValueError):
        return False


def build_canonical_manifest_json(
    *,
    document_id: str,
    document_code: str,
    sha256_hash: str,
    encrypted_sha256_hash: str,
    recipient_ids: list[str],
    encryption_algorithm: str,
    encryption_nonce: str,
    timestamp_iso: str,
    officer_id: str,
    officer_key_fingerprint: str,
) -> str:
    return json.dumps(
        {
            "v": 1,
            "document_id": document_id,
            "document_code": document_code,
            "sha256_hash": sha256_hash,
            "encrypted_sha256_hash": encrypted_sha256_hash,
            "recipient_ids": sorted(recipient_ids),
            "encryption_algorithm": encryption_algorithm,
            "encryption_nonce": encryption_nonce,
            "timestamp": timestamp_iso,
            "officer_id": officer_id,
            "officer_key_fingerprint": officer_key_fingerprint,
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def build_canonical_receipt_json(
    *,
    event_id: str,
    document_id: str,
    recipient_id: str,
    device_identifier: str,
    device_sequence_no: int,
    document_sha256: str,
    encrypted_sha256: str,
    decryption_result: str,
    event_timestamp_iso: str,
) -> str:
    return json.dumps(
        {
            "v": 1,
            "event_id": event_id,
            "document_id": document_id,
            "recipient_id": recipient_id,
            "device_identifier": device_identifier,
            "device_sequence_no": device_sequence_no,
            "document_sha256": document_sha256,
            "encrypted_sha256": encrypted_sha256,
            "decryption_result": decryption_result,
            "event_timestamp": event_timestamp_iso,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
