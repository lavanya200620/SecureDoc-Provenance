import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from app.services.crypto_service import (
    decrypt_document_package_offline,
    encrypt_document_bytes,
    unwrap_dek_for_recipient,
    wrap_dek_for_recipient,
)


def _gen_x25519_pair() -> tuple[str, str]:
    priv = X25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    return priv_b64, pub_b64


def test_aes_gcm_x25519_hkdf_dek_wrapping_and_isolation() -> None:
    plaintext = b"ProvenanceGuard Recipient-Specific AES-256 DEK Wrapping Test Payload"
    sha = hashlib.sha256(plaintext).hexdigest()

    dek, enc_res = encrypt_document_bytes(
        plaintext,
        document_id="doc-wrap-1",
        document_code="DOC-WRAP-1",
        sha256_hash=sha,
        original_filename="wrap-test.txt",
        file_extension="txt",
    )
    assert len(dek) == 32

    priv_a, pub_a = _gen_x25519_pair()
    priv_b, pub_b = _gen_x25519_pair()

    env_a = wrap_dek_for_recipient(
        dek,
        recipient_encryption_public_key_b64=pub_a,
        document_id="doc-wrap-1",
        document_code="DOC-WRAP-1",
        recipient_id="rec-a",
        key_id="key-a",
        key_version=1,
    )
    env_b = wrap_dek_for_recipient(
        dek,
        recipient_encryption_public_key_b64=pub_b,
        document_id="doc-wrap-1",
        document_code="DOC-WRAP-1",
        recipient_id="rec-b",
        key_id="key-b",
        key_version=1,
    )
    assert env_a.wrapped_dek_b64 != env_b.wrapped_dek_b64
    assert env_a.ephemeral_public_key_b64 != env_b.ephemeral_public_key_b64

    # Intended recipient A recovers exact DEK and decrypts document
    recovered_a = unwrap_dek_for_recipient(
        recipient_x25519_private_key_b64=priv_a,
        document_id="doc-wrap-1",
        recipient_id="rec-a",
        ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
        wrap_nonce_b64=env_a.wrap_nonce_b64,
        wrapped_dek_b64=env_a.wrapped_dek_b64,
        envelope_aad=env_a.envelope_aad,
    )
    assert recovered_a == dek

    restored = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=priv_a,
        document_id="doc-wrap-1",
        recipient_id="rec-a",
        ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
        wrap_nonce_b64=env_a.wrap_nonce_b64,
        wrapped_dek_b64=env_a.wrapped_dek_b64,
        envelope_aad=env_a.envelope_aad,
        ciphertext_b64=base64.b64encode(enc_res.ciphertext).decode("ascii"),
        encryption_nonce_b64=enc_res.nonce_b64,
        document_aad=enc_res.document_aad,
        expected_sha256=sha,
    )
    assert restored == plaintext

    # Failure when another recipient's private key is used
    with pytest.raises(InvalidTag):
        unwrap_dek_for_recipient(
            recipient_x25519_private_key_b64=priv_b,
            document_id="doc-wrap-1",
            recipient_id="rec-a",
            ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
            wrap_nonce_b64=env_a.wrap_nonce_b64,
            wrapped_dek_b64=env_a.wrapped_dek_b64,
            envelope_aad=env_a.envelope_aad,
        )

    # Failure when protected key package is modified
    tampered_dek_raw = bytearray(base64.b64decode(env_a.wrapped_dek_b64))
    tampered_dek_raw[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        unwrap_dek_for_recipient(
            recipient_x25519_private_key_b64=priv_a,
            document_id="doc-wrap-1",
            recipient_id="rec-a",
            ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
            wrap_nonce_b64=env_a.wrap_nonce_b64,
            wrapped_dek_b64=base64.b64encode(bytes(tampered_dek_raw)).decode("ascii"),
            envelope_aad=env_a.envelope_aad,
        )

    # Failure when document_id or recipient_id metadata is mismatched
    with pytest.raises(ValueError, match="document_id mismatch"):
        unwrap_dek_for_recipient(
            recipient_x25519_private_key_b64=priv_a,
            document_id="doc-other",
            recipient_id="rec-a",
            ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
            wrap_nonce_b64=env_a.wrap_nonce_b64,
            wrapped_dek_b64=env_a.wrapped_dek_b64,
            envelope_aad=env_a.envelope_aad,
        )
    with pytest.raises(ValueError, match="recipient_id mismatch"):
        unwrap_dek_for_recipient(
            recipient_x25519_private_key_b64=priv_a,
            document_id="doc-wrap-1",
            recipient_id="rec-b",
            ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
            wrap_nonce_b64=env_a.wrap_nonce_b64,
            wrapped_dek_b64=env_a.wrapped_dek_b64,
            envelope_aad=env_a.envelope_aad,
        )

    # Failure when document GCM authentication tag is invalid
    tampered_ct = bytearray(enc_res.ciphertext)
    tampered_ct[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=priv_a,
            document_id="doc-wrap-1",
            recipient_id="rec-a",
            ephemeral_public_key_b64=env_a.ephemeral_public_key_b64,
            wrap_nonce_b64=env_a.wrap_nonce_b64,
            wrapped_dek_b64=env_a.wrapped_dek_b64,
            envelope_aad=env_a.envelope_aad,
            ciphertext_b64=base64.b64encode(bytes(tampered_ct)).decode("ascii"),
            encryption_nonce_b64=enc_res.nonce_b64,
            document_aad=enc_res.document_aad,
            expected_sha256=sha,
        )


def test_key_wrapping_permission_expiry_revocation_and_ledger_audit(client: TestClient) -> None:
    admin_token = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Create & enroll recipient
    rec_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Wrap Recipient", "recipient_id": "RCP-KWRAP-01"},
    ).json()
    rec_id = rec_resp["recipient"]["id"]
    rec_token = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-KWRAP-01",
            "temporary_credential": rec_resp["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
        },
    ).json()["access_token"]
    rec_headers = {"Authorization": f"Bearer {rec_token}"}

    sig = Ed25519PrivateKey.generate()
    priv_b64, pub_b64 = _gen_x25519_pair()
    sig_pub_b64 = base64.b64encode(
        sig.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    key_reg = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={"signing_public_key": sig_pub_b64, "encryption_public_key": pub_b64},
    ).json()
    client.post(
        f"/api/v1/admin/keys/{key_reg['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )

    doc = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("kwrap.txt", b"Key-wrapped audit content", "text/plain")},
        data={"title": "Key Wrap Audit Doc"},
    ).json()
    doc_id = doc["id"]

    future_exp = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [rec_id], "expires_at": future_exp},
    )
    assert enc.status_code == 200

    # Rejected before Admin approval
    assert client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).status_code in (401, 403)

    # Request & Approve
    req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "Verify DEK recovery"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{req['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )

    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers)
    assert pkg.status_code == 200
    pkg_data = pkg.json()
    assert json.loads(pkg_data["envelope"]["envelope_aad"])["recipient_id"] == rec_id
    assert (
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=priv_b64,
            document_id=pkg_data["document_id"],
            recipient_id=rec_id,
            ephemeral_public_key_b64=pkg_data["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg_data["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg_data["envelope"]["wrapped_dek"],
            envelope_aad=pkg_data["envelope"]["envelope_aad"],
            ciphertext_b64=pkg_data["ciphertext_b64"],
            encryption_nonce_b64=pkg_data["encryption_nonce"],
            document_aad=pkg_data["document_aad"],
            expected_sha256=pkg_data["sha256_hash"],
        ).startswith(b"Key-wrapped audit content")
    )

    # Ledger recorded RECIPIENT_KEY_PACKAGE_CREATED and RECIPIENT_KEY_PACKAGE_RECOVERED
    ledger = client.get("/api/v1/admin/ledger?limit=200", headers=admin_headers).json()
    evt_types = {b["event_type"] for b in ledger["blocks"]}
    assert "RECIPIENT_KEY_PACKAGE_CREATED" in evt_types
    assert "RECIPIENT_KEY_PACKAGE_RECOVERED" in evt_types

    # Expiry blocks subsequent package recovery
    past_exp = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    client.patch(
        f"/api/v1/admin/documents/{doc_id}/access-policy",
        headers=admin_headers,
        json={"expires_at": past_exp, "access_revoked": False},
    )
    assert client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).status_code in (401, 403)

    # Clear expiry & revoke recipient -> blocked
    client.patch(
        f"/api/v1/admin/documents/{doc_id}/access-policy",
        headers=admin_headers,
        json={"expires_at": None, "access_revoked": False},
    )
    client.patch(
        f"/api/v1/admin/recipients/{rec_id}/status",
        headers=admin_headers,
        json={"status": "REVOKED"},
    )
    assert client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).status_code in (401, 403)
