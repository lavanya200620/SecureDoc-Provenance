import base64
import hashlib
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document, DocumentKeyEnvelope
from app.services.crypto_service import decrypt_document_package_offline


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _generate_client_keypair() -> tuple[str, str, str]:
    """Return (signing_pub_b64, encryption_pub_b64, encryption_priv_b64)."""
    sig = Ed25519PrivateKey.generate()
    enc = X25519PrivateKey.generate()
    sig_pub = base64.b64encode(
        sig.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_pub = base64.b64encode(
        enc.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_priv = base64.b64encode(
        enc.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    return sig_pub, enc_pub, enc_priv


def _create_enroll_and_register_key(
    client: TestClient, admin_headers: dict[str, str], code: str, name: str
) -> tuple[str, dict[str, str], str]:
    rec_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": name, "recipient_id": code},
    )
    assert rec_resp.status_code == 201
    rec_id = rec_resp.json()["recipient"]["id"]
    temp_cred = rec_resp.json()["temporary_credential"]

    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": code,
            "temporary_credential": temp_cred,
            "new_password": "StrongRecipientPass!99",
        },
    )
    assert enroll.status_code == 200
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}

    sig_pub, enc_pub, enc_priv = _generate_client_keypair()
    reg_key = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={"signing_public_key": sig_pub, "encryption_public_key": enc_pub},
    )
    assert reg_key.status_code == 201
    assert reg_key.json()["verification_status"] == "PENDING"
    ver = client.post(
        f"/api/v1/admin/keys/{reg_key.json()['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200
    return rec_id, rec_headers, enc_priv


def test_multi_recipient_encryption_decryption_and_plaintext_removal(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, r1_headers, r1_priv = _create_enroll_and_register_key(
        client, admin_headers, "RCP-ENC-01", "Officer One"
    )
    r2_id, r2_headers, r2_priv = _create_enroll_and_register_key(
        client, admin_headers, "RCP-ENC-02", "Officer Two"
    )
    _r3_id, r3_headers, r3_priv = _create_enroll_and_register_key(
        client, admin_headers, "RCP-ENC-03", "Unauthorized Officer"
    )

    plaintext = b"%PDF-1.7\nCONFIDENTIAL MARITIME CARGO MANIFEST 2026\n"
    expected_sha256 = hashlib.sha256(plaintext).hexdigest()

    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("cargo.pdf", plaintext, "application/pdf")},
        data={"title": "Cargo Manifest", "document_type": "BILL_OF_LADING"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]
    doc_row = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc_row is not None
    old_plain_path = Path(settings.document_storage_dir) / doc_row.storage_filename
    assert old_plain_path.is_file()

    # Encrypt and distribute to r1 and r2
    enc_resp = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id, r2_id]},
    )
    assert enc_resp.status_code == 200, enc_resp.text
    enc_body = enc_resp.json()
    assert enc_body["document"]["is_encrypted"] is True
    assert enc_body["document"]["encryption_algorithm"] == "AES-256-GCM"
    assert enc_body["document"]["sha256_hash"] == expected_sha256
    assert enc_body["document"]["encrypted_sha256_hash"] != expected_sha256
    assert len(enc_body["envelopes"]) == 2
    assert "wrapped_dek" not in str(enc_body)  # Admin summary does not expose key material

    # Plaintext file must be removed from server storage; only .enc exists
    assert not old_plain_path.exists()
    db_session.refresh(doc_row)
    enc_path = Path(settings.document_storage_dir) / doc_row.storage_filename
    assert enc_path.is_file()
    assert plaintext not in enc_path.read_bytes()

    # Both r1 and r2 request & receive Admin approval, then fetch package & decrypt offline
    for rec_id, headers, priv in [(r1_id, r1_headers, r1_priv), (r2_id, r2_headers, r2_priv)]:
        _req = client.post(
            f"/api/v1/recipient/documents/{doc_id}/access-request",
            headers=headers,
            json={"reason": "Decryption test"},
        ).json()
        client.post(
            f"/api/v1/admin/access-requests/{_req['id']}/decision",
            headers=admin_headers,
            json={"decision": "APPROVED"},
        )
        pkg_resp = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=headers)
        assert pkg_resp.status_code == 200
        pkg = pkg_resp.json()
        env = pkg["envelope"]
        decrypted = decrypt_document_package_offline(
            recipient_x25519_private_key_b64=priv,
            document_id=pkg["document_id"],
            recipient_id=rec_id,
            ephemeral_public_key_b64=env["ephemeral_public_key"],
            wrap_nonce_b64=env["wrap_nonce"],
            wrapped_dek_b64=env["wrapped_dek"],
            envelope_aad=env["envelope_aad"],
            ciphertext_b64=pkg["ciphertext_b64"],
            encryption_nonce_b64=pkg["encryption_nonce"],
            document_aad=pkg["document_aad"],
            expected_sha256=pkg["sha256_hash"],
        )
        assert decrypted.startswith(plaintext)
        assert "watermark_status" not in pkg
        assert "watermark_id" not in pkg

    # Unauthorized recipient r3 is rejected (403)
    assert client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r3_headers).status_code == 403

    # Wrong private key fails AES-GCM authentication
    pkg1 = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers).json()
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=r3_priv,
            document_id=pkg1["document_id"],
            recipient_id=r1_id,
            ephemeral_public_key_b64=pkg1["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg1["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg1["envelope"]["wrapped_dek"],
            envelope_aad=pkg1["envelope"]["envelope_aad"],
            ciphertext_b64=pkg1["ciphertext_b64"],
            encryption_nonce_b64=pkg1["encryption_nonce"],
            document_aad=pkg1["document_aad"],
            expected_sha256=pkg1["sha256_hash"],
        )

    # Modified ciphertext fails AES-GCM authentication
    raw_ct = bytearray(base64.b64decode(pkg1["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=r1_priv,
            document_id=pkg1["document_id"],
            recipient_id=r1_id,
            ephemeral_public_key_b64=pkg1["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg1["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg1["envelope"]["wrapped_dek"],
            envelope_aad=pkg1["envelope"]["envelope_aad"],
            ciphertext_b64=base64.b64encode(bytes(raw_ct)).decode("ascii"),
            encryption_nonce_b64=pkg1["encryption_nonce"],
            document_aad=pkg1["document_aad"],
            expected_sha256=pkg1["sha256_hash"],
        )

    # Modified key-envelope fails AES-GCM authentication
    raw_wrap = bytearray(base64.b64decode(pkg1["envelope"]["wrapped_dek"]))
    raw_wrap[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=r1_priv,
            document_id=pkg1["document_id"],
            recipient_id=r1_id,
            ephemeral_public_key_b64=pkg1["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg1["envelope"]["wrap_nonce"],
            wrapped_dek_b64=base64.b64encode(bytes(raw_wrap)).decode("ascii"),
            envelope_aad=pkg1["envelope"]["envelope_aad"],
            ciphertext_b64=pkg1["ciphertext_b64"],
            encryption_nonce_b64=pkg1["encryption_nonce"],
            document_aad=pkg1["document_aad"],
            expected_sha256=pkg1["sha256_hash"],
        )

    # SHA-256 mismatch detection
    with pytest.raises(ValueError, match="SHA-256"):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=r1_priv,
            document_id=pkg1["document_id"],
            recipient_id=r1_id,
            ephemeral_public_key_b64=pkg1["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg1["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg1["envelope"]["wrapped_dek"],
            envelope_aad=pkg1["envelope"]["envelope_aad"],
            ciphertext_b64=pkg1["ciphertext_b64"],
            encryption_nonce_b64=pkg1["encryption_nonce"],
            document_aad=pkg1["document_aad"],
            expected_sha256="0" * 64,
        )

    # Revoked recipient rejection
    revoke = client.patch(
        f"/api/v1/admin/recipients/{r2_id}/status",
        headers=admin_headers,
        json={"status": "REVOKED"},
    )
    assert revoke.status_code == 200
    assert client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r2_headers).status_code in (401, 403)

    # Nonce uniqueness across documents & envelopes
    up2 = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("second.txt", b"Second manifest", "text/plain")},
        data={"title": "Second Manifest"},
    )
    doc2_id = up2.json()["id"]
    enc2 = client.post(
        f"/api/v1/admin/documents/{doc2_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id]},
    ).json()
    assert enc2["document"]["encryption_nonce"] != enc_body["document"]["encryption_nonce"]

    envelopes = db_session.scalars(select(DocumentKeyEnvelope)).all()
    wrap_nonces = [e.wrap_nonce for e in envelopes]
    assert len(wrap_nonces) == len(set(wrap_nonces))
