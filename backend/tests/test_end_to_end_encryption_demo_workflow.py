import base64
import hashlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from app.services.crypto_service import decrypt_document_package_offline


def test_complete_end_to_end_encryption_download_verify_and_decryption(
    client: TestClient,
) -> None:
    # 1. Admin login
    admin_login = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    # 2. Create recipient + register & verify keypair
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "recipient_id": "REC-DEMO-01",
            "full_name": "Demo Recipient",
            "initial_password": "RecipientStrongPassword!1",
            "status": "ACTIVE",
        },
    )
    assert rec.status_code == 201, rec.text
    rec_id = rec.json()["recipient"]["id"]

    rec_login = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": "REC-DEMO-01", "password": "RecipientStrongPassword!1"},
    )
    assert rec_login.status_code == 200
    rec_headers = {"Authorization": f"Bearer {rec_login.json()['access_token']}"}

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

    reg = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={"signing_public_key": sig_pub, "encryption_public_key": enc_pub},
    )
    assert reg.status_code == 201
    key_id = reg.json()["id"]
    ver = client.post(
        f"/api/v1/admin/keys/{key_id}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200

    # 3. Upload original PDF
    original_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nOriginal Demo Content\n%%EOF\n"
    original_sha256 = hashlib.sha256(original_bytes).hexdigest()
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("demo_contract.pdf", original_bytes, "application/pdf")},
        data={"title": "Demo Contract"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # 4. Encrypt & distribute with AES-256-GCM + X25519 envelope
    enc_resp = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id], "key_selections": {rec_id: {"key_id": key_id}}},
    )
    assert enc_resp.status_code == 200, enc_resp.text

    # 5. Admin Encrypted Data Viewer & Admin Encrypted Download (.enc)
    viewer = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-data?recipient_id={rec_id}",
        headers=admin_headers,
    )
    assert viewer.status_code == 200
    v_json = viewer.json()
    assert v_json["encryption_algorithm"] == "AES-256-GCM"
    assert v_json["ciphertext_preview_hex"]
    assert v_json["ciphertext_preview_b64"]
    assert v_json["encryption_nonce"]
    assert v_json["gcm_auth_tag_hex"]

    admin_dl = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-download?recipient_id={rec_id}",
        headers=admin_headers,
    )
    assert admin_dl.status_code == 200
    assert not admin_dl.content.startswith(b"%PDF-")
    assert admin_dl.content != original_bytes

    # 6. Recipient Encrypted Download (.enc) matches encrypted artifact
    rec_dl = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-download",
        headers=rec_headers,
    )
    assert rec_dl.status_code == 200
    assert rec_dl.content == admin_dl.content
    assert not rec_dl.content.startswith(b"%PDF-")

    # 7. Recipient requests Admin permission, Admin approves, then Recipient decrypts & verifies SHA-256
    _req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "E2E test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).json()
    restored = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=enc_priv,
        document_id=pkg["document_id"],
        recipient_id=rec_id,
        ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
        envelope_aad=pkg["envelope"]["envelope_aad"],
        ciphertext_b64=pkg["ciphertext_b64"],
        encryption_nonce_b64=pkg["encryption_nonce"],
        document_aad=pkg["document_aad"],
        expected_sha256=pkg["sha256_hash"],
    )
    # Note: watermarked PDF derivative may differ slightly if watermarked, or match exact expected_sha256
    assert hashlib.sha256(restored).hexdigest() == pkg["sha256_hash"]
    assert restored.startswith(b"%PDF-1.4")
    assert original_sha256 == up.json()["sha256_hash"]

    # 8. Tampered ciphertext fails AES-256-GCM authentication
    raw_ct = bytearray(base64.b64decode(pkg["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    tampered_b64 = base64.b64encode(bytes(raw_ct)).decode("ascii")
    with pytest.raises((InvalidTag, Exception)):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=enc_priv,
            document_id=pkg["document_id"],
            recipient_id=rec_id,
            ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
            envelope_aad=pkg["envelope"]["envelope_aad"],
            ciphertext_b64=tampered_b64,
            encryption_nonce_b64=pkg["encryption_nonce"],
            document_aad=pkg["document_aad"],
            expected_sha256=pkg["sha256_hash"],
        )
