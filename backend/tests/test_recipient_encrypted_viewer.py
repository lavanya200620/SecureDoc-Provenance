import base64

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient

from app.services.crypto_service import decrypt_document_package_offline


def _gen_keypair():
    sig_priv = ed25519.Ed25519PrivateKey.generate()
    sig_pub = base64.b64encode(
        sig_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    enc_priv = x25519.X25519PrivateKey.generate()
    enc_pub = base64.b64encode(
        enc_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    enc_priv_b64 = base64.b64encode(
        enc_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    return sig_priv, sig_pub, enc_priv_b64, enc_pub


def test_recipient_encrypted_viewer_download_isolation_and_decrypt(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Viewer Security Org",
            "industry_type": "Government",
            "admin_full_name": "Admin Viewer",
            "admin_username": "admin_viewer",
            "password": "StrongAdminPassword!1",
            "confirm_password": "StrongAdminPassword!1",
        },
    )
    assert reg.status_code == 201
    hdr_admin = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    def _setup_rec(username: str):
        rec = client.post(
            "/api/v1/admin/recipients",
            headers=hdr_admin,
            json={"full_name": f"User {username}", "username": username},
        )
        assert rec.status_code == 201
        r_data = rec.json()
        rid = r_data["recipient"]["id"]
        enroll = client.post(
            "/api/v1/auth/recipient/enroll",
            json={
                "recipient_id": r_data["recipient"]["recipient_code"],
                "temporary_credential": r_data["temporary_credential"],
                "new_password": "StrongRecipientPass!1",
            },
        )
        assert enroll.status_code == 200
        hdr_rec = {"Authorization": f"Bearer {enroll.json()['access_token']}"}

        sig_priv, sig_pub, enc_priv_b64, enc_pub = _gen_keypair()
        client.post(
            "/api/v1/recipient/devices",
            headers=hdr_rec,
            json={"device_identifier": f"dev-{username}", "device_name": "Dev", "platform": "WEB"},
        )
        pop_msg = f"KEY_REGISTER:{rid}:dev-{username}:{sig_pub}:{enc_pub}".encode("utf-8")
        pop_sig = base64.b64encode(sig_priv.sign(pop_msg)).decode("ascii")
        kr = client.post(
            "/api/v1/recipient/keys/register",
            headers=hdr_rec,
            json={
                "signing_public_key": sig_pub,
                "encryption_public_key": enc_pub,
                "device_identifier": f"dev-{username}",
                "pop_signature": pop_sig,
            },
        )
        assert kr.status_code == 201
        ver = client.post(
            f"/api/v1/admin/keys/{kr.json()['id']}/verify",
            headers=hdr_admin,
            json={"decision": "VERIFIED"},
        )
        assert ver.status_code == 200
        return rid, hdr_rec, ver.json(), enc_priv_b64

    rec_a_id, hdr_a, key_a, priv_a = _setup_rec("viewer_rec_a")
    _, hdr_b, _, _ = _setup_rec("viewer_rec_b")
    _, _, _, wrong_priv = _gen_keypair()

    plaintext_payload = b"CONFIDENTIAL_PLAINTEXT_SECRET_MARKER_XYZ"
    up = client.post(
        "/api/v1/admin/documents",
        headers=hdr_admin,
        data={"title": "Viewer Secret Doc", "document_type": "POLICY"},
        files={"file": ("secret.txt", plaintext_payload, "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    dist = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=hdr_admin,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id], "key_ids": {rec_a_id: key_a["id"]}},
    )
    assert dist.status_code == 200

    # 1. Authorized recipient inspects encrypted artifact before decryption
    viewer_res = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-viewer", headers=hdr_a
    )
    assert viewer_res.status_code == 200, viewer_res.text
    vdata = viewer_res.json()
    assert vdata["is_decrypted"] is False
    assert vdata["integrity_verified"] is True
    assert vdata["encryption_algorithm"] is None
    assert vdata["key_id"] is None
    assert vdata["key_version"] is None
    assert vdata["encryption_nonce"] is None
    assert vdata["gcm_auth_tag_hex"] is None
    assert vdata["encrypted_sha256"] is None
    assert vdata["ciphertext_preview_hex"]
    assert vdata["ciphertext_preview_b64"]
    # Never exposes plaintext, private keys, or watermark attribution metadata
    viewer_text = viewer_res.text
    assert "CONFIDENTIAL_PLAINTEXT_SECRET_MARKER_XYZ" not in viewer_text
    assert "private_key" not in viewer_text.lower()
    assert "watermark_id" not in viewer_text.lower()

    # 2. Authorized recipient downloads encrypted artifact (.enc)
    dl_res = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-download", headers=hdr_a
    )
    assert dl_res.status_code == 200
    assert b"CONFIDENTIAL_PLAINTEXT_SECRET_MARKER_XYZ" not in dl_res.content
    assert len(dl_res.content) > 16

    # 3. Another recipient (rec_b) cannot inspect or download rec_a's encrypted artifact
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc_id}/encrypted-viewer", headers=hdr_b
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc_id}/encrypted-download", headers=hdr_b
        ).status_code
        == 403
    )

    # 4. Authorized recipient requests permission & decrypts with matching historical private key
    _req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=hdr_a,
        json={"reason": "Viewer decrypt test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=hdr_admin,
        json={"decision": "APPROVED"},
    )
    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=hdr_a).json()
    pt = decrypt_document_package_offline(
        ciphertext_b64=pkg["ciphertext_b64"],
        encryption_nonce_b64=pkg["encryption_nonce"],
        document_aad=pkg["document_aad"],
        ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
        envelope_aad=pkg["envelope"]["envelope_aad"],
        recipient_x25519_private_key_b64=priv_a,
        document_id=doc_id,
        recipient_id=rec_a_id,
        expected_sha256=pkg["sha256_hash"],
    )
    assert plaintext_payload in pt

    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            ciphertext_b64=pkg["ciphertext_b64"],
            encryption_nonce_b64=pkg["encryption_nonce"],
            document_aad=pkg["document_aad"],
            ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
            envelope_aad=pkg["envelope"]["envelope_aad"],
            recipient_x25519_private_key_b64=wrong_priv,
            document_id=doc_id,
            recipient_id=rec_a_id,
            expected_sha256=pkg["sha256_hash"],
        )

    raw_ct = bytearray(base64.b64decode(pkg["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            ciphertext_b64=base64.b64encode(bytes(raw_ct)).decode("ascii"),
            encryption_nonce_b64=pkg["encryption_nonce"],
            document_aad=pkg["document_aad"],
            ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
            envelope_aad=pkg["envelope"]["envelope_aad"],
            recipient_x25519_private_key_b64=priv_a,
            document_id=doc_id,
            recipient_id=rec_a_id,
            expected_sha256=pkg["sha256_hash"],
        )
