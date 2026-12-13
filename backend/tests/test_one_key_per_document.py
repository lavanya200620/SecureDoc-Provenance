import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.user import KeyDocumentAssignment
from app.services.crypto_service import decrypt_document_package_offline


def _login_admin(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _register_and_verify_key(
    client: TestClient,
    rec_headers: dict[str, str],
    admin_headers: dict[str, str],
) -> tuple[dict, str]:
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
    assert reg.status_code == 201, reg.text
    ver = client.post(
        f"/api/v1/admin/keys/{reg.json()['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200, ver.text
    return ver.json(), enc_priv


def test_one_key_per_document_enforcement_and_historical_decryption(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = _login_admin(client)

    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "recipient_id": "REC-SINGLE-KEY",
            "full_name": "Single Key Tester",
            "initial_password": "RecipientStrongPassword!1",
            "status": "ACTIVE",
        },
    )
    assert rec.status_code == 201, rec.text
    rec_id = rec.json()["recipient"]["id"]

    rec_login = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": "REC-SINGLE-KEY", "password": "RecipientStrongPassword!1"},
    )
    assert rec_login.status_code == 200, rec_login.text
    rec_headers = {"Authorization": f"Bearer {rec_login.json()['access_token']}"}

    # 1. Generate KEY-A -> AVAILABLE
    key_a, priv_a = _register_and_verify_key(client, rec_headers, admin_headers)
    assert key_a["assignment_status"] == "AVAILABLE"
    assert key_a["assigned_document_id"] is None

    # 2. Upload Document A and assign KEY-A -> succeeds, KEY-A becomes ASSIGNED
    doc_a = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("doc_a.pdf", b"%PDF-1.4\nDoc A payload\n%%EOF\n", "application/pdf")},
        data={"title": "Document A"},
    ).json()

    enc_a = client.post(
        f"/api/v1/admin/documents/{doc_a['id']}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id], "key_selections": {rec_id: {"key_id": key_a["id"]}}},
    )
    assert enc_a.status_code == 200, enc_a.text

    # Verify KEY-A status in admin key list
    keys_after_a = client.get(
        f"/api/v1/admin/keys?recipient_id={rec_id}", headers=admin_headers
    ).json()
    key_a_updated = next(k for k in keys_after_a if k["id"] == key_a["id"])
    assert key_a_updated["assignment_status"] == "ASSIGNED"
    assert key_a_updated["assigned_document_id"] == doc_a["id"]

    # 3. Upload Document B and attempt to reuse KEY-A -> rejected with 409
    doc_b = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("doc_b.pdf", b"%PDF-1.4\nDoc B payload\n%%EOF\n", "application/pdf")},
        data={"title": "Document B"},
    ).json()

    reuse_attempt = client.post(
        f"/api/v1/admin/documents/{doc_b['id']}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id], "key_selections": {rec_id: {"key_id": key_a["id"]}}},
    )
    assert reuse_attempt.status_code == 409
    assert (
        "This encryption key is already assigned to another document. Generate or select a new available key."
        in reuse_attempt.json()["detail"]
    )

    # 4. DB unique constraint prevents duplicate assignment at SQL level
    db_session.add(
        KeyDocumentAssignment(
            key_id=key_a["id"],
            document_id=doc_b["id"],
            recipient_id=rec_id,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # 5. Generate KEY-B -> assign to Document B -> succeeds
    key_b, priv_b = _register_and_verify_key(client, rec_headers, admin_headers)
    assert key_b["assignment_status"] == "AVAILABLE"

    enc_b = client.post(
        f"/api/v1/admin/documents/{doc_b['id']}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id], "key_selections": {rec_id: {"key_id": key_b["id"]}}},
    )
    assert enc_b.status_code == 200, enc_b.text

    # 6. Historical Document A decrypts with priv_a and Document B decrypts with priv_b (after Admin approval)
    _req_a = client.post(
        f"/api/v1/recipient/documents/{doc_a['id']}/access-request",
        headers=rec_headers,
        json={"reason": "Key A test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req_a['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg_a = client.get(f"/api/v1/recipient/documents/{doc_a['id']}/package", headers=rec_headers).json()
    plain_a = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=priv_a,
        document_id=pkg_a["document_id"],
        recipient_id=rec_id,
        ephemeral_public_key_b64=pkg_a["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_a["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_a["envelope"]["wrapped_dek"],
        envelope_aad=pkg_a["envelope"]["envelope_aad"],
        ciphertext_b64=pkg_a["ciphertext_b64"],
        encryption_nonce_b64=pkg_a["encryption_nonce"],
        document_aad=pkg_a["document_aad"],
        expected_sha256=pkg_a["sha256_hash"],
    )
    assert b"Doc A payload" in plain_a

    _req_b = client.post(
        f"/api/v1/recipient/documents/{doc_b['id']}/access-request",
        headers=rec_headers,
        json={"reason": "Key B test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req_b['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg_b = client.get(f"/api/v1/recipient/documents/{doc_b['id']}/package", headers=rec_headers).json()
    plain_b = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=priv_b,
        document_id=pkg_b["document_id"],
        recipient_id=rec_id,
        ephemeral_public_key_b64=pkg_b["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_b["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_b["envelope"]["wrapped_dek"],
        envelope_aad=pkg_b["envelope"]["envelope_aad"],
        ciphertext_b64=pkg_b["ciphertext_b64"],
        encryption_nonce_b64=pkg_b["encryption_nonce"],
        document_aad=pkg_b["document_aad"],
        expected_sha256=pkg_b["sha256_hash"],
    )
    assert b"Doc B payload" in plain_b
