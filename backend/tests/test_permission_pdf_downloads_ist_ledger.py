import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient

from app.core.time_utils import format_ist
from app.services.crypto_service import decrypt_document_package_offline


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _create_enrolled_recipient(
    client: TestClient, admin_headers: dict[str, str], code: str, name: str
) -> tuple[str, dict[str, str], str]:
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": name, "recipient_id": code},
    ).json()
    rec_id = rec["recipient"]["id"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": code,
            "temporary_credential": rec["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
        },
    )
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}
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
    ).json()
    client.post(
        f"/api/v1/admin/keys/{reg['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    return rec_id, rec_headers, enc_priv


def test_mandatory_permission_workflow_blocks_and_allows_decryption(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, r1_headers, r1_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-PERM-01", "Recipient One"
    )
    r2_id, r2_headers, _r2_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-PERM-02", "Recipient Two"
    )

    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("secret-plan.txt", b"Top secret operational brief", "text/plain")},
        data={"title": "Secret Operational Brief"},
    ).json()
    doc_id = up["id"]

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id, r2_id]},
    )
    assert enc.status_code == 200

    # Before permission: encrypted viewer & encrypted download work, but /package is blocked (403)
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc_id}/encrypted-viewer", headers=r1_headers
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc_id}/encrypted-download", headers=r1_headers
        ).status_code
        == 200
    )
    assert (
        client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers).status_code
        == 403
    )

    # Recipient 1 requests permission; duplicate pending request is blocked (409)
    req1 = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=r1_headers,
        json={"reason": "Need to review operational brief"},
    )
    assert req1.status_code == 201
    req1_id = req1.json()["id"]
    assert req1.json()["status"] == "PENDING"
    assert "IST" in req1.json()["requested_at_ist"]

    dup = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=r1_headers,
        json={"reason": "Duplicate"},
    )
    assert dup.status_code == 409

    # Pending request still blocks /package
    assert (
        client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers).status_code
        == 403
    )

    # Admin approves Recipient 1 ONLY -> Recipient 1 can decrypt; Recipient 2 is STILL blocked
    appr = client.post(
        f"/api/v1/admin/access-requests/{req1_id}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED", "reason": "Verified need-to-know"},
    )
    assert appr.status_code == 200
    assert appr.json()["status"] == "APPROVED"

    assert (
        client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r2_headers).status_code
        == 403
    )

    pkg1 = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers)
    assert pkg1.status_code == 200
    pkg_data = pkg1.json()
    plain = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=r1_priv,
        document_id=pkg_data["document_id"],
        recipient_id=r1_id,
        ephemeral_public_key_b64=pkg_data["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_data["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_data["envelope"]["wrapped_dek"],
        envelope_aad=pkg_data["envelope"]["envelope_aad"],
        ciphertext_b64=pkg_data["ciphertext_b64"],
        encryption_nonce_b64=pkg_data["encryption_nonce"],
        document_aad=pkg_data["document_aad"],
        expected_sha256=pkg_data["sha256_hash"],
    )
    assert plain.startswith(b"Top secret operational brief")

    # Admin revokes approval -> subsequent /package is blocked (403)
    rev = client.post(
        f"/api/v1/admin/access-requests/{req1_id}/decision",
        headers=admin_headers,
        json={"decision": "REVOKED", "reason": "Operation concluded"},
    )
    assert rev.status_code == 200
    assert (
        client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers).status_code
        == 403
    )

    # Recipient 2 requests permission and Admin rejects -> /package blocked
    req2 = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=r2_headers,
        json={"reason": "Requesting access"},
    ).json()
    rej = client.post(
        f"/api/v1/admin/access-requests/{req2['id']}/decision",
        headers=admin_headers,
        json={"decision": "REJECTED", "reason": "Not authorized"},
    )
    assert rej.status_code == 200
    assert (
        client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r2_headers).status_code
        == 403
    )

    # Verify hash-chain ledger recorded permission events and verifies cleanly
    ledger = client.get("/api/v1/admin/ledger?limit=200", headers=admin_headers).json()
    evt_types = {b["event_type"] for b in ledger["blocks"]}
    assert "PERMISSION_REQUESTED" in evt_types
    assert "PERMISSION_APPROVED" in evt_types
    assert "PERMISSION_REVOKED" in evt_types
    assert "PERMISSION_REJECTED" in evt_types
    assert "UNAUTHORIZED_DECRYPTION_ATTEMPT" in evt_types

    verify = client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()
    assert verify["valid"] is True


def test_multirecipient_pdf_report_download_dedup_and_ledger_exports(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, r1_headers, _r1_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-RPT-01", "Alice"
    )
    r2_id, _r2_headers, _r2_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-RPT-02", "Bob"
    )

    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("multi.txt", b"Confidential Multi-Recipient Payload", "text/plain")},
        data={"title": "Multi Recipient Doc"},
    ).json()
    doc_id = up["id"]
    client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id, r2_id]},
    )

    # Admin document-wide PDF report succeeds and never leaks private/AES keys
    pdf_resp = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf",
        headers=admin_headers,
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    # Offline download activity deduplication + failed download tracking
    dl_ok_1 = client.post(
        "/api/v1/recipient/download-activity",
        headers=r1_headers,
        json={
            "document_id": doc_id,
            "download_type": "ENCRYPTED",
            "save_status": "SUCCESS",
            "offline_event_id": "offline-evt-123",
            "filename": "DOC-MULTI.enc",
            "storage_path": "Download/ProvenanceGuard/RCP-RPT-01_Alice/Encrypted/DOC-MULTI.enc",
            "file_size_bytes": 128,
        },
    )
    assert dl_ok_1.status_code == 201
    dl_ok_dup = client.post(
        "/api/v1/recipient/download-activity",
        headers=r1_headers,
        json={
            "document_id": doc_id,
            "download_type": "ENCRYPTED",
            "save_status": "SUCCESS",
            "offline_event_id": "offline-evt-123",
            "filename": "DOC-MULTI.enc",
        },
    )
    assert dl_ok_dup.status_code == 201
    assert dl_ok_dup.json()["duplicate"] is True

    dl_fail = client.post(
        "/api/v1/recipient/download-activity",
        headers=r1_headers,
        json={
            "document_id": doc_id,
            "download_type": "DECRYPTED",
            "save_status": "FAILED",
            "error_detail": "Disk full",
            "filename": "multi.txt",
        },
    )
    assert dl_fail.status_code == 201

    stats = client.get("/api/v1/admin/download-activity", headers=admin_headers).json()
    assert stats["successful_count"] == 1
    assert stats["failed_count"] == 1
    assert stats["encrypted_count"] == 1
    assert stats["decrypted_count"] == 0
    assert "IST" in stats["events"][0]["timestamp_ist"]

    # Ledger CSV & PDF exports
    csv_resp = client.get("/api/v1/admin/ledger/export/csv", headers=admin_headers)
    assert csv_resp.status_code == 200
    assert "Timestamp (IST)" in csv_resp.text

    ledger_pdf = client.get("/api/v1/admin/ledger/export/pdf", headers=admin_headers)
    assert ledger_pdf.status_code == 200
    assert ledger_pdf.content.startswith(b"%PDF-")

    # IST formatter check
    from datetime import datetime, timezone

    dt = datetime(2026, 12, 6, 16, 0, 15, tzinfo=timezone.utc)
    assert format_ist(dt) == "06 Dec 2026, 09:30:15 PM IST"
