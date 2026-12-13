from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.services.auth_service import ensure_super_admin
from tests.test_encrypted_data_report_pdf import _setup_user_and_doc


def _login_super_admin(client: TestClient, db_session: Session) -> dict[str, str]:
    ensure_super_admin(
        db_session,
        username="super_admin_privacy",
        password="SuperAdminStrongPassword!2026",
        full_name="Platform Super Admin",
        email="superadmin.privacy@test.local",
    )
    resp = client.post(
        "/api/v1/auth/super-admin/login",
        json={"username": "super_admin_privacy", "password": "SuperAdminStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_recipient_privacy_hides_crypto_metadata_and_blocks_pdf_reports(
    client: TestClient, db_session: Session
) -> None:
    admin_headers, rec_id, rec_headers, _priv, doc_id, _doc_meta = _setup_user_and_doc(
        client, "REC-PRIV-01", b"Confidential recipient privacy payload"
    )
    sa_headers = _login_super_admin(client, db_session)

    # 1. Recipient cannot download encrypted PDF report on recipient or admin routes (403)
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc_id}/encrypted-report-pdf",
            headers=rec_headers,
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf",
            headers=rec_headers,
        ).status_code
        == 403
    )

    # 2. Organization Admin and Super Admin can both download the PDF report (200)
    admin_pdf = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf?recipient_id={rec_id}",
        headers=admin_headers,
    )
    assert admin_pdf.status_code == 200
    assert admin_pdf.headers["content-type"] == "application/pdf"
    assert admin_pdf.content.startswith(b"%PDF-")

    sa_pdf = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf",
        headers=sa_headers,
    )
    assert sa_pdf.status_code == 200
    assert sa_pdf.headers["content-type"] == "application/pdf"
    assert sa_pdf.content.startswith(b"%PDF-")

    # 3. Recipient document list hides internal crypto/forensic fields while keeping user-friendly info
    docs_res = client.get("/api/v1/recipient/documents", headers=rec_headers)
    assert docs_res.status_code == 200
    docs = docs_res.json()
    assert len(docs) == 1
    doc_item = docs[0]
    assert doc_item["id"] == doc_id
    assert doc_item["title"]
    assert doc_item["original_filename"]
    assert doc_item["file_size_bytes"] > 0
    assert doc_item["sha256_hash"] is None
    assert doc_item["encrypted_sha256_hash"] is None
    assert doc_item["encryption_algorithm"] is None
    assert doc_item["key_id"] is None
    assert doc_item["key_code"] is None
    assert doc_item["key_version"] is None
    assert doc_item["watermark_id"] is None
    assert doc_item["distribution_id"] is None

    # 4. Recipient encrypted viewer hides internal crypto/envelope fields
    viewer_res = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-viewer", headers=rec_headers
    )
    assert viewer_res.status_code == 200
    v = viewer_res.json()
    for hidden_field in (
        "encrypted_sha256",
        "encryption_algorithm",
        "encryption_nonce",
        "document_aad",
        "gcm_auth_tag_hex",
        "gcm_auth_tag_b64",
        "distribution_id",
        "key_id",
        "key_code",
        "key_version",
        "recipient_key_fingerprint",
        "key_wrap_algorithm",
        "envelope_aad",
        "wrap_nonce",
    ):
        assert v[hidden_field] is None, f"{hidden_field} should be hidden from recipient"

    # 5. Recipient can still download encrypted .enc, request permission, and access package after approval
    enc_dl = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-download", headers=rec_headers
    )
    assert enc_dl.status_code == 200
    assert len(enc_dl.content) > 16

    req_res = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "Authorized operational review"},
    )
    assert req_res.status_code == 201
    req_id = req_res.json()["id"]

    # Before approval, package is blocked (403)
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers
        ).status_code
        == 403
    )

    approve_res = client.post(
        f"/api/v1/admin/access-requests/{req_id}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    assert approve_res.status_code == 200

    pkg_res = client.get(
        f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers
    )
    assert pkg_res.status_code == 200

    # 6. Recipient activity strips internal key/distribution/hash details
    act_res = client.get("/api/v1/recipient/activity", headers=rec_headers)
    assert act_res.status_code == 200
    act = act_res.json()
    for item in act["decryption_history"]:
        assert item["key_id"] is None
        assert item["key_code"] is None
        assert item["key_version"] is None
        assert item["distribution_id"] is None
    for log_item in act["account_activity"]:
        details = log_item.get("details_json") or {}
        for k in details:
            assert "sha256" not in k.lower()
            assert "watermark" not in k.lower()
            assert "nonce" not in k.lower()
            assert "ledger" not in k.lower()
