from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from tests.test_encrypted_data_report_pdf import _setup_user_and_doc


def test_admin_decryption_activity_tracking_exports_and_access_control(
    client: TestClient,
) -> None:
    admin_headers, rec_id, rec_headers, _priv, doc_id, doc_meta = _setup_user_and_doc(
        client, "REC-ACT-01", b"Sensitive Maritime Cargo Manifest"
    )

    # 1. Recipient reports a failed auth-tag decryption attempt
    fail_resp = client.post(
        "/api/v1/recipient/decryption-attempts",
        headers=rec_headers,
        json={
            "document_id": doc_id,
            "event_type": "AUTHENTICATION_TAG_FAILED",
            "result": "FAILED",
            "failure_category": "CIPHERTEXT_AUTH_FAILED",
            "ciphertext_integrity_verified": False,
            "authentication_verified": False,
            "detail": "Tampered GCM tag",
        },
    )
    assert fail_resp.status_code == 201, fail_resp.text

    # 2. Admin queries Decryption Activity & Key Tracking
    act = client.get("/api/v1/admin/decryption-activity", headers=admin_headers)
    assert act.status_code == 200
    body = act.json()
    assert body["summary"]["total_decryptions"] >= 1
    assert body["summary"]["failed_attempts"] >= 1
    assert body["summary"]["suspicious_events"] >= 1
    assert any(
        ev["document_code"] == doc_meta["document_code"]
        and ev["decryption_result"] == "INVALID_AUTH_TAG"
        for ev in body["events"]
    )

    # 3. Recipient cannot access global Admin Decryption Activity
    rec_forbid = client.get("/api/v1/admin/decryption-activity", headers=rec_headers)
    assert rec_forbid.status_code == 403

    # 4. CSV & PDF exports succeed
    csv_resp = client.get("/api/v1/admin/decryption-activity/export.csv", headers=admin_headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "INVALID_AUTH_TAG" in csv_resp.text

    pdf_resp = client.get("/api/v1/admin/decryption-activity/export.pdf", headers=admin_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    # 5. Document Access Control: Expiry blocks recipient access
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    pol_exp = client.patch(
        f"/api/v1/admin/documents/{doc_id}/access-policy",
        headers=admin_headers,
        json={"expires_at": past_iso, "access_revoked": False},
    )
    assert pol_exp.status_code == 200
    expired_pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers)
    assert expired_pkg.status_code == 403
    assert "expired" in expired_pkg.json()["detail"].lower()

    # 6. Clear expiry and revoke access -> blocks recipient access
    pol_rev = client.patch(
        f"/api/v1/admin/documents/{doc_id}/access-policy",
        headers=admin_headers,
        json={
            "expires_at": None,
            "access_revoked": True,
            "access_revocation_reason": "Policy breach",
        },
    )
    assert pol_rev.status_code == 200
    revoked_pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers)
    assert revoked_pkg.status_code == 403
    assert "revoked" in revoked_pkg.json()["detail"].lower()

    # 7. Unrevoke with max_access_attempts=1 (already 1 failed attempt recorded!) -> blocked
    pol_lim = client.patch(
        f"/api/v1/admin/documents/{doc_id}/access-policy",
        headers=admin_headers,
        json={"expires_at": None, "max_access_attempts": 1, "access_revoked": False},
    )
    assert pol_lim.status_code == 200
    limit_pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers)
    assert limit_pkg.status_code == 403
    assert "limit" in limit_pkg.json()["detail"].lower()
