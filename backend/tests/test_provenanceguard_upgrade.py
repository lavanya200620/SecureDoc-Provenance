from fastapi.testclient import TestClient


def _login_admin(client: TestClient) -> str:
    res = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_organization_setup_and_admin_profile_update(client: TestClient) -> None:
    admin_token = _login_admin(client)
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Default organization settings
    org_get = client.get("/api/v1/admin/organization", headers=headers)
    assert org_get.status_code == 200
    assert org_get.json()["setup_completed"] is False
    assert "Healthcare" in org_get.json()["industry_presets"]

    # Update to Healthcare
    org_put = client.put(
        "/api/v1/admin/organization",
        headers=headers,
        json={
            "organization_name": "Apex Medical Center",
            "industry_type": "Healthcare",
        },
    )
    assert org_put.status_code == 200
    assert org_put.json()["setup_completed"] is True
    assert org_put.json()["organization_name"] == "Apex Medical Center"
    assert "Patient Record" in org_put.json()["categories"]

    # Update Admin profile
    prof = client.patch(
        "/api/v1/auth/admin/profile",
        headers=headers,
        json={
            "full_name": "Dr. Priya Nair",
            "username": "officer_test",
            "email": "priya@apexmed.org",
            "phone": "9876543210",
            "organization": "Apex Medical Center",
            "department": "Security Compliance",
            "designation": "Chief Data Officer",
        },
    )
    assert prof.status_code == 200
    assert prof.json()["full_name"] == "Dr. Priya Nair"
    assert prof.json()["phone"] == "9876543210"
    assert prof.json()["designation"] == "Chief Data Officer"

    # Password change requires valid current password
    bad_pw = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": "WrongPassword!1", "new_password": "NewStrongPassword!2026"},
    )
    assert bad_pw.status_code == 401

    good_pw = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={
            "current_password": "OfficerStrongPassword!2026",
            "new_password": "NewStrongPassword!2026",
        },
    )
    assert good_pw.status_code == 204


def test_recipient_direct_login_edit_watermarks_and_encrypted_viewer(client: TestClient) -> None:
    admin_token = _login_admin(client)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Create two recipients with admin-assigned initial passwords
    r1 = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "recipient_id": "REC001",
            "full_name": "Alice Verma",
            "email": "alice@example.org",
            "phone": "9876500101",
            "department": "Legal",
            "designation": "Counsel",
            "initial_password": "RecipientPassword!1",
            "status": "ACTIVE",
        },
    )
    assert r1.status_code == 201, r1.text
    r1_id = r1.json()["recipient"]["id"]
    assert r1.json()["recipient"]["status"] == "ACTIVE"

    r2 = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "recipient_id": "REC002",
            "full_name": "Bob Rao",
            "email": "bob@example.org",
            "department": "Finance",
            "designation": "Auditor",
            "initial_password": "RecipientPassword!2",
            "status": "ACTIVE",
        },
    )
    assert r2.status_code == 201, r2.text
    r2_id = r2.json()["recipient"]["id"]

    # Edit recipient details
    upd = client.patch(
        f"/api/v1/admin/recipients/{r1_id}",
        headers=admin_headers,
        json={"designation": "Senior Counsel"},
    )
    assert upd.status_code == 200
    assert upd.json()["designation"] == "Senior Counsel"

    # Recipient 1 logs in directly with REC001 + admin-assigned password
    l1 = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": "REC001", "password": "RecipientPassword!1"},
    )
    assert l1.status_code == 200, l1.text
    r1_token = l1.json()["access_token"]
    r1_headers = {"Authorization": f"Bearer {r1_token}"}

    # Recipient 2 logs in
    l2 = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": "REC002", "password": "RecipientPassword!2"},
    )
    assert l2.status_code == 200, l2.text
    r2_token = l2.json()["access_token"]
    r2_headers = {"Authorization": f"Bearer {r2_token}"}

    # Recipient updates personal profile (cannot escalate permissions)
    rp = client.patch(
        "/api/v1/auth/recipient/profile",
        headers=r1_headers,
        json={
            "full_name": "Alice Verma-Updated",
            "email": "alice@example.org",
            "phone": "9876509999",
            "department": "Legal",
            "designation": "Senior Counsel",
        },
    )
    assert rp.status_code == 200
    assert rp.json()["recipient_code"] == "REC001"
    assert rp.json()["role"] == "RECIPIENT"

    # Admin uploads a valid minimal PDF and encrypts for BOTH REC001 and REC002
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        data={"title": "Q4 Audit Report", "document_type": "AUDIT", "category": "Audit Statement"},
        files={"file": ("audit.pdf", pdf_bytes, "application/pdf")},
    )
    assert up.status_code == 201, up.text
    doc_id = up.json()["id"]

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id, r2_id]},
    )
    assert enc.status_code == 200, enc.text
    detail = enc.json()
    assert detail["document"]["is_encrypted"] is True
    assert detail["document"]["key_reference_id"].startswith("KREF-")
    assert len(detail["watermarks"]) == 2
    assert detail["watermarks"][0]["watermark_id"] != detail["watermarks"][1]["watermark_id"]

    # Encrypted Data Viewer returns ciphertext preview & never exposes raw secret keys
    viewer = client.get(f"/api/v1/admin/documents/{doc_id}/encrypted-data", headers=admin_headers)
    assert viewer.status_code == 200
    vjson = viewer.json()
    assert vjson["encryption_status"] == "ENCRYPTED"
    assert vjson["key_reference_id"] == detail["document"]["key_reference_id"]
    assert vjson["ciphertext_preview_b64"] is not None

    dl = client.get(f"/api/v1/admin/documents/{doc_id}/encrypted-download", headers=admin_headers)
    assert dl.status_code == 200
    assert len(dl.content) > 0

    # Admin watermarks endpoint lists both
    wm_admin = client.get("/api/v1/admin/watermarks", headers=admin_headers)
    assert wm_admin.status_code == 200
    assert len(wm_admin.json()) == 2

    # Recipient watermarks endpoint is removed (Phase 1 privacy)
    assert client.get("/api/v1/recipient/watermarks", headers=r1_headers).status_code == 404
    assert client.get("/api/v1/recipient/watermarks", headers=r2_headers).status_code == 404

    # Recipient cannot access Admin endpoints
    assert client.get("/api/v1/admin/dashboard/stats", headers=r1_headers).status_code == 403

    # Admin & Recipient dashboard stats return real DB counts
    astats = client.get("/api/v1/admin/dashboard/stats", headers=admin_headers)
    assert astats.status_code == 200
    assert astats.json()["total_documents"] == 1
    assert astats.json()["encrypted_documents"] == 1
    assert astats.json()["total_watermarks"] == 2

    rstats = client.get("/api/v1/recipient/dashboard/stats", headers=r1_headers)
    assert rstats.status_code == 200
    assert rstats.json()["assigned_documents"] == 1
    assert rstats.json()["verified_documents"] == 1
