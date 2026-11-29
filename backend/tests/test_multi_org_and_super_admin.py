from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.services.auth_service import ensure_super_admin


def test_organization_registration_isolation_and_super_admin(
    client: TestClient, db_session: Session
) -> None:
    ensure_super_admin(
        db_session,
        username="super_admin",
        password="SuperStrongPassword!2026",
        full_name="Platform Super Admin",
        email="superadmin@test.local",
    )

    # 1. Reserved super_admin username cannot be registered publicly
    reserved = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Fake Org",
            "industry_type": "Corporate",
            "admin_full_name": "Attacker",
            "admin_username": "super_admin",
            "password": "PasswordStrong!2026",
            "confirm_password": "PasswordStrong!2026",
        },
    )
    assert reserved.status_code == 403

    # 2. Register Organization A (Healthcare)
    reg_a = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "CareFirst Hospital",
            "industry_type": "Healthcare",
            "organization_type": "Private Enterprise",
            "department": "Medical Records",
            "admin_full_name": "Dr. Meera Nair",
            "admin_username": "meera_admin",
            "email": "meera@carefirst.org",
            "phone": "+91-9000011111",
            "password": "MeeraStrongPassword!1",
            "confirm_password": "MeeraStrongPassword!1",
        },
    )
    assert reg_a.status_code == 201, reg_a.text
    token_a = reg_a.json()["access_token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # 3. Duplicate username rejection
    dup = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Another Org",
            "industry_type": "Banking",
            "admin_full_name": "Other User",
            "admin_username": "meera_admin",
            "password": "PasswordStrong!2026",
            "confirm_password": "PasswordStrong!2026",
        },
    )
    assert dup.status_code == 409

    # 4. Register Organization B (Banking)
    reg_b = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "TrustBank Ltd",
            "industry_type": "Banking",
            "organization_type": "Private Enterprise",
            "department": "Risk Audit",
            "admin_full_name": "Rajesh Kumar",
            "admin_username": "rajesh_admin",
            "email": "rajesh@trustbank.org",
            "password": "RajeshStrongPassword!1",
            "confirm_password": "RajeshStrongPassword!1",
        },
    )
    assert reg_b.status_code == 201, reg_b.text
    token_b = reg_b.json()["access_token"]
    headers_b = {"Authorization": f"Bearer {token_b}"}

    # 5. Existing Organization Admin login & login history recording
    login_a = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "meera_admin", "password": "MeeraStrongPassword!1"},
    )
    assert login_a.status_code == 200

    # 6. Industry & Organization details persistence for Org A
    org_a = client.get("/api/v1/admin/organization", headers=headers_a)
    assert org_a.status_code == 200
    assert org_a.json()["organization_name"] == "CareFirst Hospital"
    assert org_a.json()["industry_type"] == "Healthcare"
    assert org_a.json()["setup_completed"] is True

    # 7. Org A uploads a document & creates a recipient; Org B MUST NOT see them
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    up_a = client.post(
        "/api/v1/admin/documents",
        headers=headers_a,
        data={"title": "Patient Consent Form", "document_type": "CONSENT", "category": "HIPAA Consent"},
        files={"file": ("consent.pdf", pdf_bytes, "application/pdf")},
    )
    assert up_a.status_code == 201
    doc_a_id = up_a.json()["id"]

    rec_a = client.post(
        "/api/v1/admin/recipients",
        headers=headers_a,
        json={
            "recipient_id": "HOSP001",
            "full_name": "Dr. Arjun",
            "initial_password": "RecipientStrong!1",
            "status": "ACTIVE",
        },
    )
    assert rec_a.status_code == 201
    rec_a_id = rec_a.json()["recipient"]["id"]

    # Org B lists docs/recipients -> 0; cross-org access -> 403
    assert len(client.get("/api/v1/admin/documents", headers=headers_b).json()) == 0
    assert len(client.get("/api/v1/admin/recipients", headers=headers_b).json()) == 0
    assert client.get(f"/api/v1/admin/documents/{doc_a_id}", headers=headers_b).status_code == 403
    assert client.get(f"/api/v1/admin/recipients/{rec_a_id}", headers=headers_b).status_code == 403

    # Org A dashboard stats reflect only Org A
    stats_a = client.get("/api/v1/admin/dashboard/stats", headers=headers_a)
    stats_b = client.get("/api/v1/admin/dashboard/stats", headers=headers_b)
    assert stats_a.json()["total_documents"] == 1
    assert stats_b.json()["total_documents"] == 0

    # Org Admin cannot access Super Admin endpoints
    assert client.get("/api/v1/super-admin/overview", headers=headers_a).status_code == 403
    assert client.get("/api/v1/super-admin/organizations", headers=headers_a).status_code == 403

    # 8. Super Admin login & access restrictions
    sa_login = client.post(
        "/api/v1/auth/super-admin/login",
        json={"username": "super_admin", "password": "SuperStrongPassword!2026"},
    )
    assert sa_login.status_code == 200, sa_login.text
    sa_token = sa_login.json()["access_token"]
    sa_headers = {"Authorization": f"Bearer {sa_token}"}

    # Super Admin CANNOT access private org admin document/recipient endpoints
    assert client.get("/api/v1/admin/documents", headers=sa_headers).status_code == 403
    assert client.get("/api/v1/admin/recipients", headers=sa_headers).status_code == 403

    # Super Admin CAN view overview, organizations, and login history
    sa_ov = client.get("/api/v1/super-admin/overview", headers=sa_headers)
    assert sa_ov.status_code == 200
    assert sa_ov.json()["total_organizations"] >= 2

    sa_orgs = client.get("/api/v1/super-admin/organizations", headers=sa_headers)
    assert sa_orgs.status_code == 200
    org_names = {o["organization_name"] for o in sa_orgs.json()}
    assert "CareFirst Hospital" in org_names
    assert "TrustBank Ltd" in org_names

    sa_hist = client.get("/api/v1/super-admin/login-history", headers=sa_headers)
    assert sa_hist.status_code == 200
    assert len(sa_hist.json()) >= 3
    assert all("password" not in str(row).lower() for row in sa_hist.json())
