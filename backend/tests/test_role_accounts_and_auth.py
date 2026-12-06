from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.services.auth_service import ensure_super_admin


def _login_super_admin(client: TestClient, db_session: Session) -> str:
    ensure_super_admin(
        db_session,
        username="super_admin_test",
        password="SuperAdminStrongPassword!2026",
        full_name="Platform Super Admin",
        email="superadmin@test.local",
    )
    resp = client.post(
        "/api/v1/auth/super-admin/login",
        json={"username": "super_admin_test", "password": "SuperAdminStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_super_admin_org_admin_management_and_role_isolation(
    client: TestClient, db_session: Session
) -> None:
    sa_headers = {"Authorization": f"Bearer {_login_super_admin(client, db_session)}"}
    adm_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    # Ordinary Admin is blocked from Super Admin endpoints
    assert client.get("/api/v1/super-admin/organizations", headers=adm_headers).status_code == 403
    assert client.get("/api/v1/super-admin/admins", headers=adm_headers).status_code == 403
    assert client.get("/api/v1/super-admin/activity", headers=adm_headers).status_code == 403

    # Super Admin is blocked from Organization Admin endpoints
    assert client.get("/api/v1/admin/recipients", headers=sa_headers).status_code == 403

    # Admin organization & dashboard stats return 200 OK
    assert client.get("/api/v1/admin/organization", headers=adm_headers).status_code == 200
    assert client.get("/api/v1/admin/dashboard/stats", headers=adm_headers).status_code == 200

    # Super Admin creates a new Organization Admin & Organization
    created = client.post(
        "/api/v1/super-admin/admins",
        headers=sa_headers,
        json={
            "username": "org_beta_admin",
            "full_name": "Beta Admin",
            "password": "BetaAdminStrong!2026",
            "email": "beta.admin@example.com",
            "organization_name": "Beta Logistics Corp",
            "industry_type": "Corporate",
        },
    )
    assert created.status_code == 201
    beta_admin = created.json()
    assert beta_admin["username"] == "org_beta_admin"
    assert beta_admin["organization_name"] == "Beta Logistics Corp"

    # New Admin can log in and hit /admin/organization & /admin/dashboard/stats
    beta_login = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "org_beta_admin", "password": "BetaAdminStrong!2026"},
    )
    assert beta_login.status_code == 200
    beta_headers = {"Authorization": f"Bearer {beta_login.json()['access_token']}"}
    assert client.get("/api/v1/admin/organization", headers=beta_headers).status_code == 200
    assert client.get("/api/v1/admin/dashboard/stats", headers=beta_headers).status_code == 200

    # Super Admin deactivates Beta Admin -> login blocked
    deact = client.patch(
        f"/api/v1/super-admin/admins/{beta_admin['id']}/status",
        headers=sa_headers,
        json={"status": "INACTIVE"},
    )
    assert deact.status_code == 200
    assert deact.json()["status"] == "INACTIVE"
    blocked_login = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "org_beta_admin", "password": "BetaAdminStrong!2026"},
    )
    assert blocked_login.status_code in (401, 403)

    # Platform activity includes Super Admin actions
    act = client.get("/api/v1/super-admin/activity", headers=sa_headers)
    assert act.status_code == 200
    assert any(a["action"] == "SUPER_ADMIN_CREATED_ORG_ADMIN" for a in act.json())


def test_admin_provisioned_recipient_login_and_not_found_message(client: TestClient) -> None:
    adm_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    org_id = client.get("/api/v1/admin/organization", headers=adm_headers).json()["id"]

    # Non-existent recipient login returns clear message to contact Organization Admin
    missing = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "organization_id": org_id,
            "recipient_id": "DOES-NOT-EXIST",
            "password": "AnyPassword123!",
        },
    )
    assert missing.status_code == 401
    assert "contact your Organization Admin" in missing.json()["detail"]

    # Admin creates recipient with initial_password directly
    created = client.post(
        "/api/v1/admin/recipients",
        headers=adm_headers,
        json={
            "full_name": "Assigned Recipient",
            "recipient_id": "RCP-DIRECT-01",
            "initial_password": "RecipientPass!2026",
            "status": "ACTIVE",
        },
    )
    assert created.status_code == 201
    rec_id = created.json()["recipient"]["id"]

    # Recipient logs in immediately with assigned credentials
    login = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "organization_id": org_id,
            "recipient_id": "RCP-DIRECT-01",
            "password": "RecipientPass!2026",
        },
    )
    assert login.status_code == 200
    assert login.json()["user"]["role"] == "RECIPIENT"

    # Admin resets password -> old password fails, new password succeeds
    reset = client.post(
        f"/api/v1/admin/recipients/{rec_id}/reset-password",
        headers=adm_headers,
        json={"new_password": "NewRecipientPass!2026"},
    )
    assert reset.status_code == 200
    assert (
        client.post(
            "/api/v1/auth/recipient/login",
            json={
                "organization_id": org_id,
                "recipient_id": "RCP-DIRECT-01",
                "password": "RecipientPass!2026",
            },
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/recipient/login",
            json={
                "organization_id": org_id,
                "recipient_id": "RCP-DIRECT-01",
                "password": "NewRecipientPass!2026",
            },
        ).status_code
        == 200
    )
