from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.user import User


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_admin_login_success_and_argon2id_hash(client: TestClient, db_session: Session) -> None:
    admin = db_session.scalar(select(User).where(User.username == "officer_test"))
    assert admin is not None
    assert admin.password_hash is not None
    assert admin.password_hash.startswith("$argon2id$")

    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["user"]["role"] == "ADMIN"
    assert "password_hash" not in data["user"]


def test_admin_login_invalid_credentials(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "WrongPassword123"},
    )
    assert resp.status_code == 401


def test_no_public_registration_and_unauthorized_access(client: TestClient) -> None:
    reg = client.post("/api/v1/auth/register", json={"username": "hacker", "password": "Password123!"})
    assert reg.status_code == 404

    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/admin/recipients").status_code == 401
    assert client.get("/api/v1/recipient/profile").status_code == 401


def test_recipient_lifecycle_enrollment_role_separation_and_revocation(client: TestClient) -> None:
    admin_token = _login_admin(client)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Create recipient with explicit ID
    create_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "full_name": "Captain Elena Vance",
            "email": "elena.vance@fleet.maritime",
            "recipient_id": "RCP-PACIFIC-01",
            "vessel_or_unit": "MV Pacific Star",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    recipient_uuid = created["recipient"]["id"]
    temp_cred = created["temporary_credential"]
    assert created["recipient"]["recipient_code"] == "RCP-PACIFIC-01"
    assert created["recipient"]["status"] == "PENDING_ENROLLMENT"
    assert len(created["public_key_fingerprint"]) == 64
    assert "encrypted_private_keys" not in str(created)

    # 2. Duplicate Recipient ID rejected
    dup_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Duplicate User", "recipient_id": "RCP-PACIFIC-01"},
    )
    assert dup_resp.status_code == 409

    # 3. Auto-generated unique Recipient ID
    auto_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Port Inspector Leo"},
    )
    assert auto_resp.status_code == 201
    assert auto_resp.json()["recipient"]["recipient_code"].startswith("RCP-")

    # 4. Login before enrollment fails
    pre_login = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": "RCP-PACIFIC-01", "password": "SomePassword123"},
    )
    assert pre_login.status_code == 401

    # 5. Enrollment with wrong temporary credential fails
    bad_enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-PACIFIC-01",
            "temporary_credential": "wrong-temp-credential-value",
            "new_password": "RecipientStrongPassword!99",
        },
    )
    assert bad_enroll.status_code == 401

    # 6. Successful enrollment with device registration
    enroll_resp = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-PACIFIC-01",
            "temporary_credential": temp_cred,
            "new_password": "RecipientStrongPassword!99",
            "device_identifier": "android-pixel-01",
            "device_name": "Bridge Tablet",
            "platform": "ANDROID",
        },
    )
    assert enroll_resp.status_code == 200
    recipient_token = enroll_resp.json()["access_token"]
    recipient_headers = {"Authorization": f"Bearer {recipient_token}"}
    assert enroll_resp.json()["user"]["role"] == "RECIPIENT"

    # 7. Role separation: Recipient cannot access Admin APIs; Admin cannot access Recipient self-service
    assert client.get("/api/v1/admin/recipients", headers=recipient_headers).status_code == 403
    assert client.get("/api/v1/admin/activity", headers=recipient_headers).status_code == 403
    assert client.get("/api/v1/recipient/profile", headers=admin_headers).status_code == 403

    # 8. Recipient can access own profile and never sees private keys
    profile_resp = client.get("/api/v1/recipient/profile", headers=recipient_headers)
    assert profile_resp.status_code == 200
    profile = profile_resp.json()
    assert profile["recipient_code"] == "RCP-PACIFIC-01"
    assert len(profile["devices"]) == 1
    assert len(profile["public_keys"]) == 1
    assert "encrypted_private_keys" not in str(profile)

    # 9. Recipient login with new password works
    login_resp = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "recipient_id": "RCP-PACIFIC-01",
            "password": "RecipientStrongPassword!99",
        },
    )
    assert login_resp.status_code == 200
    second_token = login_resp.json()["access_token"]

    # 10. Deactivate -> existing token & login blocked; Reactivate -> login works again
    deact = client.patch(
        f"/api/v1/admin/recipients/{recipient_uuid}/status",
        headers=admin_headers,
        json={"status": "INACTIVE"},
    )
    assert deact.status_code == 200
    assert deact.json()["status"] == "INACTIVE"
    assert client.get("/api/v1/recipient/profile", headers={"Authorization": f"Bearer {second_token}"}).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/recipient/login",
            json={"recipient_id": "RCP-PACIFIC-01", "password": "RecipientStrongPassword!99"},
        ).status_code
        == 403
    )

    react = client.patch(
        f"/api/v1/admin/recipients/{recipient_uuid}/status",
        headers=admin_headers,
        json={"status": "ACTIVE"},
    )
    assert react.status_code == 200
    assert react.json()["status"] == "ACTIVE"

    # 11. Revoke -> permanently blocks login and cannot be reactivated
    revoke = client.patch(
        f"/api/v1/admin/recipients/{recipient_uuid}/status",
        headers=admin_headers,
        json={"status": "REVOKED"},
    )
    assert revoke.status_code == 200
    assert revoke.json()["status"] == "REVOKED"
    assert (
        client.patch(
            f"/api/v1/admin/recipients/{recipient_uuid}/status",
            headers=admin_headers,
            json={"status": "ACTIVE"},
        ).status_code
        == 409
    )
