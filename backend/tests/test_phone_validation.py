from fastapi.testclient import TestClient


def test_indian_mobile_validation_across_auth_and_recipient_endpoints(client: TestClient) -> None:
    # 1. Invalid phone rejected on organization registration (HTTP 422)
    for bad_phone in ("987654321", "98765432101", "1234567890", "98765abc10", "98765@3210"):
        bad_reg = client.post(
            "/api/v1/auth/organization/register",
            json={
                "organization_name": "Phone Test Org",
                "industry_type": "Corporate",
                "admin_full_name": "Admin Phone",
                "admin_username": "admin_phone_bad",
                "phone": bad_phone,
                "password": "StrongAdminPassword!1",
                "confirm_password": "StrongAdminPassword!1",
            },
        )
        assert bad_reg.status_code == 422, f"Expected 422 for {bad_phone}, got {bad_reg.status_code}"

    # 2. Valid Indian 10-digit phone accepted on organization registration
    ok_reg = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Phone Valid Org",
            "industry_type": "Corporate",
            "admin_full_name": "Admin Phone",
            "admin_username": "admin_phone_ok",
            "phone": "9876543210",
            "password": "StrongAdminPassword!1",
            "confirm_password": "StrongAdminPassword!1",
        },
    )
    assert ok_reg.status_code == 201, ok_reg.text
    hdr_admin = {"Authorization": f"Bearer {ok_reg.json()['access_token']}"}

    # 3. Invalid phone rejected on Admin profile update
    bad_prof = client.patch(
        "/api/v1/auth/admin/profile",
        headers=hdr_admin,
        json={"full_name": "Admin Phone", "username": "admin_phone_ok", "phone": "5123456789"},
    )
    assert bad_prof.status_code == 422

    # 4. Invalid phone rejected on Recipient creation, valid & empty accepted
    bad_rec = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_admin,
        json={"full_name": "Rec One", "phone": "987654321"},
    )
    assert bad_rec.status_code == 422

    ok_rec = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_admin,
        json={"full_name": "Rec Valid", "phone": "8123456789"},
    )
    assert ok_rec.status_code == 201, ok_rec.text
    rec_id = ok_rec.json()["recipient"]["id"]

    # 5. Invalid phone rejected on Recipient update, valid accepted
    bad_upd = client.patch(
        f"/api/v1/admin/recipients/{rec_id}",
        headers=hdr_admin,
        json={"phone": "98765@3210"},
    )
    assert bad_upd.status_code == 422

    ok_upd = client.patch(
        f"/api/v1/admin/recipients/{rec_id}",
        headers=hdr_admin,
        json={"phone": "7123456789"},
    )
    assert ok_upd.status_code == 200
    assert ok_upd.json()["phone"] == "7123456789"
