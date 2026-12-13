import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient


def _gen_client_keypair():
    sig_priv = ed25519.Ed25519PrivateKey.generate()
    sig_pub_b64 = base64.b64encode(
        sig_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    enc_priv = x25519.X25519PrivateKey.generate()
    enc_pub_b64 = base64.b64encode(
        enc_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    return sig_priv, sig_pub_b64, enc_priv, enc_pub_b64


def test_org_scoped_recipient_login_key_management_and_privacy(client: TestClient) -> None:
    # Register two separate organizations
    reg_a = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Org Alpha",
            "industry_type": "Healthcare",
            "admin_full_name": "Admin Alpha",
            "admin_username": "admin_alpha",
            "password": "AlphaStrongPassword!1",
            "confirm_password": "AlphaStrongPassword!1",
        },
    )
    assert reg_a.status_code == 201
    org_a_id = reg_a.json()["user"]["organization_id"]
    hdr_a = {"Authorization": f"Bearer {reg_a.json()['access_token']}"}

    reg_b = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Org Beta",
            "industry_type": "Banking",
            "admin_full_name": "Admin Beta",
            "admin_username": "admin_beta",
            "password": "BetaStrongPassword!1",
            "confirm_password": "BetaStrongPassword!1",
        },
    )
    assert reg_b.status_code == 201
    org_b_id = reg_b.json()["user"]["organization_id"]
    hdr_b = {"Authorization": f"Bearer {reg_b.json()['access_token']}"}

    # Public organizations endpoint lists both
    orgs_pub = client.get("/api/v1/auth/organizations")
    assert orgs_pub.status_code == 200
    assert {o["id"] for o in orgs_pub.json()} >= {org_a_id, org_b_id}

    # Same Recipient ID "REC001" across two different organizations succeeds independently
    c_a = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_a,
        json={
            "recipient_id": "REC001",
            "full_name": "Alice OrgA",
            "initial_password": "AlicePassword!1",
            "status": "ACTIVE",
        },
    )
    assert c_a.status_code == 201, c_a.text

    c_b = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_b,
        json={
            "recipient_id": "REC001",
            "full_name": "Bob OrgB",
            "initial_password": "BobPassword!1",
            "status": "ACTIVE",
        },
    )
    assert c_b.status_code == 201, c_b.text

    # Duplicate Recipient ID within the same organization is rejected
    dup_a = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_a,
        json={
            "recipient_id": "REC001",
            "full_name": "Duplicate Alice",
            "initial_password": "AlicePassword!2",
            "status": "ACTIVE",
        },
    )
    assert dup_a.status_code == 409

    # Wrong organization fails
    wrong_org = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "organization_id": org_b_id,
            "recipient_id": "REC001",
            "password": "AlicePassword!1",
        },
    )
    assert wrong_org.status_code == 401

    # Wrong password fails
    wrong_pw = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "organization_id": org_a_id,
            "recipient_id": "REC001",
            "password": "WrongPassword!1",
        },
    )
    assert wrong_pw.status_code == 401

    # Correct organization + Recipient ID + password succeeds
    login_a = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "organization_id": org_a_id,
            "recipient_id": "REC001",
            "password": "AlicePassword!1",
            "device_identifier": "DEV-A-01",
            "device_name": "Alice Browser",
            "platform": "WEB",
        },
    )
    assert login_a.status_code == 200, login_a.text
    rec_a_id = login_a.json()["user"]["id"]
    rec_a_hdr = {"Authorization": f"Bearer {login_a.json()['access_token']}"}

    # Recipient cannot change password (Phase 1 privacy)
    pw_chg = client.post(
        "/api/v1/auth/change-password",
        headers=rec_a_hdr,
        json={"current_password": "AlicePassword!1", "new_password": "NewPassword!1"},
    )
    assert pw_chg.status_code == 403

    # Recipient cannot access watermark endpoints or forensic investigations
    assert client.get("/api/v1/recipient/watermarks", headers=rec_a_hdr).status_code == 404
    assert client.get("/api/v1/admin/watermarks", headers=rec_a_hdr).status_code == 403
    assert client.get("/api/v1/admin/investigations", headers=rec_a_hdr).status_code == 403

    # Recipient generates client-side X25519 + Ed25519 keypair and submits public key with PoP
    sig_priv, sig_pub_b64, _enc_priv, enc_pub_b64 = _gen_client_keypair()
    pop_msg = f"KEY_REGISTER:{rec_a_id}:DEV-A-01:{sig_pub_b64}:{enc_pub_b64}".encode("utf-8")
    pop_sig = base64.b64encode(sig_priv.sign(pop_msg)).decode("ascii")

    kreg = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_a_hdr,
        json={
            "signing_public_key": sig_pub_b64,
            "encryption_public_key": enc_pub_b64,
            "device_identifier": "DEV-A-01",
            "pop_signature": pop_sig,
        },
    )
    assert kreg.status_code == 201, kreg.text
    kdata = kreg.json()
    assert kdata["key_version"] == 2
    assert kdata["is_pop_verified"] is True
    assert kdata["verification_status"] == "PENDING"
    assert kdata["key_status"] == "PENDING_VERIFICATION"
    assert kdata["is_active"] is False
    assert "private" not in str(kdata).lower()

    # Recipient cannot approve their own key
    assert (
        client.post(
            f"/api/v1/admin/keys/{kdata['id']}/verify",
            headers=rec_a_hdr,
            json={"decision": "VERIFIED"},
        ).status_code
        == 403
    )

    # Public key appears in Org A Admin Dashboard, NOT in Org B Admin Dashboard
    keys_a = client.get("/api/v1/admin/keys", headers=hdr_a).json()
    keys_b = client.get("/api/v1/admin/keys", headers=hdr_b).json()
    assert any(k["id"] == kdata["id"] for k in keys_a)
    assert not any(k["id"] == kdata["id"] for k in keys_b)
    assert all("private" not in str(k).lower() for k in keys_a)
    # Older v1 key remains intact in version history
    assert any(k["key_version"] == 1 and k["verification_status"] == "VERIFIED" for k in keys_a)

    # Org B Admin cannot verify or revoke Org A's key
    assert (
        client.post(
            f"/api/v1/admin/keys/{kdata['id']}/verify",
            headers=hdr_b,
            json={"decision": "VERIFIED"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/admin/keys/{kdata['id']}/revoke",
            headers=hdr_b,
            json={"reason": "Unauthorized"},
        ).status_code
        == 403
    )

    # Pending key CANNOT be explicitly selected for encryption
    up = client.post(
        "/api/v1/admin/documents",
        headers=hdr_a,
        files={"file": ("doc.txt", b"Org Alpha secret", "text/plain")},
        data={"title": "Org Alpha Doc"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]
    enc_pending = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id], "key_ids": {rec_a_id: kdata["id"]}},
    )
    assert enc_pending.status_code == 409

    # Org A Admin manually verifies v2 key -> becomes VERIFIED & ACTIVE
    ver = client.post(
        f"/api/v1/admin/keys/{kdata['id']}/verify",
        headers=hdr_a,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200
    assert ver.json()["verification_status"] == "VERIFIED"
    assert ver.json()["key_status"] == "ACTIVE"
    assert ver.json()["verified_at"] is not None

    # Now encryption with the verified v2 key succeeds
    enc_ok = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id], "key_ids": {rec_a_id: kdata["id"]}},
    )
    assert enc_ok.status_code == 200

    # Register a v3 key and REJECT it -> cannot be used for encryption
    s3, sp3, _e3, ep3 = _gen_client_keypair()
    pop3 = base64.b64encode(
        s3.sign(f"KEY_REGISTER:{rec_a_id}:DEV-A-01:{sp3}:{ep3}".encode("utf-8"))
    ).decode("ascii")
    k3 = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_a_hdr,
        json={
            "signing_public_key": sp3,
            "encryption_public_key": ep3,
            "device_identifier": "DEV-A-01",
            "pop_signature": pop3,
        },
    ).json()
    rej = client.post(
        f"/api/v1/admin/keys/{k3['id']}/verify",
        headers=hdr_a,
        json={"decision": "REJECTED", "reason": "Unrecognized fingerprint"},
    )
    assert rej.status_code == 200
    assert rej.json()["verification_status"] == "REJECTED"
    assert rej.json()["key_status"] == "REVOKED"

    # Org A Admin can revoke v2 key, preserving version history
    rev = client.post(
        f"/api/v1/admin/keys/{kdata['id']}/revoke",
        headers=hdr_a,
        json={"reason": "Device replaced"},
    )
    assert rev.status_code == 200
    assert rev.json()["key_status"] == "REVOKED"
    assert rev.json()["is_active"] is False
