import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient

from app.services.crypto_service import decrypt_document_package_offline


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
    enc_priv_b64 = base64.b64encode(
        enc_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    return sig_priv, sig_pub_b64, enc_priv_b64, enc_pub_b64


def _register_org(client: TestClient, org_name: str, username: str) -> tuple[str, dict[str, str]]:
    res = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": org_name,
            "industry_type": "Government",
            "admin_full_name": f"Admin {username}",
            "admin_username": username,
            "password": "StrongAdminPassword!1",
            "confirm_password": "StrongAdminPassword!1",
        },
    )
    assert res.status_code == 201, res.text
    data = res.json()
    return data["user"]["organization_id"], {"Authorization": f"Bearer {data['access_token']}"}


def _create_and_login_recipient(
    client: TestClient, hdr_admin: dict[str, str], org_id: str, username: str
) -> tuple[str, dict[str, str]]:
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_admin,
        json={
            "full_name": f"Recipient {username}",
            "username": username,
            "email": f"{username}@example.org",
            "department": "Operations",
            "designation": "Analyst",
        },
    )
    assert rec.status_code == 201, rec.text
    rec_data = rec.json()
    rec_id = rec_data["recipient"]["id"]
    rec_code = rec_data["recipient"]["recipient_code"]
    temp_cred = rec_data["temporary_credential"]

    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": rec_code,
            "temporary_credential": temp_cred,
            "new_password": "StrongRecipientPassword!1",
        },
    )
    assert enroll.status_code == 200, enroll.text
    return rec_id, {"Authorization": f"Bearer {enroll.json()['access_token']}"}


def _register_and_verify_key(
    client: TestClient,
    hdr_rec: dict[str, str],
    hdr_admin: dict[str, str],
    rec_id: str,
    device_ident: str,
):
    sig_priv, sig_pub, enc_priv_b64, enc_pub = _gen_client_keypair()
    dev = client.post(
        "/api/v1/recipient/devices",
        headers=hdr_rec,
        json={"device_identifier": device_ident, "device_name": "Workstation", "platform": "WEB"},
    )
    assert dev.status_code == 201, dev.text

    pop_msg = f"KEY_REGISTER:{rec_id}:{device_ident}:{sig_pub}:{enc_pub}".encode("utf-8")
    pop_sig = base64.b64encode(sig_priv.sign(pop_msg)).decode("ascii")

    reg_key = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdr_rec,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": device_ident,
            "pop_signature": pop_sig,
        },
    )
    assert reg_key.status_code == 201, reg_key.text
    key_obj = reg_key.json()
    assert key_obj["key_status"] == "PENDING_VERIFICATION"

    ver = client.post(
        f"/api/v1/admin/keys/{key_obj['id']}/verify",
        headers=hdr_admin,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200, ver.text
    assert ver.json()["key_status"] == "ACTIVE"
    return ver.json(), enc_priv_b64


def test_key_lifecycle_aad_rotation_compromise_and_reports(client: TestClient) -> None:
    org_a_id, hdr_a = _register_org(client, "Org Lifecycle Alpha", "admin_life_a")
    org_b_id, hdr_b = _register_org(client, "Org Lifecycle Beta", "admin_life_b")

    rec_id, hdr_rec = _create_and_login_recipient(client, hdr_a, org_a_id, "rec_life_1")

    # Retire any initial server-provisioned key so only client keys are active
    existing_keys = client.get(
        f"/api/v1/admin/keys?recipient_id={rec_id}", headers=hdr_a
    ).json()
    for ek in existing_keys:
        if ek["key_status"] == "ACTIVE":
            client.post(
                f"/api/v1/admin/keys/{ek['id']}/retire",
                headers=hdr_a,
                json={"reason": "Replacing with client-managed key"},
            )

    # 1. Register first client key (PENDING_VERIFICATION) -> Verify (ACTIVE)
    key_v1, enc_priv_v1 = _register_and_verify_key(client, hdr_rec, hdr_a, rec_id, "dev-life-01")
    v1_num = key_v1["key_version"]
    assert v1_num >= 1

    # Duplicate fingerprint rejected cleanly with 409
    dup = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdr_rec,
        json={
            "signing_public_key": key_v1["signing_public_key"],
            "encryption_public_key": key_v1["encryption_public_key"],
        },
    )
    assert dup.status_code == 409

    # 2. Upload & distribute document using v1
    upload1 = client.post(
        "/api/v1/admin/documents",
        headers=hdr_a,
        data={"title": "Lifecycle Policy Doc 1", "document_type": "POLICY", "category": "Security"},
        files={"file": ("policy1.txt", b"Top secret policy v1 content", "text/plain")},
    )
    assert upload1.status_code == 201, upload1.text
    doc1_id = upload1.json()["id"]

    dist1 = client.post(
        f"/api/v1/admin/documents/{doc1_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    )
    assert dist1.status_code == 200, dist1.text

    # 3. Verify envelope AAD binds organization_id, document_id, recipient_id, key_id, key_version
    _req = client.post(
        f"/api/v1/recipient/documents/{doc1_id}/access-request",
        headers=hdr_rec,
        json={"reason": "Key lifecycle test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=hdr_a,
        json={"decision": "APPROVED"},
    )
    pkg = client.get(f"/api/v1/recipient/documents/{doc1_id}/package", headers=hdr_rec)
    assert pkg.status_code == 200, pkg.text
    pkg_data = pkg.json()
    aad_dict = json.loads(pkg_data["envelope"]["envelope_aad"])
    assert aad_dict["organization_id"] == org_a_id
    assert aad_dict["document_id"] == doc1_id
    assert aad_dict["recipient_id"] == rec_id
    assert aad_dict["key_id"] == key_v1["id"]
    assert aad_dict["key_version"] == v1_num

    # Offline decryption succeeds with v1 private key
    pt = decrypt_document_package_offline(
        ciphertext_b64=pkg_data["ciphertext_b64"],
        encryption_nonce_b64=pkg_data["encryption_nonce"],
        document_aad=pkg_data["document_aad"],
        ephemeral_public_key_b64=pkg_data["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_data["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_data["envelope"]["wrapped_dek"],
        envelope_aad=pkg_data["envelope"]["envelope_aad"],
        recipient_x25519_private_key_b64=enc_priv_v1,
        document_id=doc1_id,
        recipient_id=rec_id,
        expected_sha256=pkg_data["sha256_hash"],
    )
    assert b"Top secret policy v1 content" in pt

    # 4. Key-to-document mapping endpoint shows doc1 mapped to key_v1
    mapped = client.get(f"/api/v1/admin/keys/{key_v1['id']}/documents", headers=hdr_a)
    assert mapped.status_code == 200
    assert len(mapped.json()) == 1
    assert mapped.json()[0]["document_id"] == doc1_id
    assert mapped.json()[0]["key_version"] == v1_num

    # 5. Rotate key: register next key, verify it, retire previous -> old mapping preserved
    key_v2, enc_priv_v2 = _register_and_verify_key(client, hdr_rec, hdr_a, rec_id, "dev-life-01")
    v2_num = key_v2["key_version"]
    assert v2_num == v1_num + 1

    retire_v1 = client.post(
        f"/api/v1/admin/keys/{key_v1['id']}/retire",
        headers=hdr_a,
        json={"reason": "Scheduled quarterly key rotation"},
    )
    assert retire_v1.status_code == 200
    assert retire_v1.json()["key_status"] == "RETIRED"
    assert retire_v1.json()["is_active"] is False

    # Retired key cannot be reactivated
    reactivate = client.post(
        f"/api/v1/admin/keys/{key_v1['id']}/verify",
        headers=hdr_a,
        json={"decision": "VERIFIED"},
    )
    assert reactivate.status_code == 409

    # 6. Upload & distribute doc2 -> automatically uses v2
    upload2 = client.post(
        "/api/v1/admin/documents",
        headers=hdr_a,
        data={"title": "Lifecycle Policy Doc 2", "document_type": "POLICY", "category": "Security"},
        files={"file": ("policy2.txt", b"Confidential policy v2 content", "text/plain")},
    )
    assert upload2.status_code == 201
    doc2_id = upload2.json()["id"]

    dist2 = client.post(
        f"/api/v1/admin/documents/{doc2_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    )
    assert dist2.status_code == 200

    # 7. Cross-organization admin cannot access or compromise org A's key
    cross_comp = client.post(
        f"/api/v1/admin/keys/{key_v2['id']}/compromise",
        headers=hdr_b,
        json={"reason": "Cross org attempt", "confirm_compromise": True},
    )
    assert cross_comp.status_code == 403

    # 8. Report key_v2 as COMPROMISED
    comp = client.post(
        f"/api/v1/admin/keys/{key_v2['id']}/compromise",
        headers=hdr_a,
        json={"reason": "Laptop stolen during travel", "confirm_compromise": True},
    )
    assert comp.status_code == 200, comp.text
    inc = comp.json()
    assert inc["severity"] == "CRITICAL"
    assert inc["affected_document_count"] == 1
    assert doc2_id in inc["affected_document_ids"]
    assert "cannot be remotely un-decrypted" in inc["limitation_notice"]

    # Compromised key envelope is deactivated -> recipient cannot fetch doc2 package via compromised envelope
    pkg2_blocked = client.get(f"/api/v1/recipient/documents/{doc2_id}/package", headers=hdr_rec)
    assert pkg2_blocked.status_code in (403, 404)

    # Cannot distribute new doc3 when recipient has no ACTIVE verified key
    upload3 = client.post(
        "/api/v1/admin/documents",
        headers=hdr_a,
        data={"title": "Lifecycle Policy Doc 3", "document_type": "POLICY", "category": "Security"},
        files={"file": ("policy3.txt", b"Confidential policy v3 content", "text/plain")},
    )
    assert upload3.status_code == 201
    doc3_id = upload3.json()["id"]

    dist3_blocked = client.post(
        f"/api/v1/admin/documents/{doc3_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    )
    assert dist3_blocked.status_code == 409

    # 9. Register & verify replacement key v3, then evaluate/redistribute incident
    key_v3, _ = _register_and_verify_key(client, hdr_rec, hdr_a, rec_id, "dev-life-01")
    v3_num = key_v3["key_version"]
    assert v3_num == v2_num + 1

    redisp = client.post(
        f"/api/v1/admin/key-incidents/{inc['id']}/redistribute",
        headers=hdr_a,
    )
    assert redisp.status_code == 200, redisp.text
    assert redisp.json()["replacement_key_id"] == key_v3["id"]

    # 10. Recipient key history shows all versions + associated docs, NO private keys or watermark IDs
    rec_hist = client.get("/api/v1/recipient/keys/history", headers=hdr_rec)
    assert rec_hist.status_code == 200, rec_hist.text
    hist_text = rec_hist.text
    assert "private_key" not in hist_text.lower()
    assert "watermark_id" not in hist_text.lower()
    versions = {item["key_version"]: item for item in rec_hist.json()}
    assert versions[v1_num]["key_status"] == "RETIRED"
    assert versions[v2_num]["key_status"] == "COMPROMISED"
    assert versions[v3_num]["key_status"] == "ACTIVE"
    assert len(versions[v1_num]["associated_documents"]) == 1
    assert len(versions[v2_num]["associated_documents"]) == 1

    # 11. Downloadable PDF, CSV, JSON reports for key lifecycle & incidents
    for endpoint in (
        "/api/v1/admin/reports/key-lifecycle/export/pdf",
        "/api/v1/admin/reports/key-lifecycle/export/csv",
        "/api/v1/admin/reports/key-lifecycle/export/json",
        "/api/v1/admin/reports/key-incidents/export/pdf",
        "/api/v1/admin/reports/key-incidents/export/csv",
        "/api/v1/admin/reports/key-incidents/export/json",
    ):
        r = client.get(endpoint, headers=hdr_a)
        assert r.status_code == 200, f"Failed {endpoint}: {r.text}"
        assert len(r.content) > 20
        assert "private_key" not in r.text.lower()
