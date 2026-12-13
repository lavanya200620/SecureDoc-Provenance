import base64

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient

from app.services.crypto_service import decrypt_document_package_offline


def _gen_keypair():
    sig_priv = ed25519.Ed25519PrivateKey.generate()
    sig_pub = base64.b64encode(
        sig_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    enc_priv = x25519.X25519PrivateKey.generate()
    enc_pub = base64.b64encode(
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
    return sig_priv, sig_pub, enc_priv_b64, enc_pub


def _register_org(client: TestClient, org_name: str, username: str) -> tuple[str, dict[str, str]]:
    res = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": org_name,
            "industry_type": "Corporate",
            "admin_full_name": f"Admin {username}",
            "admin_username": username,
            "password": "StrongAdminPassword!1",
            "confirm_password": "StrongAdminPassword!1",
        },
    )
    assert res.status_code == 201, res.text
    d = res.json()
    return d["user"]["organization_id"], {"Authorization": f"Bearer {d['access_token']}"}


def _create_enrolled_recipient(
    client: TestClient, hdr_admin: dict[str, str], username: str
) -> tuple[str, dict[str, str]]:
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=hdr_admin,
        json={
            "full_name": f"User {username}",
            "username": username,
            "email": f"{username}@example.org",
        },
    )
    assert rec.status_code == 201, rec.text
    r_data = rec.json()
    rec_id = r_data["recipient"]["id"]
    rec_code = r_data["recipient"]["recipient_code"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": rec_code,
            "temporary_credential": r_data["temporary_credential"],
            "new_password": "StrongRecipientPass!1",
        },
    )
    assert enroll.status_code == 200, enroll.text
    return rec_id, {"Authorization": f"Bearer {enroll.json()['access_token']}"}


def _register_key(
    client: TestClient,
    hdr_rec: dict[str, str],
    hdr_admin: dict[str, str],
    rec_id: str,
    device_ident: str,
    verify: bool = True,
):
    sig_priv, sig_pub, enc_priv_b64, enc_pub = _gen_keypair()
    client.post(
        "/api/v1/recipient/devices",
        headers=hdr_rec,
        json={"device_identifier": device_ident, "device_name": "Device", "platform": "WEB"},
    )
    pop_msg = f"KEY_REGISTER:{rec_id}:{device_ident}:{sig_pub}:{enc_pub}".encode("utf-8")
    pop_sig = base64.b64encode(sig_priv.sign(pop_msg)).decode("ascii")
    reg = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdr_rec,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": device_ident,
            "pop_signature": pop_sig,
        },
    )
    assert reg.status_code == 201, reg.text
    key_obj = reg.json()
    if verify:
        ver = client.post(
            f"/api/v1/admin/keys/{key_obj['id']}/verify",
            headers=hdr_admin,
            json={"decision": "VERIFIED"},
        )
        assert ver.status_code == 200, ver.text
        key_obj = ver.json()
    return key_obj, enc_priv_b64


def test_recipient_sections_and_per_recipient_key_version_selection(client: TestClient) -> None:
    _, hdr_a = _register_org(client, "Org MultiKey Alpha", "admin_mk_a")
    _, hdr_b = _register_org(client, "Org MultiKey Beta", "admin_mk_b")

    rec_a_id, hdr_rec_a = _create_enrolled_recipient(client, hdr_a, "rec_mk_a")
    rec_b_id, hdr_rec_b = _create_enrolled_recipient(client, hdr_a, "rec_mk_b")
    rec_other_org_id, hdr_rec_other = _create_enrolled_recipient(client, hdr_b, "rec_mk_other")

    # Multiple key versions for Rec A and Rec B
    key_a_1, priv_a_1 = _register_key(client, hdr_rec_a, hdr_a, rec_a_id, "dev-a1", verify=True)
    key_a_2, priv_a_2 = _register_key(client, hdr_rec_a, hdr_a, rec_a_id, "dev-a1", verify=True)
    key_a_pending, _ = _register_key(client, hdr_rec_a, hdr_a, rec_a_id, "dev-a1", verify=False)
    key_a_retired, _ = _register_key(client, hdr_rec_a, hdr_a, rec_a_id, "dev-a1", verify=True)
    client.post(
        f"/api/v1/admin/keys/{key_a_retired['id']}/retire",
        headers=hdr_a,
        json={"reason": "Rotated out"},
    )
    key_a_revoked, _ = _register_key(client, hdr_rec_a, hdr_a, rec_a_id, "dev-a1", verify=True)
    client.post(
        f"/api/v1/admin/keys/{key_a_revoked['id']}/revoke",
        headers=hdr_a,
        json={"reason": "Revoked"},
    )
    key_a_comp, _ = _register_key(client, hdr_rec_a, hdr_a, rec_a_id, "dev-a1", verify=True)
    client.post(
        f"/api/v1/admin/keys/{key_a_comp['id']}/compromise",
        headers=hdr_a,
        json={"reason": "Device lost", "confirm_compromise": True},
    )

    key_b_1, priv_b_1 = _register_key(client, hdr_rec_b, hdr_a, rec_b_id, "dev-b1", verify=True)
    key_b_2, priv_b_2 = _register_key(client, hdr_rec_b, hdr_a, rec_b_id, "dev-b1", verify=True)
    key_other_org, _ = _register_key(
        client, hdr_rec_other, hdr_b, rec_other_org_id, "dev-o1", verify=True
    )

    # Upload doc1
    up1 = client.post(
        "/api/v1/admin/documents",
        headers=hdr_a,
        data={"title": "Multi-Key Contract", "document_type": "CONTRACT"},
        files={"file": ("contract.txt", b"Signed multi-key contract bytes", "text/plain")},
    )
    assert up1.status_code == 201
    doc1_id = up1.json()["id"]

    # Backend must reject pending, retired, revoked, compromised, cross-recipient, cross-org, and altered key_selections
    for bad_key in (key_a_pending, key_a_retired, key_a_revoked, key_a_comp):
        res = client.post(
            f"/api/v1/admin/documents/{doc1_id}/encrypt",
            headers=hdr_a,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id], "key_ids": {rec_a_id: bad_key["id"]}},
        )
        assert res.status_code == 409, f"Expected 409 for {bad_key['key_status']}: {res.text}"

    # Cross-recipient key rejected
    cross_rec = client.post(
        f"/api/v1/admin/documents/{doc1_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id], "key_ids": {rec_a_id: key_b_1["id"]}},
    )
    assert cross_rec.status_code == 403

    # Cross-organization recipient rejected
    cross_org = client.post(
        f"/api/v1/admin/documents/{doc1_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", 
            "recipient_ids": [rec_other_org_id],
            "key_ids": {rec_other_org_id: key_other_org["id"]},
        },
    )
    assert cross_org.status_code == 403

    # Altered key_version / fingerprint rejected
    altered = client.post(
        f"/api/v1/admin/documents/{doc1_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", 
            "recipient_ids": [rec_a_id],
            "key_selections": {
                rec_a_id: {
                    "key_id": key_a_1["id"],
                    "key_version": 999,
                    "key_fingerprint": key_a_1["key_fingerprint"],
                }
            },
        },
    )
    assert altered.status_code == 409

    # Valid independent per-recipient key selection: Rec A -> key_a_1, Rec B -> key_b_2
    ok_dist = client.post(
        f"/api/v1/admin/documents/{doc1_id}/encrypt",
        headers=hdr_a,
        json={"expires_at": "2099-12-31T18:00:00Z", 
            "recipient_ids": [rec_a_id, rec_b_id],
            "key_ids": {rec_a_id: key_a_1["id"], rec_b_id: key_b_2["id"]},
            "key_selections": {
                rec_a_id: {
                    "key_id": key_a_1["id"],
                    "key_version": key_a_1["key_version"],
                    "key_fingerprint": key_a_1["key_fingerprint"],
                },
                rec_b_id: {
                    "key_id": key_b_2["id"],
                    "key_version": key_b_2["key_version"],
                    "key_fingerprint": key_b_2["key_fingerprint"],
                },
            },
        },
    )
    assert ok_dist.status_code == 200, ok_dist.text
    dists = {d["recipient_id"]: d for d in ok_dist.json()["distributions"]}
    assert dists[rec_a_id]["key_id"] == key_a_1["id"]
    assert dists[rec_a_id]["key_version"] == key_a_1["key_version"]
    assert dists[rec_b_id]["key_id"] == key_b_2["id"]
    assert dists[rec_b_id]["key_version"] == key_b_2["key_version"]

    # Rotate Rec A's key_a_1 -> RETIRED; historical distribution must STILL reference key_a_1
    client.post(
        f"/api/v1/admin/keys/{key_a_1['id']}/retire",
        headers=hdr_a,
        json={"reason": "Post-distribution rotation"},
    )
    docs_a = client.get("/api/v1/recipient/documents", headers=hdr_rec_a)
    assert docs_a.status_code == 200
    assert len(docs_a.json()) == 1
    assert docs_a.json()[0]["key_id"] is None
    assert docs_a.json()[0]["key_version"] is None
    admin_doc = client.get(f"/api/v1/admin/documents/{doc1_id}", headers=hdr_a).json()
    assert any(
        d["recipient_id"] == rec_a_id
        and d["key_id"] == key_a_1["id"]
        and d["key_version"] == key_a_1["key_version"]
        for d in admin_doc["distributions"]
    )

    # Package retrieval must NOT create a false successful decryption record
    _req = client.post(
        f"/api/v1/recipient/documents/{doc1_id}/access-request",
        headers=hdr_rec_a,
        json={"reason": "Section test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=hdr_a,
        json={"decision": "APPROVED"},
    )
    pkg_a = client.get(f"/api/v1/recipient/documents/{doc1_id}/package", headers=hdr_rec_a)
    assert pkg_a.status_code == 200
    pkg_a_data = pkg_a.json()
    assert pkg_a_data["envelope"]["key_id"] == key_a_1["id"]
    assert pkg_a_data["envelope"]["key_version"] == key_a_1["key_version"]

    act_before = client.get("/api/v1/recipient/activity", headers=hdr_rec_a).json()
    assert len(act_before["decryption_history"]) == 0
    assert any(ev["action"] == "DOCUMENT_PACKAGE_FETCHED" for ev in act_before["account_activity"])

    # Historical decryption succeeds with exact key (priv_a_1), fails with wrong key (priv_a_2), corrupted ciphertext, or altered AAD
    pt = decrypt_document_package_offline(
        ciphertext_b64=pkg_a_data["ciphertext_b64"],
        encryption_nonce_b64=pkg_a_data["encryption_nonce"],
        document_aad=pkg_a_data["document_aad"],
        ephemeral_public_key_b64=pkg_a_data["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_a_data["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_a_data["envelope"]["wrapped_dek"],
        envelope_aad=pkg_a_data["envelope"]["envelope_aad"],
        recipient_x25519_private_key_b64=priv_a_1,
        document_id=doc1_id,
        recipient_id=rec_a_id,
        expected_sha256=pkg_a_data["sha256_hash"],
    )
    assert b"Signed multi-key contract bytes" in pt

    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            ciphertext_b64=pkg_a_data["ciphertext_b64"],
            encryption_nonce_b64=pkg_a_data["encryption_nonce"],
            document_aad=pkg_a_data["document_aad"],
            ephemeral_public_key_b64=pkg_a_data["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg_a_data["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg_a_data["envelope"]["wrapped_dek"],
            envelope_aad=pkg_a_data["envelope"]["envelope_aad"],
            recipient_x25519_private_key_b64=priv_a_2,
            document_id=doc1_id,
            recipient_id=rec_a_id,
            expected_sha256=pkg_a_data["sha256_hash"],
        )

    # Corrupted ciphertext fails
    raw_ct = bytearray(base64.b64decode(pkg_a_data["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            ciphertext_b64=base64.b64encode(bytes(raw_ct)).decode("ascii"),
            encryption_nonce_b64=pkg_a_data["encryption_nonce"],
            document_aad=pkg_a_data["document_aad"],
            ephemeral_public_key_b64=pkg_a_data["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg_a_data["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg_a_data["envelope"]["wrapped_dek"],
            envelope_aad=pkg_a_data["envelope"]["envelope_aad"],
            recipient_x25519_private_key_b64=priv_a_1,
            document_id=doc1_id,
            recipient_id=rec_a_id,
            expected_sha256=pkg_a_data["sha256_hash"],
        )

    # Record genuine decryption failure & success -> Decryption History contains ONLY decryption events
    fail_log = client.post(
        "/api/v1/recipient/decryption-attempts",
        headers=hdr_rec_a,
        json={
            "document_id": doc1_id,
            "distribution_id": pkg_a_data["envelope"]["distribution_id"],
            "key_id": key_a_1["id"],
            "key_version": key_a_1["key_version"],
            "event_type": "WRONG_KEY_REJECTED",
            "result": "FAILED",
            "failure_category": "ENVELOPE_AUTH_FAILED",
            "ciphertext_integrity_verified": False,
            "authentication_verified": False,
        },
    )
    assert fail_log.status_code == 201

    ok_log = client.post(
        "/api/v1/recipient/decryption-attempts",
        headers=hdr_rec_a,
        json={
            "document_id": doc1_id,
            "distribution_id": pkg_a_data["envelope"]["distribution_id"],
            "key_id": key_a_1["id"],
            "key_version": key_a_1["key_version"],
            "event_type": "DOCUMENT_DECRYPTION_SUCCESS",
            "result": "SUCCESS",
            "ciphertext_integrity_verified": True,
            "authentication_verified": True,
        },
    )
    assert ok_log.status_code == 201

    act_after = client.get("/api/v1/recipient/activity", headers=hdr_rec_a).json()
    dec_events = act_after["decryption_history"]
    assert len(dec_events) == 2
    assert {e["event_type"] for e in dec_events} == {
        "WRONG_KEY_REJECTED",
        "DOCUMENT_DECRYPTION_SUCCESS",
    }
    assert all(
        e["event_type"] not in {"LOGIN_SUCCESS", "USER_LOGOUT", "DOCUMENT_PACKAGE_FETCHED"}
        for e in dec_events
    )
    assert "private_key" not in json_str(act_after).lower()


def json_str(obj) -> str:
    import json

    return json.dumps(obj)
