import base64
import hashlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient
import pytest

from app.services.crypto_service import decrypt_document_package_offline


def _gen_keys():
    sp = ed25519.Ed25519PrivateKey.generate()
    spub = base64.b64encode(
        sp.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    ep = x25519.X25519PrivateKey.generate()
    epub = base64.b64encode(
        ep.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    ep_b64 = base64.b64encode(
        ep.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
    ).decode("ascii")
    return sp, spub, ep_b64, epub


def test_multi_recipient_watermark_encryption_viewer_cross_decryption_and_reports(
    client: TestClient,
) -> None:
    # Register organization & Admin
    reg = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": "Global Audit Corp",
            "industry_type": "Corporate",
            "admin_full_name": "Chief Admin",
            "admin_username": "global_admin",
            "password": "AdminStrongPassword!1",
            "confirm_password": "AdminStrongPassword!1",
        },
    )
    assert reg.status_code == 201
    org_id = reg.json()["user"]["organization_id"]
    admin_hdr = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Create 3 recipients: A (verified), B (verified), C (pending key -> partial failure)
    def _setup_recipient(code: str, name: str, verify_key: bool):
        r = client.post(
            "/api/v1/admin/recipients",
            headers=admin_hdr,
            json={
                "recipient_id": code,
                "full_name": name,
                "initial_password": f"{code}StrongPass!1",
                "status": "ACTIVE",
            },
        )
        assert r.status_code == 201
        rid = r.json()["recipient"]["id"]
        login = client.post(
            "/api/v1/auth/recipient/login",
            json={
                "organization_id": org_id,
                "recipient_id": code,
                "password": f"{code}StrongPass!1",
                "device_identifier": f"DEV-{code}",
                "device_name": f"{code} Device",
                "platform": "WEB",
            },
        )
        assert login.status_code == 200
        rhdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
        sp, spub, ep_priv_b64, epub = _gen_keys()
        pop = base64.b64encode(
            sp.sign(f"KEY_REGISTER:{rid}:DEV-{code}:{spub}:{epub}".encode("utf-8"))
        ).decode("ascii")
        kr = client.post(
            "/api/v1/recipient/keys/register",
            headers=rhdr,
            json={
                "signing_public_key": spub,
                "encryption_public_key": epub,
                "device_identifier": f"DEV-{code}",
                "pop_signature": pop,
            },
        )
        assert kr.status_code == 201
        kid = kr.json()["id"]
        if verify_key:
            assert (
                client.post(
                    f"/api/v1/admin/keys/{kid}/verify",
                    headers=admin_hdr,
                    json={"decision": "VERIFIED"},
                ).status_code
                == 200
            )
        return rid, rhdr, ep_priv_b64, kid

    ra_id, ra_hdr, ra_priv, ka_id = _setup_recipient("RECA", "Recipient A", True)
    rb_id, rb_hdr, rb_priv, kb_id = _setup_recipient("RECB", "Recipient B", True)
    rc_id, _rc_hdr, _rc_priv, kc_id = _setup_recipient("RECC", "Recipient C", False)

    # 1. Admin uploads one original PDF
    pdf_bytes = b"%PDF-1.7\nCONFIDENTIAL MULTI-RECIPIENT BOARD PACK\n"
    orig_sha = hashlib.sha256(pdf_bytes).hexdigest()
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_hdr,
        files={"file": ("board-pack.pdf", pdf_bytes, "application/pdf")},
        data={"title": "Board Pack Q4"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # 2. Admin distributes to A, B, and C (C has unverified key kc_id -> partial failure)
    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_hdr,
        json={"expires_at": "2099-12-31T18:00:00Z", 
            "recipient_ids": [ra_id, rb_id, rc_id],
            "key_ids": {ra_id: ka_id, rb_id: kb_id, rc_id: kc_id},
        },
    )
    assert enc.status_code == 200, enc.text
    detail = enc.json()
    assert detail["document"]["sha256_hash"] == orig_sha
    assert len(detail["watermarks"]) == 2
    assert detail["watermarks"][0]["watermark_id"] != detail["watermarks"][1]["watermark_id"]
    assert detail["watermarks"][0]["derivative_sha256"] != detail["watermarks"][1]["derivative_sha256"]

    # 3. Duplicate distribution attempt is rejected (409)
    dup_enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_hdr,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [ra_id]},
    )
    assert dup_enc.status_code == 409

    # 4. Distribution tracking shows DISTRIBUTED for A & B and FAILED for C
    dists = client.get("/api/v1/admin/distributions", headers=admin_hdr).json()
    assert len(dists) == 3
    by_code = {d["recipient_code"]: d for d in dists}
    assert by_code["RECA"]["distribution_status"] == "DISTRIBUTED"
    assert by_code["RECB"]["distribution_status"] == "DISTRIBUTED"
    assert by_code["RECC"]["distribution_status"] == "FAILED"
    assert by_code["RECA"]["encrypted_sha256"] != by_code["RECB"]["encrypted_sha256"]

    # 5. Admin Encrypted Document Viewer inspects both actual encrypted artifacts
    va = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-data?recipient_id={ra_id}",
        headers=admin_hdr,
    )
    vb = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-data?recipient_id={rb_id}",
        headers=admin_hdr,
    )
    assert va.status_code == 200 and vb.status_code == 200
    assert va.json()["integrity_verified"] is True
    assert vb.json()["integrity_verified"] is True
    assert va.json()["gcm_auth_tag_hex"] != vb.json()["gcm_auth_tag_hex"]
    assert va.json()["ciphertext_preview_b64"] != vb.json()["ciphertext_preview_b64"]
    assert len(va.json()["envelopes"]) == 2

    dl_a = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-download?recipient_id={ra_id}",
        headers=admin_hdr,
    )
    assert dl_a.status_code == 200 and len(dl_a.content) > 16

    # 6. Recipient A & B request approval, Admin approves, then both decrypt their copies
    for _hdr in (ra_hdr, rb_hdr):
        _req = client.post(
            f"/api/v1/recipient/documents/{doc_id}/access-request",
            headers=_hdr,
            json={"reason": "Multi-recipient E2E"},
        ).json()
        client.post(
            f"/api/v1/admin/access-requests/{_req['id']}/decision",
            headers=admin_hdr,
            json={"decision": "APPROVED"},
        )
    pkg_a = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=ra_hdr).json()
    pkg_b = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rb_hdr).json()

    dec_a = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=ra_priv,
        document_id=pkg_a["document_id"],
        recipient_id=ra_id,
        ephemeral_public_key_b64=pkg_a["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_a["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_a["envelope"]["wrapped_dek"],
        envelope_aad=pkg_a["envelope"]["envelope_aad"],
        ciphertext_b64=pkg_a["ciphertext_b64"],
        encryption_nonce_b64=pkg_a["encryption_nonce"],
        document_aad=pkg_a["document_aad"],
        expected_sha256=pkg_a["sha256_hash"],
    )
    dec_b = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=rb_priv,
        document_id=pkg_b["document_id"],
        recipient_id=rb_id,
        ephemeral_public_key_b64=pkg_b["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg_b["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg_b["envelope"]["wrapped_dek"],
        envelope_aad=pkg_b["envelope"]["envelope_aad"],
        ciphertext_b64=pkg_b["ciphertext_b64"],
        encryption_nonce_b64=pkg_b["encryption_nonce"],
        document_aad=pkg_b["document_aad"],
        expected_sha256=pkg_b["sha256_hash"],
    )
    assert dec_a.startswith(pdf_bytes) and dec_b.startswith(pdf_bytes) and dec_a != dec_b

    # 7. Cross-recipient decryption MUST fail (A's key cannot decrypt B's package, and vice versa)
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=ra_priv,
            document_id=pkg_b["document_id"],
            recipient_id=rb_id,
            ephemeral_public_key_b64=pkg_b["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg_b["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg_b["envelope"]["wrapped_dek"],
            envelope_aad=pkg_b["envelope"]["envelope_aad"],
            ciphertext_b64=pkg_b["ciphertext_b64"],
            encryption_nonce_b64=pkg_b["encryption_nonce"],
            document_aad=pkg_b["document_aad"],
            expected_sha256=pkg_b["sha256_hash"],
        )

    # 8. Corrupted ciphertext MUST fail AES-GCM authentication
    raw_ct = bytearray(base64.b64decode(pkg_a["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_document_package_offline(
            recipient_x25519_private_key_b64=ra_priv,
            document_id=pkg_a["document_id"],
            recipient_id=ra_id,
            ephemeral_public_key_b64=pkg_a["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg_a["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg_a["envelope"]["wrapped_dek"],
            envelope_aad=pkg_a["envelope"]["envelope_aad"],
            ciphertext_b64=base64.b64encode(bytes(raw_ct)).decode("ascii"),
            encryption_nonce_b64=pkg_a["encryption_nonce"],
            document_aad=pkg_a["document_aad"],
            expected_sha256=pkg_a["sha256_hash"],
        )

    # 9. Ledger verification remains valid
    lv = client.post("/api/v1/admin/ledger/verify", headers=admin_hdr)
    assert lv.status_code == 200 and lv.json()["valid"] is True

    # 10. Downloadable reports (Event, Distribution, Audit History) in PDF, CSV, and JSON
    evs = client.get("/api/v1/admin/reports/events", headers=admin_hdr)
    assert evs.status_code == 200 and len(evs.json()) > 0
    ev_id = evs.json()[0]["event_id"]

    ev_pdf = client.get(f"/api/v1/admin/reports/events/{ev_id}/export/pdf", headers=admin_hdr)
    ev_csv = client.get(f"/api/v1/admin/reports/events/{ev_id}/export/csv", headers=admin_hdr)
    ev_json = client.get(f"/api/v1/admin/reports/events/{ev_id}/export/json", headers=admin_hdr)
    assert ev_pdf.status_code == 200 and ev_pdf.content.startswith(b"%PDF-")
    assert ev_csv.status_code == 200 and b"event_id" in ev_csv.content
    assert ev_json.status_code == 200 and "report_sha256" in ev_json.json()

    dist_pdf = client.get("/api/v1/admin/reports/distributions/export/pdf", headers=admin_hdr)
    dist_csv = client.get("/api/v1/admin/reports/distributions/export/csv", headers=admin_hdr)
    audit_pdf = client.get("/api/v1/admin/reports/audit-history/export/pdf", headers=admin_hdr)
    assert dist_pdf.status_code == 200 and dist_pdf.content.startswith(b"%PDF-")
    assert dist_csv.status_code == 200 and b"RECA" in dist_csv.content and b"RECB" in dist_csv.content
    assert audit_pdf.status_code == 200 and audit_pdf.content.startswith(b"%PDF-")
