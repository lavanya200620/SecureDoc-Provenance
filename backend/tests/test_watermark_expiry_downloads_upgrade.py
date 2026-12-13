from datetime import datetime, timedelta, timezone
import base64
import hashlib
import io

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy.orm import Session

from app.models.document import Document
from app.services.crypto_service import decrypt_document_package_offline


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _make_sample_png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (320, 200), color=(245, 248, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _create_enrolled_recipient(
    client: TestClient, admin_headers: dict[str, str], code: str, name: str
) -> tuple[str, dict[str, str], str]:
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": name, "recipient_id": code},
    ).json()
    rec_id = rec["recipient"]["id"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": code,
            "temporary_credential": rec["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
        },
    )
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}
    sig = Ed25519PrivateKey.generate()
    enc = X25519PrivateKey.generate()
    sig_pub = base64.b64encode(
        sig.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_pub = base64.b64encode(
        enc.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_priv = base64.b64encode(
        enc.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    reg = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={"signing_public_key": sig_pub, "encryption_public_key": enc_pub},
    ).json()
    client.post(
        f"/api/v1/admin/keys/{reg['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    return rec_id, rec_headers, enc_priv


def test_diagonal_watermark_and_photographic_leak_report_pdf(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, r1_headers, r1_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-DIAG-01", "Captain Alpha"
    )
    r2_id, _r2_headers, _r2_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-DIAG-02", "Officer Beta"
    )

    # 1. Upload PNG & encrypt with future expiry
    png_bytes = _make_sample_png()
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("deck-plan.png", png_bytes, "image/png")},
        data={"title": "Deck Plan Alpha"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    future_exp = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [r1_id, r2_id], "expires_at": future_exp},
    )
    assert enc.status_code == 200
    enc_data = enc.json()
    assert len(enc_data["watermarks"]) == 2
    assert enc_data["watermarks"][0]["watermark_id"] != enc_data["watermarks"][1]["watermark_id"]

    # 2. Recipient requests Admin permission, Admin approves, then Recipient decrypts watermarked PNG copy
    req_acc = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=r1_headers,
        json={"reason": "Verify watermarked copy"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{req_acc['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers).json()
    assert pkg["expires_at"] is not None
    assert pkg["server_time_utc"] is not None
    assert pkg["authorization_signature"] is not None

    decrypted_png = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=r1_priv,
        document_id=pkg["document_id"],
        recipient_id=r1_id,
        ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
        envelope_aad=pkg["envelope"]["envelope_aad"],
        ciphertext_b64=pkg["ciphertext_b64"],
        encryption_nonce_b64=pkg["encryption_nonce"],
        document_aad=pkg["document_aad"],
        expected_sha256=pkg["sha256_hash"],
    )
    assert decrypted_png != png_bytes  # Diagonal watermark pixels + metadata modified bytes

    # 3. Leak investigation against decrypted PNG -> VERIFIED_MATCH + PDF report
    inv_resp = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("leaked-photo.png", decrypted_png, "image/png")},
    )
    assert inv_resp.status_code == 201
    inv = inv_resp.json()
    assert inv["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv["matched_recipient_id"] == r1_id
    assert inv["evidence"]["match_tier"] == "VERIFIED_MATCH"
    assert inv["evidence"]["matching_confidence"] == 1.0

    pdf_resp = client.get(
        f"/api/v1/admin/investigations/{inv['id']}/report-pdf",
        headers=admin_headers,
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    # 4. Clean unwatermarked PNG -> WATERMARK_NOT_DETECTED / NO_RELIABLE_MATCH
    clean_inv = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("clean.png", png_bytes, "image/png")},
    ).json()
    assert clean_inv["outcome"] == "WATERMARK_NOT_DETECTED"
    assert clean_inv["evidence"]["match_tier"] == "NO_RELIABLE_MATCH"


def test_expiry_lifecycle_extension_and_download_activity_tracking(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, r1_headers, _r1_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-EXP-01", "Chief Engineer"
    )

    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("manifest.pdf", b"%PDF-1.7\nVoyage Manifest\n", "application/pdf")},
        data={"title": "Voyage Manifest"},
    ).json()
    doc_id = up["id"]

    # Past expiry rejected at encryption time
    past_exp = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    bad_enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [r1_id], "expires_at": past_exp},
    )
    assert bad_enc.status_code == 400

    # Valid future expiry accepted
    initial_exp = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    ok_enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [r1_id], "expires_at": initial_exp},
    )
    assert ok_enc.status_code == 200

    # Recipient summary includes expiry and hides internal watermark_id
    rec_docs = client.get("/api/v1/recipient/documents", headers=r1_headers).json()
    target = next(d for d in rec_docs if d["id"] == doc_id)
    assert target["expires_at"] is not None
    assert target["watermark_id"] is None

    # Extend expiry and verify signed history
    extended_exp = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    ext_resp = client.patch(
        f"/api/v1/admin/documents/{doc_id}/expiry",
        headers=admin_headers,
        json={"new_expires_at": extended_exp, "reason": "Port clearance delay"},
    )
    assert ext_resp.status_code == 200
    ext_data = ext_resp.json()
    assert ext_data["original_expires_at"] is not None
    assert ext_data["signature_hex"]

    hist = client.get(
        f"/api/v1/admin/documents/{doc_id}/expiry-history",
        headers=admin_headers,
    ).json()
    assert len(hist) == 1
    assert hist[0]["reason"] == "Port clearance delay"
    assert hist[0]["signature_hex"] == ext_data["signature_hex"]

    overview = client.get("/api/v1/admin/expiry-overview", headers=admin_headers).json()
    ov_doc = next(item for item in overview if item["document_id"] == doc_id)
    assert ov_doc["status"] == "ACTIVE"
    assert ov_doc["extension_count"] == 1

    # Record both ENCRYPTED and DECRYPTED downloads and verify Admin Download Activity
    dl_enc = client.post(
        "/api/v1/recipient/download-activity",
        headers=r1_headers,
        json={
            "document_id": doc_id,
            "download_type": "ENCRYPTED",
            "filename": "DOC-MANIFEST.enc",
            "storage_path": "Download/ProvenanceGuard/Encrypted/DOC-MANIFEST.enc",
            "file_size_bytes": 512,
        },
    )
    assert dl_enc.status_code == 201

    dl_dec = client.post(
        "/api/v1/recipient/download-activity",
        headers=r1_headers,
        json={
            "document_id": doc_id,
            "download_type": "DECRYPTED",
            "filename": "manifest.pdf",
            "storage_path": "Download/ProvenanceGuard/Decrypted/manifest.pdf",
            "file_size_bytes": 256,
            "sha256_hash": hashlib.sha256(b"%PDF-1.7\nVoyage Manifest\n").hexdigest(),
            "watermark_id": target["watermark_id"],
        },
    )
    assert dl_dec.status_code == 201

    admin_dl = client.get("/api/v1/admin/download-activity", headers=admin_headers).json()
    assert admin_dl["encrypted_count"] >= 1
    assert admin_dl["decrypted_count"] >= 1

    dec_only = client.get(
        "/api/v1/admin/download-activity?download_type=DECRYPTED",
        headers=admin_headers,
    ).json()
    assert all(ev["download_type"] == "DECRYPTED" for ev in dec_only["events"])

    # Simulate document expiry in DB and confirm recipient package & download are blocked (403)
    doc_row = db_session.get(Document, doc_id)
    assert doc_row is not None
    doc_row.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=5)
    db_session.commit()

    expired_pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=r1_headers)
    assert expired_pkg.status_code == 403
    expired_dl = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-download",
        headers=r1_headers,
    )
    assert expired_dl.status_code == 403
