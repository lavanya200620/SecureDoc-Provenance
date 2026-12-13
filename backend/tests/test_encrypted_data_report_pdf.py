import base64
import hashlib
import os
import re
import zlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from datetime import datetime, timezone
from app.models.document import Document
from app.models.provenance import DecryptionReceipt
from app.models.user import RecipientDevice


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Decompress ReportLab PDF streams (ASCII85Decode + FlateDecode) and extract text."""
    chunks: list[str] = []
    for match in re.finditer(rb"stream[\r\n]+(.*?)endstream", pdf_bytes, flags=re.DOTALL):
        raw_stream = match.group(1).strip()
        decoded_stream = raw_stream
        if raw_stream.endswith(b"~>"):
            try:
                decoded_stream = base64.a85decode(raw_stream, adobe=True, ignorechars=b" \r\n\t")
            except Exception:
                try:
                    decoded_stream = base64.a85decode(raw_stream[:-2], adobe=False, ignorechars=b" \r\n\t")
                except Exception:
                    decoded_stream = raw_stream
        try:
            decompressed = zlib.decompress(decoded_stream).decode("latin-1", errors="ignore")
        except zlib.error:
            decompressed = decoded_stream.decode("latin-1", errors="ignore")
        for s in re.findall(r"\(([^()]*)\)", decompressed):
            chunks.append(s)
    return "".join(chunks)


def _setup_user_and_doc(client: TestClient, code: str, payload: bytes):
    admin_login = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "recipient_id": code,
            "full_name": f"Report Tester {code}",
            "initial_password": "RecipientStrongPassword!1",
            "status": "ACTIVE",
        },
    )
    assert rec.status_code == 201, rec.text
    rec_id = rec.json()["recipient"]["id"]

    rec_login = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": code, "password": "RecipientStrongPassword!1"},
    )
    assert rec_login.status_code == 200
    rec_headers = {"Authorization": f"Bearer {rec_login.json()['access_token']}"}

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
    )
    assert reg.status_code == 201
    key_id = reg.json()["id"]
    ver = client.post(
        f"/api/v1/admin/keys/{key_id}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200

    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("report_source.txt", payload, "text/plain")},
        data={"title": "Encrypted Report Source"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    enc_resp = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id], "key_selections": {rec_id: {"key_id": key_id}}},
    )
    assert enc_resp.status_code == 200, enc_resp.text
    return admin_headers, rec_id, rec_headers, enc_priv, doc_id, up.json()


def test_encrypted_data_report_pdf_contents_security_and_pagination(
    client: TestClient, db_session: Session
) -> None:
    # Use a 12 KB payload so ciphertext spans multiple pages
    large_payload = ("ProvenanceGuard Confidential Line 0123456789ABCDEF\n" * 250).encode("utf-8")
    admin_headers, rec_id, rec_headers, enc_priv, doc_id, doc_meta = _setup_user_and_doc(
        client, "REC-PDF-01", large_payload
    )

    # Snapshot original .enc bytes before report generation
    enc_dl_before = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-download",
        headers=rec_headers,
    )
    assert enc_dl_before.status_code == 200
    raw_enc = enc_dl_before.content
    enc_sha256 = hashlib.sha256(raw_enc).hexdigest()

    # 1. Admin downloads PDF report with full ciphertext appendix (before decryption -> NOT VERIFIED)
    admin_pdf = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf?recipient_id={rec_id}&include_full_ciphertext=true",
        headers=admin_headers,
    )
    assert admin_pdf.status_code == 200
    assert admin_pdf.headers["content-type"] == "application/pdf"
    assert admin_pdf.content.startswith(b"%PDF-")

    extracted = _extract_pdf_text(admin_pdf.content)
    assert "ProvenanceGuard" in extracted
    assert doc_meta["document_code"] in extracted
    assert doc_meta["sha256_hash"] in extracted
    assert enc_sha256 in extracted
    assert "AES-256-GCM" in extracted
    assert "X25519-HKDF-SHA256" in extracted
    assert "Not Decrypted" in extracted
    assert "NOT VERIFIED" in extracted
    # Multi-page pagination check
    assert "Page 1 of " in extracted
    assert "Page 2 of " in extracted
    # Actual ciphertext hex & base64 prefix present
    assert raw_enc[:32].hex() in extracted
    assert base64.b64encode(raw_enc)[:48].decode("ascii") in extracted
    # No private keys or secret material
    assert enc_priv not in extracted
    assert "OfficerStrongPassword" not in extracted
    assert "RecipientStrongPassword" not in extracted

    # 2. Original .enc file remains completely unmodified
    enc_dl_after = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-download",
        headers=rec_headers,
    )
    assert enc_dl_after.content == raw_enc

    # 3. Unauthorized recipient cannot download another recipient's report
    _, _, other_headers, _, _, _ = _setup_user_and_doc(
        client, "REC-PDF-02", b"Other doc"
    )
    unauth = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-report-pdf",
        headers=other_headers,
    )
    assert unauth.status_code in (403, 404)

    # 4. Recipient cannot download the encrypted data PDF report (403 Forbidden),
    #    while Admin can still download it and observe MATCH VERIFIED after receipt.
    dev = RecipientDevice(
        user_id=rec_id,
        device_identifier="dev-pdf-test-01",
        device_name="Test Android",
        platform="ANDROID",
    )
    db_session.add(dev)
    db_session.flush()
    db_session.add(
        DecryptionReceipt(
            event_id="evt-test-01",
            document_id=doc_id,
            recipient_id=rec_id,
            device_id=dev.id,
            device_sequence_no=1,
            document_sha256=doc_meta["sha256_hash"],
            encrypted_sha256=enc_sha256,
            decryption_result="SUCCESS",
            event_timestamp=datetime.now(timezone.utc),
            canonical_payload="{}",
            recipient_signature="sig",
            signer_key_fingerprint="fp",
            signature_verified=True,
            verification_status="VERIFIED",
        )
    )
    db_session.commit()

    rec_pdf = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-report-pdf",
        headers=rec_headers,
    )
    assert rec_pdf.status_code == 403

    admin_pdf_after = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf?recipient_id={rec_id}",
        headers=admin_headers,
    )
    assert admin_pdf_after.status_code == 200
    admin_extracted = _extract_pdf_text(admin_pdf_after.content)
    assert "MATCH VERIFIED" in admin_extracted

    # 5. Tampered ciphertext on disk is reported as TAMPERED / HASH MISMATCH
    from app.models.provenance import DocumentWatermark
    from app.services.document_service import _safe_storage_path

    doc_row = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc_row is not None
    wm_row = db_session.scalar(
        select(DocumentWatermark).where(
            DocumentWatermark.document_id == doc_id,
            DocumentWatermark.recipient_id == rec_id,
        )
    )
    target_storage = (
        wm_row.derivative_storage_filename
        if wm_row and wm_row.derivative_storage_filename
        else doc_row.storage_filename
    )
    enc_path = _safe_storage_path(target_storage)
    orig_bytes = enc_path.read_bytes()
    try:
        tampered = bytearray(orig_bytes)
        tampered[0] ^= 0xFF
        enc_path.write_bytes(bytes(tampered))
        tampered_pdf = client.get(
            f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf",
            headers=admin_headers,
        )
        assert tampered_pdf.status_code == 200
        tampered_text = _extract_pdf_text(tampered_pdf.content)
        assert "TAMPERED / HASH MISMATCH" in tampered_text
    finally:
        enc_path.write_bytes(orig_bytes)


def test_recipient_encrypted_viewer_and_report_pdf_route_parity(client: TestClient) -> None:
    """Verify /encrypted-viewer works for assigned recipient while /encrypted-report-pdf is 403 for recipients."""
    admin_headers, _rec_id, rec_headers, _priv, doc_id, doc_meta = _setup_user_and_doc(
        client, "REC-PDF-PARITY-01", b"Parity check payload"
    )

    # 1. Viewer succeeds for the assigned recipient; PDF report is forbidden (403) for recipients
    viewer_resp = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-viewer",
        headers=rec_headers,
    )
    assert viewer_resp.status_code == 200

    pdf_resp = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-report-pdf",
        headers=rec_headers,
    )
    assert pdf_resp.status_code == 403

    # Admin PDF download succeeds
    admin_pdf_resp = client.get(
        f"/api/v1/admin/documents/{doc_id}/encrypted-report-pdf",
        headers=admin_headers,
    )
    assert admin_pdf_resp.status_code == 200
    assert admin_pdf_resp.headers["content-type"] == "application/pdf"
    assert admin_pdf_resp.content.startswith(b"%PDF-")

    # 2. Unassigned recipient in the SAME organization also receives 403 Forbidden
    other_rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "recipient_id": "REC-PDF-UNASSIGNED",
            "full_name": "Unassigned Recipient",
            "initial_password": "RecipientStrongPassword!1",
            "status": "ACTIVE",
        },
    )
    assert other_rec.status_code == 201
    other_login = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": "REC-PDF-UNASSIGNED", "password": "RecipientStrongPassword!1"},
    )
    other_headers = {"Authorization": f"Bearer {other_login.json()['access_token']}"}

    unauth_pdf = client.get(
        f"/api/v1/recipient/documents/{doc_id}/encrypted-report-pdf",
        headers=other_headers,
    )
    assert unauth_pdf.status_code == 403

    # 3. Recipient calling non-existent document ID on PDF report still gets 403 Forbidden
    missing_pdf = client.get(
        "/api/v1/recipient/documents/00000000-0000-0000-0000-000000000000/encrypted-report-pdf",
        headers=rec_headers,
    )
    assert missing_pdf.status_code == 403
