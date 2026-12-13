import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document
from app.models.provenance import DecryptionReceipt, DocumentDistributionManifest, ProvenanceLedgerBlock
from app.services.crypto_service import build_canonical_receipt_json
from app.services.verification_service import compute_evidence_sha256


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _sign_b64(priv: Ed25519PrivateKey, message: str) -> str:
    return base64.b64encode(priv.sign(message.encode("utf-8"))).decode("ascii")


def test_comprehensive_verification_reports_exports_and_tamper_detection(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    # Setup PoP-verified recipient
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Capt. Report", "recipient_id": "RCP-REP-01"},
    ).json()
    rec_id = rec["recipient"]["id"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-REP-01",
            "temporary_credential": rec["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
            "device_identifier": "android-rep-01",
            "device_name": "Report Tablet",
            "platform": "ANDROID",
        },
    )
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}

    sig_priv = Ed25519PrivateKey.generate()
    enc_priv = X25519PrivateKey.generate()
    sig_pub = base64.b64encode(
        sig_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_pub = base64.b64encode(
        enc_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    pop_msg = f"KEY_REGISTER:{rec_id}:android-rep-01:{sig_pub}:{enc_pub}"
    reg_key = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": "android-rep-01",
            "pop_signature": _sign_b64(sig_priv, pop_msg),
        },
    )
    assert reg_key.status_code == 201
    assert (
        client.post(
            f"/api/v1/admin/keys/{reg_key.json()['id']}/verify",
            headers=admin_headers,
            json={"decision": "VERIFIED"},
        ).status_code
        == 200
    )

    # 1. Undistributed document -> NOT_AVAILABLE checks
    up_plain = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("draft.txt", b"Draft maritime plan\n", "text/plain")},
        data={"title": "Draft Plan"},
    ).json()
    rep_plain = client.post(
        f"/api/v1/admin/reports/verify/{up_plain['id']}", headers=admin_headers
    )
    assert rep_plain.status_code == 200
    checks_plain = {c["check_name"]: c["status"] for c in rep_plain.json()["evidence"]["checks"]}
    assert checks_plain["distribution_manifest_signature"] == "NOT_AVAILABLE"
    assert checks_plain["decryption_receipt_signatures"] == "NOT_AVAILABLE"

    # 2. Full lifecycle PDF document
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("final.pdf", b"%PDF-1.7\nFinal Maritime Order\n", "application/pdf")},
        data={"title": "Final Order"},
    ).json()
    doc_id = up["id"]

    # Unauthorized recipient cannot generate or view reports (403)
    assert (
        client.post(f"/api/v1/admin/reports/verify/{doc_id}", headers=rec_headers).status_code
        == 403
    )
    assert client.get("/api/v1/admin/reports", headers=rec_headers).status_code == 403

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    ).json()

    # Approve access and submit signed receipt for the watermarked derivative
    _req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "Verification report test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).json()
    ev_id = str(uuid.uuid4())
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    canon = build_canonical_receipt_json(
        event_id=ev_id,
        document_id=doc_id,
        recipient_id=rec_id,
        device_identifier="android-rep-01",
        device_sequence_no=1,
        document_sha256=pkg["sha256_hash"],
        encrypted_sha256=pkg["encrypted_sha256_hash"],
        decryption_result="SUCCESS",
        event_timestamp_iso=ts,
    )
    assert (
        client.post(
            "/api/v1/recipient/receipts",
            headers=rec_headers,
            json={
                "event_id": ev_id,
                "document_id": doc_id,
                "device_identifier": "android-rep-01",
                "device_sequence_no": 1,
                "document_sha256": pkg["sha256_hash"],
                "encrypted_sha256": pkg["encrypted_sha256_hash"],
                "decryption_result": "SUCCESS",
                "event_timestamp": ts,
                "recipient_signature": _sign_b64(sig_priv, canon),
            },
        ).status_code
        == 201
    )

    # Generate clean verification report -> VERIFIED
    rep_resp = client.post(f"/api/v1/admin/reports/verify/{doc_id}", headers=admin_headers)
    assert rep_resp.status_code == 200, rep_resp.text
    rep = rep_resp.json()
    report_id = rep["id"]
    assert rep["overall_status"] == "VERIFIED"
    checks = {c["check_name"]: c["status"] for c in rep["evidence"]["checks"]}
    assert checks["distribution_manifest_signature"] == "VERIFIED"
    assert checks["decryption_receipt_signatures"] == "VERIFIED"
    assert checks["recipient_watermark_derivatives"] == "VERIFIED"
    assert checks["provenance_ledger_chain"] == "VERIFIED"
    assert checks["trusted_checkpoint_hmac"] == "VERIFIED"
    assert checks["aes_gcm_package_authenticity"] == "NOT_AVAILABLE"

    # Export JSON & recalculate evidence_sha256
    exp_json = client.get(f"/api/v1/admin/reports/{report_id}/export/json", headers=admin_headers)
    assert exp_json.status_code == 200
    parsed_json = exp_json.json()
    assert compute_evidence_sha256(parsed_json["evidence"]) == parsed_json["evidence_sha256"]

    # Export CSV & PDF
    exp_csv = client.get(f"/api/v1/admin/reports/{report_id}/export/csv", headers=admin_headers)
    assert exp_csv.status_code == 200
    assert "CHECK,distribution_manifest_signature,VERIFIED" in exp_csv.text

    exp_pdf = client.get(f"/api/v1/admin/reports/{report_id}/export/pdf", headers=admin_headers)
    assert exp_pdf.status_code == 200
    assert exp_pdf.content.startswith(b"%PDF-")

    # Report history list
    hist = client.get(f"/api/v1/admin/reports?document_id={doc_id}", headers=admin_headers)
    assert hist.status_code == 200
    assert len(hist.json()) == 1

    # 3. Tamper detection: invalid manifest sig, invalid receipt sig, tampered encrypted file, broken ledger
    manifest = db_session.scalar(
        select(DocumentDistributionManifest).where(DocumentDistributionManifest.document_id == doc_id)
    )
    assert manifest is not None
    manifest.officer_signature = base64.b64encode(b"B" * 64).decode("ascii")

    receipt = db_session.scalar(select(DecryptionReceipt).where(DecryptionReceipt.document_id == doc_id))
    assert receipt is not None
    receipt.recipient_signature = base64.b64encode(b"C" * 64).decode("ascii")

    doc_row = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc_row is not None
    (Path(settings.document_storage_dir) / doc_row.storage_filename).write_bytes(b"corrupted-enc")

    blk = db_session.scalar(select(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.sequence_no == 1))
    assert blk is not None
    blk.payload_json = '{"tampered":true}'
    db_session.commit()

    rep_fail = client.post(f"/api/v1/admin/reports/verify/{doc_id}", headers=admin_headers).json()
    assert rep_fail["overall_status"] == "FAILED"
    fail_checks = {c["check_name"]: c["status"] for c in rep_fail["evidence"]["checks"]}
    assert fail_checks["encrypted_document_integrity"] == "FAILED"
    assert fail_checks["distribution_manifest_signature"] == "FAILED"
    assert fail_checks["decryption_receipt_signatures"] == "FAILED"
    assert fail_checks["provenance_ledger_chain"] == "FAILED"
