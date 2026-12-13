from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.provenance import ProvenanceLedgerBlock
from app.models.user import UserKey
from tests.test_encrypted_data_report_pdf import _setup_user_and_doc


def test_admin_controlled_document_expiry_lifecycle_and_enforcement(
    client: TestClient, db_session: Session
) -> None:
    # Setup org admin + recipient + verified key + uploaded doc via existing helper,
    # then also test raw /encrypt validation on a second doc.
    admin_headers, rec_id, rec_headers, _priv, doc_id, _doc_meta = _setup_user_and_doc(
        client, "REC-EXP-CTRL-01", b"Controlled expiry document payload"
    )

    # 1. New assignment/encryption WITHOUT expires_at is rejected (400)
    up2 = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("no_exp.txt", b"Missing expiry bytes", "text/plain")},
        data={"title": "Missing Expiry Doc"},
    )
    assert up2.status_code == 201
    doc2_id = up2.json()["id"]

    # Register & verify a fresh key for doc2 (one-key-per-document rule)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    import base64

    sig2 = ed25519.Ed25519PrivateKey.generate()
    enc2 = x25519.X25519PrivateKey.generate()
    reg2 = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={
            "signing_public_key": base64.b64encode(
                sig2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
            "encryption_public_key": base64.b64encode(
                enc2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
        },
    )
    assert reg2.status_code == 201
    key2_id = reg2.json()["id"]
    assert (
        client.post(
            f"/api/v1/admin/keys/{key2_id}/verify",
            headers=admin_headers,
            json={"decision": "VERIFIED"},
        ).status_code
        == 200
    )

    missing_exp = client.post(
        f"/api/v1/admin/documents/{doc2_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [rec_id], "key_ids": {rec_id: key2_id}},
    )
    assert missing_exp.status_code == 400
    assert "expiry" in missing_exp.json()["detail"].lower()

    # 2. Assignment with a past expiry date is rejected (400)
    past_exp = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    past_res = client.post(
        f"/api/v1/admin/documents/{doc2_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [rec_id], "key_ids": {rec_id: key2_id}, "expires_at": past_exp},
    )
    assert past_res.status_code == 400

    # 3. Valid IST (+05:30) future expiry accepted and stored accurately in UTC
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    ist_future = (datetime.now(ist_tz) + timedelta(days=3)).replace(microsecond=0)
    ok_res = client.post(
        f"/api/v1/admin/documents/{doc2_id}/encrypt",
        headers=admin_headers,
        json={
            "recipient_ids": [rec_id],
            "key_ids": {rec_id: key2_id},
            "expires_at": ist_future.isoformat(),
        },
    )
    assert ok_res.status_code == 200, ok_res.text

    # 4. Recipient sees timezone-aware expires_at matching Admin assignment
    rec_docs = client.get("/api/v1/recipient/documents", headers=rec_headers).json()
    doc2_summary = next(d for d in rec_docs if d["id"] == doc2_id)
    assert doc2_summary["expires_at"] is not None
    parsed_rec_exp = datetime.fromisoformat(doc2_summary["expires_at"].replace("Z", "+00:00"))
    assert parsed_rec_exp.tzinfo is not None
    assert abs((parsed_rec_exp - ist_future.astimezone(timezone.utc)).total_seconds()) < 2

    # 5. Recipient cannot modify their own expiry date (403)
    rec_patch = client.patch(
        f"/api/v1/admin/documents/{doc2_id}/expiry",
        headers=rec_headers,
        json={
            "new_expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
            "reason": "Self extension attempt",
        },
    )
    assert rec_patch.status_code == 403

    # Capture key fingerprint before extension to ensure keys remain intact
    key_before = db_session.scalar(select(UserKey).where(UserKey.id == key2_id))
    assert key_before is not None
    fp_before = key_before.key_fingerprint

    # 6. Admin extends expiry date; history & ledger record it; recipient sees updated expiry
    extended_utc = (datetime.now(timezone.utc) + timedelta(days=10)).replace(microsecond=0)
    ext_res = client.patch(
        f"/api/v1/admin/documents/{doc2_id}/expiry",
        headers=admin_headers,
        json={"new_expires_at": extended_utc.isoformat(), "reason": "Extended operational window"},
    )
    assert ext_res.status_code == 200, ext_res.text

    rec_docs_after = client.get("/api/v1/recipient/documents", headers=rec_headers).json()
    doc2_after = next(d for d in rec_docs_after if d["id"] == doc2_id)
    parsed_after = datetime.fromisoformat(doc2_after["expires_at"].replace("Z", "+00:00"))
    assert abs((parsed_after - extended_utc).total_seconds()) < 2

    ledger_block = db_session.scalar(
        select(ProvenanceLedgerBlock)
        .where(ProvenanceLedgerBlock.event_type == "DOCUMENT_EXPIRY_UPDATED")
        .order_by(ProvenanceLedgerBlock.sequence_no.desc())
        .limit(1)
    )
    assert ledger_block is not None

    # 7. Request permission while valid, then expire document and verify backend blocks approval,
    #    decryption package, encrypted viewer, and encrypted download.
    req_res = client.post(
        f"/api/v1/recipient/documents/{doc2_id}/access-request",
        headers=rec_headers,
        json={"reason": "Pre-expiry request"},
    )
    assert req_res.status_code == 201
    req_id = req_res.json()["id"]

    # Simulate expiry passing on server (backdate stored UTC timestamp)
    doc_row = db_session.scalar(select(Document).where(Document.id == doc2_id))
    assert doc_row is not None
    doc_row.expires_at = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(tzinfo=None)
    db_session.commit()

    # Admin approval of pending request must be rejected while document is expired
    stale_approve = client.post(
        f"/api/v1/admin/access-requests/{req_id}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    assert stale_approve.status_code == 400
    assert "expired" in stale_approve.json()["detail"].lower()

    # Recipient cannot request access, view encrypted data, download .enc, or fetch decryption package
    assert (
        client.post(
            f"/api/v1/recipient/documents/{doc2_id}/access-request",
            headers=rec_headers,
            json={"reason": "After expiry"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc2_id}/encrypted-viewer", headers=rec_headers
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc2_id}/encrypted-download", headers=rec_headers
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/recipient/documents/{doc2_id}/package", headers=rec_headers
        ).status_code
        == 403
    )

    # 8. Admin extends expired document -> approval & package access succeed again, and keys stayed intact
    re_ext = client.patch(
        f"/api/v1/admin/documents/{doc2_id}/expiry",
        headers=admin_headers,
        json={
            "new_expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
            "reason": "Re-opened window",
        },
    )
    assert re_ext.status_code == 200

    now_approve = client.post(
        f"/api/v1/admin/access-requests/{req_id}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    assert now_approve.status_code == 200

    valid_pkg = client.get(
        f"/api/v1/recipient/documents/{doc2_id}/package", headers=rec_headers
    )
    assert valid_pkg.status_code == 200

    key_after = db_session.scalar(select(UserKey).where(UserKey.id == key2_id))
    assert key_after is not None
    assert key_after.key_fingerprint == fp_before
