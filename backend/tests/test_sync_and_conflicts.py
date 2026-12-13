import base64
from datetime import datetime, timedelta, timezone
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import create_access_token
from app.models.provenance import ProvenanceLedgerBlock
from app.models.user import UserSession
from app.services.crypto_service import build_canonical_receipt_json


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _sign_b64(priv: Ed25519PrivateKey, message: str) -> str:
    return base64.b64encode(priv.sign(message.encode("utf-8"))).decode("ascii")


def _make_receipt(
    priv: Ed25519PrivateKey,
    *,
    doc_id: str,
    rec_id: str,
    device_ident: str,
    seq: int,
    doc_sha: str,
    enc_sha: str,
    event_id: str | None = None,
) -> dict:
    ev = event_id or str(uuid.uuid4())
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    canon = build_canonical_receipt_json(
        event_id=ev,
        document_id=doc_id,
        recipient_id=rec_id,
        device_identifier=device_ident,
        device_sequence_no=seq,
        document_sha256=doc_sha,
        encrypted_sha256=enc_sha,
        decryption_result="SUCCESS",
        event_timestamp_iso=ts,
    )
    return {
        "event_id": ev,
        "document_id": doc_id,
        "device_identifier": device_ident,
        "device_sequence_no": seq,
        "document_sha256": doc_sha,
        "encrypted_sha256": enc_sha,
        "decryption_result": "SUCCESS",
        "event_timestamp": ts,
        "recipient_signature": _sign_b64(priv, canon),
    }


def test_batch_sync_idempotency_conflicts_and_revocation(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    # Create & enroll recipient with device
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Capt. Sync", "recipient_id": "RCP-SYNC-01"},
    ).json()
    rec_id = rec["recipient"]["id"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-SYNC-01",
            "temporary_credential": rec["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
            "device_identifier": "android-sync-01",
            "device_name": "Sync Tablet",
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
    pop_msg = f"KEY_REGISTER:{rec_id}:android-sync-01:{sig_pub}:{enc_pub}"
    reg_key = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": "android-sync-01",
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

    # Upload & encrypt .txt document
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("sync.txt", b"Sync test payload\n", "text/plain")},
        data={"title": "Sync Doc"},
    ).json()
    doc_id = up["id"]
    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    ).json()
    _req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "Sync receipt test"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).json()
    doc_sha = pkg["sha256_hash"]
    enc_sha = pkg["encrypted_sha256_hash"]

    # 1. Out-of-order batch [seq=2, seq=1] -> sorted & both synced
    r1 = _make_receipt(
        sig_priv,
        doc_id=doc_id,
        rec_id=rec_id,
        device_ident="android-sync-01",
        seq=1,
        doc_sha=doc_sha,
        enc_sha=enc_sha,
    )
    r2 = _make_receipt(
        sig_priv,
        doc_id=doc_id,
        rec_id=rec_id,
        device_ident="android-sync-01",
        seq=2,
        doc_sha=doc_sha,
        enc_sha=enc_sha,
    )
    batch1 = client.post(
        "/api/v1/recipient/sync/receipts",
        headers=rec_headers,
        json={"receipts": [r2, r1]},
    )
    assert batch1.status_code == 200
    assert batch1.json()["synced_count"] == 2

    ledger_count_after_batch1 = len(db_session.scalars(select(ProvenanceLedgerBlock)).all())

    # 2. Idempotent duplicate submission of r1 -> ALREADY_SYNCED, no new ledger block
    dup_batch = client.post(
        "/api/v1/recipient/sync/receipts",
        headers=rec_headers,
        json={"receipts": [r1]},
    )
    assert dup_batch.status_code == 200
    assert dup_batch.json()["already_synced_count"] == 1
    assert dup_batch.json()["synced_count"] == 0
    assert len(db_session.scalars(select(ProvenanceLedgerBlock)).all()) == ledger_count_after_batch1

    # 3. Missing sequence gap (seq=4 after max=2) -> SEQUENCE_GAP_DETECTED
    r4_gap = _make_receipt(
        sig_priv,
        doc_id=doc_id,
        rec_id=rec_id,
        device_ident="android-sync-01",
        seq=4,
        doc_sha=doc_sha,
        enc_sha=enc_sha,
    )
    gap_resp = client.post(
        "/api/v1/recipient/sync/receipts",
        headers=rec_headers,
        json={"receipts": [r4_gap]},
    ).json()
    assert gap_resp["synced_count"] == 1
    assert gap_resp["results"][0]["verification_status"] == "SEQUENCE_GAP_DETECTED"

    # 4. Duplicate/out-of-order seq=3 after max=4 + invalid signature -> REJECTED
    r3_old = _make_receipt(
        sig_priv,
        doc_id=doc_id,
        rec_id=rec_id,
        device_ident="android-sync-01",
        seq=3,
        doc_sha=doc_sha,
        enc_sha=enc_sha,
    )
    r5_bad_sig = _make_receipt(
        sig_priv,
        doc_id=doc_id,
        rec_id=rec_id,
        device_ident="android-sync-01",
        seq=5,
        doc_sha=doc_sha,
        enc_sha=enc_sha,
    )
    r5_bad_sig["recipient_signature"] = base64.b64encode(b"X" * 64).decode("ascii")

    conf_resp = client.post(
        "/api/v1/recipient/sync/receipts",
        headers=rec_headers,
        json={"receipts": [r3_old, r5_bad_sig]},
    ).json()
    assert conf_resp["rejected_count"] == 2

    # 5. Sync status endpoint returns authoritative max sequence
    st = client.get(
        "/api/v1/recipient/sync/status?device_identifier=android-sync-01",
        headers=rec_headers,
    )
    assert st.status_code == 200
    assert st.json()["device_active"] is True
    assert st.json()["max_device_sequence_no"] == 4

    # 6. Expired token rejected (401)
    expired_sess = UserSession(
        id=str(uuid.uuid4()),
        user_id=rec_id,
        role="RECIPIENT",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    db_session.add(expired_sess)
    db_session.commit()
    exp_tok, _ = create_access_token(
        user_id=rec_id,
        role="RECIPIENT",
        session_id=expired_sess.id,
        expires_delta=timedelta(minutes=-5),
    )
    assert (
        client.get(
            "/api/v1/recipient/sync/status",
            headers={"Authorization": f"Bearer {exp_tok}"},
        ).status_code
        == 401
    )

    # 7. Revoked recipient cannot sync (401/403)
    client.patch(
        f"/api/v1/admin/recipients/{rec_id}/status",
        headers=admin_headers,
        json={"status": "REVOKED"},
    )
    assert (
        client.post(
            "/api/v1/recipient/sync/receipts",
            headers=rec_headers,
            json={"receipts": [r1]},
        ).status_code
        in (401, 403)
    )
    assert client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()["valid"] is True
