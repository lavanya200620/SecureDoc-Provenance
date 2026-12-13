from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.models.provenance import ProvenanceLedgerBlock
from app.services.ledger_service import append_ledger_block


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_ledger_lifecycle_verification_and_export(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    # Create & revoke a recipient, upload & encrypt a document -> populates ledger blocks
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Capt. Ledger", "recipient_id": "RCP-LDG-01"},
    ).json()
    rec_id = rec["recipient"]["id"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-LDG-01",
            "temporary_credential": rec["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
        },
    )
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}

    # Recipient cannot access admin ledger endpoints
    assert client.get("/api/v1/admin/ledger", headers=rec_headers).status_code == 403
    assert client.post("/api/v1/admin/ledger/verify", headers=rec_headers).status_code == 403

    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("cargo.txt", b"Ledger Cargo Data", "text/plain")},
        data={"title": "Ledger Cargo", "assigned_recipient_id": rec_id},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    )
    client.patch(
        f"/api/v1/admin/recipients/{rec_id}/status",
        headers=admin_headers,
        json={"status": "REVOKED"},
    )

    overview = client.get("/api/v1/admin/ledger", headers=admin_headers)
    assert overview.status_code == 200
    body = overview.json()
    assert body["total_blocks"] >= 6
    assert body["checkpoint"]["exists"] is True
    assert body["checkpoint"]["hmac_valid"] is True
    assert body["checkpoint"]["matches_ledger"] is True

    verify = client.post("/api/v1/admin/ledger/verify", headers=admin_headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["earliest_failure_sequence_no"] is None

    # Block detail endpoint
    latest_id = body["latest_block"]["id"]
    block_detail = client.get(f"/api/v1/admin/ledger/blocks/{latest_id}", headers=admin_headers)
    assert block_detail.status_code == 200
    assert block_detail.json()["id"] == latest_id

    # Exportable provenance report
    report = client.get("/api/v1/admin/ledger/export", headers=admin_headers)
    assert report.status_code == 200
    assert report.json()["verification"]["valid"] is True
    assert len(report.json()["blocks"]) == body["total_blocks"]


def test_ledger_tamper_detection_modes(client: TestClient, db_session: Session) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    for i in range(3):
        up = client.post(
            "/api/v1/admin/documents",
            headers=admin_headers,
            files={"file": (f"doc{i}.txt", f"Doc body {i}".encode("utf-8"), "text/plain")},
            data={"title": f"Doc {i}"},
        )
        assert up.status_code == 201

    # 1. Duplicate event_ref rejected
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        append_ledger_block(
            db_session,
            event_type="CUSTOM_TEST",
            event_ref="UNIQUE_REF_1",
            payload={"k": "v"},
            commit=True,
        )
        append_ledger_block(
            db_session,
            event_type="CUSTOM_TEST",
            event_ref="UNIQUE_REF_1",
            payload={"k": "v"},
            commit=True,
        )
    assert exc_info.value.status_code == 409

    # 2. Altered block payload detected at earliest sequence
    b2 = db_session.scalar(
        select(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.sequence_no == 2)
    )
    assert b2 is not None
    orig_payload = b2.payload_json
    b2.payload_json = '{"tampered":true}'
    db_session.commit()

    v_altered = client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()
    assert v_altered["valid"] is False
    assert v_altered["earliest_failure_sequence_no"] == 2

    # Restore block 2 for next check
    b2.payload_json = orig_payload
    db_session.commit()

    # 3. Incorrect previous_hash / reordered block detected
    b3 = db_session.scalar(
        select(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.sequence_no == 3)
    )
    assert b3 is not None
    orig_prev = b3.previous_hash
    b3.previous_hash = "f" * 64
    db_session.commit()

    v_prev = client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()
    assert v_prev["valid"] is False
    assert v_prev["earliest_failure_sequence_no"] == 3

    b3.previous_hash = orig_prev
    db_session.commit()

    # 4. Deleted middle block detected as sequence gap
    b4 = db_session.scalar(
        select(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.sequence_no == 4)
    )
    assert b4 is not None
    db_session.execute(delete(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.id == b4.id))
    db_session.commit()

    v_deleted = client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()
    assert v_deleted["valid"] is False
    assert v_deleted["earliest_failure_sequence_no"] == 4

    # 5. Checkpoint mismatch / rollback detection
    cp_path = Path(settings.ledger_checkpoint_path)
    cp_data = json.loads(cp_path.read_text(encoding="utf-8"))
    cp_data["latest_sequence_no"] = cp_data["latest_sequence_no"] + 50
    cp_path.write_text(json.dumps(cp_data), encoding="utf-8")

    v_cp = client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()
    assert v_cp["valid"] is False
    assert v_cp["checkpoint"]["hmac_valid"] is False
    assert v_cp["checkpoint"]["matches_ledger"] is False


def test_concurrent_ledger_insertions(db_session: Session, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "ledger_checkpoint_path", str(tmp_path / "cp_conc.json"))
    monkeypatch.setattr(settings, "local_witness_log_path", str(tmp_path / "wit_conc.jsonl"))

    bind = db_session.get_bind()
    SessionFactory = sessionmaker(bind=bind, autoflush=False, autocommit=False, expire_on_commit=False)

    def _worker(idx: int) -> int:
        with SessionFactory() as sess:
            blk = append_ledger_block(
                sess,
                event_type="CONCURRENT_EVENT",
                event_ref=f"CONC:{idx}:{uuid.uuid4()}",
                payload={"worker": idx},
                commit=True,
            )
            return blk.sequence_no

    with ThreadPoolExecutor(max_workers=4) as pool:
        seqs = list(pool.map(_worker, range(8)))

    assert sorted(seqs) == list(range(1, 9))
