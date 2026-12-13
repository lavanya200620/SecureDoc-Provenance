from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.user import RecipientDevice
from app.services.witness_adapter import LocalDevWitnessAdapter


def test_device_fingerprint_anomaly_detection_and_witness_adapter(
    client: TestClient, db_session: Session, tmp_path: Path
) -> None:
    admin_token = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    org_id = client.get("/api/v1/admin/organization", headers=admin_headers).json()["id"]

    # Admin creates recipient with direct password
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={
            "full_name": "Fingerprint User",
            "recipient_id": "RCP-FP-01",
            "initial_password": "FpStrongPassword!2026",
            "status": "ACTIVE",
        },
    ).json()["recipient"]

    fp_hex = "a" * 64
    login = client.post(
        "/api/v1/auth/recipient/login",
        json={
            "organization_id": org_id,
            "recipient_id": "RCP-FP-01",
            "password": "FpStrongPassword!2026",
            "device_identifier": "web-fp-device-01",
            "device_name": "Test Browser",
            "device_fingerprint": fp_hex,
            "platform": "WEB",
        },
    )
    assert login.status_code == 200
    rec_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    dev = db_session.scalar(
        select(RecipientDevice).where(
            RecipientDevice.user_id == rec["id"],
            RecipientDevice.device_identifier == "web-fp-device-01",
        )
    )
    assert dev is not None
    assert dev.device_fingerprint == fp_hex

    # Upload & encrypt document
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("anom.txt", b"Anomaly test doc", "text/plain")},
        data={"title": "Anomaly Doc"},
    ).json()
    doc_id = up["id"]
    client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec["id"]]},
    )

    # 1. Unauthorized /package attempt triggers PERMISSION_DENIED_ATTEMPT anomaly
    assert client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).status_code == 403

    # 2. Three failed decryption attempts trigger REPEATED_DECRYPTION_FAILURE anomaly
    for i in range(3):
        res = client.post(
            "/api/v1/recipient/decryption-attempts",
            headers=rec_headers,
            json={
                "document_id": doc_id,
                "event_type": "AUTHENTICATION_TAG_FAILED",
                "result": "FAILED",
                "failure_category": "CIPHERTEXT_AUTH_FAILED",
                "ciphertext_integrity_verified": False,
                "authentication_verified": False,
                "detail": f"Simulated failure #{i + 1}",
            },
        )
        assert res.status_code == 201

    anomalies = client.get("/api/v1/admin/security-anomalies", headers=admin_headers)
    assert anomalies.status_code == 200
    data = anomalies.json()
    assert data["total_anomalies"] >= 2
    types = {a["anomaly_type"] for a in data["alerts"]}
    assert "PERMISSION_DENIED_ATTEMPT" in types
    assert "REPEATED_DECRYPTION_FAILURE" in types

    # 3. LocalDevWitnessAdapter writes JSONL checkpoint honestly marked non-external
    witness_log = tmp_path / "witness.jsonl"
    adapter = LocalDevWitnessAdapter(str(witness_log))
    adapter.publish_checkpoint({"latest_sequence_no": 1, "block_hash": "0" * 64})
    assert witness_log.is_file()
    assert '"independent_external_witness":false' in witness_log.read_text(encoding="utf-8")
