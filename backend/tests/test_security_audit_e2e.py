import base64
from datetime import datetime, timezone
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from app.core.config import Settings
from app.core.rate_limit import auth_rate_limiter
from app.services.crypto_service import build_canonical_receipt_json, decrypt_document_package_offline
from app.services.verification_service import compute_evidence_sha256


def _sign_b64(priv: Ed25519PrivateKey, message: str) -> str:
    return base64.b64encode(priv.sign(message.encode("utf-8"))).decode("ascii")


def test_security_headers_rate_limiting_sqli_and_production_config(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Security headers & Cache-Control: no-store on auth
    login_resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert login_resp.status_code == 200
    assert login_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert login_resp.headers["X-Frame-Options"] == "DENY"
    assert login_resp.headers["Cache-Control"] == "no-store"
    admin_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    # 2. SQL injection attempt in search query is safely parameterized
    sqli = client.get(
        "/api/v1/admin/documents?q='; DROP TABLE documents; --", headers=admin_headers
    )
    assert sqli.status_code == 200
    assert sqli.json() == []

    # 3. Rate limiting on failed login attempts (429 after max_attempts)
    auth_rate_limiter.reset()
    for _ in range(15):
        r = client.post(
            "/api/v1/auth/admin/login",
            json={"username": "officer_test", "password": "WrongPassword123"},
        )
        assert r.status_code == 401
    throttled = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "WrongPassword123"},
    )
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers
    auth_rate_limiter.reset()

    # 4. Production settings validation rejects debug=True or weak/missing secrets
    prod_bad_debug = Settings(app_env="production", debug=True)
    with pytest.raises(RuntimeError, match="DEBUG"):
        prod_bad_debug.validate_production_settings()

    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    prod_bad_secret = Settings(app_env="production", debug=False)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        prod_bad_secret.validate_production_settings()


def test_full_end_to_end_lifecycle_officer_recipient_investigation_reporting(
    client: TestClient,
) -> None:
    # 1. Officer logs in
    admin_login = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    # 2. Officer creates recipient; recipient enrolls with device
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Capt. E2E", "recipient_id": "RCP-E2E-01", "vessel_or_unit": "MV Vanguard"},
    ).json()
    rec_id = rec["recipient"]["id"]
    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-E2E-01",
            "temporary_credential": rec["temporary_credential"],
            "new_password": "StrongRecipientPass!99",
            "device_identifier": "android-e2e-01",
            "device_name": "E2E Bridge Tablet",
            "platform": "ANDROID",
        },
    )
    assert enroll.status_code == 200
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}

    # 3. Recipient registers device-bound Ed25519 + X25519 public keys with PoP
    sig_priv = Ed25519PrivateKey.generate()
    enc_priv = X25519PrivateKey.generate()
    sig_pub = base64.b64encode(
        sig_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_pub = base64.b64encode(
        enc_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_priv_b64 = base64.b64encode(
        enc_priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
    ).decode("ascii")
    pop_msg = f"KEY_REGISTER:{rec_id}:android-e2e-01:{sig_pub}:{enc_pub}"
    reg_key = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": "android-e2e-01",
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

    # 4. Officer uploads PDF, verifies original hash, encrypts & distributes (watermark + manifest)
    pdf_bytes = b"%PDF-1.7\nE2E Maritime Voyage Manifest\n"
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("e2e.pdf", pdf_bytes, "application/pdf")},
        data={"title": "E2E Voyage Manifest", "document_type": "BILL_OF_LADING"},
    ).json()
    doc_id = up["id"]
    assert client.post(f"/api/v1/admin/documents/{doc_id}/verify", headers=admin_headers).json()["match"] is True

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_id]},
    ).json()
    assert enc["document"]["is_encrypted"] is True
    assert client.post(f"/api/v1/admin/documents/{doc_id}/verify-manifest", headers=admin_headers).json()["signature_valid"] is True

    # 5. Recipient requests Admin approval, fetches encrypted package (no-store header), decrypts offline
    _req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "Security audit E2E"},
    ).json()
    client.post(
        f"/api/v1/admin/access-requests/{_req['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    pkg_resp = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers)
    assert pkg_resp.status_code == 200
    assert pkg_resp.headers["Cache-Control"] == "no-store"
    pkg = pkg_resp.json()

    decrypted = decrypt_document_package_offline(
        recipient_x25519_private_key_b64=enc_priv_b64,
        document_id=pkg["document_id"],
        recipient_id=rec_id,
        ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
        wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
        wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
        envelope_aad=pkg["envelope"]["envelope_aad"],
        ciphertext_b64=pkg["ciphertext_b64"],
        encryption_nonce_b64=pkg["encryption_nonce"],
        document_aad=pkg["document_aad"],
        expected_sha256=pkg["sha256_hash"],
    )
    assert decrypted.startswith(pdf_bytes)

    ev_id = str(uuid.uuid4())
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    canon = build_canonical_receipt_json(
        event_id=ev_id,
        document_id=doc_id,
        recipient_id=rec_id,
        device_identifier="android-e2e-01",
        device_sequence_no=1,
        document_sha256=pkg["sha256_hash"],
        encrypted_sha256=pkg["encrypted_sha256_hash"],
        decryption_result="SUCCESS",
        event_timestamp_iso=ts,
    )
    sync_resp = client.post(
        "/api/v1/recipient/sync/receipts",
        headers=rec_headers,
        json={
            "receipts": [
                {
                    "event_id": ev_id,
                    "document_id": doc_id,
                    "device_identifier": "android-e2e-01",
                    "device_sequence_no": 1,
                    "document_sha256": pkg["sha256_hash"],
                    "encrypted_sha256": pkg["encrypted_sha256_hash"],
                    "decryption_result": "SUCCESS",
                    "event_timestamp": ts,
                    "recipient_signature": _sign_b64(sig_priv, canon),
                }
            ]
        },
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["synced_count"] == 1

    # 6. Officer investigates leaked copy -> MATCH_FOUND -> RCP-E2E-01
    inv = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("leaked_e2e.pdf", decrypted, "application/pdf")},
    ).json()
    assert inv["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv["matched_recipient_code"] == "RCP-E2E-01"

    # 7. Officer verifies ledger & generates verification report (WARNING due to leak match)
    assert client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()["valid"] is True
    rep = client.post(f"/api/v1/admin/reports/verify/{doc_id}", headers=admin_headers).json()
    assert rep["overall_status"] == "WARNING"
    exp_json = client.get(f"/api/v1/admin/reports/{rep['id']}/export/json", headers=admin_headers).json()
    assert compute_evidence_sha256(exp_json["evidence"]) == exp_json["evidence_sha256"]
    assert client.get(f"/api/v1/admin/reports/{rep['id']}/export/pdf", headers=admin_headers).content.startswith(b"%PDF-")
    assert client.get(f"/api/v1/admin/reports/{rep['id']}/export/csv", headers=admin_headers).status_code == 200
