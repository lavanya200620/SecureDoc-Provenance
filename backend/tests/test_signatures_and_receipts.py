import base64
from datetime import datetime, timezone
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.provenance import DocumentDistributionManifest
from app.services.crypto_service import build_canonical_receipt_json


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _gen_ed_and_x_keys() -> tuple[Ed25519PrivateKey, str, str]:
    sig_priv = Ed25519PrivateKey.generate()
    enc_priv = X25519PrivateKey.generate()
    sig_pub_b64 = base64.b64encode(
        sig_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    enc_pub_b64 = base64.b64encode(
        enc_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    return sig_priv, sig_pub_b64, enc_pub_b64


def _sign_b64(priv: Ed25519PrivateKey, message: str) -> str:
    return base64.b64encode(priv.sign(message.encode("utf-8"))).decode("ascii")


def test_officer_manifest_signature_and_tamper_detection(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    # Create & enroll a recipient
    rec_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Capt. Marcus", "recipient_id": "RCP-SIG-01"},
    )
    rec_id = rec_resp.json()["recipient"]["id"]
    temp_cred = rec_resp.json()["temporary_credential"]

    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-SIG-01",
            "temporary_credential": temp_cred,
            "new_password": "StrongRecipientPass!99",
            "device_identifier": "device-alpha-01",
            "device_name": "Bridge Tablet",
            "platform": "ANDROID",
        },
    )
    assert enroll.status_code == 200

    # Upload & encrypt document -> generates Officer Ed25519 manifest
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("orders.pdf", b"%PDF-1.7\nVoyage Orders\n", "application/pdf")},
        data={"title": "Voyage Orders"},
    )
    doc_id = up.json()["id"]

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [rec_id]},
    )
    assert enc.status_code == 200
    assert enc.json()["distribution_manifest"] is not None

    # Verify manifest signature passes
    ver = client.post(
        f"/api/v1/admin/documents/{doc_id}/verify-manifest", headers=admin_headers
    )
    assert ver.status_code == 200
    assert ver.json()["signature_valid"] is True

    # Tamper with stored manifest JSON -> verification fails
    manifest = db_session.scalar(
        select(DocumentDistributionManifest).where(DocumentDistributionManifest.document_id == doc_id)
    )
    assert manifest is not None
    manifest.manifest_json = manifest.manifest_json + " "
    db_session.commit()

    ver_bad = client.post(
        f"/api/v1/admin/documents/{doc_id}/verify-manifest", headers=admin_headers
    )
    assert ver_bad.status_code == 200
    assert ver_bad.json()["signature_valid"] is False


def test_receipt_signatures_pop_binding_replay_and_revocation(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}

    rec_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Lt. Naomi", "recipient_id": "RCP-SIG-02"},
    )
    rec_id = rec_resp.json()["recipient"]["id"]
    temp_cred = rec_resp.json()["temporary_credential"]

    enroll = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-SIG-02",
            "temporary_credential": temp_cred,
            "new_password": "StrongRecipientPass!99",
            "device_identifier": "android-nav-02",
            "device_name": "Nav Phone",
            "platform": "ANDROID",
        },
    )
    assert enroll.status_code == 200
    rec_headers = {"Authorization": f"Bearer {enroll.json()['access_token']}"}

    sig_priv, sig_pub, enc_pub = _gen_ed_and_x_keys()

    # 1. Invalid PoP signature is rejected (do not trust client-submitted key blindly)
    bad_pop = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": "android-nav-02",
            "pop_signature": base64.b64encode(b"0" * 64).decode("ascii"),
        },
    )
    assert bad_pop.status_code == 400

    # 2. Valid PoP binds key to registered device
    pop_msg = f"KEY_REGISTER:{rec_id}:android-nav-02:{sig_pub}:{enc_pub}"
    good_pop = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={
            "signing_public_key": sig_pub,
            "encryption_public_key": enc_pub,
            "device_identifier": "android-nav-02",
            "pop_signature": _sign_b64(sig_priv, pop_msg),
        },
    )
    assert good_pop.status_code == 201
    assert good_pop.json()["is_pop_verified"] is True

    # Upload & encrypt document for recipient
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("log.txt", b"Deck Log 2026\n", "text/plain")},
        data={"title": "Deck Log"},
    )
    doc_id = up.json()["id"]
    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"recipient_ids": [rec_id]},
    ).json()
    doc_sha = enc["document"]["sha256_hash"]
    enc_sha = enc["document"]["encrypted_sha256_hash"]

    # 3. Valid signed receipt (seq=1)
    ev1 = str(uuid.uuid4())
    ts1 = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    canon1 = build_canonical_receipt_json(
        event_id=ev1,
        document_id=doc_id,
        recipient_id=rec_id,
        device_identifier="android-nav-02",
        device_sequence_no=1,
        document_sha256=doc_sha,
        encrypted_sha256=enc_sha,
        decryption_result="SUCCESS",
        event_timestamp_iso=ts1,
    )
    r1 = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": ev1,
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 1,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, canon1),
        },
    )
    assert r1.status_code == 201, r1.text
    assert r1.json()["signature_verified"] is True

    # 4. Duplicate event_id rejected (409)
    dup = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": ev1,
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 2,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, canon1),
        },
    )
    assert dup.status_code == 409

    # 5. Replayed sequence number (seq=1 <= max_seq=1) rejected (409)
    ev_replay = str(uuid.uuid4())
    canon_replay = build_canonical_receipt_json(
        event_id=ev_replay,
        document_id=doc_id,
        recipient_id=rec_id,
        device_identifier="android-nav-02",
        device_sequence_no=1,
        document_sha256=doc_sha,
        encrypted_sha256=enc_sha,
        decryption_result="SUCCESS",
        event_timestamp_iso=ts1,
    )
    replay = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": ev_replay,
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 1,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, canon_replay),
        },
    )
    assert replay.status_code == 409

    # 6. Forged signature rejected (400)
    ev_forge = str(uuid.uuid4())
    forged = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": ev_forge,
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 2,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": base64.b64encode(b"A" * 64).decode("ascii"),
        },
    )
    assert forged.status_code == 400

    # 7. Modified document hash rejected (400)
    ev_bad_hash = str(uuid.uuid4())
    bad_hash_resp = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": ev_bad_hash,
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 2,
            "document_sha256": "0" * 64,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, "anything"),
        },
    )
    assert bad_hash_resp.status_code == 400

    # 8. Unknown device rejected (403)
    unknown_dev = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": str(uuid.uuid4()),
            "document_id": doc_id,
            "device_identifier": "rogue-device-999",
            "device_sequence_no": 2,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, "anything"),
        },
    )
    assert unknown_dev.status_code == 403

    # 9. Admin cannot fabricate recipient receipts (403)
    admin_forge = client.post(
        "/api/v1/recipient/receipts",
        headers=admin_headers,
        json={
            "event_id": str(uuid.uuid4()),
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 2,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, "anything"),
        },
    )
    assert admin_forge.status_code == 403

    # 10. Officer cryptographic activity endpoint shows verified receipt
    act = client.get("/api/v1/admin/cryptographic-activity", headers=admin_headers)
    assert act.status_code == 200
    assert len(act.json()) == 1
    assert act.json()[0]["recipient_code"] == "RCP-SIG-02"
    assert act.json()[0]["signature_verified"] is True

    # 11. Revoked recipient cannot submit receipts
    client.patch(
        f"/api/v1/admin/recipients/{rec_id}/status",
        headers=admin_headers,
        json={"status": "REVOKED"},
    )
    revoked_sub = client.post(
        "/api/v1/recipient/receipts",
        headers=rec_headers,
        json={
            "event_id": str(uuid.uuid4()),
            "document_id": doc_id,
            "device_identifier": "android-nav-02",
            "device_sequence_no": 2,
            "document_sha256": doc_sha,
            "encrypted_sha256": enc_sha,
            "decryption_result": "SUCCESS",
            "event_timestamp": ts1,
            "recipient_signature": _sign_b64(sig_priv, "anything"),
        },
    )
    assert revoked_sub.status_code in (401, 403)
