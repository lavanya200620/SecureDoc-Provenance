import base64
import hashlib
import struct
import zlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient

from app.services.crypto_service import decrypt_document_package_offline


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _make_minimal_png() -> bytes:
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr_crc = struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + ihdr_crc
    idat_data = zlib.compress(b"\x00\x00\x00\x00")
    idat_crc = struct.pack(">I", zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF)
    idat = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + idat_crc
    iend_crc = struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    iend = struct.pack(">I", 0) + b"IEND" + iend_crc
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


def _make_minimal_jpeg() -> bytes:
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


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
    reg_key = client.post(
        "/api/v1/recipient/keys/register",
        headers=rec_headers,
        json={"signing_public_key": sig_pub, "encryption_public_key": enc_pub},
    )
    assert reg_key.status_code == 201
    client.post(
        f"/api/v1/admin/keys/{reg_key.json()['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    return rec_id, rec_headers, enc_priv


def test_unique_watermarks_extraction_matching_and_ledger(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, r1_headers, r1_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-WM-01", "Recipient Alpha"
    )
    r2_id, r2_headers, r2_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-WM-02", "Recipient Beta"
    )

    # Unauthorized recipient cannot start an investigation
    unauth = client.post(
        "/api/v1/admin/investigations",
        headers=r1_headers,
        files={"file": ("leak.pdf", b"%PDF-1.7\nleak", "application/pdf")},
    )
    assert unauth.status_code == 403

    # Upload & distribute PDF + PNG + JPEG
    pdf_bytes = b"%PDF-1.7\nOfficial Maritime Charter Party\n"
    orig_pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()

    up_pdf = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("charter.pdf", pdf_bytes, "application/pdf")},
        data={"title": "Charter Party"},
    )
    doc_id = up_pdf.json()["id"]

    enc_detail = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id, r2_id]},
    ).json()

    assert enc_detail["document"]["sha256_hash"] == orig_pdf_sha
    watermarks = enc_detail["watermarks"]
    assert len(watermarks) == 2
    assert watermarks[0]["watermark_id"] != watermarks[1]["watermark_id"]
    assert watermarks[0]["derivative_sha256"] != watermarks[1]["derivative_sha256"]
    assert watermarks[0]["original_sha256"] == orig_pdf_sha

    # Both recipients decrypt their own watermarked derivative
    decrypted_copies: dict[str, bytes] = {}
    for rid, hdrs, priv in [(r1_id, r1_headers, r1_priv), (r2_id, r2_headers, r2_priv)]:
        _req = client.post(
            f"/api/v1/recipient/documents/{doc_id}/access-request",
            headers=hdrs,
            json={"reason": "Watermark test"},
        ).json()
        client.post(
            f"/api/v1/admin/access-requests/{_req['id']}/decision",
            headers=admin_headers,
            json={"decision": "APPROVED"},
        )
        pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=hdrs).json()
        assert "watermark_status" not in pkg
        assert "watermark_id" not in pkg
        dec = decrypt_document_package_offline(
            recipient_x25519_private_key_b64=priv,
            document_id=pkg["document_id"],
            recipient_id=rid,
            ephemeral_public_key_b64=pkg["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg["envelope"]["wrapped_dek"],
            envelope_aad=pkg["envelope"]["envelope_aad"],
            ciphertext_b64=pkg["ciphertext_b64"],
            encryption_nonce_b64=pkg["encryption_nonce"],
            document_aad=pkg["document_aad"],
            expected_sha256=pkg["sha256_hash"],
        )
        decrypted_copies[rid] = dec

    assert decrypted_copies[r1_id] != decrypted_copies[r2_id]

    # Investigate Recipient 2's leaked copy -> MATCH_FOUND -> RCP-WM-02
    inv = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("renamed_leak.pdf", decrypted_copies[r2_id], "application/pdf")},
    )
    assert inv.status_code == 201, inv.text
    inv_body = inv.json()
    assert inv_body["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_body["matched_recipient_code"] == "RCP-WM-02"
    assert inv_body["matched_document_id"] == doc_id
    assert inv_body["matched_manifest_id"] == enc_detail["distribution_manifest"]["id"]

    # Export investigation report
    rep = client.get(
        f"/api/v1/admin/investigations/{inv_body['id']}/export",
        headers=admin_headers,
    )
    assert rep.status_code == 200
    assert rep.json()["investigation"]["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert len(rep.json()["limitations"]) >= 1

    # PNG & JPEG watermarking + investigation also work (each distinct document gets a fresh key)
    for fname, raw_img in [("chart.png", _make_minimal_png()), ("port.jpg", _make_minimal_jpeg())]:
        sig_img = Ed25519PrivateKey.generate()
        enc_img = X25519PrivateKey.generate()
        sig_img_pub = base64.b64encode(
            sig_img.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        enc_img_pub = base64.b64encode(
            enc_img.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        img_priv = base64.b64encode(
            enc_img.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        reg_img_key = client.post(
            "/api/v1/recipient/keys/register",
            headers=r1_headers,
            json={"signing_public_key": sig_img_pub, "encryption_public_key": enc_img_pub},
        )
        assert reg_img_key.status_code == 201
        ver_img_key = client.post(
            f"/api/v1/admin/keys/{reg_img_key.json()['id']}/verify",
            headers=admin_headers,
            json={"decision": "VERIFIED"},
        )
        assert ver_img_key.status_code == 200

        up_img = client.post(
            "/api/v1/admin/documents",
            headers=admin_headers,
            files={"file": (fname, raw_img, "application/octet-stream")},
            data={"title": f"Image {fname}"},
        ).json()
        enc_img_resp = client.post(
            f"/api/v1/admin/documents/{up_img['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id]},
        )
        assert enc_img_resp.status_code == 200, enc_img_resp.text
        _req_img = client.post(
            f"/api/v1/recipient/documents/{up_img['id']}/access-request",
            headers=r1_headers,
            json={"reason": "Watermark image test"},
        ).json()
        client.post(
            f"/api/v1/admin/access-requests/{_req_img['id']}/decision",
            headers=admin_headers,
            json={"decision": "APPROVED"},
        )
        pkg_img = client.get(
            f"/api/v1/recipient/documents/{up_img['id']}/package", headers=r1_headers
        ).json()
        dec_img = decrypt_document_package_offline(
            recipient_x25519_private_key_b64=img_priv,
            document_id=pkg_img["document_id"],
            recipient_id=r1_id,
            ephemeral_public_key_b64=pkg_img["envelope"]["ephemeral_public_key"],
            wrap_nonce_b64=pkg_img["envelope"]["wrap_nonce"],
            wrapped_dek_b64=pkg_img["envelope"]["wrapped_dek"],
            envelope_aad=pkg_img["envelope"]["envelope_aad"],
            ciphertext_b64=pkg_img["ciphertext_b64"],
            encryption_nonce_b64=pkg_img["encryption_nonce"],
            document_aad=pkg_img["document_aad"],
            expected_sha256=pkg_img["sha256_hash"],
        )
        inv_img = client.post(
            "/api/v1/admin/investigations",
            headers=admin_headers,
            files={"file": (fname, dec_img, "application/octet-stream")},
        ).json()
        assert inv_img["outcome"] == "VERIFIED_RECIPIENT_MATCH"
        assert inv_img["matched_recipient_code"] == "RCP-WM-01"

    # Ledger remains valid and contains WATERMARK_GENERATED & LEAK_* events
    verify = client.post("/api/v1/admin/ledger/verify", headers=admin_headers).json()
    assert verify["valid"] is True
    overview = client.get("/api/v1/admin/ledger", headers=admin_headers).json()
    event_types = {b["event_type"] for b in overview["blocks"]}
    assert "WATERMARK_GENERATED" in event_types
    assert "LEAK_INVESTIGATION_STARTED" in event_types
    assert "LEAK_WATERMARK_MATCHED" in event_types
    assert "LEAK_INVESTIGATION_COMPLETED" in event_types


def test_investigation_edge_cases_altered_unsupported_and_corrupted(client: TestClient) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    r1_id, _r1_headers, _r1_priv = _create_enrolled_recipient(
        client, admin_headers, "RCP-WM-03", "Recipient Gamma"
    )

    # Unsupported format (.zip): watermarking recorded as UNAVAILABLE, investigation -> UNSUPPORTED_FORMAT
    import io, zipfile

    z_buf = io.BytesIO()
    with zipfile.ZipFile(z_buf, "w") as zf:
        zf.writestr("readme.txt", "raw archive")
    raw_zip = z_buf.getvalue()
    up_unsup = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("archive.zip", raw_zip, "application/zip")},
        data={"title": "Archive"},
    ).json()
    enc_unsup = client.post(
        f"/api/v1/admin/documents/{up_unsup['id']}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [r1_id]},
    ).json()
    assert enc_unsup["watermarks"][0]["watermark_status"] == "UNAVAILABLE"

    inv_unsup = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("archive.zip", raw_zip, "application/zip")},
    ).json()
    assert inv_unsup["outcome"] == "UNSUPPORTED_FORMAT"

    # Clean PDF without watermark -> WATERMARK_NOT_DETECTED
    inv_clean = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("clean.pdf", b"%PDF-1.7\nNo watermark here\n", "application/pdf")},
    ).json()
    assert inv_clean["outcome"] == "WATERMARK_NOT_DETECTED"

    # Forged/altered watermark token -> INVALID_WATERMARK
    forged_pdf = b"%PDF-1.7\n%MPG-FORENSIC-WM:MPGWM1.eyJ3aWQiOiJmYWtlIn0." + b"0" * 32 + b"\n"
    inv_forged = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("forged.pdf", forged_pdf, "application/pdf")},
    ).json()
    assert inv_forged["outcome"] == "INVALID_WATERMARK"

    # Corrupted PDF -> ANALYSIS_FAILED
    inv_corrupt = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("corrupt.pdf", b"NOT_A_PDF_HEADER_AT_ALL", "application/pdf")},
    ).json()
    assert inv_corrupt["outcome"] == "ANALYSIS_FAILED"
