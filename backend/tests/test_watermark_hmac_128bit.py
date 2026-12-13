import base64
import io
import json
import re
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient
from PIL import Image
from reportlab.pdfgen import canvas
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document, DocumentDistribution
from app.models.provenance import DocumentWatermark, LeakInvestigation
from app.services.crypto_service import decrypt_document_package_offline
from app.services.watermark_service import (
    _ZW_ONE,
    _ZW_START,
    _ZW_ZERO,
    WATERMARK_MAC_BITS,
    WATERMARK_VERSION,
    _bytes_to_bits,
    _compute_opaque_mac_legacy32,
    _encode_bits_zerowidth,
    extract_forensic_watermark,
    generate_opaque_watermark_token,
    pack_opaque_frame,
    unpack_opaque_frame_details,
    verify_opaque_watermark_token,
    verify_opaque_watermark_token_details,
)
from tests.test_invisible_forensic_watermarking_e2e import _make_realistic_document_png


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _register_org_and_admin(client: TestClient, org_name: str, username: str) -> dict[str, str]:
    reg = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": org_name,
            "industry_type": "Corporate",
            "admin_full_name": f"Admin {username}",
            "admin_username": username,
            "password": "OrgAdminStrongPassword!2026",
            "confirm_password": "OrgAdminStrongPassword!2026",
        },
    )
    assert reg.status_code == 201, reg.text
    return {"Authorization": f"Bearer {reg.json()['access_token']}"}


def _create_enrolled_recipient(
    client: TestClient, admin_headers: dict[str, str], code: str, name: str
) -> tuple[str, dict[str, str], str]:
    rec = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"recipient_id": code, "full_name": name, "initial_password": "RecipientStrongPass!99"},
    )
    assert rec.status_code == 201, rec.text
    rec_id = rec.json()["recipient"]["id"]
    login = client.post(
        "/api/v1/auth/recipient/login",
        json={"recipient_id": code, "password": "RecipientStrongPass!99"},
    )
    if login.status_code != 200:
        # Multi-org environment may require explicit organization_id
        login = client.post(
            "/api/v1/auth/recipient/login",
            json={
                "organization_id": rec.json()["recipient"]["organization_id"],
                "recipient_id": code,
                "password": "RecipientStrongPass!99",
            },
        )
    assert login.status_code == 200, login.text
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

    sk = ed25519.Ed25519PrivateKey.generate()
    ek = x25519.X25519PrivateKey.generate()
    reg = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdr,
        json={
            "signing_public_key": base64.b64encode(
                sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
            "encryption_public_key": base64.b64encode(
                ek.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
        },
    )
    assert reg.status_code == 201, reg.text
    ver = client.post(
        f"/api/v1/admin/keys/{reg.json()['id']}/verify",
        headers=admin_headers,
        json={"decision": "VERIFIED"},
    )
    assert ver.status_code == 200
    priv_b64 = base64.b64encode(
        ek.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).decode("ascii")
    return rec_id, hdr, priv_b64


def _approve_and_decrypt(
    client: TestClient,
    admin_headers: dict[str, str],
    rec_id: str,
    rec_hdr: dict[str, str],
    priv_b64: str,
    doc_id: str,
) -> bytes:
    req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_hdr,
        json={"reason": "Verify watermark authentication"},
    )
    assert req.status_code == 201, req.text
    dec = client.post(
        f"/api/v1/admin/access-requests/{req.json()['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    assert dec.status_code == 200
    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_hdr).json()
    return decrypt_document_package_offline(
        recipient_x25519_private_key_b64=priv_b64,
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


def _embed_legacy_112_qim_png(png_bytes: bytes, opaque_hex: str) -> bytes:
    """Create a synthetic legacy pre-3.1 112-bit (32-bit MAC) QIM PNG matching v3.0 framing."""
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    w, h = img.size
    ycbcr = img.convert("YCbCr")
    y_band, cb_band, cr_band = ycbcr.split()
    y_float = [float(v) for v in y_band.getdata()]
    bits = _bytes_to_bits(pack_opaque_frame(opaque_hex, legacy_32bit=True))
    assert len(bits) == 112
    cols = w // 8
    rows = h // 8
    b_idx = 0
    for by in range(rows):
        for bx in range(cols):
            bit = bits[b_idx % 112]
            b_idx += 1
            x0, y0 = bx * 8, by * 8
            a_idx, b_idx_list = [], []
            for dy in range(8):
                off = (y0 + dy) * w + x0
                for dx in range(8):
                    if (dy < 4 and dx < 4) or (dy >= 4 and dx >= 4):
                        a_idx.append(off + dx)
                    else:
                        b_idx_list.append(off + dx)
            ma = sum(y_float[i] for i in a_idx) / len(a_idx)
            mb = sum(y_float[i] for i in b_idx_list) / len(b_idx_list)
            cur = ma - mb
            target = 10.0
            if bit == 1 and cur < target:
                sh = (target - cur) / 2.0
                for i in a_idx:
                    y_float[i] = min(255.0, y_float[i] + sh)
                for i in b_idx_list:
                    y_float[i] = max(0.0, y_float[i] - sh)
            elif bit == 0 and cur > -target:
                sh = (cur + target) / 2.0
                for i in a_idx:
                    y_float[i] = max(0.0, y_float[i] - sh)
                for i in b_idx_list:
                    y_float[i] = min(255.0, y_float[i] + sh)
    y_out = Image.new("L", (w, h))
    y_out.putdata([max(0, min(255, int(round(v)))) for v in y_float])
    out = io.BytesIO()
    Image.merge("YCbCr", (y_out, cb_band, cr_band)).convert("RGB").save(out, format="PNG")
    return out.getvalue()


def test_pgw3_128bit_token_generation_binary_framing_and_validation() -> None:
    opaque_hex, token = generate_opaque_watermark_token()
    assert re.fullmatch(r"[0-9a-f]{16}", opaque_hex)
    parts = token.split(".")
    assert len(parts) == 3
    assert parts[0] == "PGW3"
    assert parts[1] == opaque_hex
    assert len(parts[2]) == 32  # Minimum 128-bit HMAC-SHA256 tag (32 hex chars)
    assert re.fullmatch(r"[0-9a-f]{32}", parts[2])

    ok_strict, parsed_hex = verify_opaque_watermark_token(token)
    assert ok_strict is True
    assert parsed_hex == opaque_hex

    ok_det, det_hex, mac_bits = verify_opaque_watermark_token_details(token)
    assert (ok_det, det_hex, mac_bits) == (True, opaque_hex, WATERMARK_MAC_BITS)

    # 208-bit binary framing: magic(2B) + opaque(8B) + HMAC-SHA256(16B) = 26 bytes
    frame = pack_opaque_frame(opaque_hex)
    assert len(frame) == 26
    assert frame[:2] == b"PG"
    m_ok, h_ok, u_hex, u_bits = unpack_opaque_frame_details(frame)
    assert (m_ok, h_ok, u_hex, u_bits) == (True, True, opaque_hex, 128)

    # Altered MAC / altered opaque payload / truncated legacy tag rejected in strict mode
    bad_mac_char = "0" if parts[2][0] != "0" else "1"
    altered_mac_token = f"PGW3.{opaque_hex}.{bad_mac_char}{parts[2][1:]}"
    assert verify_opaque_watermark_token(altered_mac_token) == (False, None)

    bad_hex_char = "0" if opaque_hex[0] != "0" else "1"
    altered_opaque_token = f"PGW3.{bad_hex_char}{opaque_hex[1:]}.{parts[2]}"
    assert verify_opaque_watermark_token(altered_opaque_token) == (False, None)

    truncated_8hex = f"PGW3.{opaque_hex}.{parts[2][:8]}"
    assert verify_opaque_watermark_token(truncated_8hex) == (False, None)
    assert verify_opaque_watermark_token(f"PGW3.{opaque_hex}.{parts[2][:16]}", allow_legacy=True) == (False, None)

    # Corrupting any MAC byte or opaque byte inside 26-byte binary frame fails validation
    bad_frame = bytearray(frame)
    bad_frame[25] ^= 0x01
    assert unpack_opaque_frame_details(bytes(bad_frame)) == (True, False, None, 0)

    # Legacy 14-byte frame only verifies when allow_legacy=True
    legacy_frame = pack_opaque_frame(opaque_hex, legacy_32bit=True)
    assert len(legacy_frame) == 14
    assert unpack_opaque_frame_details(legacy_frame, allow_legacy=False) == (False, False, None, 0)
    assert unpack_opaque_frame_details(legacy_frame, allow_legacy=True) == (True, True, opaque_hex, 32)


def test_128bit_token_e2e_extraction_altered_tokens_and_downgrade_prevention(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    rec_a_id, hdr_a, priv_a = _create_enrolled_recipient(client, admin_headers, "REC-HMAC-A", "Alice 128")
    rec_b_id, hdr_b, priv_b = _create_enrolled_recipient(client, admin_headers, "REC-HMAC-B", "Bob 128")

    # 1. PDF upload + distribution -> verifies 3.1 + 128-bit metadata + distinct tokens
    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf)
    c.drawString(72, 720, "High Assurance 128-bit Watermark Brief")
    c.showPage()
    c.save()
    up_pdf = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("brief128.pdf", pdf_buf.getvalue(), "application/pdf")},
        data={"title": "Brief 128"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_pdf['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id, rec_b_id]},
        ).status_code
        == 200
    )

    wm_rows = db_session.scalars(
        select(DocumentWatermark).where(DocumentWatermark.document_id == up_pdf["id"])
    ).all()
    assert len(wm_rows) == 2
    assert all(w.algorithm_version == WATERMARK_VERSION for w in wm_rows)
    assert all(json.loads(w.watermark_details or "{}").get("mac_bits") == 128 for w in wm_rows)
    wm_a_row = next(w for w in wm_rows if w.recipient_id == rec_a_id)
    assert wm_a_row.opaque_token is not None

    pdf_a = _approve_and_decrypt(client, admin_headers, rec_a_id, hdr_a, priv_a, up_pdf["id"])
    inv_pdf_a = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("leak_pdf_a.pdf", pdf_a, "application/pdf")},
    ).json()
    assert inv_pdf_a["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_pdf_a["matched_recipient_id"] == rec_a_id
    assert inv_pdf_a["evidence"]["token_auth_status"] == "HMAC_128BIT_VERIFIED"
    assert inv_pdf_a["evidence"]["mac_bits"] == 128
    assert inv_pdf_a["evidence"]["legacy_token_compat"] is False

    # 2. Downgrade attack test: using legacy 8-hex prefix of a registered 128-bit token MUST fail!
    legacy_prefix_mac = _compute_opaque_mac_legacy32(wm_a_row.opaque_token)
    downgraded_pdf = f"%PDF-1.7\n%PG-WM3:{wm_a_row.opaque_token}.{legacy_prefix_mac}\n".encode("ascii")
    inv_downgrade = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("downgrade.pdf", downgraded_pdf, "application/pdf")},
    ).json()
    assert inv_downgrade["outcome"] == "INVALID_WATERMARK"
    assert inv_downgrade["matched_recipient_id"] is None
    assert inv_downgrade["evidence"]["token_auth_status"] == "LEGACY_MAC_DOWNGRADE_REJECTED"

    # 3. Altered 128-bit MAC & altered opaque ID in PDF MUST return INVALID_WATERMARK
    bad_mac_32 = ("f" if legacy_prefix_mac[0] != "f" else "0") + ("a" * 31)
    inv_altered_mac = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={
            "file": (
                "altered_mac.pdf",
                f"%PDF-1.7\n%PG-WM3:{wm_a_row.opaque_token}.{bad_mac_32}\n".encode("ascii"),
                "application/pdf",
            )
        },
    ).json()
    assert inv_altered_mac["outcome"] == "INVALID_WATERMARK"
    assert inv_altered_mac["matched_recipient_id"] is None

    # 4. TXT 208-bit zero-width embedding + single-bit tampering check
    txt_a = _approve_and_decrypt(
        client,
        admin_headers,
        rec_b_id,
        hdr_b,
        priv_b,
        client.post(
            "/api/v1/admin/documents",
            headers=admin_headers,
            files={"file": ("orders128.txt", b"Secret vessel coordinates.\n", "text/plain")},
            data={"title": "TXT 128"},
        ).json()["id"],
    ) if False else None
    _ = txt_a
    # Provision dedicated TXT key (one-key-per-document) and test TXT E2E + bit flip
    sk = ed25519.Ed25519PrivateKey.generate()
    ek = x25519.X25519PrivateKey.generate()
    reg_k = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdr_b,
        json={
            "signing_public_key": base64.b64encode(
                sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
            "encryption_public_key": base64.b64encode(
                ek.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
        },
    ).json()
    client.post(f"/api/v1/admin/keys/{reg_k['id']}/verify", headers=admin_headers, json={"decision": "VERIFIED"})
    priv_txt_b = base64.b64encode(
        ek.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).decode("ascii")

    up_txt = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("orders128.txt", b"Confidential manifest\nLine 2\n", "text/plain")},
        data={"title": "TXT 128"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_txt['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_b_id]},
        ).status_code
        == 200
    )
    txt_b_bytes = _approve_and_decrypt(client, admin_headers, rec_b_id, hdr_b, priv_txt_b, up_txt["id"])
    inv_txt = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("valid_txt.txt", txt_b_bytes, "text/plain")},
    ).json()
    assert inv_txt["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_txt["matched_recipient_id"] == rec_b_id
    assert inv_txt["evidence"]["mac_bits"] == 128

    # Flip one bit near the end of the 208-bit zero-width frame -> INVALID_WATERMARK
    txt_str = txt_b_bytes.decode("utf-8")
    zw_idx = txt_str.rfind(_ZW_START) - 1
    flipped_ch = _ZW_ZERO if txt_str[zw_idx] == _ZW_ONE else _ZW_ONE
    tampered_txt = (txt_str[:zw_idx] + flipped_ch + txt_str[zw_idx + 1 :]).encode("utf-8")
    inv_txt_bad = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("tampered_txt.txt", tampered_txt, "text/plain")},
    ).json()
    assert inv_txt_bad["outcome"] == "INVALID_WATERMARK"
    assert inv_txt_bad["matched_recipient_id"] is None

    # 5. PNG 208-bit blind QIM E2E
    sk2 = ed25519.Ed25519PrivateKey.generate()
    ek2 = x25519.X25519PrivateKey.generate()
    reg_k2 = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdr_a,
        json={
            "signing_public_key": base64.b64encode(
                sk2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
            "encryption_public_key": base64.b64encode(
                ek2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
        },
    ).json()
    client.post(f"/api/v1/admin/keys/{reg_k2['id']}/verify", headers=admin_headers, json={"decision": "VERIFIED"})
    priv_png_a = base64.b64encode(
        ek2.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).decode("ascii")

    up_png = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("chart128.png", _make_realistic_document_png(seed=11), "image/png")},
        data={"title": "PNG 128"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_png['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    png_a = _approve_and_decrypt(client, admin_headers, rec_a_id, hdr_a, priv_png_a, up_png["id"])
    inv_png = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("chart128_leak.png", png_a, "image/png")},
    ).json()
    assert inv_png["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_png["matched_recipient_id"] == rec_a_id
    assert inv_png["evidence"]["mac_bits"] == 128


def test_backward_compatible_registered_legacy_32bit_pgw3_and_org_isolation(
    client: TestClient, db_session: Session
) -> None:
    hdr_org_a = _register_org_and_admin(client, "Alpha Shipping", "alpha_admin_wm")
    hdr_org_b = _register_org_and_admin(client, "Beta Logistics", "beta_admin_wm")

    rec_a_id, hdr_rec_a, priv_a = _create_enrolled_recipient(client, hdr_org_a, "REC-ORG-A", "Alice OrgA")

    # 1. Create a real v3.1 128-bit document in Org A so we can test cross-org isolation on 128-bit too
    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf)
    c.drawString(72, 720, "Org A Confidential")
    c.showPage()
    c.save()
    up_a = client.post(
        "/api/v1/admin/documents",
        headers=hdr_org_a,
        files={"file": ("org_a.pdf", pdf_buf.getvalue(), "application/pdf")},
        data={"title": "Org A Doc"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_a['id']}/encrypt",
            headers=hdr_org_a,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    pdf_a_dec = _approve_and_decrypt(client, hdr_org_a, rec_a_id, hdr_rec_a, priv_a, up_a["id"])

    # Wrong Organization (Org B Admin submitting Org A's valid 128-bit token) -> blocked cleanly
    cross_128 = client.post(
        "/api/v1/admin/investigations",
        headers=hdr_org_b,
        files={"file": ("stolen_a.pdf", pdf_a_dec, "application/pdf")},
    ).json()
    assert cross_128["outcome"] == "DOCUMENT_NOT_IDENTIFIED"
    assert cross_128["matched_recipient_id"] is None
    assert cross_128["matched_document_id"] is None
    assert cross_128["evidence"]["token_auth_status"] == "ORG_ISOLATION_BLOCKED"

    # 2. Seed a historical registered 3.0 (32-bit MAC) watermark + historical investigation record in DB
    wm_row = db_session.scalar(select(DocumentWatermark).where(DocumentWatermark.document_id == up_a["id"]))
    assert wm_row is not None
    legacy_opaque = secrets.token_bytes(8).hex()
    legacy_mac8 = _compute_opaque_mac_legacy32(legacy_opaque)
    legacy_token = f"PGW3.{legacy_opaque}.{legacy_mac8}"

    # Simulate an intact pre-3.1 historical watermark row without breaking existing records
    wm_row.algorithm_version = "3.0"
    wm_row.opaque_token = legacy_opaque
    det = json.loads(wm_row.watermark_details or "{}")
    det.pop("mac_bits", None)
    wm_row.watermark_details = json.dumps(det)

    doc_obj = db_session.scalar(select(Document).where(Document.id == up_a["id"]))
    dist_obj = db_session.scalar(select(DocumentDistribution).where(DocumentDistribution.document_id == up_a["id"]))
    assert doc_obj is not None and dist_obj is not None
    hist_inv = LeakInvestigation(
        investigation_code="INV-HIST30",
        investigator_id=doc_obj.uploaded_by,
        organization_id=doc_obj.organization_id,
        suspected_filename="historical.pdf",
        file_extension="pdf",
        file_size_bytes=512,
        suspected_sha256="a" * 64,
        outcome="VERIFIED_RECIPIENT_MATCH",
        extracted_watermark_id=wm_row.watermark_id,
        matched_document_id=doc_obj.id,
        matched_recipient_id=rec_a_id,
        matched_manifest_id=wm_row.manifest_id,
        evidence_json=json.dumps({"token_auth_status": "HMAC_VERIFIED", "historical": True}),
    )
    db_session.add(hist_inv)
    db_session.commit()

    # Historical investigation record remains preserved
    hist_list = client.get("/api/v1/admin/investigations", headers=hdr_org_a)
    assert hist_list.status_code == 200
    assert any(row["investigation_code"] == "INV-HIST30" for row in hist_list.json())

    # Registered legacy 32-bit PDF marker verifies cleanly via backward-compatible path
    legacy_pdf = f"%PDF-1.7\n%PG-WM3:{legacy_opaque}.{legacy_mac8}\n".encode("ascii")
    inv_leg_pdf = client.post(
        "/api/v1/admin/investigations",
        headers=hdr_org_a,
        files={"file": ("legacy_leak.pdf", legacy_pdf, "application/pdf")},
    ).json()
    assert inv_leg_pdf["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_leg_pdf["matched_recipient_id"] == rec_a_id
    assert inv_leg_pdf["evidence"]["legacy_token_compat"] is True
    assert inv_leg_pdf["evidence"]["mac_bits"] == 32
    assert inv_leg_pdf["evidence"]["token_auth_status"] == "HMAC_LEGACY_32BIT_VERIFIED"

    # Registered legacy 112-bit TXT zero-width watermark verifies via backward-compatible path
    legacy_txt = ("Historical orders\n" + _encode_bits_zerowidth(pack_opaque_frame(legacy_opaque, legacy_32bit=True))).encode("utf-8")
    inv_leg_txt = client.post(
        "/api/v1/admin/investigations",
        headers=hdr_org_a,
        files={"file": ("legacy.txt", legacy_txt, "text/plain")},
    ).json()
    assert inv_leg_txt["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_leg_txt["matched_recipient_id"] == rec_a_id
    assert inv_leg_txt["evidence"]["legacy_token_compat"] is True

    # Registered legacy 112-bit PNG blind QIM verifies via backward-compatible path
    leg_png = _embed_legacy_112_qim_png(_make_realistic_document_png(seed=21), legacy_opaque)
    ext_leg_png = extract_forensic_watermark(leg_png, file_extension="png")
    assert ext_leg_png.hmac_valid is True and ext_leg_png.legacy_token is True and ext_leg_png.mac_bits == 32
    inv_leg_png = client.post(
        "/api/v1/admin/investigations",
        headers=hdr_org_a,
        files={"file": ("legacy.png", leg_png, "image/png")},
    ).json()
    assert inv_leg_png["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_leg_png["matched_recipient_id"] == rec_a_id

    # Cross-org isolation applies equally to registered legacy 32-bit tokens
    cross_leg = client.post(
        "/api/v1/admin/investigations",
        headers=hdr_org_b,
        files={"file": ("stolen_legacy.pdf", legacy_pdf, "application/pdf")},
    ).json()
    assert cross_leg["outcome"] == "DOCUMENT_NOT_IDENTIFIED"
    assert cross_leg["evidence"]["token_auth_status"] == "ORG_ISOLATION_BLOCKED"

    # Unregistered legacy 32-bit token (even with matching MAC prefix) MUST NOT verify!
    unreg_opaque = secrets.token_bytes(8).hex()
    unreg_mac8 = _compute_opaque_mac_legacy32(unreg_opaque)
    unreg_pdf = f"%PDF-1.7\n%PG-WM3:{unreg_opaque}.{unreg_mac8}\n".encode("ascii")
    inv_unreg = client.post(
        "/api/v1/admin/investigations",
        headers=hdr_org_a,
        files={"file": ("unregistered_legacy.pdf", unreg_pdf, "application/pdf")},
    ).json()
    assert inv_unreg["outcome"] == "INVALID_WATERMARK"
    assert inv_unreg["evidence"]["token_auth_status"] == "UNKNOWN_TOKEN"
