import io
import json
import secrets
import zipfile
import xml.etree.ElementTree as ET

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from app.db.migrations import run_additive_migrations
from app.models.document import Document
from app.models.provenance import DocumentLineWatermark, DocumentWatermark
from app.services.watermark_service import (
    WATERMARK_VERSION,
    _bytes_to_bits,
    _encode_bits_zerowidth,
    generate_line_watermark_token,
    pack_line_frame,
    unpack_line_frame,
    verify_line_watermark_token,
)
from tests.test_screenshot_watermark_verification import (
    _approve_and_decrypt,
    _create_enrolled_recipient,
    _login_admin,
)


def _img_bytes(im: Image.Image, fmt: str = "PNG", quality: int = 92) -> bytes:
    buf = io.BytesIO()
    if fmt.upper() == "JPEG":
        im.convert("RGB").save(buf, format="JPEG", quality=quality)
    else:
        im.save(buf, format=fmt)
    return buf.getvalue()


def _make_text_document_png() -> Image.Image:
    """Create a realistic multi-line document PNG with clear inter-line spacing for line segmentation."""
    im = Image.new("RGB", (560, 360), (255, 255, 255))
    dr = ImageDraw.Draw(im)
    try:
        font = ImageFont.truetype("arial.ttf", 16)
    except Exception:
        font = ImageFont.load_default()
    lines = [
        "CLAUSE 1: AUTHORIZED DISTRIBUTION ONLY - ATLANTIC PORT",
        "CLAUSE 2: VESSEL MANIFEST TELEMETRY CLEARANCE LEVEL 4",
        "CLAUSE 3: SECRET ROUTING COORDINATES 18.92N 72.83E",
        "CLAUSE 4: DO NOT FORWARD OR PHOTOGRAPH WITHOUT AUDIT",
        "CLAUSE 5: PROVENANCEGUARD CRYPTOGRAPHIC CUSTODY SEAL",
        "CLAUSE 6: COMPLIANCE EXPIRY ENFORCED AUTOMATICALLY",
    ]
    for idx, text in enumerate(lines):
        y = 32 + idx * 52
        dr.text((34, y), text, fill=(18, 28, 48), font=font)
    return im


def _make_minimal_docx(paragraphs: list[str], embedded_png: bytes | None = None) -> bytes:
    buf = io.BytesIO()
    p_xml = "".join(
        f'<w:p><w:r><w:t>{p}</w:t></w:r></w:p>' for p in paragraphs
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{p_xml}</w:body></w:document>"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        zf.writestr("word/document.xml", doc_xml)
        if embedded_png is not None:
            zf.writestr("word/media/figure1.png", embedded_png)
    return buf.getvalue()


def _make_minimal_xlsx(cells: list[str]) -> bytes:
    buf = io.BytesIO()
    si_xml = "".join(f"<si><t>{c}</t></si>" for c in cells)
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(cells)}" uniqueCount="{len(cells)}">{si_xml}</sst>'
    )
    rows_xml = "".join(
        f'<row r="{i + 1}"><c r="A{i + 1}" t="s"><v>{i}</v></c></row>'
        for i in range(len(cells))
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{rows_xml}</sheetData></worksheet>"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


def _make_minimal_pptx(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    ps_xml = "".join(f"<a:p><a:r><a:t>{ln}</a:t></a:r></a:p>" for ln in lines)
    slide_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        f"<p:cSld><p:spTree><p:sp><p:txBody>{ps_xml}</p:txBody></p:sp></p:spTree></p:cSld>"
        "</p:sld>"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        zf.writestr("ppt/slides/slide1.xml", slide_xml)
    return buf.getvalue()


def _new_key(client: TestClient, admin_headers: dict[str, str], hdrs: dict[str, str]) -> str:
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

    sk = ed25519.Ed25519PrivateKey.generate()
    ek = x25519.X25519PrivateKey.generate()
    reg = client.post(
        "/api/v1/recipient/keys/register",
        headers=hdrs,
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
    client.post(f"/api/v1/admin/keys/{reg.json()['id']}/verify", headers=admin_headers, json={"decision": "VERIFIED"})
    return base64.b64encode(
        ek.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).decode("ascii")


def _create_org_admin(client: TestClient, org_name: str, username: str) -> dict[str, str]:
    reg = client.post(
        "/api/v1/auth/organization/register",
        json={
            "organization_name": org_name,
            "industry_type": "Corporate",
            "admin_full_name": f"{org_name} Admin",
            "admin_username": username,
            "password": "OfficerStrongPassword!2026",
            "confirm_password": "OfficerStrongPassword!2026",
        },
    )
    assert reg.status_code == 201, reg.text
    return {"Authorization": f"Bearer {reg.json()['access_token']}"}


def test_pgw4_line_token_binary_framing_and_tamper_resistance() -> None:
    opx, mac, tok = generate_line_watermark_token()
    assert tok.startswith("PGW4.")
    assert len(opx) == 16
    assert len(mac) == 32

    ok, parsed, mb = verify_line_watermark_token(tok)
    assert ok and parsed == opx and mb == 128

    bad_tok = tok[:-1] + ("0" if tok[-1] != "0" else "1")
    ok_bad, _, _ = verify_line_watermark_token(bad_tok)
    assert not ok_bad

    frame = pack_line_frame(opx)
    assert len(frame) == 26
    is_p4, f_ok, f_opx, bits = unpack_line_frame(frame)
    assert is_p4 and f_ok and f_opx == opx and bits == 128

    flipped = bytearray(frame)
    flipped[15] ^= 0x04
    is_p4_bad, f_ok_bad, _, _ = unpack_line_frame(bytes(flipped))
    assert is_p4_bad and not f_ok_bad


def test_single_line_image_verification_transforms_cross_recipient_splice_and_org_isolation(
    client: TestClient, db_session: Session
) -> None:
    admin_hdr = {"Authorization": f"Bearer {_login_admin(client)}"}
    rec_a_id, hdr_a, priv_a = _create_enrolled_recipient(client, admin_hdr, "REC-L4-A", "Alice Line")
    rec_b_id, hdr_b, priv_b = _create_enrolled_recipient(client, admin_hdr, "REC-L4-B", "Bob Line")

    orig_im = _make_text_document_png()
    orig_bytes = _img_bytes(orig_im, "PNG")
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_hdr,
        files={"file": ("clauses.png", orig_bytes, "image/png")},
        data={"title": "Line-Level Clauses Document"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_hdr,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id, rec_b_id]},
    )
    assert enc.status_code == 200, enc.text

    # Confirm DB persisted PGW4 line-level watermark records separately per recipient
    wm_rows = db_session.scalars(
        select(DocumentWatermark).where(DocumentWatermark.document_id == doc_id)
    ).all()
    assert len(wm_rows) == 2
    assert all(w.algorithm_version == WATERMARK_VERSION for w in wm_rows)
    assert all((w.line_count or 0) >= 4 for w in wm_rows)

    lines_a = db_session.scalars(
        select(DocumentLineWatermark)
        .where(DocumentLineWatermark.document_id == doc_id, DocumentLineWatermark.recipient_id == rec_a_id)
        .order_by(DocumentLineWatermark.line_index.asc())
    ).all()
    lines_b = db_session.scalars(
        select(DocumentLineWatermark)
        .where(DocumentLineWatermark.document_id == doc_id, DocumentLineWatermark.recipient_id == rec_b_id)
        .order_by(DocumentLineWatermark.line_index.asc())
    ).all()
    assert len(lines_a) == len(lines_b) >= 4
    # Distinct tokens per line and per recipient
    assert len({r.line_opaque_token for r in lines_a + lines_b}) == len(lines_a) + len(lines_b)

    copy_a = _approve_and_decrypt(client, admin_hdr, rec_a_id, hdr_a, priv_a, doc_id)
    copy_b = _approve_and_decrypt(client, admin_hdr, rec_b_id, hdr_b, priv_b, doc_id)
    img_a = Image.open(io.BytesIO(copy_a))
    img_b = Image.open(io.BytesIO(copy_b))

    # Imperceptibility check (MAE < 7.0)
    mae = sum(abs(x - y) for pa, po in zip(img_a.getdata(), orig_im.getdata()) for x, y in zip(pa, po)) / (
        560 * 360 * 3
    )
    assert mae < 7.0, f"Line+doc watermark MAE={mae:.2f} exceeds imperceptibility bound"
    assert b"REC-L4-A" not in copy_a and b"Alice Line" not in copy_a

    # Pick exact rendered band rect of Line index 2 for single-line tests
    bbox2 = json.loads(lines_a[2].band_bbox_json or "{}")
    y0_2 = int(bbox2["y0"])
    y1_2 = int(bbox2["y1"])
    single_line_a = img_a.crop((0, y0_2, 560, y1_2))
    single_line_b = img_b.crop((0, y0_2, 560, y1_2))

    # Build a full UI screenshot containing ONLY that single line in the middle
    single_line_ui_a = Image.new("RGB", (880, 520), (242, 246, 252))
    single_line_ui_a.paste(single_line_a, (160, 220))

    single_samples_a = [
        ("line2_exact_a.png", _img_bytes(single_line_a, "PNG"), "image/png"),
        ("line2_scaled_a.png", _img_bytes(single_line_a.resize((392, max(16, int((y1_2 - y0_2) * 0.7))), Image.Resampling.BILINEAR), "PNG"), "image/png"),
        ("line2_jpg75_a.jpg", _img_bytes(single_line_a, "JPEG", 75), "image/jpeg"),
        ("line2_bright_a.png", _img_bytes(ImageEnhance.Brightness(single_line_a).enhance(1.16), "PNG"), "image/png"),
        ("line2_dim_a.png", _img_bytes(ImageEnhance.Brightness(single_line_a).enhance(0.78), "PNG"), "image/png"),
        ("line2_ui_screenshot_a.png", _img_bytes(single_line_ui_a, "PNG"), "image/png"),
        ("line2_tilt_a.png", _img_bytes(single_line_a.rotate(2.5, expand=True, fillcolor=(255, 255, 255)), "PNG"), "image/png"),
        ("line2_blur_a.png", _img_bytes(single_line_a.filter(ImageFilter.GaussianBlur(0.6)), "PNG"), "image/png"),
    ]
    for fname, raw, mime in single_samples_a:
        res = client.post("/api/v1/admin/investigations", headers=admin_hdr, files={"file": (fname, raw, mime)})
        assert res.status_code == 201, f"{fname}: {res.text}"
        body = res.json()
        assert body["outcome"] == "VERIFIED_RECIPIENT_MATCH", f"{fname}: {body}"
        assert body["matched_recipient_id"] == rec_a_id, f"{fname} wrong recipient: {body}"
        assert 2 in (body["evidence"].get("matched_line_indices") or []), f"{fname}: {body['evidence']}"

    # Recipient B single-line crop identifies Recipient B cleanly (never Recipient A)
    res_b = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("line2_exact_b.png", _img_bytes(single_line_b, "PNG"), "image/png")},
    )
    assert res_b.status_code == 201
    b_body = res_b.json()
    assert b_body["outcome"] == "VERIFIED_RECIPIENT_MATCH", b_body
    assert b_body["matched_recipient_id"] == rec_b_id
    assert b_body["matched_recipient_id"] != rec_a_id

    # Cross-recipient spliced image (top lines from A, bottom lines from B) -> TAMPERING_DETECTED
    spliced_im = img_a.copy()
    split_y = int(json.loads(lines_a[len(lines_a) // 2].band_bbox_json or "{}")["y0"])
    spliced_im.paste(img_b.crop((0, split_y, 560, 360)), (0, split_y))
    res_splice = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("spliced_ab.png", _img_bytes(spliced_im, "PNG"), "image/png")},
    ).json()
    assert res_splice["outcome"] == "TAMPERING_DETECTED", res_splice
    assert res_splice["matched_recipient_id"] is None

    # Clean unwatermarked single-line strip -> never attributes to any recipient
    clean_strip = orig_im.crop((0, y0_2, 560, y1_2))
    res_clean = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("clean_line.png", _img_bytes(clean_strip, "PNG"), "image/png")},
    ).json()
    assert res_clean["outcome"] in ("WATERMARK_NOT_DETECTED", "INSUFFICIENT_EVIDENCE"), res_clean
    assert res_clean["matched_recipient_id"] is None

    # Unrelated blank rectangle -> DOCUMENT_NOT_IDENTIFIED
    unrelated = Image.new("RGB", (600, 120), (240, 240, 240))
    ImageDraw.Draw(unrelated).rectangle([60, 20, 520, 95], fill=(40, 90, 140))
    res_unrel = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("unrelated.png", _img_bytes(unrelated, "PNG"), "image/png")},
    ).json()
    assert res_unrel["outcome"] == "DOCUMENT_NOT_IDENTIFIED", res_unrel

    # Cross-organization isolation: Org B admin inspecting Org A single-line crop cannot match
    other_org_hdr = _create_org_admin(client, "Other Line Org", "other_line_admin")
    res_cross_org = client.post(
        "/api/v1/admin/investigations",
        headers=other_org_hdr,
        files={"file": ("stolen_line.png", _img_bytes(single_line_a, "PNG"), "image/png")},
    ).json()
    assert res_cross_org["outcome"] == "DOCUMENT_NOT_IDENTIFIED"
    assert res_cross_org["matched_recipient_id"] is None


def test_editable_formats_line_level_single_line_splice_edit_reorder_delete_and_legacy_rejection(
    client: TestClient, db_session: Session
) -> None:
    admin_hdr = {"Authorization": f"Bearer {_login_admin(client)}"}
    rec_a_id, hdr_a, _ = _create_enrolled_recipient(client, admin_hdr, "REC-ED-A", "Alice Edit")
    rec_b_id, hdr_b, _ = _create_enrolled_recipient(client, admin_hdr, "REC-ED-B", "Bob Edit")

    # 1. TXT line-level: single-line copy, spliced cross-recipient, edited word, reordered, deleted line
    priv_txt_a = _new_key(client, admin_hdr, hdr_a)
    priv_txt_b = _new_key(client, admin_hdr, hdr_b)
    up_txt = client.post(
        "/api/v1/admin/documents",
        headers=admin_hdr,
        files={"file": ("orders4.txt", b"Alpha harbor clearance\nBravo fuel quota\nCharlie route cipher\n", "text/plain")},
        data={"title": "Line TXT"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_txt['id']}/encrypt",
            headers=admin_hdr,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id, rec_b_id]},
        ).status_code
        == 200
    )
    txt_a = _approve_and_decrypt(client, admin_hdr, rec_a_id, hdr_a, priv_txt_a, up_txt["id"]).decode("utf-8")
    txt_b = _approve_and_decrypt(client, admin_hdr, rec_b_id, hdr_b, priv_txt_b, up_txt["id"]).decode("utf-8")
    assert "REC-ED-A" not in txt_a and "Alice Edit" not in txt_a
    lines_a = txt_a.splitlines()
    lines_b = txt_b.splitlines()

    # Copy ONLY line 1 from A -> VERIFIED_RECIPIENT_MATCH
    res_txt_single = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("single_line.txt", (lines_a[1] + "\n").encode("utf-8"), "text/plain")},
    ).json()
    assert res_txt_single["outcome"] == "VERIFIED_RECIPIENT_MATCH", res_txt_single
    assert res_txt_single["matched_recipient_id"] == rec_a_id
    assert res_txt_single["evidence"]["matched_line_indices"] == [1]

    # Spliced: line 0 from A + line 1 from B -> TAMPERING_DETECTED
    res_txt_splice = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("splice.txt", (lines_a[0] + "\n" + lines_b[1] + "\n").encode("utf-8"), "text/plain")},
    ).json()
    assert res_txt_splice["outcome"] == "TAMPERING_DETECTED", res_txt_splice
    assert "cross_recipient_line_splice" in res_txt_splice["evidence"]["tampering_reasons"]

    # Edited content on line 1 while preserving zero-width token -> TAMPERING_DETECTED
    edited_line = lines_a[1].replace("Bravo", "Omega")
    res_txt_edit = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("edited.txt", (edited_line + "\n").encode("utf-8"), "text/plain")},
    ).json()
    assert res_txt_edit["outcome"] == "TAMPERING_DETECTED", res_txt_edit
    assert "line_content_modified" in res_txt_edit["evidence"]["tampering_reasons"]

    # Reordered lines (line 2 before line 0) -> TAMPERING_DETECTED
    reordered = "\n".join([lines_a[2], lines_a[0], lines_a[1]]) + "\n"
    res_txt_reord = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("reordered.txt", reordered.encode("utf-8"), "text/plain")},
    ).json()
    assert res_txt_reord["outcome"] == "TAMPERING_DETECTED", res_txt_reord
    assert "line_order_modified" in res_txt_reord["evidence"]["tampering_reasons"]

    # Deleted line from full TXT (doc frame still present at end line) -> TAMPERING_DETECTED
    deleted = "\n".join([lines_a[0], lines_a[2], lines_a[3]]) if len(lines_a) >= 4 else (lines_a[0] + "\n" + lines_a[-1])
    res_txt_del = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("deleted.txt", deleted.encode("utf-8"), "text/plain")},
    ).json()
    assert res_txt_del["outcome"] == "TAMPERING_DETECTED", res_txt_del

    # 2. DOCX line-level E2E + edit tamper check
    priv_docx_a = _new_key(client, admin_hdr, hdr_a)
    docx_raw = _make_minimal_docx(["Directive One", "Directive Two", "Directive Three"])
    up_docx = client.post(
        "/api/v1/admin/documents",
        headers=admin_hdr,
        files={"file": ("policy.docx", docx_raw, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        data={"title": "Line DOCX"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_docx['id']}/encrypt",
            headers=admin_hdr,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    docx_a = _approve_and_decrypt(client, admin_hdr, rec_a_id, hdr_a, priv_docx_a, up_docx["id"])
    inv_docx = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("leak.docx", docx_a, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    ).json()
    assert inv_docx["outcome"] == "VERIFIED_RECIPIENT_MATCH", inv_docx
    assert inv_docx["matched_recipient_id"] == rec_a_id
    assert len(inv_docx["evidence"].get("matched_line_indices") or []) == 3

    # 3. XLSX line-level E2E + cell content modification check
    priv_xlsx_a = _new_key(client, admin_hdr, hdr_a)
    xlsx_raw = _make_minimal_xlsx(["Port Sector A", "Vessel ID 904", "Cargo Tonnage 4200"])
    up_xlsx = client.post(
        "/api/v1/admin/documents",
        headers=admin_hdr,
        files={"file": ("sheet.xlsx", xlsx_raw, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        data={"title": "Line XLSX"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_xlsx['id']}/encrypt",
            headers=admin_hdr,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    xlsx_a = _approve_and_decrypt(client, admin_hdr, rec_a_id, hdr_a, priv_xlsx_a, up_xlsx["id"])
    inv_xlsx = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("leak.xlsx", xlsx_a, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    ).json()
    assert inv_xlsx["outcome"] == "VERIFIED_RECIPIENT_MATCH", inv_xlsx
    assert inv_xlsx["matched_recipient_id"] == rec_a_id

    # Edit first cell text in xlsx_a while keeping zero-width chars -> TAMPERING_DETECTED
    xlsx_tamper_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(xlsx_a), "r") as zin, zipfile.ZipFile(xlsx_tamper_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "xl/sharedStrings.xml":
                data = data.replace(b"Port Sector A", b"Port Sector Z")
            zout.writestr(item, data)
    inv_xlsx_tamp = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("tamper.xlsx", xlsx_tamper_buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    ).json()
    assert inv_xlsx_tamp["outcome"] == "TAMPERING_DETECTED", inv_xlsx_tamp

    # 4. PPTX line-level E2E
    priv_pptx_a = _new_key(client, admin_hdr, hdr_a)
    pptx_raw = _make_minimal_pptx(["Briefing Slide Line 1", "Briefing Slide Line 2"])
    up_pptx = client.post(
        "/api/v1/admin/documents",
        headers=admin_hdr,
        files={"file": ("deck.pptx", pptx_raw, "application/vnd.openxmlformats-officedocument.presentationml.presentation")},
        data={"title": "Line PPTX"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_pptx['id']}/encrypt",
            headers=admin_hdr,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    pptx_a = _approve_and_decrypt(client, admin_hdr, rec_a_id, hdr_a, priv_pptx_a, up_pptx["id"])
    inv_pptx = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("leak.pptx", pptx_a, "application/vnd.openxmlformats-officedocument.presentationml.presentation")},
    ).json()
    assert inv_pptx["outcome"] == "VERIFIED_RECIPIENT_MATCH", inv_pptx
    assert inv_pptx["matched_recipient_id"] == rec_a_id

    # 5. Legacy binary Office (.xls) stays honestly UNSUPPORTED_FORMAT without fake watermarking
    inv_xls = client.post(
        "/api/v1/admin/investigations",
        headers=admin_hdr,
        files={"file": ("legacy.xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1legacy-xls", "application/vnd.ms-excel")},
    ).json()
    assert inv_xls["outcome"] == "UNSUPPORTED_FORMAT"


def test_additive_migration_adds_line_watermark_schema_non_destructively() -> None:
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    with eng.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE user_keys (id VARCHAR(36) PRIMARY KEY)")
        conn.exec_driver_sql(
            "CREATE TABLE document_watermarks ("
            "id VARCHAR(36) PRIMARY KEY, "
            "watermark_id VARCHAR(64) UNIQUE NOT NULL, "
            "document_id VARCHAR(36) NOT NULL, "
            "recipient_id VARCHAR(36) NOT NULL, "
            "manifest_id VARCHAR(36), "
            "watermark_status VARCHAR(32), "
            "algorithm VARCHAR(64), "
            "algorithm_version VARCHAR(16), "
            "original_sha256 VARCHAR(64), "
            "derivative_sha256 VARCHAR(64), "
            "derivative_storage_filename VARCHAR(255), "
            "derivative_encryption_nonce VARCHAR(64), "
            "derivative_document_aad TEXT, "
            "derivative_encrypted_sha256 VARCHAR(64), "
            "opaque_token VARCHAR(64), "
            "perceptual_hash VARCHAR(64), "
            "watermark_details TEXT, "
            "verification_status VARCHAR(32), "
            "created_at DATETIME)"
        )
        conn.exec_driver_sql(
            "INSERT INTO document_watermarks (id, watermark_id, document_id, recipient_id, algorithm_version) "
            "VALUES ('wm-1', 'hex1', 'doc-1', 'rec-1', '3.1')"
        )
    run_additive_migrations(eng)
    insp = inspect(eng)
    cols = {c["name"] for c in insp.get_columns("document_watermarks")}
    assert "line_count" in cols
    assert "document_line_watermarks" in set(insp.get_table_names())
    with eng.begin() as conn:
        row = conn.exec_driver_sql("SELECT algorithm_version FROM document_watermarks WHERE id = 'wm-1'").first()
        assert row is not None and row[0] == "3.1"
