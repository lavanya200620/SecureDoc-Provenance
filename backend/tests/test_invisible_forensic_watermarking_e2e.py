import base64
import io
import unicodedata
import zipfile

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageEnhance, ImageFilter
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session

from app.services.auth_service import ensure_super_admin
from app.services.crypto_service import decrypt_document_package_offline
from app.services.investigation_service import _MIN_RUNNER_UP_MARGIN, _MIN_SS_RHO, _MIN_SS_Z
from app.services.watermark_service import (
    _solve_perspective_coeffs,
    embed_forensic_watermark,
    extract_forensic_watermark,
    generate_opaque_watermark_token,
)
from tests.test_watermarking_and_investigations import _create_enrolled_recipient, _login_admin


def _make_realistic_document_png(seed: int = 1) -> bytes:
    img = Image.new("RGB", (480, 360), (248, 250, 253))
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 20, 460, 70], fill=(20, 55 + seed * 10, 110))
    for y in range(90, 330, 28):
        draw.rectangle([30, y, 250 + ((y + seed * 31) * 17) % 180, y + 10], fill=(45, 55, 70))
    draw.rectangle([280, 100, 440, 260], fill=(180, 210, 240), outline=(25, 80, 160), width=3)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _request_approve_and_decrypt(
    client: TestClient,
    admin_headers: dict[str, str],
    rec_id: str,
    rec_headers: dict[str, str],
    rec_priv: str,
    doc_id: str,
) -> bytes:
    req = client.post(
        f"/api/v1/recipient/documents/{doc_id}/access-request",
        headers=rec_headers,
        json={"reason": "Forensic E2E decrypt"},
    )
    assert req.status_code == 201, req.text
    dec_res = client.post(
        f"/api/v1/admin/access-requests/{req.json()['id']}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED"},
    )
    assert dec_res.status_code == 200, dec_res.text

    pkg = client.get(f"/api/v1/recipient/documents/{doc_id}/package", headers=rec_headers).json()
    return decrypt_document_package_offline(
        recipient_x25519_private_key_b64=rec_priv,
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


def _img_bytes(im: Image.Image, fmt: str = "PNG", quality: int = 92) -> bytes:
    buf = io.BytesIO()
    if fmt.upper() == "JPEG":
        im.convert("RGB").save(buf, format="JPEG", quality=quality)
    else:
        im.save(buf, format="PNG")
    return buf.getvalue()


def test_multi_recipient_invisible_image_watermark_photographic_transforms_and_negative_cases(
    client: TestClient, db_session: Session
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    rec_a_id, hdr_a, priv_a = _create_enrolled_recipient(
        client, admin_headers, "REC-INF-A", "Alice Invisible"
    )
    rec_b_id, hdr_b, priv_b = _create_enrolled_recipient(
        client, admin_headers, "REC-INF-B", "Bob Invisible"
    )

    orig_png = _make_realistic_document_png(seed=3)
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("charter_diagram.png", orig_png, "image/png")},
        data={"title": "Maritime Charter Diagram"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id, rec_b_id]},
    )
    assert enc.status_code == 200, enc.text
    wms = enc.json()["watermarks"]
    assert len(wms) == 2
    assert wms[0]["watermark_id"] != wms[1]["watermark_id"]

    copy_a = _request_approve_and_decrypt(client, admin_headers, rec_a_id, hdr_a, priv_a, doc_id)
    copy_b = _request_approve_and_decrypt(client, admin_headers, rec_b_id, hdr_b, priv_b, doc_id)
    assert copy_a != copy_b

    # Record a download event so recipient history captures it
    assert (
        client.post(
            "/api/v1/recipient/download-activity",
            headers=hdr_a,
            json={
                "document_id": doc_id,
                "download_type": "DECRYPTED",
                "filename": "charter_diagram.png",
                "file_size_bytes": len(copy_a),
            },
        ).status_code
        == 201
    )

    # Verify ZERO recipient PII or visible labels in decrypted Copy A bytes & imperceptible MAE
    assert b"REC-INF-A" not in copy_a
    assert b"Alice Invisible" not in copy_a
    assert b"MPGWM1" not in copy_a
    orig_im = Image.open(io.BytesIO(orig_png))
    img_a = Image.open(io.BytesIO(copy_a))
    img_b = Image.open(io.BytesIO(copy_b))
    mae = sum(abs(x - y) for px, py in zip(orig_im.getdata(), img_a.getdata()) for x, y in zip(px, py)) / (
        480 * 360 * 3
    )
    assert mae < 7.0, f"Watermark amplitude must remain imperceptible (got MAE={mae:.2f})"

    # Test A & Test C: Recipient A transformations MUST identify REC-INF-A (never REC-INF-B)
    scr_a = Image.new("RGB", (600, 460), (24, 30, 42))
    scr_a.paste(img_a, (60, 50))

    cam_bg = Image.new("RGB", (540, 420), (35, 30, 25))
    cam_bg.paste(img_a.resize((420, 315)).rotate(6, expand=True, fillcolor=(35, 30, 25)), (45, 40))
    cam_photo_a = cam_bg.filter(ImageFilter.GaussianBlur(0.8))

    desk = Image.new("RGB", (600, 460), (40, 38, 36))
    dst_quad = [(75, 45), (520, 65), (555, 410), (45, 395)]
    p_coeffs = _solve_perspective_coeffs(dst_quad, [(0, 0), (480, 0), (480, 360), (0, 360)])
    warped_a = img_a.transform((600, 460), Image.Transform.PERSPECTIVE, p_coeffs, resample=Image.Resampling.BILINEAR)
    mask_a = Image.new("L", (480, 360), 255).transform(
        (600, 460), Image.Transform.PERSPECTIVE, p_coeffs, resample=Image.Resampling.NEAREST
    )
    desk.paste(warped_a, (0, 0), mask_a)

    transform_samples_a = [
        ("orig_a.png", copy_a, "image/png"),
        ("recomp_a.jpg", _img_bytes(img_a, "JPEG", 70), "image/jpeg"),
        ("resized_a.png", _img_bytes(img_a.resize((288, 216), Image.Resampling.BILINEAR)), "image/png"),
        ("rot90_a.png", _img_bytes(img_a.rotate(90, expand=True)), "image/png"),
        ("tilt10_a.jpg", _img_bytes(img_a.rotate(10, expand=False, fillcolor=(240, 240, 240)), "JPEG", 85), "image/jpeg"),
        ("crop75_a.png", _img_bytes(img_a.crop((60, 45, 420, 315))), "image/png"),
        ("bc_a.png", _img_bytes(ImageEnhance.Contrast(ImageEnhance.Brightness(img_a).enhance(1.25)).enhance(1.2)), "image/png"),
        ("screenshot_a.png", _img_bytes(scr_a), "image/png"),
        ("camera_photo_a.jpg", _img_bytes(cam_photo_a, "JPEG", 80), "image/jpeg"),
        ("perspective_photo_a.jpg", _img_bytes(desk, "JPEG", 80), "image/jpeg"),
    ]

    for fname, raw_sample, mime in transform_samples_a:
        inv_res = client.post(
            "/api/v1/admin/investigations",
            headers=admin_headers,
            files={"file": (fname, raw_sample, mime)},
        )
        assert inv_res.status_code == 201, f"{fname}: {inv_res.text}"
        body = inv_res.json()
        assert body["outcome"] == "VERIFIED_RECIPIENT_MATCH", f"{fname}: {body}"
        assert body["matched_recipient_code"] == "REC-INF-A", f"{fname}: attributed wrong recipient"
        assert body["matched_document_id"] == doc_id
        rh = body["evidence"].get("recipient_history")
        assert rh is not None
        assert rh["recipient_details"]["recipient_code"] == "REC-INF-A"
        assert rh["document_and_distribution"]["distribution_id"] != "Unavailable"
        assert len(rh["permission_history"]) >= 1
        assert len(rh["decryption_and_download_history"]["downloads"]) >= 1

    # Test B: Recipient B's screenshot & resized image identify REC-INF-B (never REC-INF-A)
    scr_b = Image.new("RGB", (600, 460), (24, 30, 42))
    scr_b.paste(img_b, (60, 50))
    for fname_b, raw_b in [
        ("copy_b.png", copy_b),
        ("screenshot_b.png", _img_bytes(scr_b)),
        ("resized_b.jpg", _img_bytes(img_b.resize((320, 240)), "JPEG", 78)),
    ]:
        inv_b = client.post(
            "/api/v1/admin/investigations",
            headers=admin_headers,
            files={"file": (fname_b, raw_b, "image/png")},
        ).json()
        assert inv_b["outcome"] == "VERIFIED_RECIPIENT_MATCH", f"{fname_b}: {inv_b}"
        assert inv_b["matched_recipient_code"] == "REC-INF-B"

    # Test D: Negative tests
    # 1. Unwatermarked original -> WATERMARK_NOT_DETECTED (must NOT attribute recipient!)
    neg_orig = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("clean_orig.jpg", _img_bytes(orig_im, "JPEG", 85), "image/jpeg")},
    ).json()
    assert neg_orig["outcome"] == "WATERMARK_NOT_DETECTED"
    assert neg_orig["matched_recipient_id"] is None

    # 2. Unrelated image -> DOCUMENT_NOT_IDENTIFIED
    unrelated = _make_realistic_document_png(seed=99)
    # Invert & stripe unrelated image so perceptual similarity is well below threshold
    unrel_im = Image.new("RGB", (300, 300), (15, 90, 40))
    ImageDraw.Draw(unrel_im).ellipse([20, 20, 280, 280], fill=(220, 120, 30))
    neg_unrel = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("unrelated.png", _img_bytes(unrel_im), "image/png")},
    ).json()
    assert neg_unrel["outcome"] == "DOCUMENT_NOT_IDENTIFIED"
    assert neg_unrel["matched_recipient_id"] is None

    # 3. Tampered PGW3 token in PDF -> INVALID_WATERMARK
    forged = b"%PDF-1.7\n%PG-WM3:0123456789abcdef.deadbeef\n"
    neg_invalid = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("tampered.pdf", forged, "application/pdf")},
    ).json()
    assert neg_invalid["outcome"] == "INVALID_WATERMARK"
    assert neg_invalid["matched_recipient_id"] is None

    # 4. Super Admin can list investigations across platform; Recipient gets 403
    assert (
        client.get("/api/v1/admin/investigations", headers=hdr_a).status_code == 403
    )
    ensure_super_admin(
        db_session,
        username="sa_wm_test",
        password="SuperAdminStrongPassword!2026",
        full_name="Super Admin WM",
        email="sa.wm@test.local",
    )
    sa_login = client.post(
        "/api/v1/auth/super-admin/login",
        json={"username": "sa_wm_test", "password": "SuperAdminStrongPassword!2026"},
    ).json()
    sa_headers = {"Authorization": f"Bearer {sa_login['access_token']}"}
    sa_list = client.get("/api/v1/admin/investigations", headers=sa_headers)
    assert sa_list.status_code == 200
    assert len(sa_list.json()) >= 1


def test_docx_txt_and_multipage_pdf_invisible_watermarks_and_ambiguity_policy(
    client: TestClient,
) -> None:
    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    rec_a_id, hdr_a, priv_a = _create_enrolled_recipient(
        client, admin_headers, "REC-FMT-A", "Alice Formats"
    )
    rec_b_id, hdr_b, priv_b = _create_enrolled_recipient(
        client, admin_headers, "REC-FMT-B", "Bob Formats"
    )

    # 1. Multi-page PDF E2E
    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf)
    c.drawString(72, 720, "Page 1 Confidential Brief")
    c.showPage()
    c.drawString(72, 720, "Page 2 Technical Annex")
    c.showPage()
    c.save()
    raw_pdf = pdf_buf.getvalue()

    up_pdf = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("brief.pdf", raw_pdf, "application/pdf")},
        data={"title": "Multipage Brief"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_pdf['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id, rec_b_id]},
        ).status_code
        == 200
    )
    pdf_b = _request_approve_and_decrypt(client, admin_headers, rec_b_id, hdr_b, priv_b, up_pdf["id"])
    assert b"REC-FMT-B" not in pdf_b
    assert b"Bob Formats" not in pdf_b
    inv_pdf_b = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("leak_brief.pdf", pdf_b, "application/pdf")},
    ).json()
    assert inv_pdf_b["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_pdf_b["matched_recipient_code"] == "REC-FMT-B"

    # 2. TXT with Unicode NFKC normalization resilience
    # Provision fresh key for new doc (one-key-per-document policy)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

    def _new_key(hdrs):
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
        ).json()
        client.post(f"/api/v1/admin/keys/{reg['id']}/verify", headers=admin_headers, json={"decision": "VERIFIED"})
        return base64.b64encode(
            ek.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        ).decode("ascii")

    priv_txt_a = _new_key(hdr_a)
    up_txt = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("orders.txt", b"Line one operations\nLine two sector\n", "text/plain")},
        data={"title": "Text Orders"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_txt['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    txt_a = _request_approve_and_decrypt(client, admin_headers, rec_a_id, hdr_a, priv_txt_a, up_txt["id"])
    norm_txt_a = unicodedata.normalize("NFKC", txt_a.decode("utf-8")).encode("utf-8")
    inv_txt = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("copied.txt", norm_txt_a, "text/plain")},
    ).json()
    assert inv_txt["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_txt["matched_recipient_code"] == "REC-FMT-A"

    # 3. DOCX with embedded PNG
    priv_docx_a = _new_key(hdr_a)
    emb_png = _make_realistic_document_png(seed=7)
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Confidential DOCX Report</w:t></w:r></w:p></w:body></w:document>',
        )
        z.writestr("word/media/image1.png", emb_png)
    up_docx = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={
            "file": (
                "report.docx",
                docx_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
        data={"title": "DOCX Report"},
    ).json()
    assert (
        client.post(
            f"/api/v1/admin/documents/{up_docx['id']}/encrypt",
            headers=admin_headers,
            json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id]},
        ).status_code
        == 200
    )
    docx_a = _request_approve_and_decrypt(client, admin_headers, rec_a_id, hdr_a, priv_docx_a, up_docx["id"])
    inv_docx = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={
            "file": (
                "leaked_report.docx",
                docx_a,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
    ).json()
    assert inv_docx["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_docx["matched_recipient_code"] == "REC-FMT-A"

    # Extract embedded image screenshot from decrypted DOCX and verify photographic attribution too!
    with zipfile.ZipFile(io.BytesIO(docx_a), "r") as z_dec:
        emb_leaked = z_dec.read("word/media/image1.png")
    # Recompress JPEG so blind QIM is challenged or image layer triggers
    emb_im = Image.open(io.BytesIO(emb_leaked)).resize((320, 240))
    inv_emb = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("extracted_img.jpg", _img_bytes(emb_im, "JPEG", 78), "image/jpeg")},
    ).json()
    assert inv_emb["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_emb["matched_recipient_code"] == "REC-FMT-A"

    # 4. Ambiguity policy guard check
    assert _MIN_RUNNER_UP_MARGIN > 0.0 and _MIN_SS_RHO > 0.0 and _MIN_SS_Z >= 4.0
