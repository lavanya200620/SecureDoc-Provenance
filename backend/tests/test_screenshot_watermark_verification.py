import base64
import io
import logging

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageEnhance
from sqlalchemy.orm import Session

from app.core.config import settings
from app.services.crypto_service import decrypt_document_package_offline
from tests.test_invisible_forensic_watermarking_e2e import _img_bytes, _make_realistic_document_png


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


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
        json={"reason": "Verify viewer & screenshot watermark attribution"},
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


def _render_browser_viewer_screenshot(
    doc_img: Image.Image,
    *,
    viewport_w: int = 1440,
    viewport_h: int = 900,
    viewer_max_h: int = 400,
    with_viewer_overlay_banner: bool = True,
) -> Image.Image:
    """
    Simulate capturing the ProvenanceGuard ProtectedDocumentViewer rendered inside
    a desktop browser (top chrome, left sidebar, green SHA-256 banner, buttons, taskbar).
    """
    scr = Image.new("RGB", (viewport_w, viewport_h), (240, 247, 255))
    dr = ImageDraw.Draw(scr)
    # Top browser bar
    dr.rectangle([0, 0, viewport_w, 64], fill=(226, 232, 240))
    dr.rectangle([110, 16, viewport_w - 140, 46], fill=(255, 255, 255))
    dr.text((125, 24), "http://127.0.0.1:5173/recipient", fill=(50, 60, 80))
    # Sidebar
    sb_w = int(viewport_w * 0.17)
    dr.rectangle([0, 64, sb_w, viewport_h], fill=(12, 35, 64))
    for i in range(6):
        dr.rectangle([16, 92 + i * 50, sb_w - 16, 128 + i * 50], fill=(28, 65, 112))
    # Main card & green SHA-256 verification banner
    card_x0 = sb_w + 26
    card_x1 = viewport_w - 26
    dr.rectangle([card_x0, 88, card_x1, viewport_h - 46], fill=(255, 255, 255), outline=(185, 220, 255), width=2)
    banner_y1 = 178
    dr.rectangle([card_x0 + 20, 108, card_x1 - 20, banner_y1], fill=(220, 252, 231), outline=(134, 239, 172))
    dr.text((card_x0 + 36, 128), "SHA-256 MATCH VERIFIED • Protected In-Memory Viewer", fill=(22, 101, 52))

    # Scale image as CSS `maxHeight` inside ProtectedDocumentViewer does
    orig_w, orig_h = doc_img.size
    scale = min(1.35, float(viewer_max_h) / float(orig_h))
    disp_w = max(80, int(round(orig_w * scale)))
    disp_h = max(60, int(round(orig_h * scale)))
    px_x0 = card_x0 + max(20, ((card_x1 - card_x0) - disp_w) // 2)
    px_y0 = banner_y1 + 32

    scaled = doc_img.resize((disp_w, disp_h), Image.Resampling.BILINEAR)
    scr.paste(scaled, (px_x0, px_y0))

    if with_viewer_overlay_banner:
        overlay = Image.new("RGBA", (disp_w, 30), (21, 94, 239, 40))
        scr_rgba = scr.convert("RGBA")
        scr_rgba.paste(overlay, (px_x0, px_y0 + disp_h // 2 - 15), overlay)
        scr = scr_rgba.convert("RGB")

    # Bottom OS taskbar
    dr.rectangle([0, viewport_h - 40, viewport_w, viewport_h], fill=(30, 41, 59))
    return scr


def test_screenshot_verification_fullpage_resized_cropped_brightness_multi_recipient(
    client: TestClient, db_session: Session, caplog
) -> None:
    caplog.set_level(logging.INFO, logger="provenance_guard.investigation")
    caplog.set_level(logging.INFO, logger="provenance_guard.forensic_watermark")

    admin_headers = {"Authorization": f"Bearer {_login_admin(client)}"}
    rec_a_id, hdr_a, priv_a = _create_enrolled_recipient(client, admin_headers, "REC-SCR-A", "Alice Screen")
    rec_b_id, hdr_b, priv_b = _create_enrolled_recipient(client, admin_headers, "REC-SCR-B", "Bob Screen")

    orig_png = _make_realistic_document_png(seed=17)
    up = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("deck_blueprint.png", orig_png, "image/png")},
        data={"title": "Deck Blueprint Screenshot Test"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    enc = client.post(
        f"/api/v1/admin/documents/{doc_id}/encrypt",
        headers=admin_headers,
        json={"expires_at": "2099-12-31T18:00:00Z", "recipient_ids": [rec_a_id, rec_b_id]},
    )
    assert enc.status_code == 200

    dec_a = _approve_and_decrypt(client, admin_headers, rec_a_id, hdr_a, priv_a, doc_id)
    dec_b = _approve_and_decrypt(client, admin_headers, rec_b_id, hdr_b, priv_b, doc_id)
    img_a = Image.open(io.BytesIO(dec_a))
    img_b = Image.open(io.BytesIO(dec_b))
    img_orig = Image.open(io.BytesIO(orig_png))

    # 1. Original decrypted file
    inv_orig_a = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("decrypted_a.png", dec_a, "image/png")},
    ).json()
    assert inv_orig_a["outcome"] == "VERIFIED_RECIPIENT_MATCH"
    assert inv_orig_a["matched_recipient_id"] == rec_a_id

    # Build multi-resolution & transformed browser UI screenshots for Recipient A
    full_1440_a = _render_browser_viewer_screenshot(img_a, viewport_w=1440, viewport_h=900, viewer_max_h=360)
    full_1920_a = _render_browser_viewer_screenshot(img_a, viewport_w=1920, viewport_h=1080, viewer_max_h=450)
    full_1280_a = _render_browser_viewer_screenshot(img_a, viewport_w=1280, viewport_h=720, viewer_max_h=320)

    # Cropped UI screenshot (with green alert strip top + sidebar margin still present)
    cropped_ui_a = full_1280_a.crop((235, 130, 1080, 590))
    # Direct tight crop of the displayed preview (75% interior crop)
    cropped_doc_a = img_a.crop((60, 45, 420, 315))
    # Resized screenshot (downscaled 0.72x like chat/email thumbnail)
    resized_ui_a = full_1440_a.resize((1036, 648), Image.Resampling.BILINEAR)
    # Brightness variants (dimmed 0.80x & brightened 1.18x)
    bright_ui_a = ImageEnhance.Brightness(full_1440_a).enhance(1.18)
    dim_ui_a = ImageEnhance.Brightness(full_1440_a).enhance(0.80)

    samples_a = [
        ("full_1440_a.png", _img_bytes(full_1440_a, "PNG"), "image/png"),
        ("full_1920_a.png", _img_bytes(full_1920_a, "PNG"), "image/png"),
        ("full_1280_a.jpg", _img_bytes(full_1280_a, "JPEG", 85), "image/jpeg"),
        ("resized_ui_a.png", _img_bytes(resized_ui_a, "PNG"), "image/png"),
        ("cropped_ui_a.png", _img_bytes(cropped_ui_a, "PNG"), "image/png"),
        ("cropped_doc_a.png", _img_bytes(cropped_doc_a, "PNG"), "image/png"),
        ("bright_ui_a.png", _img_bytes(bright_ui_a, "PNG"), "image/png"),
        ("dim_ui_a.png", _img_bytes(dim_ui_a, "PNG"), "image/png"),
    ]
    for fname, raw, mime in samples_a:
        res = client.post(
            "/api/v1/admin/investigations",
            headers=admin_headers,
            files={"file": (fname, raw, mime)},
        )
        assert res.status_code == 201, f"{fname}: {res.text}"
        body = res.json()
        assert body["outcome"] == "VERIFIED_RECIPIENT_MATCH", f"{fname}: {body}"
        assert body["matched_document_id"] == doc_id, f"{fname}: {body}"
        assert body["matched_recipient_id"] == rec_a_id, f"{fname} misattributed: {body}"
        assert body["matched_recipient_id"] != rec_b_id

    # Recipient B screenshots MUST attribute ONLY to Recipient B (never Recipient A)
    full_1440_b = _render_browser_viewer_screenshot(img_b, viewport_w=1440, viewport_h=900, viewer_max_h=360)
    cropped_ui_b = full_1440_b.crop((260, 140, 1180, 630))
    bright_1920_b = ImageEnhance.Brightness(
        _render_browser_viewer_screenshot(img_b, viewport_w=1920, viewport_h=1080, viewer_max_h=450)
    ).enhance(1.15)

    for fname, im in [
        ("full_1440_b.png", full_1440_b),
        ("cropped_ui_b.png", cropped_ui_b),
        ("bright_1920_b.png", bright_1920_b),
    ]:
        res = client.post(
            "/api/v1/admin/investigations",
            headers=admin_headers,
            files={"file": (fname, _img_bytes(im, "PNG"), "image/png")},
        )
        assert res.status_code == 201
        body = res.json()
        assert body["outcome"] == "VERIFIED_RECIPIENT_MATCH", f"{fname}: {body}"
        assert body["matched_recipient_id"] == rec_b_id, f"{fname} misattributed: {body}"
        assert body["matched_recipient_id"] != rec_a_id

    # Negative 1: Full-page screenshot of UNWATERMARKED original -> matches doc visually, MUST NOT attribute recipient!
    clean_ui = _render_browser_viewer_screenshot(img_orig, viewport_w=1440, viewport_h=900, viewer_max_h=360)
    neg_clean = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("clean_screenshot.png", _img_bytes(clean_ui, "PNG"), "image/png")},
    ).json()
    assert neg_clean["outcome"] == "WATERMARK_NOT_DETECTED"
    assert neg_clean["matched_recipient_id"] is None
    assert neg_clean["evidence"]["document_similarity"] >= 0.85

    # Negative 2: Blank / unrelated desktop screenshot -> DOCUMENT_NOT_IDENTIFIED
    unrelated_ui = Image.new("RGB", (1280, 720), (242, 245, 250))
    ImageDraw.Draw(unrelated_ui).rectangle([100, 100, 600, 400], fill=(30, 80, 150))
    neg_unrel = client.post(
        "/api/v1/admin/investigations",
        headers=admin_headers,
        files={"file": ("desktop.png", _img_bytes(unrelated_ui, "PNG"), "image/png")},
    ).json()
    assert neg_unrel["outcome"] == "DOCUMENT_NOT_IDENTIFIED"
    assert neg_unrel["matched_recipient_id"] is None

    # Diagnostic logging must capture pipeline stages without exposing secrets
    log_text = caplog.text
    assert "Leak investigation started" in log_text
    assert "Photographic/screenshot alignment" in log_text
    assert "Leak investigation completed" in log_text
    assert settings.watermark_hmac_secret not in log_text
