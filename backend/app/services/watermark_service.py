import base64
from dataclasses import dataclass
import hashlib
import hmac
import io
import json
import re
import secrets
import struct
from typing import Any
import zlib

from PIL import Image, ImageDraw, ImageEnhance, ImageFont, ImageOps

from app.core.config import settings

WATERMARK_SUPPORTED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}
WATERMARK_VERSION = "2.0"
_TOKEN_RE = re.compile(rb"MPGWM1\.([A-Za-z0-9_-]+)\.([0-9a-f]{32})")
_LABEL_RE = re.compile(rb"%MPG-WM-LABEL:([^\r\n]+)")
_WID_TEXT_RE = re.compile(r"WM[-:]([A-F0-9]{6,16})", re.IGNORECASE)
_REC_TEXT_RE = re.compile(r"REC[-:]([A-Z0-9_-]{3,24})", re.IGNORECASE)
_DOC_TEXT_RE = re.compile(r"DOC[-:]([A-Z0-9_-]{3,24})", re.IGNORECASE)


class CorruptedDocumentError(Exception):
    """Raised when a supported format fails basic container structure checks."""


@dataclass(frozen=True)
class WatermarkEmbedResult:
    supported: bool
    status: str  # EMBEDDED | UNAVAILABLE
    algorithm: str
    derivative_bytes: bytes


@dataclass(frozen=True)
class WatermarkExtractionResult:
    supported: bool
    token_found: bool
    hmac_valid: bool
    watermark_id: str | None
    parsed_payload: dict[str, Any] | None
    algorithm: str | None
    extracted_text_refs: dict[str, str] | None = None


def _compute_token_mac(b64_payload: str) -> str:
    mac = hmac.new(
        settings.watermark_hmac_secret.encode("utf-8"),
        b64_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return mac[:32]


def build_watermark_token(
    *,
    watermark_id: str,
    document_id: str,
    document_code: str,
    recipient_id: str,
    manifest_id: str | None,
    timestamp_iso: str,
) -> str:
    payload = {
        "v": 1,
        "wid": watermark_id,
        "did": document_id,
        "dc": document_code,
        "rid": recipient_id,
        "mid": manifest_id,
        "ts": timestamp_iso,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    mac = _compute_token_mac(b64_payload)
    return f"MPGWM1.{b64_payload}.{mac}"


def verify_and_parse_watermark_token(token: str) -> tuple[bool, dict[str, Any] | None]:
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "MPGWM1":
        return False, None
    b64_payload, provided_mac = parts[1], parts[2]
    expected_mac = _compute_token_mac(b64_payload)
    if not secrets.compare_digest(expected_mac, provided_mac):
        return False, None
    try:
        padded = b64_payload + "=" * ((4 - len(b64_payload) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        return True, json.loads(decoded.decode("utf-8"))
    except Exception:
        return False, None


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    length = struct.pack(">I", len(data))
    crc = struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)
    return length + chunk_type + data + crc


def _apply_diagonal_watermark_to_image(
    raw_bytes: bytes, *, ext: str, label: str
) -> bytes | None:
    """Render repeated, semi-transparent diagonal forensic watermarks across an image."""
    try:
        with Image.open(io.BytesIO(raw_bytes)) as src:
            src.load()
            base = src.convert("RGBA")
    except Exception:
        return None

    w, h = base.size
    if w < 16 or h < 16:
        return None

    overlay = Image.new("RGBA", (w, h), (255, 255, 255, 0))
    diag = int((w * w + h * h) ** 0.5) + 100
    tile_canvas = Image.new("RGBA", (diag, diag), (255, 255, 255, 0))
    draw = ImageDraw.Draw(tile_canvas)
    font = ImageFont.load_default()

    text = label or "PROVENANCEGUARD FORENSIC WATERMARK"
    step_x = max(240, len(text) * 7 + 40)
    step_y = 95
    for y in range(20, diag, step_y):
        offset = ((y // step_y) % 2) * 90
        for x in range(-offset, diag, step_x):
            draw.text((x, y), text, fill=(18, 101, 216, 72), font=font)

    rotated = tile_canvas.rotate(35, resample=Image.Resampling.BILINEAR)
    cx = (rotated.width - w) // 2
    cy = (rotated.height - h) // 2
    cropped_overlay = rotated.crop((cx, cy, cx + w, cy + h))
    overlay.paste(cropped_overlay, (0, 0), cropped_overlay)

    combined = Image.alpha_composite(base, overlay)
    out = io.BytesIO()
    if ext == "png":
        combined.save(out, format="PNG")
    else:
        combined.convert("RGB").save(out, format="JPEG", quality=92)
    return out.getvalue()


def embed_forensic_watermark(
    raw_bytes: bytes,
    *,
    file_extension: str,
    token: str,
    visible_label: str | None = None,
) -> WatermarkEmbedResult:
    """Embed HMAC forensic token + repeated diagonal visible watermarks into supported formats."""
    ext = file_extension.lower().lstrip(".")
    if ext not in WATERMARK_SUPPORTED_EXTENSIONS:
        return WatermarkEmbedResult(
            supported=False,
            status="UNAVAILABLE",
            algorithm="NONE",
            derivative_bytes=raw_bytes,
        )

    token_bytes = token.encode("ascii")
    label_text = (visible_label or "").strip()

    if ext == "pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise CorruptedDocumentError("Invalid PDF header.")
        marker = b"\n%MPG-FORENSIC-WM:" + token_bytes + b"\n"
        if label_text:
            marker += b"%MPG-WM-LABEL:" + label_text.encode("utf-8", errors="ignore") + b"\n"
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PDF-DIAGONAL-COMMENT-HMAC-SHA256-V2",
            derivative_bytes=raw_bytes + marker,
        )

    if ext == "png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise CorruptedDocumentError("Invalid PNG signature.")
        rendered = (
            _apply_diagonal_watermark_to_image(raw_bytes, ext="png", label=label_text)
            if label_text
            else None
        )
        base_png = rendered if rendered is not None else raw_bytes
        text_chunk = _png_chunk(b"tEXt", b"MPG_FORENSIC_WM\x00" + token_bytes)
        if label_text:
            text_chunk += _png_chunk(
                b"tEXt",
                b"MPG_WM_LABEL\x00" + label_text.encode("latin-1", errors="ignore"),
            )
        iend_idx = base_png.rfind(b"\x00\x00\x00\x00IEND")
        if iend_idx != -1:
            derivative = base_png[:iend_idx] + text_chunk + base_png[iend_idx:]
        else:
            derivative = base_png + text_chunk
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PNG-DIAGONAL-TEXT-HMAC-V2" if rendered is not None else "PNG-TEXT-CHUNK-HMAC-V1",
            derivative_bytes=derivative,
        )

    # jpg / jpeg
    if not raw_bytes.startswith(b"\xff\xd8"):
        raise CorruptedDocumentError("Invalid JPEG SOI marker.")
    rendered = (
        _apply_diagonal_watermark_to_image(raw_bytes, ext="jpeg", label=label_text)
        if label_text
        else None
    )
    base_jpg = rendered if rendered is not None else raw_bytes
    com_payload = b"MPG_FORENSIC_WM:" + token_bytes
    if label_text:
        com_payload += b"|" + label_text.encode("latin-1", errors="ignore")[:200]
    com_segment = b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload
    derivative = base_jpg[:2] + com_segment + base_jpg[2:]
    return WatermarkEmbedResult(
        supported=True,
        status="EMBEDDED",
        algorithm="JPEG-DIAGONAL-COM-HMAC-V2" if rendered is not None else "JPEG-COM-MARKER-HMAC-V1",
        derivative_bytes=derivative,
    )


def _try_ocr_image_text(raw_bytes: bytes) -> str:
    """Best-effort OCR across rotations/contrast enhancements when pytesseract is available."""
    try:
        import pytesseract  # type: ignore
    except Exception:
        return ""

    collected: list[str] = []
    try:
        with Image.open(io.BytesIO(raw_bytes)) as src:
            src.load()
            gray = ImageOps.autocontrast(src.convert("L"))
            enhanced = ImageEnhance.Contrast(gray).enhance(2.0)
            for angle in (0, 90, 180, 270, -35, 35):
                rotated = enhanced.rotate(angle, expand=True) if angle != 0 else enhanced
                txt = pytesseract.image_to_string(rotated)
                if txt:
                    collected.append(txt)
    except Exception:
        return ""
    return "\n".join(collected)


def extract_forensic_watermark(
    raw_bytes: bytes, *, file_extension: str
) -> WatermarkExtractionResult:
    """Extract and HMAC-verify a forensic watermark (token, label, or OCR) from a suspected file."""
    ext = file_extension.lower().lstrip(".")
    if ext not in WATERMARK_SUPPORTED_EXTENSIONS:
        return WatermarkExtractionResult(
            supported=False,
            token_found=False,
            hmac_valid=False,
            watermark_id=None,
            parsed_payload=None,
            algorithm=None,
        )

    if ext == "pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise CorruptedDocumentError("File does not have a valid PDF header.")
        alg = "PDF-DIAGONAL-COMMENT-HMAC-SHA256-V2"
    elif ext == "png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise CorruptedDocumentError("File does not have a valid PNG signature.")
        alg = "PNG-DIAGONAL-TEXT-HMAC-V2"
    else:
        if not raw_bytes.startswith(b"\xff\xd8"):
            raise CorruptedDocumentError("File does not have a valid JPEG SOI marker.")
        alg = "JPEG-DIAGONAL-COM-HMAC-V2"

    match = _TOKEN_RE.search(raw_bytes)
    text_refs: dict[str, str] = {}

    label_match = _LABEL_RE.search(raw_bytes)
    if label_match:
        label_str = label_match.group(1).decode("utf-8", errors="ignore")
        text_refs["label"] = label_str

    if ext in ("png", "jpg", "jpeg"):
        ocr_text = _try_ocr_image_text(raw_bytes)
        if ocr_text:
            text_refs["ocr_excerpt"] = ocr_text[:300]
            wm_m = _WID_TEXT_RE.search(ocr_text)
            rec_m = _REC_TEXT_RE.search(ocr_text)
            doc_m = _DOC_TEXT_RE.search(ocr_text)
            if wm_m:
                text_refs["watermark_id"] = f"WM-{wm_m.group(1).upper()}"
            if rec_m:
                text_refs["recipient_code"] = rec_m.group(1).upper()
            if doc_m:
                text_refs["document_code"] = doc_m.group(1).upper()

    if match is None:
        return WatermarkExtractionResult(
            supported=True,
            token_found=False,
            hmac_valid=False,
            watermark_id=text_refs.get("watermark_id"),
            parsed_payload=None,
            algorithm=alg,
            extracted_text_refs=text_refs or None,
        )

    token_str = match.group(0).decode("ascii")
    hmac_ok, parsed = verify_and_parse_watermark_token(token_str)
    wid = str(parsed.get("wid")) if parsed and "wid" in parsed else None
    return WatermarkExtractionResult(
        supported=True,
        token_found=True,
        hmac_valid=hmac_ok,
        watermark_id=wid,
        parsed_payload=parsed,
        algorithm=alg,
        extracted_text_refs=text_refs or None,
    )
