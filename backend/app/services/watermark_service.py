import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
import struct
from typing import Any
import zlib

from app.core.config import settings

WATERMARK_SUPPORTED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}
WATERMARK_VERSION = "1.0"
_TOKEN_RE = re.compile(rb"MPGWM1\.([A-Za-z0-9_-]+)\.([0-9a-f]{32})")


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


def embed_forensic_watermark(
    raw_bytes: bytes,
    *,
    file_extension: str,
    token: str,
) -> WatermarkEmbedResult:
    """Embed an HMAC-authenticated recipient forensic token into supported formats."""
    ext = file_extension.lower().lstrip(".")
    if ext not in WATERMARK_SUPPORTED_EXTENSIONS:
        return WatermarkEmbedResult(
            supported=False,
            status="UNAVAILABLE",
            algorithm="NONE",
            derivative_bytes=raw_bytes,
        )

    token_bytes = token.encode("ascii")

    if ext == "pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise CorruptedDocumentError("Invalid PDF header.")
        marker = b"\n%MPG-FORENSIC-WM:" + token_bytes + b"\n"
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PDF-COMMENT-HMAC-SHA256-V1",
            derivative_bytes=raw_bytes + marker,
        )

    if ext == "png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise CorruptedDocumentError("Invalid PNG signature.")
        text_chunk = _png_chunk(b"tEXt", b"MPG_FORENSIC_WM\x00" + token_bytes)
        iend_idx = raw_bytes.rfind(b"\x00\x00\x00\x00IEND")
        if iend_idx != -1:
            derivative = raw_bytes[:iend_idx] + text_chunk + raw_bytes[iend_idx:]
        else:
            derivative = raw_bytes + text_chunk
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PNG-TEXT-CHUNK-HMAC-V1",
            derivative_bytes=derivative,
        )

    # jpg / jpeg: insert COM (0xFF 0xFE) marker right after SOI (0xFF 0xD8)
    if not raw_bytes.startswith(b"\xff\xd8"):
        raise CorruptedDocumentError("Invalid JPEG SOI marker.")
    com_payload = b"MPG_FORENSIC_WM:" + token_bytes
    com_segment = b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload
    derivative = raw_bytes[:2] + com_segment + raw_bytes[2:]
    return WatermarkEmbedResult(
        supported=True,
        status="EMBEDDED",
        algorithm="JPEG-COM-MARKER-HMAC-V1",
        derivative_bytes=derivative,
    )


def extract_forensic_watermark(
    raw_bytes: bytes, *, file_extension: str
) -> WatermarkExtractionResult:
    """Extract and HMAC-verify a forensic watermark from a suspected leaked document."""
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
        alg = "PDF-COMMENT-HMAC-SHA256-V1"
    elif ext == "png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise CorruptedDocumentError("File does not have a valid PNG signature.")
        alg = "PNG-TEXT-CHUNK-HMAC-V1"
    else:
        if not raw_bytes.startswith(b"\xff\xd8"):
            raise CorruptedDocumentError("File does not have a valid JPEG SOI marker.")
        alg = "JPEG-COM-MARKER-HMAC-V1"

    match = _TOKEN_RE.search(raw_bytes)
    if match is None:
        return WatermarkExtractionResult(
            supported=True,
            token_found=False,
            hmac_valid=False,
            watermark_id=None,
            parsed_payload=None,
            algorithm=alg,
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
    )
