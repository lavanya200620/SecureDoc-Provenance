import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import io
import json
import logging
import math
import os
import re
import secrets
import struct
from typing import Any
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
import zlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from PIL import Image, ImageChops, ImageDraw, ImageEnhance, ImageFilter, ImageFont, ImageOps

from app.core.config import settings

logger = logging.getLogger("provenance_guard.forensic_watermark")

WATERMARK_SUPPORTED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "docx", "txt", "xlsx", "pptx"}
WATERMARK_VERSION = "4.0"
WATERMARK_MAC_BITS = 128
LEGACY_PGW3_MAC_BITS = 32

# Legacy V1/V2 regexes preserved solely for verifying historical pre-V3 artifacts
_LEGACY_TOKEN_RE = re.compile(rb"MPGWM1\.([A-Za-z0-9_-]+)\.([0-9a-f]{32})")
# Match current 32-hex (128-bit), legacy 8-hex (32-bit), or altered MAC lengths after PGW3.<16hex>.
_PGW3_TEXT_RE = re.compile(rb"PGW3\.([0-9a-f]{16})\.([0-9a-fA-F]{1,64})")
_PGW3_PDF_COMMENT_RE = re.compile(rb"%PG-WM3:([0-9a-f]{16})\.([0-9a-fA-F]{1,64})")
# PGW4 line-level 128-bit tokens
_PGW4_TEXT_RE = re.compile(rb"PGW4\.([0-9a-f]{16})\.([0-9a-fA-F]{1,64})")
_PGW4_PDF_COMMENT_RE = re.compile(rb"%PG-WM4:(\d+):([0-9a-f]{16})\.([0-9a-fA-F]{1,64})")

_ZW_START = "\u2060"
_ZW_ZERO = "\u200b"
_ZW_ONE = "\u200c"
_FRAME_MAGIC = b"PG"
_LINE_FRAME_MAGIC = b"P4"
_FRAME_BITS_128 = 208
_FRAME_BITS_LEGACY_32 = 112
_SS_GRID_SIZE = 20
_LINE_SS_GW = 36
_LINE_SS_GH = 3
_CANONICAL_ALIGN_SIZE = 120


class CorruptedDocumentError(Exception):
    """Raised when a supported format fails basic container structure checks."""


@dataclass(frozen=True)
class LineWatermarkSpec:
    page_number: int
    line_index: int
    line_watermark_id: str
    line_opaque_token: str
    line_token_tag: str
    line_content_hash: str
    band_bbox: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExtractedLineSignal:
    line_index: int
    opaque_token: str | None
    hmac_valid: bool
    mac_bits: int
    is_line_token: bool = True
    content_hash_observed: str | None = None
    raw_token: str | None = None


@dataclass(frozen=True)
class WatermarkEmbedResult:
    supported: bool
    status: str  # EMBEDDED | UNAVAILABLE
    algorithm: str
    derivative_bytes: bytes
    opaque_token: str | None = None
    perceptual_hash: str | None = None
    line_records: list[LineWatermarkSpec] = field(default_factory=list)


@dataclass(frozen=True)
class WatermarkExtractionResult:
    supported: bool
    token_found: bool
    hmac_valid: bool
    watermark_id: str | None
    opaque_token: str | None = None
    parsed_payload: dict[str, Any] | None = None
    algorithm: str | None = None
    extracted_text_refs: dict[str, Any] | None = None
    mac_bits: int | None = None
    legacy_token: bool = False
    line_signals: list[ExtractedLineSignal] = field(default_factory=list)
    tampering_detected: bool = False
    tampering_reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ImageCandidateScore:
    watermark_id: str
    opaque_token: str
    recipient_id: str
    document_id: str
    correlation: float
    z_score: float
    blind_match: bool = False


@dataclass(frozen=True)
class ImageAttributionAnalysis:
    document_matched: bool
    document_similarity: float
    matched_document_id: str | None
    transformations_detected: list[str]
    best_score: ImageCandidateScore | None
    runner_up_score: ImageCandidateScore | None
    all_scores: list[ImageCandidateScore] = field(default_factory=list)
    control_max_z: float = 0.0
    blind_opaque_token: str | None = None
    blind_invalid_token: bool = False
    line_match_details: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Opaque Token Generation & Server-Side HMAC Authentication
# ---------------------------------------------------------------------------

def _compute_legacy_token_mac(b64_payload: str) -> str:
    mac = hmac.new(
        settings.watermark_hmac_secret.encode("utf-8"),
        b64_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return mac[:32]


def _compute_opaque_mac(opaque_hex: str) -> str:
    """Compute the canonical 128-bit (32 hex char) HMAC-SHA256 tag for an opaque PGW3 token."""
    mac = hmac.new(
        settings.watermark_hmac_secret.encode("utf-8"),
        b"PGW3-TOK|" + bytes.fromhex(opaque_hex),
        hashlib.sha256,
    ).hexdigest()
    return mac[:32]


def _compute_opaque_mac_legacy32(opaque_hex: str) -> str:
    """Compute the historical 32-bit (8 hex char) prefix tag for registered pre-3.1 records only."""
    return _compute_opaque_mac(opaque_hex)[:8]


def _compute_line_mac(opaque_hex: str) -> str:
    """Compute domain-separated 128-bit (32-hex) HMAC-SHA256 tag for a PGW4 line token."""
    mac = hmac.new(
        settings.watermark_hmac_secret.encode("utf-8"),
        b"PGW4-LINE|" + bytes.fromhex(opaque_hex),
        hashlib.sha256,
    ).hexdigest()
    return mac[:32]


def generate_line_watermark_token() -> tuple[str, str, str]:
    """Generate a cryptographically random 64-bit line opaque token + 128-bit HMAC tag."""
    opaque_hex = secrets.token_bytes(8).hex()
    mac_hex = _compute_line_mac(opaque_hex)
    return opaque_hex, mac_hex, f"PGW4.{opaque_hex}.{mac_hex}"


def verify_line_watermark_token(token: str) -> tuple[bool, str | None, int]:
    """Strictly verify a PGW4.<16hex>.<32hex> line-level HMAC token."""
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "PGW4":
        return False, None, 0
    opaque_hex, provided_mac = parts[1].lower(), parts[2].lower()
    if not re.fullmatch(r"[0-9a-f]{16}", opaque_hex):
        return False, None, 0
    if len(provided_mac) == 32 and re.fullmatch(r"[0-9a-f]{32}", provided_mac):
        expected_mac = _compute_line_mac(opaque_hex)
        if secrets.compare_digest(expected_mac, provided_mac):
            return True, opaque_hex, WATERMARK_MAC_BITS
    return False, None, 0


def pack_line_frame(opaque_hex: str) -> bytes:
    """Pack 26-byte (208-bit) line-level frame: b'P4'(2) + line_opaque_nonce(8) + 128-bit HMAC(16)."""
    norm = opaque_hex.lower()
    if not re.fullmatch(r"[0-9a-f]{16}", norm):
        raise ValueError("Invalid line opaque token hex length.")
    mac_hex = _compute_line_mac(norm)
    return _LINE_FRAME_MAGIC + bytes.fromhex(norm) + bytes.fromhex(mac_hex)


def unpack_line_frame(frame: bytes) -> tuple[bool, bool, str | None, int]:
    """Return (magic_found, hmac_valid, opaque_hex, mac_bits) for a 26-byte PGW4 line frame."""
    if len(frame) < 26 or frame[:2] != _LINE_FRAME_MAGIC:
        return False, False, None, 0
    opaque_hex = frame[2:10].hex()
    provided_mac = frame[10:26].hex()
    expected_mac = _compute_line_mac(opaque_hex)
    if secrets.compare_digest(expected_mac, provided_mac):
        return True, True, opaque_hex, WATERMARK_MAC_BITS
    return True, False, None, 0


def _normalized_line_content_hash(text: str) -> str:
    """Hash visible text of a line after removing invisible watermark characters."""
    cleaned = text.replace(_ZW_START, "").replace(_ZW_ZERO, "").replace(_ZW_ONE, "")
    norm = " ".join(unicodedata.normalize("NFKC", cleaned).split())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def generate_line_ss_lattice(line_opaque_hex: str, gw: int = _LINE_SS_GW, gh: int = _LINE_SS_GH) -> list[float]:
    """Generate a deterministic zero-mean +-1 orthogonal spread-spectrum lattice for a single line."""
    return _generate_ss_lattice(line_opaque_hex, size=gw, domain=b"PGW4-LINE-SS|", total_count=gw * gh)


def generate_opaque_watermark_token() -> tuple[str, str]:
    """Generate a cryptographically random 64-bit opaque token with a 128-bit HMAC-SHA256 tag."""
    opaque_hex = secrets.token_bytes(8).hex()
    mac_hex = _compute_opaque_mac(opaque_hex)
    return opaque_hex, f"PGW3.{opaque_hex}.{mac_hex}"


def verify_opaque_watermark_token_details(
    token: str,
    *,
    allow_legacy: bool = False,
) -> tuple[bool, str | None, int]:
    """
    Validate a PGW3 token and return (is_valid, opaque_hex, mac_bits).
    Strictly validates 128-bit (32-hex) tags by default; historical 32-bit (8-hex) tags are
    only accepted when allow_legacy=True (and callers must still enforce DB registration).
    """
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "PGW3":
        return False, None, 0
    opaque_hex, provided_mac = parts[1].lower(), parts[2].lower()
    if not re.fullmatch(r"[0-9a-f]{16}", opaque_hex):
        return False, None, 0
    if len(provided_mac) == 32 and re.fullmatch(r"[0-9a-f]{32}", provided_mac):
        expected_mac = _compute_opaque_mac(opaque_hex)
        if secrets.compare_digest(expected_mac, provided_mac):
            return True, opaque_hex, WATERMARK_MAC_BITS
        return False, None, 0
    if allow_legacy and len(provided_mac) == 8 and re.fullmatch(r"[0-9a-f]{8}", provided_mac):
        expected_legacy = _compute_opaque_mac_legacy32(opaque_hex)
        if secrets.compare_digest(expected_legacy, provided_mac):
            return True, opaque_hex, LEGACY_PGW3_MAC_BITS
        return False, None, 0
    return False, None, 0


def verify_opaque_watermark_token(
    token: str,
    *,
    allow_legacy: bool = False,
) -> tuple[bool, str | None]:
    ok, opaque_hex, _ = verify_opaque_watermark_token_details(token, allow_legacy=allow_legacy)
    return ok, opaque_hex


def pack_opaque_frame(opaque_hex: str, *, legacy_32bit: bool = False) -> bytes:
    """
    Pack binary watermark frame:
    - Current 128-bit auth: 26 bytes (208 bits) = magic(2) + opaque_nonce(8) + HMAC-SHA256(16)
    - Legacy 32-bit compat: 14 bytes (112 bits) = magic(2) + opaque_nonce(8) + HMAC-SHA256(4)
    """
    norm = opaque_hex.lower()
    if not re.fullmatch(r"[0-9a-f]{16}", norm):
        raise ValueError("Invalid opaque token hex length.")
    mac_hex = _compute_opaque_mac_legacy32(norm) if legacy_32bit else _compute_opaque_mac(norm)
    return _FRAME_MAGIC + bytes.fromhex(norm) + bytes.fromhex(mac_hex)


def unpack_opaque_frame_details(
    frame: bytes,
    *,
    allow_legacy: bool = False,
) -> tuple[bool, bool, str | None, int]:
    """Return (magic_found, hmac_valid, opaque_hex, mac_bits) for a 26-byte (208-bit) or legacy 14-byte (112-bit) frame."""
    if len(frame) < 14 or frame[:2] != _FRAME_MAGIC:
        return False, False, None, 0
    if len(frame) >= 26:
        opaque_hex = frame[2:10].hex()
        provided_mac = frame[10:26].hex()
        expected_mac = _compute_opaque_mac(opaque_hex)
        if secrets.compare_digest(expected_mac, provided_mac):
            return True, True, opaque_hex, WATERMARK_MAC_BITS
        return True, False, None, 0
    if allow_legacy:
        opaque_hex = frame[2:10].hex()
        provided_mac = frame[10:14].hex()
        expected_legacy = _compute_opaque_mac_legacy32(opaque_hex)
        if secrets.compare_digest(expected_legacy, provided_mac):
            return True, True, opaque_hex, LEGACY_PGW3_MAC_BITS
        return True, False, None, 0
    return False, False, None, 0


def unpack_opaque_frame(
    frame: bytes,
    *,
    allow_legacy: bool = False,
) -> tuple[bool, bool, str | None]:
    """Return (magic_found, hmac_valid, opaque_hex) for a candidate binary frame."""
    magic_ok, hmac_ok, opaque_hex, _ = unpack_opaque_frame_details(frame, allow_legacy=allow_legacy)
    return magic_ok, hmac_ok, opaque_hex


def build_watermark_token(
    *,
    watermark_id: str,
    document_id: str,
    document_code: str,
    recipient_id: str,
    manifest_id: str | None,
    timestamp_iso: str,
) -> str:
    """Compatibility helper that now issues an opaque PGW3 token instead of embedding PII."""
    _ = (watermark_id, document_id, document_code, recipient_id, manifest_id, timestamp_iso)
    _, token = generate_opaque_watermark_token()
    return token


def verify_and_parse_watermark_token(token: str) -> tuple[bool, dict[str, Any] | None]:
    if token.startswith("PGW3."):
        ok, opaque_hex = verify_opaque_watermark_token(token)
        if not ok or opaque_hex is None:
            return False, None
        return True, {"v": 3, "opaque_token": opaque_hex}
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "MPGWM1":
        return False, None
    b64_payload, provided_mac = parts[1], parts[2]
    expected_mac = _compute_legacy_token_mac(b64_payload)
    if not secrets.compare_digest(expected_mac, provided_mac):
        return False, None
    try:
        padded = b64_payload + "=" * ((4 - len(b64_payload) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        return True, json.loads(decoded.decode("utf-8"))
    except Exception:
        return False, None


def _bytes_to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - (len(bits) % 8), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | (1 if b else 0)
        out.append(val)
    return bytes(out)


def _generate_ss_lattice(
    seed_hex: str,
    size: int = _SS_GRID_SIZE,
    domain: bytes = b"PG-IMG-SS|",
    total_count: int | None = None,
) -> list[float]:
    """Generate a deterministic zero-mean +-1 orthogonal spread-spectrum lattice."""
    raw_chips: list[float] = []
    counter = 0
    needed = total_count if total_count is not None else (size * size)
    secret = settings.watermark_hmac_secret.encode("utf-8")
    seed_bytes = bytes.fromhex(seed_hex) if re.fullmatch(r"[0-9a-f]+", seed_hex.lower()) else seed_hex.encode("utf-8")
    while len(raw_chips) < needed:
        digest = hmac.new(secret, domain + seed_bytes + struct.pack(">I", counter), hashlib.sha256).digest()
        for byte in digest:
            for bit_idx in range(8):
                raw_chips.append(1.0 if ((byte >> bit_idx) & 1) else -1.0)
                if len(raw_chips) == needed:
                    break
            if len(raw_chips) == needed:
                break
        counter += 1
    mean = sum(raw_chips) / len(raw_chips)
    return [c - mean for c in raw_chips]


def _segment_image_line_bands(y_band: Image.Image) -> list[tuple[int, int]]:
    """
    Detect horizontal text/diagram line intervals [(y0, y1), ...] deterministically from
    the original grayscale luminance plane, falling back to uniform ~32px strips across
    continuous artwork so every region has an independent line-level watermark band.
    """
    w, h = y_band.size
    if h < 32:
        return [(0, h)]

    edges = y_band.filter(ImageFilter.FIND_EDGES)
    e_px = list(edges.getdata())
    y_px = list(y_band.getdata())

    row_scores: list[float] = []
    for y in range(h):
        off = y * w
        e_mean = sum(e_px[off : off + w]) / float(w)
        # Also detect dark ink strokes against light background
        row_max = max(y_px[off : off + w])
        row_min = min(y_px[off : off + w])
        contrast = (row_max - row_min) * 0.15
        row_scores.append(e_mean + contrast)

    avg_score = sum(row_scores) / float(len(row_scores))
    active_thresh = max(8.0, min(28.0, avg_score * 0.85))
    is_active = [sc >= active_thresh for sc in row_scores]

    # Collect active spans and expand lightly to capture full ascenders/descenders + baseline margin
    raw_spans: list[tuple[int, int]] = []
    in_span = False
    start_y = 0
    for y, act in enumerate(is_active):
        if act and not in_span:
            in_span = True
            start_y = y
        elif not act and in_span:
            in_span = False
            if y - start_y >= 4:
                raw_spans.append((max(0, start_y - 5), min(h, y + 5)))
    if in_span and h - start_y >= 4:
        raw_spans.append((max(0, start_y - 5), h))

    # Merge overlapping / tightly adjacent spans (gap <= 6px)
    merged: list[tuple[int, int]] = []
    for sy0, sy1 in raw_spans:
        if merged and sy0 <= merged[-1][1] + 6:
            merged[-1] = (merged[-1][0], max(merged[-1][1], sy1))
        else:
            merged.append((sy0, sy1))

    # Partition uniformly if very few spans or giant contiguous blocks exist
    target_h = max(24, min(38, h // 10 if h >= 260 else 30))
    bands: list[tuple[int, int]] = []
    if len(merged) >= 2 and all((b - a) <= 56 for a, b in merged) and sum(b - a for a, b in merged) >= h * 0.25:
        for a, b in merged:
            if b - a < 22:
                pad = (22 - (b - a)) // 2
                na = max(0, a - pad)
                nb = min(h, na + 22)
                na = max(0, nb - 22)
                bands.append((na, nb))
            else:
                bands.append((a, b))
    else:
        y = 0
        while y < h:
            y1 = min(h, y + target_h)
            if h - y1 < 18:
                y1 = h
            bands.append((y, y1))
            y = y1

    # Cap at 24 bands to keep database footprint & verification latency bounded
    if len(bands) > 24:
        step = len(bands) / 24.0
        bands = [bands[int(i * step)] for i in range(24)]
    return bands


def _band_luminance_hash(y_band: Image.Image, y0: int, y1: int) -> str:
    """Compute a deterministic perceptual SHA-256 fingerprint for a single horizontal band."""
    crop = y_band.crop((0, y0, y_band.size[0], y1)).resize((32, 8), Image.Resampling.BILINEAR)
    px = bytes(int(p) // 16 for p in crop.getdata())
    return hashlib.sha256(px).hexdigest()


# ---------------------------------------------------------------------------
# Perceptual Hashing & Image Helpers
# ---------------------------------------------------------------------------

def _load_canonical_image(raw_bytes: bytes) -> Image.Image | None:
    try:
        with Image.open(io.BytesIO(raw_bytes)) as src:
            src.load()
            transposed = ImageOps.exif_transpose(src)
            return transposed.copy()
    except Exception:
        return None


def compute_image_perceptual_profile(raw_bytes: bytes) -> dict[str, Any] | None:
    """Compute perceptual dHash, aHash, and normalized 24x24 luminance signature for an image."""
    img = _load_canonical_image(raw_bytes)
    if img is None:
        return None
    gray = img.convert("L")
    # 64-bit dHash (9x8)
    d_img = gray.resize((9, 8), Image.Resampling.BILINEAR)
    d_px = list(d_img.getdata())
    dhash = 0
    for row in range(8):
        base = row * 9
        for col in range(8):
            dhash = (dhash << 1) | (1 if d_px[base + col] > d_px[base + col + 1] else 0)

    # 64-bit aHash (8x8)
    a_img = gray.resize((8, 8), Image.Resampling.BILINEAR)
    a_px = list(a_img.getdata())
    avg_a = sum(a_px) / len(a_px)
    ahash = 0
    for val in a_px:
        ahash = (ahash << 1) | (1 if val >= avg_a else 0)

    return {
        "dhash_hex": f"{dhash:016x}",
        "ahash_hex": f"{ahash:016x}",
        "perceptual_hash": f"{dhash:016x}:{ahash:016x}",
        "size": img.size,
    }


def _normalized_vector(vals: list[float]) -> list[float]:
    if not vals:
        return []
    mean = sum(vals) / len(vals)
    centered = [v - mean for v in vals]
    norm = math.sqrt(sum(c * c for c in centered))
    if norm < 1e-9:
        return [0.0] * len(vals)
    return [c / norm for c in centered]


def _pearson_corr(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    ma = sum(a) / len(a)
    mb = sum(b) / len(b)
    num = 0.0
    na = 0.0
    nb = 0.0
    for xa, xb in zip(a, b):
        da = xa - ma
        db = xb - mb
        num += da * db
        na += da * da
        nb += db * db
    denom = math.sqrt(na * nb)
    if denom < 1e-9:
        return 0.0
    return num / denom


# ---------------------------------------------------------------------------
# Imperceptible Image Embedding & Blind QIM Extraction
# ---------------------------------------------------------------------------

def _embed_image_invisible(
    raw_bytes: bytes,
    *,
    ext: str,
    token: str,
    opaque_hex: str,
    line_specs: list[LineWatermarkSpec] | None = None,
) -> bytes | None:
    """
    Embed invisible multi-layer recipient-specific forensic signals directly into luminance pixels:
    1) Document-level 20x20 zero-mean spread-spectrum pattern (whole-image & perspective alignment).
    2) Per-line independent 36x3 zero-mean spread-spectrum patterns inside each horizontal line band
       (enabling single-line screenshot/crop/photo recipient attribution).
    3) Redundant blind 208-bit differential block-QIM payload (blind recovery without original file).
    Never renders visible text or embeds PII/recipient IDs.
    """
    _ = token
    img = _load_canonical_image(raw_bytes)
    if img is None:
        return None

    w, h = img.size
    if w < 16 or h < 16:
        return None

    has_alpha = img.mode in ("RGBA", "LA")
    alpha_band = img.getchannel("A") if has_alpha else None
    ycbcr = img.convert("RGB").convert("YCbCr")
    y_band, cb_band, cr_band = ycbcr.split()
    y_px = list(y_band.getdata())

    # 1. Compute local edge activity so smooth areas stay ultra-clean and textured areas carry strong signal
    edges = y_band.filter(ImageFilter.FIND_EDGES).filter(ImageFilter.BoxBlur(3))
    edge_px = list(edges.getdata())

    # Symmetrize extreme pure-255/0 endpoints gently so white backgrounds retain +/- signal without clipping
    y_float = [min(250.0, max(5.0, float(v))) for v in y_px]

    # 2. Upsample 20x20 document-level orthogonal spread-spectrum pattern cleanly using bilinear interpolation
    lattice = _generate_ss_lattice(opaque_hex, _SS_GRID_SIZE)
    lat_u8 = [max(0, min(255, int(round(128 + c * 64.0)))) for c in lattice]
    lat_img = Image.new("L", (_SS_GRID_SIZE, _SS_GRID_SIZE))
    lat_img.putdata(lat_u8)
    upsampled_ss = lat_img.resize((w, h), Image.Resampling.BILINEAR)
    ss_px = list(upsampled_ss.getdata())

    for idx in range(w * h):
        ss_val = (ss_px[idx] - 128.0) / 64.0  # approx [-1, +1]
        activity = min(1.0, edge_px[idx] / 48.0)
        amp = 3.0 + 1.8 * activity
        y_float[idx] = max(0.0, min(255.0, y_float[idx] + ss_val * amp))

    # 3. Embed per-line independent 36x3 spread-spectrum pattern inside each segmented line band
    if line_specs:
        for spec in line_specs:
            y0 = int(spec.band_bbox.get("y0", 0))
            y1 = int(spec.band_bbox.get("y1", 0))
            y0 = max(0, min(h - 1, y0))
            y1 = max(y0 + 1, min(h, y1))
            bh = y1 - y0
            if bh < 8:
                continue
            l_lat = generate_line_ss_lattice(spec.line_opaque_token, _LINE_SS_GW, _LINE_SS_GH)
            l_u8 = [max(0, min(255, int(round(128 + c * 64.0)))) for c in l_lat]
            l_img = Image.new("L", (_LINE_SS_GW, _LINE_SS_GH))
            l_img.putdata(l_u8)
            l_up = list(l_img.resize((w, bh), Image.Resampling.BILINEAR).getdata())
            for dy in range(bh):
                row_off = (y0 + dy) * w
                u_off = dy * w
                for x in range(w):
                    pix = row_off + x
                    sv = (l_up[u_off + x] - 128.0) / 64.0
                    act = min(1.0, edge_px[pix] / 44.0)
                    amp_line = 3.8 + 2.4 * act
                    y_float[pix] = max(0.0, min(255.0, y_float[pix] + sv * amp_line))

    # 4. Redundant Blind 208-bit (128-bit HMAC) Differential Macro-Block QIM in complementary sub-quadrants
    #    Orthogonal to smooth spread-spectrum lattices (sum over each block is zero).
    bits = _bytes_to_bits(pack_opaque_frame(opaque_hex))  # 208 bits
    block_size = 8 if ((w // 8) * (h // 8) >= len(bits)) else 4
    cols = w // block_size
    rows = h // block_size
    half = block_size // 2
    if cols * rows >= len(bits):
        target_diff = 8.5
        b_idx = 0
        for by in range(rows):
            for bx in range(cols):
                bit = bits[b_idx % len(bits)]
                b_idx += 1
                x0 = bx * block_size
                y0 = by * block_size
                a_indices: list[int] = []
                b_indices: list[int] = []
                for dy in range(block_size):
                    row_off = (y0 + dy) * w + x0
                    for dx in range(block_size):
                        in_tl = dy < half and dx < half
                        in_br = dy >= half and dx >= half
                        if in_tl or in_br:
                            a_indices.append(row_off + dx)
                        else:
                            b_indices.append(row_off + dx)
                mean_a = sum(y_float[i] for i in a_indices) / len(a_indices)
                mean_b = sum(y_float[i] for i in b_indices) / len(b_indices)
                curr_diff = mean_a - mean_b
                if bit == 1 and curr_diff < target_diff:
                    shift = (target_diff - curr_diff) / 2.0
                    for i in a_indices:
                        y_float[i] = min(255.0, y_float[i] + shift)
                    for i in b_indices:
                        y_float[i] = max(0.0, y_float[i] - shift)
                elif bit == 0 and curr_diff > -target_diff:
                    shift = (curr_diff + target_diff) / 2.0
                    for i in a_indices:
                        y_float[i] = max(0.0, y_float[i] - shift)
                    for i in b_indices:
                        y_float[i] = min(255.0, y_float[i] + shift)

    y_out = Image.new("L", (w, h))
    y_out.putdata([max(0, min(255, int(round(v)))) for v in y_float])
    merged = Image.merge("YCbCr", (y_out, cb_band, cr_band)).convert("RGB")
    out = io.BytesIO()
    if ext == "png":
        if alpha_band is not None:
            rgba = merged.convert("RGBA")
            rgba.putalpha(alpha_band)
            rgba.save(out, format="PNG")
        else:
            merged.save(out, format="PNG")
    else:
        merged.save(out, format="JPEG", quality=93, subsampling=0)
    return out.getvalue()


def _decode_blind_qim_from_image(img: Image.Image) -> tuple[bool, bool, str | None, int]:
    """
    Attempt blind extraction of differential block-QIM payload across 4 orientations.
    Tries 208-bit (128-bit HMAC) frames first, then falls back to legacy 112-bit (32-bit HMAC).
    """
    for frame_bits, allow_legacy in ((_FRAME_BITS_128, False), (_FRAME_BITS_LEGACY_32, True)):
        for angle in (0, 90, 180, 270):
            oriented = img.rotate(angle, expand=True) if angle != 0 else img
            w, h = oriented.size
            if w < 16 or h < 16:
                continue
            y_band = oriented.convert("RGB").convert("YCbCr").split()[0]
            y_px = list(y_band.getdata())
            for block_size in (8, 4):
                cols = w // block_size
                rows = h // block_size
                if cols * rows < frame_bits:
                    continue
                half = block_size // 2
                votes = [0.0] * frame_bits
                b_idx = 0
                for by in range(rows):
                    for bx in range(cols):
                        x0 = bx * block_size
                        y0 = by * block_size
                        sum_a = 0.0
                        sum_b = 0.0
                        cnt_a = 0
                        cnt_b = 0
                        for dy in range(block_size):
                            row_off = (y0 + dy) * w + x0
                            for dx in range(block_size):
                                if (dy < half and dx < half) or (dy >= half and dx >= half):
                                    sum_a += y_px[row_off + dx]
                                    cnt_a += 1
                                else:
                                    sum_b += y_px[row_off + dx]
                                    cnt_b += 1
                        diff = (sum_a / cnt_a) - (sum_b / cnt_b)
                        if (sum_a / cnt_a >= 253.5 and sum_b / cnt_b >= 253.5) or (
                            sum_a / cnt_a <= 1.5 and sum_b / cnt_b <= 1.5
                        ):
                            b_idx += 1
                            continue
                        votes[b_idx % frame_bits] += diff
                        b_idx += 1
                decoded_bits = [1 if v >= 0.0 else 0 for v in votes]
                magic_ok, hmac_ok, opaque_hex, mac_bits = unpack_opaque_frame_details(
                    _bits_to_bytes(decoded_bits),
                    allow_legacy=allow_legacy,
                )
                if magic_ok and hmac_ok and opaque_hex:
                    return True, True, opaque_hex, mac_bits
    return False, False, None, 0


# ---------------------------------------------------------------------------
# PDF, DOCX, and TXT Invisible Watermarking
# ---------------------------------------------------------------------------

def _extract_pdf_text_lines(raw_bytes: bytes) -> list[str]:
    """Extract readable text strings from uncompressed or FlateDecode PDF page content streams."""
    blobs = [raw_bytes]
    for sm in re.finditer(rb"stream\r?\n([\s\S]{1,200000}?)\r?\n?endstream", raw_bytes):
        try:
            blobs.append(zlib.decompress(sm.group(1)))
        except Exception:
            pass
    lines: list[str] = []
    for blob in blobs:
        if b"BT" not in blob:
            continue
        for tm in re.finditer(rb"\(([^()\\]{2,200}(?:\\.[^()\\]*)*)\)\s*(?:Tj|'|\"|TJ)", blob):
            raw_s = tm.group(1).replace(rb"\(", b"(").replace(rb"\)", b")").replace(rb"\\", b"\\")
            txt = raw_s.decode("latin-1", errors="ignore").strip()
            if txt and any(ch.isalnum() for ch in txt):
                lines.append(txt)
    return lines[:120]


def _embed_pdf_invisible(
    raw_bytes: bytes,
    *,
    token: str,
    opaque_hex: str,
) -> tuple[bytes, list[LineWatermarkSpec]]:
    """
    Embed recipient-specific, line-level invisible forensic watermarks into PDF:
    - Extracts or partitions each page into line bands, assigning each line a cryptographically
      random PGW4 opaque identifier & 128-bit HMAC tag.
    - Injects an imperceptible low-alpha (ca=0.018) 36x3 spatial lattice inside every line band
      plus compressed %PG-WM4 line markers and %PG-WM3 document marker via standard PDF Incremental Update.
    - Falls back cleanly to opaque comment markers on minimal synthetic test PDFs.
    """
    if not raw_bytes.startswith(b"%PDF-"):
        raise CorruptedDocumentError("Invalid PDF header.")

    opaque_part = token.replace("PGW3.", "")
    comment_marker = b"\n%PG-WM3:" + opaque_part.encode("ascii") + b"\n"

    startxref_matches = list(re.finditer(rb"startxref\s+(\d+)\s+%%EOF", raw_bytes))
    page_objs = list(re.finditer(rb"(\d+)\s+0\s+obj\b([\s\S]{1,2000}?)\bendobj", raw_bytes))
    valid_pages: list[tuple[int, bytes]] = []
    max_obj_num = 0
    for m in page_objs:
        num = int(m.group(1))
        if num > max_obj_num:
            max_obj_num = num
        body = m.group(2)
        if re.search(rb"/Type\s*/Page\b(?!s)", body):
            valid_pages.append((num, body))

    text_lines = _extract_pdf_text_lines(raw_bytes)
    num_pages = max(1, len(valid_pages))
    lines_per_page = max(4, min(12, math.ceil(len(text_lines) / num_pages) if text_lines else 8))

    line_specs: list[LineWatermarkSpec] = []
    band_h_pdf = 680.0 / float(lines_per_page)
    for page_idx in range(num_pages):
        for r_idx in range(lines_per_page):
            global_idx = page_idx * lines_per_page + r_idx
            line_text = text_lines[global_idx] if global_idx < len(text_lines) else f"page-{page_idx + 1}-band-{r_idx}"
            l_opx, l_mac, _ = generate_line_watermark_token()
            y_top_pdf = 740.0 - r_idx * band_h_pdf
            y_bot_pdf = y_top_pdf - band_h_pdf
            line_specs.append(
                LineWatermarkSpec(
                    page_number=page_idx + 1,
                    line_index=global_idx,
                    line_watermark_id=secrets.token_hex(12),
                    line_opaque_token=l_opx,
                    line_token_tag=l_mac,
                    line_content_hash=_normalized_line_content_hash(line_text),
                    band_bbox={
                        "y0_frac": round((792.0 - y_top_pdf) / 792.0, 4),
                        "y1_frac": round((792.0 - y_bot_pdf) / 792.0, 4),
                        "page_h": 792,
                        "page_w": 612,
                    },
                )
            )

    # Fallback cleanly for synthetic minimal test PDFs or compressed-xref PDFs
    if not startxref_matches or not valid_pages or b"/Type /XRef" in raw_bytes or b"/Type/XRef" in raw_bytes:
        wm4_comments = "".join(
            f"%PG-WM4:{sp.line_index}:{sp.line_opaque_token}.{sp.line_token_tag}\n"
            for sp in line_specs[:16]
        ).encode("ascii")
        return raw_bytes + wm4_comments + comment_marker.lstrip(b"\n"), line_specs

    prev_xref = int(startxref_matches[-1].group(1))
    gs_obj_num = max_obj_num + 1
    next_obj_num = max_obj_num + 2

    chunks: list[bytes] = []
    if not raw_bytes.endswith(b"\n"):
        chunks.append(b"\n")

    offsets: dict[int, int] = {}
    offsets[gs_obj_num] = len(raw_bytes) + sum(len(c) for c in chunks)
    gs_obj = f"{gs_obj_num} 0 obj\n<< /Type /ExtGState /ca 0.018 /CA 0.018 >>\nendobj\n".encode("ascii")
    chunks.append(gs_obj)

    doc_lattice = _generate_ss_lattice(opaque_hex, _SS_GRID_SIZE)
    page_stream_nums: dict[int, int] = {}

    for page_idx, (p_num, _p_body) in enumerate(valid_pages):
        page_lines = [sp for sp in line_specs if sp.page_number == page_idx + 1]
        draw_cmds = [f"%PG-WM3:{opaque_part}"]
        for sp in page_lines:
            draw_cmds.append(f"%PG-WM4:{sp.line_index}:{sp.line_opaque_token}.{sp.line_token_tag}")
        draw_cmds.extend(["q", "/PGWMGS gs", "0.25 0.35 0.55 rg"])

        # Page-level spatial cells
        cell_w = 612.0 / _SS_GRID_SIZE
        cell_h = 792.0 / _SS_GRID_SIZE
        for r in range(_SS_GRID_SIZE):
            for c in range(_SS_GRID_SIZE):
                if doc_lattice[r * _SS_GRID_SIZE + c] > 0:
                    x = c * cell_w
                    y = (_SS_GRID_SIZE - 1 - r) * cell_h
                    draw_cmds.append(f"{x:.1f} {y:.1f} {cell_w:.1f} {cell_h:.1f} re f")

        # Line-level invisible spatial lattice inside each page line band
        l_cell_w = 504.0 / _LINE_SS_GW
        l_cell_h = band_h_pdf / _LINE_SS_GH
        for r_idx, sp in enumerate(page_lines):
            l_lat = generate_line_ss_lattice(sp.line_opaque_token, _LINE_SS_GW, _LINE_SS_GH)
            y_top_pdf = 740.0 - r_idx * band_h_pdf
            for lr in range(_LINE_SS_GH):
                for lc in range(_LINE_SS_GW):
                    if l_lat[lr * _LINE_SS_GW + lc] > 0:
                        lx = 54.0 + lc * l_cell_w
                        ly = y_top_pdf - (lr + 1) * l_cell_h
                        draw_cmds.append(f"{lx:.1f} {ly:.1f} {l_cell_w:.1f} {l_cell_h:.1f} re f")

        draw_cmds.append("Q")
        stream_raw = ("\n".join(draw_cmds)).encode("ascii")
        stream_comp = zlib.compress(stream_raw)
        stream_obj_num = next_obj_num
        next_obj_num += 1
        page_stream_nums[p_num] = stream_obj_num
        offsets[stream_obj_num] = len(raw_bytes) + sum(len(c) for c in chunks)
        stream_hdr = (
            f"{stream_obj_num} 0 obj\n<< /Length {len(stream_comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
        )
        chunks.extend([stream_hdr, stream_comp, b"\nendstream\nendobj\n"])

    # Update each page object to append its page-specific overlay stream and ensure /ExtGState << /PGWMGS >>
    for p_num, p_body in valid_pages:
        updated_body = p_body
        s_num = page_stream_nums[p_num]
        arr_m = re.search(rb"/Contents\s*\[([^\]]*)\]", updated_body)
        ref_m = re.search(rb"/Contents\s+(\d+)\s+(\d+)\s+R", updated_body)
        if arr_m:
            new_arr = arr_m.group(1).strip() + f" {s_num} 0 R".encode("ascii")
            updated_body = (
                updated_body[: arr_m.start(1)] + new_arr + updated_body[arr_m.end(1) :]
            )
        elif ref_m:
            orig_ref = f"{ref_m.group(1).decode('ascii')} {ref_m.group(2).decode('ascii')} R"
            updated_body = (
                updated_body[: ref_m.start()]
                + f"/Contents [{orig_ref} {s_num} 0 R]".encode("ascii")
                + updated_body[ref_m.end() :]
            )
        else:
            continue

        res_m = re.search(rb"/Resources\s*<<", updated_body)
        if res_m:
            eg_m = re.search(rb"/ExtGState\s*<<", updated_body)
            if eg_m:
                updated_body = (
                    updated_body[: eg_m.end()]
                    + f" /PGWMGS {gs_obj_num} 0 R".encode("ascii")
                    + updated_body[eg_m.end() :]
                )
            else:
                updated_body = (
                    updated_body[: res_m.end()]
                    + f" /ExtGState << /PGWMGS {gs_obj_num} 0 R >>".encode("ascii")
                    + updated_body[res_m.end() :]
                )

        offsets[p_num] = len(raw_bytes) + sum(len(c) for c in chunks)
        chunks.append(f"{p_num} 0 obj\n".encode("ascii") + updated_body.strip() + b"\nendobj\n")

    xref_offset = len(raw_bytes) + sum(len(c) for c in chunks)
    total_size = max(offsets.keys()) + 1
    xref_lines = [b"xref\n"]
    for obj_id in sorted(offsets.keys()):
        xref_lines.append(f"{obj_id} 1\n{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))

    root_m = re.findall(rb"/Root\s+\d+\s+\d+\s+R", raw_bytes)
    root_entry = root_m[-1].decode("ascii") if root_m else "/Root 1 0 R"
    trailer = (
        f"trailer\n<< /Size {total_size} {root_entry} /Prev {prev_xref} >>\n"
        f"%PG-WM3:{opaque_part}\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii")
    return raw_bytes + b"".join(chunks) + b"".join(xref_lines) + trailer, line_specs


def _encode_bits_zerowidth(frame: bytes) -> str:
    bits = _bytes_to_bits(frame)
    return _ZW_START + "".join(_ZW_ONE if b else _ZW_ZERO for b in bits) + _ZW_START


def _extract_zerowidth_frames_all(
    text: str, *, line_index_hint: int = 0, content_hash_hint: str | None = None
) -> tuple[list[ExtractedLineSignal], bool, str | None, int, bool]:
    """
    Extract ALL 208-bit PGW4 ('P4') & PGW3 ('PG') zero-width frames (and legacy 112-bit PG fallback)
    from a text block/line.
    Returns (signals, any_found, primary_doc_opaque, mac_bits, legacy_used).
    """
    signals: list[ExtractedLineSignal] = []
    any_found = False
    any_invalid = False
    primary_doc_opaque: str | None = None
    best_mac_bits = 0
    legacy_used = False

    pat_208 = (
        re.escape(_ZW_START)
        + r"(["
        + re.escape(_ZW_ZERO)
        + re.escape(_ZW_ONE)
        + r"]{"
        + str(_FRAME_BITS_128)
        + r"})"
        + re.escape(_ZW_START)
    )
    for m in re.finditer(pat_208, text):
        raw_b = _bits_to_bytes([1 if ch == _ZW_ONE else 0 for ch in m.group(1)])
        m4, ok4, opx4, mb4 = unpack_line_frame(raw_b)
        if m4:
            any_found = True
            if not ok4:
                any_invalid = True
            signals.append(
                ExtractedLineSignal(
                    line_index=line_index_hint,
                    opaque_token=opx4,
                    hmac_valid=ok4,
                    mac_bits=mb4 if ok4 else WATERMARK_MAC_BITS,
                    is_line_token=True,
                    content_hash_observed=content_hash_hint,
                )
            )
            if ok4 and mb4 > best_mac_bits:
                best_mac_bits = mb4
            continue
        m3, ok3, opx3, mb3 = unpack_opaque_frame_details(raw_b, allow_legacy=False)
        if m3:
            any_found = True
            if not ok3:
                any_invalid = True
            else:
                primary_doc_opaque = opx3
                best_mac_bits = max(best_mac_bits, mb3)
            signals.append(
                ExtractedLineSignal(
                    line_index=line_index_hint,
                    opaque_token=opx3,
                    hmac_valid=ok3,
                    mac_bits=mb3 if ok3 else WATERMARK_MAC_BITS,
                    is_line_token=False,
                    content_hash_observed=content_hash_hint,
                )
            )

    if any_invalid:
        return signals, True, None, WATERMARK_MAC_BITS, False

    if signals:
        return signals, True, primary_doc_opaque, (best_mac_bits or WATERMARK_MAC_BITS), False

    # Unframed 208-bit contiguous scan (e.g. U+2060 trimmed by copy/paste)
    zw_only = "".join(ch for ch in text if ch in (_ZW_ZERO, _ZW_ONE))
    for i in range(0, max(0, len(zw_only) - _FRAME_BITS_128 + 1)):
        raw_b = _bits_to_bytes([1 if ch == _ZW_ONE else 0 for ch in zw_only[i : i + _FRAME_BITS_128]])
        m4, ok4, opx4, mb4 = unpack_line_frame(raw_b)
        if m4 and ok4 and opx4:
            signals.append(
                ExtractedLineSignal(
                    line_index=line_index_hint,
                    opaque_token=opx4,
                    hmac_valid=True,
                    mac_bits=mb4,
                    is_line_token=True,
                    content_hash_observed=content_hash_hint,
                )
            )
            return signals, True, primary_doc_opaque, mb4, False
        m3, ok3, opx3, mb3 = unpack_opaque_frame_details(raw_b, allow_legacy=False)
        if m3 and ok3 and opx3:
            return [
                ExtractedLineSignal(
                    line_index=line_index_hint,
                    opaque_token=opx3,
                    hmac_valid=True,
                    mac_bits=mb3,
                    is_line_token=False,
                    content_hash_observed=content_hash_hint,
                )
            ], True, opx3, mb3, False

    # Legacy 112-bit PGW3 compatibility fallback (for historical 3.0 registered records)
    pat_112 = (
        re.escape(_ZW_START)
        + r"(["
        + re.escape(_ZW_ZERO)
        + re.escape(_ZW_ONE)
        + r"]{"
        + str(_FRAME_BITS_LEGACY_32)
        + r"})"
        + re.escape(_ZW_START)
    )
    for m in re.finditer(pat_112, text):
        raw_b = _bits_to_bytes([1 if ch == _ZW_ONE else 0 for ch in m.group(1)])
        m3, ok3, opx3, mb3 = unpack_opaque_frame_details(raw_b, allow_legacy=True)
        if m3:
            any_found = True
            legacy_used = bool(ok3)
            signals.append(
                ExtractedLineSignal(
                    line_index=line_index_hint,
                    opaque_token=opx3,
                    hmac_valid=ok3,
                    mac_bits=mb3 if ok3 else LEGACY_PGW3_MAC_BITS,
                    is_line_token=False,
                    content_hash_observed=content_hash_hint,
                )
            )
            if ok3:
                return signals, True, opx3, mb3, True
            return signals, True, None, LEGACY_PGW3_MAC_BITS, False

    for i in range(0, max(0, len(zw_only) - _FRAME_BITS_LEGACY_32 + 1)):
        raw_b = _bits_to_bytes([1 if ch == _ZW_ONE else 0 for ch in zw_only[i : i + _FRAME_BITS_LEGACY_32]])
        m3, ok3, opx3, mb3 = unpack_opaque_frame_details(raw_b, allow_legacy=True)
        if m3 and ok3 and opx3:
            return [
                ExtractedLineSignal(
                    line_index=line_index_hint,
                    opaque_token=opx3,
                    hmac_valid=True,
                    mac_bits=mb3,
                    is_line_token=False,
                    content_hash_observed=content_hash_hint,
                )
            ], True, opx3, mb3, True

    return [], any_found, None, 0, legacy_used


def _extract_bits_zerowidth(text: str) -> tuple[bool, bool, str | None, int]:
    """Compatibility wrapper returning a single primary PGW3/PGW4 result."""
    sigs, found, doc_opx, mac_bits, _ = _extract_zerowidth_frames_all(text)
    if not found:
        return False, False, None, 0
    invalid = any(not s.hmac_valid for s in sigs)
    if invalid:
        return True, False, None, mac_bits or WATERMARK_MAC_BITS
    if doc_opx:
        return True, True, doc_opx, mac_bits or WATERMARK_MAC_BITS
    valid_sigs = [s for s in sigs if s.hmac_valid and s.opaque_token]
    if valid_sigs:
        return True, True, valid_sigs[0].opaque_token, valid_sigs[0].mac_bits
    return False, False, None, 0


def _pgw3_result(
    *,
    found: bool,
    hmac_valid: bool,
    opaque_token: str | None,
    mac_bits: int,
    algorithm: str,
    line_signals: list[ExtractedLineSignal] | None = None,
    tampering_detected: bool = False,
    tampering_reasons: list[str] | None = None,
) -> WatermarkExtractionResult:
    is_legacy = bool(hmac_valid and mac_bits == LEGACY_PGW3_MAC_BITS)
    return WatermarkExtractionResult(
        supported=True,
        token_found=found,
        hmac_valid=hmac_valid,
        watermark_id=None,
        opaque_token=opaque_token,
        parsed_payload=(
            {
                "v": 4 if line_signals and any(s.is_line_token for s in line_signals) else 3,
                "opaque_token": opaque_token,
                "mac_bits": mac_bits,
                "legacy_compat": is_legacy,
            }
            if hmac_valid
            else None
        ),
        algorithm=algorithm,
        mac_bits=mac_bits if found else None,
        legacy_token=is_legacy,
        line_signals=line_signals or [],
        tampering_detected=tampering_detected,
        tampering_reasons=tampering_reasons or [],
    )


def _embed_txt_invisible(raw_bytes: bytes, *, opaque_hex: str) -> tuple[bytes, list[LineWatermarkSpec]]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorruptedDocumentError("TXT file is not valid UTF-8.") from exc

    raw_lines = text.splitlines(keepends=True)
    if not raw_lines:
        raw_lines = [text]

    out_parts: list[str] = []
    line_specs: list[LineWatermarkSpec] = []
    logical_idx = 0
    for chunk in raw_lines:
        if chunk.endswith("\r\n"):
            body, eol = chunk[:-2], "\r\n"
        elif chunk.endswith("\n") or chunk.endswith("\r"):
            body, eol = chunk[:-1], chunk[-1:]
        else:
            body, eol = chunk, ""
        if body.strip():
            l_opx, l_mac, _ = generate_line_watermark_token()
            zw_line = _encode_bits_zerowidth(pack_line_frame(l_opx))
            line_specs.append(
                LineWatermarkSpec(
                    page_number=1,
                    line_index=logical_idx,
                    line_watermark_id=secrets.token_hex(12),
                    line_opaque_token=l_opx,
                    line_token_tag=l_mac,
                    line_content_hash=_normalized_line_content_hash(body),
                    band_bbox={"format": "txt", "line_index": logical_idx},
                )
            )
            out_parts.append(body + zw_line + eol)
            logical_idx += 1
        else:
            out_parts.append(chunk)

    doc_zw = _encode_bits_zerowidth(pack_opaque_frame(opaque_hex))
    return ("".join(out_parts) + doc_zw).encode("utf-8"), line_specs


def _register_ooxml_namespaces() -> None:
    ns_map = {
        "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
        "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
        "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
        "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    }
    for prefix, uri in ns_map.items():
        ET.register_namespace(prefix, uri)


def _apply_run_color_micro_lsb(r_elem: ET.Element, w_ns: str, bit: int) -> None:
    """Apply imperceptible 1/255 (#010101 vs #000000) color LSB quantization on default black runs."""
    rpr = r_elem.find(f"{w_ns}rPr")
    if rpr is None:
        rpr = ET.Element(f"{w_ns}rPr")
        r_elem.insert(0, rpr)
    clr = rpr.find(f"{w_ns}color")
    val_hex = "010101" if bit else "000000"
    if clr is None:
        clr = ET.SubElement(rpr, f"{w_ns}color")
        clr.set(f"{w_ns}val", val_hex)
    else:
        existing = (clr.attrib.get(f"{w_ns}val") or clr.attrib.get("val") or "").lower()
        if existing in ("", "auto", "000000", "010101"):
            clr.set(f"{w_ns}val", val_hex)


def _embed_docx_invisible(
    raw_bytes: bytes, *, token: str, opaque_hex: str
) -> tuple[bytes, list[LineWatermarkSpec]]:
    try:
        zin = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise CorruptedDocumentError("Invalid DOCX archive.") from exc

    _register_ooxml_namespaces()
    line_specs: list[LineWatermarkSpec] = []
    w_ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

    with zin:
        names = zin.namelist()
        if "word/document.xml" not in names:
            raise CorruptedDocumentError("DOCX missing word/document.xml.")

        doc_zw = _encode_bits_zerowidth(pack_opaque_frame(opaque_hex))
        out_buf = io.BytesIO()
        line_idx = 0
        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "word/document.xml":
                    root = ET.fromstring(data)
                    first_t: ET.Element | None = None
                    for p_elem in root.iter(f"{w_ns}p"):
                        t_elems = [t for t in p_elem.iter(f"{w_ns}t")]
                        visible_txt = "".join((t.text or "") for t in t_elems)
                        if visible_txt.strip():
                            l_opx, l_mac, _ = generate_line_watermark_token()
                            zw_line = _encode_bits_zerowidth(pack_line_frame(l_opx))
                            line_specs.append(
                                LineWatermarkSpec(
                                    page_number=1,
                                    line_index=line_idx,
                                    line_watermark_id=secrets.token_hex(12),
                                    line_opaque_token=l_opx,
                                    line_token_tag=l_mac,
                                    line_content_hash=_normalized_line_content_hash(visible_txt),
                                    band_bbox={"format": "docx", "paragraph_index": line_idx},
                                )
                            )
                            target_t = next((t for t in reversed(t_elems) if t.text), t_elems[-1])
                            target_t.text = (target_t.text or "") + zw_line
                            if first_t is None:
                                first_t = target_t
                            # Dual representation: subtle 1/255 run color LSB bit from line token
                            r_elems = list(p_elem.iter(f"{w_ns}r"))
                            if r_elems:
                                bit_val = int(l_opx[-1], 16) & 1
                                _apply_run_color_micro_lsb(r_elems[0], w_ns, bit_val)
                            line_idx += 1
                    # Also bind document-level 208-bit frame cleanly
                    if first_t is not None:
                        first_t.text = (first_t.text or "") + doc_zw
                    else:
                        t_any = next(root.iter(f"{w_ns}t"), None)
                        if t_any is not None:
                            t_any.text = (t_any.text or "") + doc_zw
                    data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                elif item.filename.startswith("word/media/") and item.filename.lower().endswith(
                    (".png", ".jpg", ".jpeg")
                ):
                    img_ext = item.filename.rsplit(".", 1)[-1].lower()
                    im_obj = _load_canonical_image(data)
                    img_lines: list[LineWatermarkSpec] = []
                    if im_obj is not None and im_obj.size[0] >= 16 and im_obj.size[1] >= 16:
                        yb = im_obj.convert("RGB").convert("YCbCr").split()[0]
                        for y0, y1 in _segment_image_line_bands(yb):
                            lo, lm, _ = generate_line_watermark_token()
                            img_lines.append(
                                LineWatermarkSpec(
                                    page_number=1,
                                    line_index=line_idx,
                                    line_watermark_id=secrets.token_hex(12),
                                    line_opaque_token=lo,
                                    line_token_tag=lm,
                                    line_content_hash=_band_luminance_hash(yb, y0, y1),
                                    band_bbox={"format": "docx_media", "media": item.filename, "y0": y0, "y1": y1},
                                )
                            )
                            line_idx += 1
                    wm_img = _embed_image_invisible(
                        data,
                        ext=("png" if img_ext == "png" else "jpeg"),
                        token=token,
                        opaque_hex=opaque_hex,
                        line_specs=img_lines,
                    )
                    if wm_img is not None:
                        data = wm_img
                        line_specs.extend(img_lines)
                zout.writestr(item, data)
            line_tokens_json = json.dumps(
                [{"idx": sp.line_index, "tok": f"PGW4.{sp.line_opaque_token}.{sp.line_token_tag}"} for sp in line_specs]
            )
            custom_xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f"<provenanceGuardWatermark><doc>{token}</doc><lines>{line_tokens_json}</lines></provenanceGuardWatermark>"
            ).encode("utf-8")
            zout.writestr("customXml/pgWatermark.xml", custom_xml)
    return out_buf.getvalue(), line_specs


def _embed_xlsx_invisible(
    raw_bytes: bytes, *, token: str, opaque_hex: str
) -> tuple[bytes, list[LineWatermarkSpec]]:
    """Embed per-row PGW4 zero-width & XML tokens in XLSX shared/inline strings + media pixels."""
    try:
        zin = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise CorruptedDocumentError("Invalid XLSX archive.") from exc

    _register_ooxml_namespaces()
    line_specs: list[LineWatermarkSpec] = []
    ss_ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"

    with zin:
        names = zin.namelist()
        if "[Content_Types].xml" not in names:
            raise CorruptedDocumentError("Invalid XLSX structure.")
        doc_zw = _encode_bits_zerowidth(pack_opaque_frame(opaque_hex))
        out_buf = io.BytesIO()
        line_idx = 0
        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "xl/sharedStrings.xml":
                    root = ET.fromstring(data)
                    first_t: ET.Element | None = None
                    for si in root.iter():
                        if si.tag.endswith("}si") or si.tag == "si":
                            t_nodes = [t for t in si.iter() if t.tag.endswith("}t") or t.tag == "t"]
                            txt = "".join((t.text or "") for t in t_nodes)
                            if txt.strip() and t_nodes:
                                l_opx, l_mac, _ = generate_line_watermark_token()
                                zw_line = _encode_bits_zerowidth(pack_line_frame(l_opx))
                                line_specs.append(
                                    LineWatermarkSpec(
                                        page_number=1,
                                        line_index=line_idx,
                                        line_watermark_id=secrets.token_hex(12),
                                        line_opaque_token=l_opx,
                                        line_token_tag=l_mac,
                                        line_content_hash=_normalized_line_content_hash(txt),
                                        band_bbox={"format": "xlsx", "shared_string_idx": line_idx},
                                    )
                                )
                                t_nodes[-1].text = (t_nodes[-1].text or "") + zw_line
                                if first_t is None:
                                    first_t = t_nodes[-1]
                                line_idx += 1
                    if first_t is not None:
                        first_t.text = (first_t.text or "") + doc_zw
                    data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                elif item.filename.startswith("xl/worksheets/sheet") and item.filename.endswith(".xml"):
                    root = ET.fromstring(data)
                    for row_elem in root.iter():
                        if row_elem.tag.endswith("}row") or row_elem.tag == "row":
                            inline_ts = [
                                t
                                for t in row_elem.iter()
                                if (t.tag.endswith("}t") or t.tag == "t")
                            ]
                            txt = "".join((t.text or "") for t in inline_ts)
                            if txt.strip() and inline_ts:
                                l_opx, l_mac, _ = generate_line_watermark_token()
                                zw_line = _encode_bits_zerowidth(pack_line_frame(l_opx))
                                line_specs.append(
                                    LineWatermarkSpec(
                                        page_number=1,
                                        line_index=line_idx,
                                        line_watermark_id=secrets.token_hex(12),
                                        line_opaque_token=l_opx,
                                        line_token_tag=l_mac,
                                        line_content_hash=_normalized_line_content_hash(txt),
                                        band_bbox={"format": "xlsx_inline", "sheet": item.filename, "row": row_elem.attrib.get("r")},
                                    )
                                )
                                inline_ts[-1].text = (inline_ts[-1].text or "") + zw_line
                                line_idx += 1
                    data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                elif item.filename.startswith("xl/media/") and item.filename.lower().endswith(
                    (".png", ".jpg", ".jpeg")
                ):
                    img_ext = item.filename.rsplit(".", 1)[-1].lower()
                    im_obj = _load_canonical_image(data)
                    img_lines: list[LineWatermarkSpec] = []
                    if im_obj is not None and im_obj.size[0] >= 16 and im_obj.size[1] >= 16:
                        yb = im_obj.convert("RGB").convert("YCbCr").split()[0]
                        for y0, y1 in _segment_image_line_bands(yb):
                            lo, lm, _ = generate_line_watermark_token()
                            img_lines.append(
                                LineWatermarkSpec(
                                    page_number=1,
                                    line_index=line_idx,
                                    line_watermark_id=secrets.token_hex(12),
                                    line_opaque_token=lo,
                                    line_token_tag=lm,
                                    line_content_hash=_band_luminance_hash(yb, y0, y1),
                                    band_bbox={"format": "xlsx_media", "media": item.filename, "y0": y0, "y1": y1},
                                )
                            )
                            line_idx += 1
                    wm_img = _embed_image_invisible(
                        data,
                        ext=("png" if img_ext == "png" else "jpeg"),
                        token=token,
                        opaque_hex=opaque_hex,
                        line_specs=img_lines,
                    )
                    if wm_img is not None:
                        data = wm_img
                        line_specs.extend(img_lines)
                zout.writestr(item, data)
            line_tokens_json = json.dumps(
                [{"idx": sp.line_index, "tok": f"PGW4.{sp.line_opaque_token}.{sp.line_token_tag}"} for sp in line_specs]
            )
            custom_xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f"<provenanceGuardWatermark><doc>{token}</doc><lines>{line_tokens_json}</lines></provenanceGuardWatermark>"
            ).encode("utf-8")
            zout.writestr("customXml/pgWatermark.xml", custom_xml)
    _ = ss_ns
    return out_buf.getvalue(), line_specs


def _embed_pptx_invisible(
    raw_bytes: bytes, *, token: str, opaque_hex: str
) -> tuple[bytes, list[LineWatermarkSpec]]:
    """Embed per-slide-line PGW4 zero-width & XML tokens in PPTX slides + media pixels."""
    try:
        zin = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise CorruptedDocumentError("Invalid PPTX archive.") from exc

    _register_ooxml_namespaces()
    line_specs: list[LineWatermarkSpec] = []
    a_ns = "{http://schemas.openxmlformats.org/drawingml/2006/main}"

    with zin:
        names = zin.namelist()
        if "[Content_Types].xml" not in names:
            raise CorruptedDocumentError("Invalid PPTX structure.")
        doc_zw = _encode_bits_zerowidth(pack_opaque_frame(opaque_hex))
        out_buf = io.BytesIO()
        line_idx = 0
        first_bound = False
        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename.startswith("ppt/slides/slide") and item.filename.endswith(".xml"):
                    m_sl = re.search(r"slide(\d+)\.xml$", item.filename)
                    slide_no = int(m_sl.group(1)) if m_sl else 1
                    root = ET.fromstring(data)
                    for p_elem in root.iter(f"{a_ns}p"):
                        t_nodes = list(p_elem.iter(f"{a_ns}t"))
                        txt = "".join((t.text or "") for t in t_nodes)
                        if txt.strip() and t_nodes:
                            l_opx, l_mac, _ = generate_line_watermark_token()
                            zw_line = _encode_bits_zerowidth(pack_line_frame(l_opx))
                            line_specs.append(
                                LineWatermarkSpec(
                                    page_number=slide_no,
                                    line_index=line_idx,
                                    line_watermark_id=secrets.token_hex(12),
                                    line_opaque_token=l_opx,
                                    line_token_tag=l_mac,
                                    line_content_hash=_normalized_line_content_hash(txt),
                                    band_bbox={"format": "pptx", "slide": slide_no, "line_index": line_idx},
                                )
                            )
                            target_t = next((t for t in reversed(t_nodes) if t.text), t_nodes[-1])
                            target_t.text = (target_t.text or "") + zw_line
                            if not first_bound:
                                target_t.text = target_t.text + doc_zw
                                first_bound = True
                            line_idx += 1
                    data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                elif item.filename.startswith("ppt/media/") and item.filename.lower().endswith(
                    (".png", ".jpg", ".jpeg")
                ):
                    img_ext = item.filename.rsplit(".", 1)[-1].lower()
                    im_obj = _load_canonical_image(data)
                    img_lines: list[LineWatermarkSpec] = []
                    if im_obj is not None and im_obj.size[0] >= 16 and im_obj.size[1] >= 16:
                        yb = im_obj.convert("RGB").convert("YCbCr").split()[0]
                        for y0, y1 in _segment_image_line_bands(yb):
                            lo, lm, _ = generate_line_watermark_token()
                            img_lines.append(
                                LineWatermarkSpec(
                                    page_number=1,
                                    line_index=line_idx,
                                    line_watermark_id=secrets.token_hex(12),
                                    line_opaque_token=lo,
                                    line_token_tag=lm,
                                    line_content_hash=_band_luminance_hash(yb, y0, y1),
                                    band_bbox={"format": "pptx_media", "media": item.filename, "y0": y0, "y1": y1},
                                )
                            )
                            line_idx += 1
                    wm_img = _embed_image_invisible(
                        data,
                        ext=("png" if img_ext == "png" else "jpeg"),
                        token=token,
                        opaque_hex=opaque_hex,
                        line_specs=img_lines,
                    )
                    if wm_img is not None:
                        data = wm_img
                        line_specs.extend(img_lines)
                zout.writestr(item, data)
            line_tokens_json = json.dumps(
                [{"idx": sp.line_index, "tok": f"PGW4.{sp.line_opaque_token}.{sp.line_token_tag}"} for sp in line_specs]
            )
            custom_xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f"<provenanceGuardWatermark><doc>{token}</doc><lines>{line_tokens_json}</lines></provenanceGuardWatermark>"
            ).encode("utf-8")
            zout.writestr("customXml/pgWatermark.xml", custom_xml)
    return out_buf.getvalue(), line_specs


def extract_embedded_images_from_document(raw_bytes: bytes, *, file_extension: str) -> list[bytes]:
    """Extract embedded raster images (PNG/JPEG) from DOCX, XLSX, PPTX, or PDF containers."""
    ext = file_extension.lower().lstrip(".")
    images: list[bytes] = []
    if ext in ("docx", "xlsx", "pptx"):
        media_prefix = {"docx": "word/media/", "xlsx": "xl/media/", "pptx": "ppt/media/"}[ext]
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin:
                for name in zin.namelist():
                    if name.startswith(media_prefix) and name.lower().endswith((".png", ".jpg", ".jpeg")):
                        images.append(zin.read(name))
        except Exception:
            pass
    elif ext == "pdf":
        pos = 0
        while True:
            soi = raw_bytes.find(b"\xff\xd8\xff", pos)
            if soi == -1:
                break
            eoi = raw_bytes.find(b"\xff\xd9", soi + 3)
            if eoi == -1:
                break
            candidate = raw_bytes[soi : eoi + 2]
            if 256 <= len(candidate) <= 10 * 1024 * 1024 and _load_canonical_image(candidate) is not None:
                images.append(candidate)
            pos = eoi + 2
    return images


# ---------------------------------------------------------------------------
# Public Embedding & Blind Extraction API
# ---------------------------------------------------------------------------

def embed_forensic_watermark(
    raw_bytes: bytes,
    *,
    file_extension: str,
    token: str,
    visible_label: str | None = None,
    opaque_token: str | None = None,
) -> WatermarkEmbedResult:
    """Embed imperceptible recipient-specific & line-level forensic watermarks across supported formats."""
    _ = visible_label
    ext = file_extension.lower().lstrip(".")
    if ext not in WATERMARK_SUPPORTED_EXTENSIONS:
        return WatermarkEmbedResult(
            supported=False,
            status="UNAVAILABLE",
            algorithm="NONE",
            derivative_bytes=raw_bytes,
        )

    opaque_hex = opaque_token
    if opaque_hex is None:
        ok, parsed_opaque = verify_opaque_watermark_token(token)
        opaque_hex = parsed_opaque if ok and parsed_opaque else secrets.token_bytes(8).hex()

    if ext == "pdf":
        derivative, line_specs = _embed_pdf_invisible(raw_bytes, token=token, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PDF-LINE-SS-HMAC-V4",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
            line_records=line_specs,
        )

    if ext == "txt":
        derivative, line_specs = _embed_txt_invisible(raw_bytes, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="TXT-LINE-MULTI-HMAC-V4",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
            line_records=line_specs,
        )

    if ext == "docx":
        derivative, line_specs = _embed_docx_invisible(raw_bytes, token=token, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="DOCX-LINE-MULTI-HMAC-V4",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
            line_records=line_specs,
        )

    if ext == "xlsx":
        derivative, line_specs = _embed_xlsx_invisible(raw_bytes, token=token, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="XLSX-LINE-MULTI-HMAC-V4",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
            line_records=line_specs,
        )

    if ext == "pptx":
        derivative, line_specs = _embed_pptx_invisible(raw_bytes, token=token, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PPTX-LINE-MULTI-HMAC-V4",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
            line_records=line_specs,
        )

    # Raster image (png / jpg / jpeg)
    if ext == "png" and not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise CorruptedDocumentError("Invalid PNG signature.")
    if ext in ("jpg", "jpeg") and not raw_bytes.startswith(b"\xff\xd8"):
        raise CorruptedDocumentError("Invalid JPEG SOI marker.")

    im_obj = _load_canonical_image(raw_bytes)
    img_lines: list[LineWatermarkSpec] = []
    if im_obj is not None and im_obj.size[0] >= 16 and im_obj.size[1] >= 16:
        yb = im_obj.convert("RGB").convert("YCbCr").split()[0]
        img_w, img_h = yb.size
        for idx, (y0, y1) in enumerate(_segment_image_line_bands(yb)):
            l_opx, l_mac, _ = generate_line_watermark_token()
            img_lines.append(
                LineWatermarkSpec(
                    page_number=1,
                    line_index=idx,
                    line_watermark_id=secrets.token_hex(12),
                    line_opaque_token=l_opx,
                    line_token_tag=l_mac,
                    line_content_hash=_band_luminance_hash(yb, y0, y1),
                    band_bbox={
                        "y0": y0,
                        "y1": y1,
                        "y0_frac": round(y0 / float(img_h), 5),
                        "y1_frac": round(y1 / float(img_h), 5),
                        "w": img_w,
                        "h": img_h,
                    },
                )
            )

    rendered = _embed_image_invisible(
        raw_bytes,
        ext=("png" if ext == "png" else "jpeg"),
        token=token,
        opaque_hex=opaque_hex,
        line_specs=img_lines,
    )
    if rendered is not None:
        prof = compute_image_perceptual_profile(raw_bytes)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PNG-LINE-SS-QIM-HMAC-V4" if ext == "png" else "JPEG-LINE-SS-QIM-HMAC-V4",
            derivative_bytes=rendered,
            opaque_token=opaque_hex,
            perceptual_hash=prof["perceptual_hash"] if prof else None,
            line_records=img_lines,
        )

    # Synthetic minimal image (<16x16) fallback with opaque PGW3 token only (no PII)
    if ext == "png":
        t_payload = b"PGW3_TOK\x00" + token.encode("ascii") + b"\n"
        length = struct.pack(">I", len(t_payload))
        chunk_body = b"tEXt" + t_payload
        crc = struct.pack(">I", zlib.crc32(chunk_body) & 0xFFFFFFFF)
        chunk = length + chunk_body + crc
        iend_idx = raw_bytes.rfind(b"\x00\x00\x00\x00IEND")
        derivative = raw_bytes[:iend_idx] + chunk + raw_bytes[iend_idx:] if iend_idx != -1 else raw_bytes + chunk
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PNG-OPAQUE-CHUNK-HMAC-V3",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
        )

    com_payload = token.encode("ascii") + b"\n"
    com_segment = b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload
    return WatermarkEmbedResult(
        supported=True,
        status="EMBEDDED",
        algorithm="JPEG-OPAQUE-COM-HMAC-V3",
        derivative_bytes=raw_bytes[:2] + com_segment + raw_bytes[2:],
        opaque_token=opaque_hex,
    )


def extract_forensic_watermark(
    raw_bytes: bytes, *, file_extension: str
) -> WatermarkExtractionResult:
    """Blind extraction & HMAC verification across PNG, JPEG, PDF, DOCX, XLSX, PPTX, and TXT."""
    ext = file_extension.lower().lstrip(".")
    if ext not in WATERMARK_SUPPORTED_EXTENSIONS:
        return WatermarkExtractionResult(
            supported=False,
            token_found=False,
            hmac_valid=False,
            watermark_id=None,
            algorithm=None,
        )

    if ext == "pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise CorruptedDocumentError("File does not have a valid PDF header.")
        alg = "PDF-LINE-SS-HMAC-V4"
        search_blobs = [raw_bytes]
        for sm in re.finditer(rb"stream\r?\n([\s\S]{1,200000}?)\r?\n?endstream", raw_bytes):
            try:
                search_blobs.append(zlib.decompress(sm.group(1)))
            except Exception:
                pass

        line_sigs: list[ExtractedLineSignal] = []
        seen_line_tokens: set[str] = set()
        doc_opx: str | None = None
        doc_mac_bits = 0
        doc_found = False
        doc_valid = False

        for blob in search_blobs:
            for m4 in _PGW4_PDF_COMMENT_RE.finditer(blob):
                idx = int(m4.group(1))
                tok4 = f"PGW4.{m4.group(2).decode('ascii')}.{m4.group(3).decode('ascii')}"
                if tok4 in seen_line_tokens:
                    continue
                seen_line_tokens.add(tok4)
                ok4, opx4, mb4 = verify_line_watermark_token(tok4)
                line_sigs.append(
                    ExtractedLineSignal(
                        line_index=idx,
                        opaque_token=opx4,
                        hmac_valid=ok4,
                        mac_bits=mb4 or WATERMARK_MAC_BITS,
                        is_line_token=True,
                        raw_token=tok4,
                    )
                )
            if not doc_found:
                m_pg = _PGW3_PDF_COMMENT_RE.search(blob) or _PGW3_TEXT_RE.search(blob)
                if m_pg:
                    tok3 = f"PGW3.{m_pg.group(1).decode('ascii')}.{m_pg.group(2).decode('ascii')}"
                    doc_found = True
                    doc_valid, doc_opx, doc_mac_bits = verify_opaque_watermark_token_details(tok3, allow_legacy=True)

        if any(not s.hmac_valid for s in line_sigs) or (doc_found and not doc_valid):
            return _pgw3_result(
                found=True,
                hmac_valid=False,
                opaque_token=None,
                mac_bits=WATERMARK_MAC_BITS,
                algorithm=alg,
                line_signals=line_sigs,
            )

        if doc_found and doc_valid:
            return _pgw3_result(
                found=True,
                hmac_valid=True,
                opaque_token=doc_opx,
                mac_bits=doc_mac_bits,
                algorithm=alg,
                line_signals=line_sigs,
            )

        if line_sigs:
            return _pgw3_result(
                found=True,
                hmac_valid=True,
                opaque_token=line_sigs[0].opaque_token,
                mac_bits=WATERMARK_MAC_BITS,
                algorithm=alg,
                line_signals=line_sigs,
            )

        legacy_m = _LEGACY_TOKEN_RE.search(raw_bytes)
        if legacy_m:
            tok = legacy_m.group(0).decode("ascii")
            ok, parsed = verify_and_parse_watermark_token(tok)
            wid = str(parsed.get("wid")) if parsed and "wid" in parsed else None
            return WatermarkExtractionResult(
                supported=True,
                token_found=True,
                hmac_valid=ok,
                watermark_id=wid,
                parsed_payload=parsed,
                algorithm="PDF-LEGACY-COMMENT-HMAC",
            )
        return WatermarkExtractionResult(supported=True, token_found=False, hmac_valid=False, watermark_id=None, algorithm=alg)

    if ext == "txt":
        try:
            text = unicodedata.normalize("NFC", raw_bytes.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise CorruptedDocumentError("File is not valid UTF-8 text.") from exc

        all_sigs: list[ExtractedLineSignal] = []
        primary_doc: str | None = None
        best_bits = 0
        any_found = False
        any_invalid = False
        logical_idx = 0
        for raw_ln in text.splitlines():
            if not raw_ln.strip() and not any(c in raw_ln for c in (_ZW_START, _ZW_ZERO, _ZW_ONE)):
                continue
            chash = _normalized_line_content_hash(raw_ln) if raw_ln.strip() else None
            sigs, fnd, dopx, mb, _ = _extract_zerowidth_frames_all(
                raw_ln, line_index_hint=logical_idx, content_hash_hint=chash
            )
            if fnd:
                any_found = True
            for s in sigs:
                if not s.hmac_valid:
                    any_invalid = True
                all_sigs.append(s)
                if s.hmac_valid and s.mac_bits > best_bits:
                    best_bits = s.mac_bits
            if dopx:
                primary_doc = dopx
                best_bits = max(best_bits, mb)
            if raw_ln.strip():
                logical_idx += 1

        # Fallback whole-text scan in case line breaks were removed/merged
        if not any_found:
            all_sigs, any_found, primary_doc, best_bits, _ = _extract_zerowidth_frames_all(text)
            any_invalid = any(not s.hmac_valid for s in all_sigs)

        if any_invalid:
            return _pgw3_result(
                found=True,
                hmac_valid=False,
                opaque_token=None,
                mac_bits=best_bits or WATERMARK_MAC_BITS,
                algorithm="TXT-LINE-MULTI-HMAC-V4",
                line_signals=all_sigs,
            )
        if any_found:
            return _pgw3_result(
                found=bool(primary_doc),
                hmac_valid=bool(primary_doc),
                opaque_token=primary_doc,
                mac_bits=best_bits or WATERMARK_MAC_BITS,
                algorithm="TXT-LINE-MULTI-HMAC-V4",
                line_signals=all_sigs,
            )
        return _pgw3_result(
            found=False, hmac_valid=False, opaque_token=None, mac_bits=0, algorithm="TXT-LINE-MULTI-HMAC-V4"
        )

    if ext in ("docx", "xlsx", "pptx"):
        alg_map = {
            "docx": "DOCX-LINE-MULTI-HMAC-V4",
            "xlsx": "XLSX-LINE-MULTI-HMAC-V4",
            "pptx": "PPTX-LINE-MULTI-HMAC-V4",
        }
        alg = alg_map[ext]
        try:
            zin = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
        except zipfile.BadZipFile as exc:
            raise CorruptedDocumentError(f"Invalid {ext.upper()} archive.") from exc

        with zin:
            names = zin.namelist()
            if ext == "docx" and "word/document.xml" not in names:
                raise CorruptedDocumentError("DOCX missing word/document.xml.")

            xml_targets: list[str] = []
            if ext == "docx":
                xml_targets = ["word/document.xml"]
            elif ext == "xlsx":
                xml_targets = [n for n in ("xl/sharedStrings.xml",) if n in names] + sorted(
                    n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
                )
            else:
                xml_targets = sorted(n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml"))

            line_sigs: list[ExtractedLineSignal] = []
            any_found = False
            any_invalid = False
            doc_opx: str | None = None
            best_bits = 0
            line_idx = 0

            for xt in xml_targets:
                xbytes = zin.read(xt)
                try:
                    root = ET.fromstring(xbytes)
                    # Extract per-paragraph/row/si line signals together with normalized visible text hash
                    container_suffix = {"docx": "}p", "pptx": "}p", "xlsx": "}si"}[ext]
                    elems = [el for el in root.iter() if el.tag.endswith(container_suffix)]
                    if not elems and ext == "xlsx":
                        elems = [el for el in root.iter() if el.tag.endswith("}row")]
                    for el in elems:
                        raw_txt = "".join((t.text or "") for t in el.iter() if t.tag.endswith("}t") or t.tag == "t")
                        if not raw_txt:
                            continue
                        chash = _normalized_line_content_hash(raw_txt)
                        sigs, fnd, dopx, mb, _ = _extract_zerowidth_frames_all(
                            raw_txt, line_index_hint=line_idx, content_hash_hint=chash
                        )
                        if fnd:
                            any_found = True
                        for s in sigs:
                            if not s.hmac_valid:
                                any_invalid = True
                            line_sigs.append(s)
                            if s.hmac_valid and s.mac_bits > best_bits:
                                best_bits = s.mac_bits
                        if dopx:
                            doc_opx = dopx
                            best_bits = max(best_bits, mb)
                        if raw_txt.strip():
                            line_idx += 1
                except ET.ParseError:
                    sigs, fnd, dopx, mb, _ = _extract_zerowidth_frames_all(
                        xbytes.decode("utf-8", errors="ignore")
                    )
                    any_found = any_found or fnd
                    line_sigs.extend(sigs)
                    any_invalid = any_invalid or any(not s.hmac_valid for s in sigs)
                    doc_opx = doc_opx or dopx
                    best_bits = max(best_bits, mb)

            # Check customXml/pgWatermark.xml for document & line tokens
            if "customXml/pgWatermark.xml" in names:
                c_bytes = zin.read("customXml/pgWatermark.xml")
                for m4 in _PGW4_TEXT_RE.finditer(c_bytes):
                    tok4 = m4.group(0).decode("ascii")
                    ok4, opx4, mb4 = verify_line_watermark_token(tok4)
                    any_found = True
                    if not ok4:
                        any_invalid = True
                    if not any(s.opaque_token == opx4 for s in line_sigs if s.opaque_token):
                        line_sigs.append(
                            ExtractedLineSignal(
                                line_index=len(line_sigs),
                                opaque_token=opx4,
                                hmac_valid=ok4,
                                mac_bits=mb4 or WATERMARK_MAC_BITS,
                                is_line_token=True,
                                raw_token=tok4,
                            )
                        )
                    best_bits = max(best_bits, mb4)
                m3 = _PGW3_TEXT_RE.search(c_bytes)
                if m3 and doc_opx is None:
                    tok3 = m3.group(0).decode("ascii")
                    ok3, opx3, mb3 = verify_opaque_watermark_token_details(tok3, allow_legacy=True)
                    any_found = True
                    if not ok3:
                        any_invalid = True
                    else:
                        doc_opx = opx3
                        best_bits = max(best_bits, mb3)

            if any_invalid:
                return _pgw3_result(
                    found=True,
                    hmac_valid=False,
                    opaque_token=None,
                    mac_bits=best_bits or WATERMARK_MAC_BITS,
                    algorithm=alg,
                    line_signals=line_sigs,
                )

            if any_found:
                chosen = doc_opx or next((s.opaque_token for s in line_sigs if s.opaque_token), None)
                return _pgw3_result(
                    found=True,
                    hmac_valid=bool(chosen),
                    opaque_token=chosen,
                    mac_bits=best_bits or WATERMARK_MAC_BITS,
                    algorithm=alg,
                    line_signals=line_sigs,
                )

            media_prefix = {"docx": "word/media/", "xlsx": "xl/media/", "pptx": "ppt/media/"}[ext]
            for media_name in names:
                if media_name.startswith(media_prefix) and media_name.lower().endswith((".png", ".jpg", ".jpeg")):
                    img = _load_canonical_image(zin.read(media_name))
                    if img is not None:
                        m_found, h_ok, opx, mb3 = _decode_blind_qim_from_image(img)
                        if m_found:
                            return _pgw3_result(
                                found=True,
                                hmac_valid=h_ok,
                                opaque_token=opx,
                                mac_bits=mb3,
                                algorithm=alg,
                            )
        return WatermarkExtractionResult(supported=True, token_found=False, hmac_valid=False, watermark_id=None, algorithm=alg)

    # png / jpg / jpeg
    if ext == "png" and not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise CorruptedDocumentError("File does not have a valid PNG signature.")
    if ext in ("jpg", "jpeg") and not raw_bytes.startswith(b"\xff\xd8"):
        raise CorruptedDocumentError("File does not have a valid JPEG SOI marker.")

    alg = "PNG-LINE-SS-QIM-HMAC-V4" if ext == "png" else "JPEG-LINE-SS-QIM-HMAC-V4"
    img = _load_canonical_image(raw_bytes)
    if img is not None:
        m_found, h_ok, opx, mb_img = _decode_blind_qim_from_image(img)
        if m_found:
            return _pgw3_result(
                found=True,
                hmac_valid=h_ok,
                opaque_token=opx,
                mac_bits=mb_img,
                algorithm=alg,
            )

    # Check opaque PGW3 fallback markers or legacy V1/V2 tokens in raw bytes
    m_pg = _PGW3_TEXT_RE.search(raw_bytes)
    if m_pg:
        tok = m_pg.group(0).decode("ascii")
        ok, opx, mb_raw = verify_opaque_watermark_token_details(tok, allow_legacy=True)
        return _pgw3_result(
            found=True,
            hmac_valid=ok,
            opaque_token=opx,
            mac_bits=mb_raw,
            algorithm=alg,
        )

    legacy_m = _LEGACY_TOKEN_RE.search(raw_bytes)
    if legacy_m:
        tok = legacy_m.group(0).decode("ascii")
        ok, parsed = verify_and_parse_watermark_token(tok)
        wid = str(parsed.get("wid")) if parsed and "wid" in parsed else None
        return WatermarkExtractionResult(
            supported=True,
            token_found=True,
            hmac_valid=ok,
            watermark_id=wid,
            parsed_payload=parsed,
            algorithm="IMAGE-LEGACY-HMAC",
        )

    return WatermarkExtractionResult(
        supported=True,
        token_found=False,
        hmac_valid=False,
        watermark_id=None,
        algorithm=alg,
    )


# ---------------------------------------------------------------------------
# Geometric Preprocessing, Alignment & Multi-Recipient Matched-Filter Scoring
# ---------------------------------------------------------------------------

def _solve_perspective_coeffs(
    dst_pts: list[tuple[float, float]], src_pts: list[tuple[float, float]]
) -> tuple[float, ...] | None:
    """Solve 8-DOF perspective projection mapping dst (x,y) -> src (u,v) via Gaussian elimination."""
    matrix: list[list[float]] = []
    for (x, y), (u, v) in zip(dst_pts, src_pts):
        matrix.append([x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y, u])
        matrix.append([0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y, v])

    n = 8
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(matrix[r][col]))
        if abs(matrix[pivot][col]) < 1e-10:
            return None
        matrix[col], matrix[pivot] = matrix[pivot], matrix[col]
        div = matrix[col][col]
        for j in range(col, n + 1):
            matrix[col][j] /= div
        for r in range(n):
            if r != col and abs(matrix[r][col]) > 1e-12:
                factor = matrix[r][col]
                for j in range(col, n + 1):
                    matrix[r][j] -= factor * matrix[col][j]
    return tuple(matrix[i][n] for i in range(n))


def _trim_uniform_borders(img: Image.Image) -> tuple[Image.Image, bool]:
    """Detect and trim dark/light surrounding frames (e.g. screenshots or desk margins)."""
    gray = img.convert("L")
    w, h = gray.size
    if w < 32 or h < 32:
        return img, False
    # Sample corners as background estimate
    corners = [gray.getpixel((0, 0)), gray.getpixel((w - 1, 0)), gray.getpixel((0, h - 1)), gray.getpixel((w - 1, h - 1))]
    bg_val = int(sum(corners) / 4.0)
    bg = Image.new("L", (w, h), bg_val)
    diff = ImageChops.difference(gray, bg)
    # Suppress minor sensor noise (< 18 levels) before bbox
    mask = diff.point(lambda p: 255 if p > 18 else 0)
    bbox = mask.getbbox()
    if not bbox:
        return img, False
    bx0, by0, bx1, by1 = bbox
    area_ratio = ((bx1 - bx0) * (by1 - by0)) / float(w * h)
    if 0.15 <= area_ratio <= 0.94:
        return img.crop(bbox), True
    return img, False


def _detect_quad_and_unwarp(img: Image.Image) -> tuple[Image.Image, bool]:
    """Detect trapezoidal foreground paper/screen borders on contrasting backgrounds and unwarp."""
    w, h = img.size
    if w < 64 or h < 64:
        return img, False
    small_w, small_h = 160, 160
    gray = img.convert("L").resize((small_w, small_h), Image.Resampling.BILINEAR)
    px = list(gray.getdata())
    border_vals = (
        [px[x] for x in range(small_w)]
        + [px[(small_h - 1) * small_w + x] for x in range(small_w)]
        + [px[y * small_w] for y in range(small_h)]
        + [px[y * small_w + small_w - 1] for y in range(small_h)]
    )
    bg = sum(border_vals) / len(border_vals)
    # Find convex extremes (sum/diff projections of pixels differing strongly from border)
    best_tl = (small_w + small_h, None)
    best_tr = (-small_w - small_h, None)
    best_bl = (small_w + small_h, None)
    best_br = (-small_w - small_h, None)
    count = 0
    for y in range(2, small_h - 2):
        for x in range(2, small_w - 2):
            if abs(px[y * small_w + x] - bg) > 22:
                count += 1
                if x + y < best_tl[0]:
                    best_tl = (x + y, (x, y))
                if x - y > best_tr[0]:
                    best_tr = (x - y, (x, y))
                if x - y < best_bl[0]:
                    best_bl = (x - y, (x, y))
                if x + y > best_br[0]:
                    best_br = (x + y, (x, y))
    if count < 200 or not all(p[1] for p in (best_tl, best_tr, best_bl, best_br)):
        return img, False
    # Scale back to full image coordinates
    sx = w / float(small_w)
    sy = h / float(small_h)
    tl = (best_tl[1][0] * sx, best_tl[1][1] * sy)  # type: ignore[index]
    tr = (best_tr[1][0] * sx, best_tr[1][1] * sy)  # type: ignore[index]
    br = (best_br[1][0] * sx, best_br[1][1] * sy)  # type: ignore[index]
    bl = (best_bl[1][0] * sx, best_bl[1][1] * sy)  # type: ignore[index]

    # Ensure it actually looks like an inset quad rather than full-frame borders
    inset_frac = min(tl[0] / w, (w - tr[0]) / w, tl[1] / h, (h - bl[1]) / h)
    skew = abs(tl[0] - bl[0]) + abs(tr[0] - br[0]) + abs(tl[1] - tr[1]) + abs(bl[1] - br[1])
    if inset_frac < 0.03 and skew < min(w, h) * 0.04:
        return img, False

    coeffs = _solve_perspective_coeffs([(0, 0), (w, 0), (w, h), (0, h)], [tl, tr, br, bl])
    if coeffs is None:
        return img, False
    unwarped = img.transform((w, h), Image.Transform.PERSPECTIVE, coeffs, resample=Image.Resampling.BILINEAR)
    return unwarped, True


def _locate_document_in_screenshot(
    suspected_img: Image.Image,
    ref_gray: Image.Image,
    ref_vec: list[float],
    *,
    align_sz: int = 96,
) -> tuple[Image.Image | None, float, list[str]]:
    """
    Locate a registered document embedded inside a larger full-page or windowed UI screenshot
    (e.g. desktop browser viewport with sidebars, headers, alerts, cards, and browser chrome).
    Uses coarse multi-scale normalized template search followed by 1px 4-edge refinement.
    """
    if max(ref_vec) - min(ref_vec) < 1.0:
        return None, 0.0, []

    rw, rh = ref_gray.size
    ar_r = rw / max(1.0, float(rh))

    gw, gh = 8, 6
    ref_t = _normalized_vector(
        [float(p) for p in ref_gray.resize((gw, gh), Image.Resampling.BILINEAR).getdata()]
    )
    if not any(ref_t):
        return None, 0.0, []

    mid_sz = 20
    ref_mid = [float(p) for p in ref_gray.resize((mid_sz, mid_sz), Image.Resampling.BILINEAR).getdata()]

    best_overall_score = -1.0
    best_overall_crop: Image.Image | None = None
    best_xforms: list[str] = []

    sus_gray_0 = suspected_img.convert("L")
    for ang in (0, 90, 180, 270):
        sg = sus_gray_0.rotate(ang, expand=True) if ang != 0 else sus_gray_0
        sw, sh = sg.size
        if sw < 48 or sh < 48:
            continue

        # Thumbnail with long edge 160px + 2D Summed Area Table (integral image) for exact area-averaged cell matching
        t_scale = 160.0 / float(max(sw, sh))
        tw = max(24, int(round(sw * t_scale)))
        th = max(24, int(round(sh * t_scale)))
        t_px = [float(p) for p in sg.resize((tw, th), Image.Resampling.BILINEAR).getdata()]
        stride = tw + 1
        sat = [0.0] * ((th + 1) * stride)
        for y in range(th):
            row_sum = 0.0
            src_off = y * tw
            cur_row = (y + 1) * stride
            prev_row = y * stride
            for x in range(tw):
                row_sum += t_px[src_off + x]
                sat[cur_row + x + 1] = sat[prev_row + x + 1] + row_sum

        cand_dims: set[tuple[int, int]] = set()
        for frac in (0.92, 0.85, 0.78, 0.68, 0.56, 0.45, 0.38, 0.32, 0.25, 0.20):
            bh1 = max(14, int(round(th * frac)))
            bw1 = max(14, int(round(bh1 * ar_r)))
            if bw1 <= tw and bh1 <= th:
                cand_dims.add((bw1, bh1))
            bw2 = max(14, int(round(tw * frac)))
            bh2 = max(14, int(round(bw2 / max(0.1, ar_r))))
            if bw2 <= tw and bh2 <= th:
                cand_dims.add((bw2, bh2))

        top_boxes: list[tuple[float, int, int, int, int]] = []
        for bw, bh in sorted(cand_dims, reverse=True):
            sx = max(2, min(bw // 10, max(2, (tw - bw) // 6)))
            sy = max(2, min(bh // 10, max(2, (th - bh) // 6)))
            col_edges = [(c * bw) // gw for c in range(gw + 1)]
            row_edges = [(r * bh) // gh for r in range(gh + 1)]
            for y in range(0, th - bh + 1, sy):
                for x in range(0, tw - bw + 1, sx):
                    vals: list[float] = []
                    for r in range(gh):
                        ry0 = y + row_edges[r]
                        ry1 = y + row_edges[r + 1]
                        r0_off = ry0 * stride
                        r1_off = ry1 * stride
                        dh = max(1, ry1 - ry0)
                        for c in range(gw):
                            cx0 = x + col_edges[c]
                            cx1 = x + col_edges[c + 1]
                            area = dh * max(1, cx1 - cx0)
                            cell_sum = sat[r1_off + cx1] - sat[r0_off + cx1] - sat[r1_off + cx0] + sat[r0_off + cx0]
                            vals.append(cell_sum / area)
                    mean_w = sum(vals) / len(vals)
                    var_w = sum((v - mean_w) ** 2 for v in vals)
                    if var_w < 12.0:
                        continue
                    dot = sum(v * r for v, r in zip(vals, ref_t))
                    sc = dot / math.sqrt(var_w)
                    if sc >= 0.35:
                        top_boxes.append((sc, x, y, x + bw, y + bh))

        if not top_boxes:
            continue

        top_boxes.sort(reverse=True)
        # Keep up to 3 spatially distinct coarse peaks to refine at full resolution
        chosen: list[tuple[float, int, int, int, int]] = []
        for item in top_boxes:
            if all(abs(item[1] - c[1]) > tw * 0.10 or abs(item[2] - c[2]) > th * 0.10 for c in chosen):
                chosen.append(item)
                if len(chosen) >= 3:
                    break

        min_w = max(24, int(sw * 0.12))
        min_h = max(24, int(sh * 0.12))

        def _refine_box(
            bx0: int, by0: int, bx1: int, by1: int, target_sz: int, target_vec: list[float], step_list: list[int]
        ) -> tuple[int, int, int, int, float]:
            cur_sc = _pearson_corr(
                [float(p) for p in sg.crop((bx0, by0, bx1, by1)).resize((target_sz, target_sz), Image.Resampling.BILINEAR).getdata()],
                target_vec,
            )
            for step in step_list:
                improved = True
                iters = 0
                while improved and iters < 6:
                    improved = False
                    iters += 1
                    trials = [
                        (max(0, bx0 - step), by0, bx1, by1),
                        (min(bx1 - min_w, bx0 + step), by0, bx1, by1),
                        (bx0, max(0, by0 - step), bx1, by1),
                        (bx0, min(by1 - min_h, by0 + step), bx1, by1),
                        (bx0, by0, min(sw, bx1 + step), by1),
                        (bx0, by0, max(bx0 + min_w, bx1 - step), by1),
                        (bx0, by0, bx1, min(sh, by1 + step)),
                        (bx0, by0, bx1, max(by0 + min_h, by1 - step)),
                        (min(sw - (bx1 - bx0), bx0 + step), by0, min(sw, bx1 + step), by1),
                        (max(0, bx0 - step), by0, max(bx1 - bx0, bx1 - step), by1),
                        (bx0, min(sh - (by1 - by0), by0 + step), bx1, min(sh, by1 + step)),
                        (bx0, max(0, by0 - step), bx1, max(by1 - by0, by1 - step)),
                    ]
                    for nx0, ny0, nx1, ny1 in trials:
                        if nx1 - nx0 < min_w or ny1 - ny0 < min_h:
                            continue
                        sc = _pearson_corr(
                            [
                                float(p)
                                for p in sg.crop((nx0, ny0, nx1, ny1))
                                .resize((target_sz, target_sz), Image.Resampling.BILINEAR)
                                .getdata()
                            ],
                            target_vec,
                        )
                        if sc > cur_sc + 0.0015:
                            cur_sc = sc
                            bx0, by0, bx1, by1 = nx0, ny0, nx1, ny1
                            improved = True
            return bx0, by0, bx1, by1, cur_sc

        for _, tx0, ty0, tx1, ty1 in chosen:
            x0 = max(0, int(round(tx0 / t_scale)))
            y0 = max(0, int(round(ty0 / t_scale)))
            x1 = min(sw, int(round(tx1 / t_scale)))
            y1 = min(sh, int(round(ty1 / t_scale)))
            if x1 - x0 < 32 or y1 - y0 < 32:
                continue
            init_span = max(x1 - x0, y1 - y0)
            coarse_steps = sorted({max(4, init_span // 12), max(2, init_span // 28)}, reverse=True)
            x0, y0, x1, y1, _ = _refine_box(x0, y0, x1, y1, mid_sz, ref_mid, coarse_steps)
            fine_steps = sorted({max(2, init_span // 60), 4, 2, 1}, reverse=True)
            x0, y0, x1, y1, cur_score = _refine_box(x0, y0, x1, y1, align_sz, ref_vec, fine_steps)
            if cur_score > best_overall_score:
                best_overall_score = cur_score
                best_overall_crop = sg.crop((x0, y0, x1, y1))
                best_xforms = ["screenshot_viewport_localized"] + (["rotated_90n"] if ang != 0 else [])

        # If upright search already achieved near-exact document lock, skip 90/180/270 rotations
        if ang == 0 and best_overall_score >= 0.88:
            break

    return best_overall_crop, best_overall_score, best_xforms


def _fine_align_to_reference_full(
    suspected_img: Image.Image,
    ref_img: Image.Image,
) -> tuple[Image.Image, Image.Image, float, tuple[int, int, int, int], list[str]]:
    """
    Align suspected image (after rotation, tilt, crop, screenshot framing, or perspective skew)
    to reference original image coordinates and return
    (aligned_120_y, aligned_ref_sized_y, sim_score, active_box_20, transforms).
    """
    ref_gray = ref_img.convert("L")
    align_sz = 96
    ref_small = ref_gray.resize((align_sz, align_sz), Image.Resampling.BILINEAR)
    ref_vec = [float(p) for p in ref_small.getdata()]

    transforms: list[str] = []
    # Gather initial candidate views
    candidates: list[tuple[Image.Image, list[str]]] = [(suspected_img, [])]
    trimmed, did_trim = _trim_uniform_borders(suspected_img)
    if did_trim:
        candidates.append((trimmed, ["border_frame_trimmed"]))
        trim_unwarped, trim_did_unwarp = _detect_quad_and_unwarp(trimmed)
        if trim_did_unwarp:
            candidates.append((trim_unwarped, ["border_frame_trimmed", "perspective_unwarped"]))
    unwarped, did_unwarp = _detect_quad_and_unwarp(suspected_img)
    if did_unwarp:
        candidates.append((unwarped, ["perspective_unwarped"]))

    best_score = -1.0
    best_base_angle = 0
    best_tilt = 0.0
    best_view = suspected_img
    best_xforms: list[str] = []

    # 1. Search discrete 90-degree orientations + moderate tilt angles
    if max(ref_vec) - min(ref_vec) < 1.0:
        # Uniform flat reference image: match only comparably uniform images with matching tone & aspect
        ref_mean = sum(ref_vec) / len(ref_vec)
        rw, rh = ref_gray.size
        ar_r = rw / max(1.0, float(rh))
        for view, v_xforms in candidates:
            vg = view.convert("L")
            for base_ang in (0, 90, 180, 270):
                oriented = vg.rotate(base_ang, expand=True) if base_ang != 0 else vg
                ow, oh = oriented.size
                ar_o = ow / max(1.0, float(oh))
                if abs(ar_r - ar_o) > 0.08:
                    continue
                small_px = [float(p) for p in oriented.resize((align_sz, align_sz), Image.Resampling.BILINEAR).getdata()]
                if (max(small_px) - min(small_px)) < 2.5 and abs((sum(small_px) / len(small_px)) - ref_mean) <= 4.0:
                    score = 0.95
                    if score > best_score:
                        best_score = score
                        best_base_angle = base_ang
                        best_view = view
                        best_xforms = list(v_xforms) + (["rotated_90n"] if base_ang != 0 else [])
    else:
        for view, v_xforms in candidates:
            vg = view.convert("L")
            for base_ang in (0, 90, 180, 270):
                oriented = vg.rotate(base_ang, expand=True) if base_ang != 0 else vg
                small = oriented.resize((align_sz, align_sz), Image.Resampling.BILINEAR)
                score = _pearson_corr([float(p) for p in small.getdata()], ref_vec)
                if score > best_score:
                    best_score = score
                    best_base_angle = base_ang
                    best_tilt = 0.0
                    best_view = view
                    best_xforms = list(v_xforms) + (["rotated_90n"] if base_ang != 0 else [])

    # Also test tilt angles (-18..+18 deg) around the best 90-degree orientation
    base_oriented = best_view.convert("L").rotate(best_base_angle, expand=True) if best_base_angle != 0 else best_view.convert("L")
    bg_fill = int(sum(base_oriented.resize((16, 16)).getdata()) / 256)
    best_tilt_score = best_score
    for tilt in (-15, -12, -9, -6, -3, 3, 6, 9, 12, 15):
        rot = base_oriented.rotate(tilt, resample=Image.Resampling.BILINEAR, expand=False, fillcolor=bg_fill)
        small = rot.resize((align_sz, align_sz), Image.Resampling.BILINEAR)
        score = _pearson_corr([float(p) for p in small.getdata()], ref_vec)
        if score > best_tilt_score:
            best_tilt_score = score
            best_tilt = float(tilt)

    if best_tilt != 0.0 and best_tilt_score > best_score + 0.03:
        best_score = best_tilt_score
        for delta in (-2.0, -1.0, -0.5, 0.5, 1.0, 2.0):
            t2 = best_tilt + delta
            rot = base_oriented.rotate(t2, resample=Image.Resampling.BILINEAR, expand=False, fillcolor=bg_fill)
            score = _pearson_corr([float(p) for p in rot.resize((align_sz, align_sz), Image.Resampling.BILINEAR).getdata()], ref_vec)
            if score > best_score:
                best_score = score
                best_tilt = t2
        best_xforms.append("tilt_corrected")
    else:
        best_tilt = 0.0

    # Apply winning rotation + tilt
    aligned_work = base_oriented
    if best_tilt != 0.0:
        aligned_work = base_oriented.rotate(best_tilt, resample=Image.Resampling.BILINEAR, expand=False, fillcolor=bg_fill)

    def _refine_perspective(work_img: Image.Image, init_score: float) -> tuple[Image.Image, float, bool]:
        aw, ah = work_img.size
        work_small = work_img.resize((align_sz, align_sz), Image.Resampling.BILINEAR)
        s_pts = [(0.0, 0.0), (float(align_sz), 0.0), (float(align_sz), float(align_sz)), (0.0, float(align_sz))]
        cur_score = init_score
        changed = False
        for step in (10.0, 5.0, 2.5, 1.2, 0.6, 0.3):
            for c_idx in range(4):
                for dx, dy in ((-step, 0.0), (step, 0.0), (0.0, -step), (0.0, step)):
                    trial = list(s_pts)
                    trial[c_idx] = (trial[c_idx][0] + dx, trial[c_idx][1] + dy)
                    coeffs = _solve_perspective_coeffs([(0, 0), (align_sz, 0), (align_sz, align_sz), (0, align_sz)], trial)
                    if coeffs is None:
                        continue
                    warped = work_small.transform((align_sz, align_sz), Image.Transform.PERSPECTIVE, coeffs, resample=Image.Resampling.BILINEAR)
                    sc = _pearson_corr([float(p) for p in warped.getdata()], ref_vec)
                    if sc > cur_score + 0.001:
                        cur_score = sc
                        s_pts = trial
                        changed = True
        if changed:
            scaled_pts = [(p[0] * aw / align_sz, p[1] * ah / align_sz) for p in s_pts]
            coeffs_full = _solve_perspective_coeffs([(0, 0), (aw, 0), (aw, ah), (0, ah)], scaled_pts)
            if coeffs_full is not None:
                return work_img.transform((aw, ah), Image.Transform.PERSPECTIVE, coeffs_full, resample=Image.Resampling.BILINEAR), cur_score, True
        return work_img, cur_score, False

    # 2. If global alignment < 0.92, check whether the document is embedded inside a larger UI screenshot
    active_box = (0, 0, _SS_GRID_SIZE, _SS_GRID_SIZE)
    rw, rh = ref_gray.size
    did_crop = False
    did_screenshot_loc = False
    if best_score < 0.92 and max(ref_vec) - min(ref_vec) >= 1.0:
        loc_img, loc_score, loc_xforms = _locate_document_in_screenshot(
            suspected_img, ref_gray, ref_vec, align_sz=align_sz
        )
        if loc_img is not None and loc_score >= 0.72 and loc_score > best_score + 0.05:
            best_score = loc_score
            aligned_work = loc_img
            best_xforms = list(loc_xforms)
            did_screenshot_loc = True

    # 3. Check sub-crop alignment (suspected image is a partial crop of ref) if still < 0.92
    if not did_screenshot_loc and best_score < 0.92:
        crop_best_score = best_score + 0.06
        crop_best_box = (0, 0, rw, rh)
        crop_best_view = base_oriented
        crop_best_vec: list[float] | None = None
        did_crop_cand = False
        crop_views: list[Image.Image] = [base_oriented]
        if best_view is not suspected_img:
            raw_gray = suspected_img.convert("L")
            crop_views.append(raw_gray)
            if best_base_angle != 0:
                crop_views.append(raw_gray.rotate(best_base_angle, expand=True))
        for cv in crop_views:
            sus_64 = [float(p) for p in cv.resize((64, 64), Image.Resampling.BILINEAR).getdata()]
            for frac in (0.85, 0.75, 0.65, 0.55):
                cw = max(16, int(round(rw * frac)))
                ch = max(16, int(round(rh * frac)))
                max_x = rw - cw
                max_y = rh - ch
                steps = (0.0, 0.25, 0.5, 0.75, 1.0)
                for sy in steps:
                    for sx in steps:
                        x0 = int(round(max_x * sx))
                        y0 = int(round(max_y * sy))
                        ref_sub = ref_gray.crop((x0, y0, x0 + cw, y0 + ch)).resize((64, 64), Image.Resampling.BILINEAR)
                        sc = _pearson_corr(sus_64, [float(p) for p in ref_sub.getdata()])
                        if sc > crop_best_score:
                            crop_best_score = sc
                            crop_best_box = (x0, y0, x0 + cw, y0 + ch)
                            crop_best_view = cv
                            crop_best_vec = sus_64
                            did_crop_cand = True
        if did_crop_cand and crop_best_vec is not None:
            cx0, cy0, cx1, cy1 = crop_best_box
            cw, ch = cx1 - cx0, cy1 - cy0
            for step_px in (max(2, rw // 24), max(1, rw // 60)):
                for dx, dy in ((-step_px, 0), (step_px, 0), (0, -step_px), (0, step_px)):
                    nx0 = max(0, min(rw - cw, cx0 + dx))
                    ny0 = max(0, min(rh - ch, cy0 + dy))
                    ref_sub = ref_gray.crop((nx0, ny0, nx0 + cw, ny0 + ch)).resize((64, 64), Image.Resampling.BILINEAR)
                    sc = _pearson_corr(crop_best_vec, [float(p) for p in ref_sub.getdata()])
                    if sc > crop_best_score + 0.002:
                        crop_best_score = sc
                        cx0, cy0, cx1, cy1 = nx0, ny0, nx0 + cw, ny0 + ch
            gx0 = int(round((cx0 / float(rw)) * _SS_GRID_SIZE))
            gy0 = int(round((cy0 / float(rh)) * _SS_GRID_SIZE))
            gx1 = min(_SS_GRID_SIZE, max(gx0 + 1, int(round((cx1 / float(rw)) * _SS_GRID_SIZE))))
            gy1 = min(_SS_GRID_SIZE, max(gy0 + 1, int(round((cy1 / float(rh)) * _SS_GRID_SIZE))))
            best_score = crop_best_score
            active_box = (gx0, gy0, gx1, gy1)
            if crop_best_view is not base_oriented:
                best_xforms = [xf for xf in best_xforms if xf not in ("tilt_corrected", "border_frame_trimmed")] + ["cropped_region_aligned"]
            else:
                best_xforms = [xf for xf in best_xforms if xf != "tilt_corrected"] + ["cropped_region_aligned"]
            canvas = ref_gray.copy()
            canvas.paste(crop_best_view.resize((cx1 - cx0, cy1 - cy0), Image.Resampling.BILINEAR), (cx0, cy0))
            aligned_work = canvas
            did_crop = True

    # 4. Try perspective corner refinement when alignment is not yet near-exact (< 0.965) and not cropped/localized
    if not did_crop and not did_screenshot_loc and best_score < 0.965:
        if best_base_angle != 0 and best_score < 0.72:
            upright = best_view.convert("L")
            u_init = _pearson_corr([float(p) for p in upright.resize((align_sz, align_sz), Image.Resampling.BILINEAR).getdata()], ref_vec)
            u_ref, u_score, u_did = _refine_perspective(upright, u_init)
            if u_did and u_score > best_score:
                aligned_work = u_ref
                best_score = u_score
                best_xforms = [xf for xf in best_xforms if xf not in ("rotated_90n", "tilt_corrected")] + ["perspective_refined"]
        if best_score < 0.965 and best_score >= 0.25:
            refined_img, refined_score, did_ref = _refine_perspective(aligned_work, best_score)
            if did_ref:
                aligned_work = refined_img
                best_score = refined_score
                best_xforms.append("perspective_refined")

    if suspected_img.size != ref_img.size and "resized" not in best_xforms:
        best_xforms.append("resized")

    # Deduplicate transformation tags preserving order
    seen: set[str] = set()
    for xf in best_xforms:
        if xf not in seen:
            seen.add(xf)
            transforms.append(xf)

    logger.info(
        "Forensic image alignment completed: sus_size=%s ref_size=%s sim=%.4f transforms=%s",
        suspected_img.size,
        ref_img.size,
        best_score,
        transforms,
    )
    rw, rh = ref_gray.size
    aligned_ref_sized = aligned_work.resize((rw, rh), Image.Resampling.BILINEAR)
    return (
        aligned_work.resize((_CANONICAL_ALIGN_SIZE, _CANONICAL_ALIGN_SIZE), Image.Resampling.BILINEAR),
        aligned_ref_sized,
        best_score,
        active_box,
        transforms,
    )


def _fine_align_to_reference(
    suspected_img: Image.Image,
    ref_img: Image.Image,
) -> tuple[Image.Image, float, tuple[int, int, int, int], list[str]]:
    aligned_120, _, sim, box, transforms = _fine_align_to_reference_full(suspected_img, ref_img)
    return aligned_120, sim, box, transforms


def _extract_photometric_residual_lattice(
    aligned_y_128: Image.Image,
    ref_y_raw: Image.Image,
    active_box: tuple[int, int, int, int],
) -> tuple[list[float], list[int]]:
    """
    Subtract locally fitted gain+bias original reference (a*O + b per 16x16 region)
    to suppress brightness/contrast/lighting changes and return 32x32 lattice residual + active indices.
    """
    sus = [float(p) for p in aligned_y_128.convert("L").getdata()]
    ref_128 = ref_y_raw.convert("L").resize((_CANONICAL_ALIGN_SIZE, _CANONICAL_ALIGN_SIZE), Image.Resampling.BILINEAR)
    ref = [float(p) for p in ref_128.getdata()]

    residual = [0.0] * (_CANONICAL_ALIGN_SIZE * _CANONICAL_ALIGN_SIZE)
    valid_mask = [True] * (_CANONICAL_ALIGN_SIZE * _CANONICAL_ALIGN_SIZE)
    blk = 15
    for by in range(0, _CANONICAL_ALIGN_SIZE, blk):
        for bx in range(0, _CANONICAL_ALIGN_SIZE, blk):
            idxs: list[int] = []
            for dy in range(blk):
                row_off = (by + dy) * _CANONICAL_ALIGN_SIZE + bx
                for dx in range(blk):
                    idxs.append(row_off + dx)
            unclipped = [i for i in idxs if not (sus[i] >= 253.5 and ref[i] > 200.0)]
            if len(unclipped) < 12:
                for i in idxs:
                    residual[i] = 0.0
                    valid_mask[i] = False
                continue
            mr_all = sum(ref[i] for i in idxs) / len(idxs)
            ms_all = sum(sus[i] for i in idxs) / len(idxs)
            vr_all = sum((ref[i] - mr_all) ** 2 for i in idxs)
            vs_all = sum((sus[i] - ms_all) ** 2 for i in idxs)
            if (vs_all / len(idxs)) < 2.0 and (vr_all / len(idxs)) > 25.0:
                # Flat unmapped corner/padding border against textured document -> zero residual noise
                for i in idxs:
                    residual[i] = 0.0
                    valid_mask[i] = False
                continue
            mr = sum(ref[i] for i in unclipped) / len(unclipped)
            ms = sum(sus[i] for i in unclipped) / len(unclipped)
            vr = sum((ref[i] - mr) ** 2 for i in unclipped)
            cov = sum((ref[i] - mr) * (sus[i] - ms) for i in unclipped)
            a = (cov / vr) if vr > 1.0 else 1.0
            a = max(0.25, min(4.0, a))
            b = ms - a * mr
            for i in idxs:
                # Ignore saturated clipped white/black highlights or severe geometric edge outliers (>12)
                if sus[i] >= 253.5 and ref[i] > 200.0:
                    residual[i] = 0.0
                    valid_mask[i] = False
                else:
                    r_val = sus[i] - (a * ref[i] + b)
                    residual[i] = max(-12.0, min(12.0, r_val))

    # Average-pool 120x120 residual cleanly onto 20x20 grid (6x6 pixels per cell)
    scale = _CANONICAL_ALIGN_SIZE // _SS_GRID_SIZE
    lat_res: list[float] = []
    active_indices: list[int] = []
    gx0, gy0, gx1, gy1 = active_box
    for r in range(_SS_GRID_SIZE):
        for c in range(_SS_GRID_SIZE):
            tot = 0.0
            valid_cnt = 0
            for dy in range(scale):
                row_off = (r * scale + dy) * _CANONICAL_ALIGN_SIZE + c * scale
                for dx in range(scale):
                    pos = row_off + dx
                    if valid_mask[pos]:
                        tot += residual[pos]
                        valid_cnt += 1
            lat_res.append((tot / valid_cnt) if valid_cnt > 0 else 0.0)
            if gx0 <= c < gx1 and gy0 <= r < gy1 and valid_cnt >= (scale * scale) // 3:
                active_indices.append(r * _SS_GRID_SIZE + c)
    return lat_res, active_indices


def _horizontal_ink_span(band_l: Image.Image) -> tuple[int, int]:
    """Return tight horizontal [x0, x1] bounds of ink/texture inside a horizontal reference strip."""
    w, h = band_l.size
    if w <= 24 or h <= 2:
        return 0, w
    px = list(band_l.getdata())
    med = sorted(px)[len(px) // 2]
    active_cols: list[int] = []
    for x in range(w):
        col_vals = [abs(px[y * w + x] - med) for y in range(h)]
        if max(col_vals) >= 16:
            active_cols.append(x)
    if len(active_cols) < max(16, w // 10):
        return 0, w
    x0 = max(0, active_cols[0] - 8)
    x1 = min(w, active_cols[-1] + 9)
    return (x0, x1) if (x1 - x0) >= max(24, int(w * 0.28)) else (0, w)


def _find_ink_bbox_crop(gray_img: Image.Image) -> Image.Image | None:
    """Locate the tightest high-contrast text/content block inside a cluttered screenshot."""
    w, h = gray_img.size
    if w < 24 or h < 14:
        return None
    px = list(gray_img.getdata())
    # Estimate dominant background luminance from border pixels
    border: list[int] = []
    for x in range(w):
        border.append(px[x])
        border.append(px[(h - 1) * w + x])
    for y in range(h):
        border.append(px[y * w])
        border.append(px[y * w + (w - 1)])
    border.sort()
    bg = border[len(border) // 2]

    active_rows: list[int] = []
    for y in range(h):
        off = y * w
        row = px[off : off + w]
        if max(abs(p - bg) for p in row) >= 20 or (max(row) - min(row)) >= 24:
            active_rows.append(y)
    if not active_rows:
        return None
    y0 = max(0, active_rows[0] - 6)
    y1 = min(h, active_rows[-1] + 7)
    if y1 - y0 >= h * 0.88:
        return None

    active_cols: list[int] = []
    for x in range(w):
        if any(abs(px[y * w + x] - bg) >= 20 for y in range(y0, y1)):
            active_cols.append(x)
    if not active_cols:
        return None
    x0 = max(0, active_cols[0] - 8)
    x1 = min(w, active_cols[-1] + 9)
    if (x1 - x0) < 20 or (y1 - y0) < 8:
        return None
    return gray_img.crop((x0, y0, x1, y1))


def _extract_band_residual_lattice(
    sus_strip_l: Image.Image,
    ref_strip_l: Image.Image,
    *,
    col_start: int = 0,
    col_end: int = _LINE_SS_GW,
) -> tuple[list[float], list[int]]:
    """
    Compute photometric gain+bias normalized residual between suspected line strip and
    reference strip mapped onto the canonical PGW4 36x3 line spread-spectrum lattice.
    """
    col_start = max(0, min(_LINE_SS_GW - 1, col_start))
    col_end = max(col_start + 1, min(_LINE_SS_GW, col_end))
    sub_gw = col_end - col_start
    tw = max(4, sub_gw * 2)
    th = _LINE_SS_GH * 6  # 18px vertically (3 rows * 6px)

    sus_px = [float(p) for p in sus_strip_l.convert("L").resize((tw, th), Image.Resampling.BILINEAR).getdata()]
    ref_px = [float(p) for p in ref_strip_l.convert("L").resize((tw, th), Image.Resampling.BILINEAR).getdata()]

    residual = [0.0] * (tw * th)
    valid = [True] * (tw * th)
    num_tiles = max(1, min(4, tw // 12))
    tile_w = math.ceil(tw / num_tiles)

    all_unclipped = [i for i in range(tw * th) if not (sus_px[i] >= 253.5 and ref_px[i] > 200.0)]
    global_a = 1.0
    if len(all_unclipped) >= 16:
        g_mr = sum(ref_px[i] for i in all_unclipped) / len(all_unclipped)
        g_ms = sum(sus_px[i] for i in all_unclipped) / len(all_unclipped)
        g_vr = sum((ref_px[i] - g_mr) ** 2 for i in all_unclipped)
        g_cov = sum((ref_px[i] - g_mr) * (sus_px[i] - g_ms) for i in all_unclipped)
        if g_vr / len(all_unclipped) > 12.0:
            global_a = max(0.25, min(4.0, g_cov / g_vr))

    for tx in range(num_tiles):
        x0 = tx * tile_w
        x1 = min(tw, x0 + tile_w)
        idxs = [y * tw + x for y in range(th) for x in range(x0, x1)]
        if not idxs:
            continue
        unclipped = [i for i in idxs if not (sus_px[i] >= 253.5 and ref_px[i] > 200.0)]
        if len(unclipped) < 10:
            for i in idxs:
                valid[i] = False
            continue
        mr = sum(ref_px[i] for i in unclipped) / len(unclipped)
        ms = sum(sus_px[i] for i in unclipped) / len(unclipped)
        vr = sum((ref_px[i] - mr) ** 2 for i in unclipped)
        cov = sum((ref_px[i] - mr) * (sus_px[i] - ms) for i in unclipped)
        a = max(0.25, min(4.0, cov / vr)) if (vr / len(unclipped)) > 16.0 else global_a
        b = ms - a * mr
        for i in idxs:
            if sus_px[i] >= 253.5 and ref_px[i] > 200.0:
                valid[i] = False
            else:
                residual[i] = max(-12.0, min(12.0, sus_px[i] - (a * ref_px[i] + b)))

    lat_full = [0.0] * (_LINE_SS_GW * _LINE_SS_GH)
    active_indices: list[int] = []
    for r in range(_LINE_SS_GH):
        for sc in range(sub_gw):
            tot = 0.0
            vcnt = 0
            for dy in range(6):
                py = r * 6 + dy
                for dx in range(2):
                    px_x = sc * 2 + dx
                    pos = py * tw + px_x
                    if valid[pos]:
                        tot += residual[pos]
                        vcnt += 1
            global_idx = r * _LINE_SS_GW + (col_start + sc)
            if vcnt >= 4:
                lat_full[global_idx] = tot / vcnt
                active_indices.append(global_idx)

    if active_indices:
        mean_r = sum(lat_full[i] for i in active_indices) / len(active_indices)
        for i in active_indices:
            lat_full[i] -= mean_r
    return lat_full, active_indices


def _score_line_candidates(
    lat_full: list[float],
    active_idx: list[int],
    line_records: list[dict[str, Any]],
) -> tuple[list[ImageCandidateScore], float]:
    if len(active_idx) < 36:
        return [], 0.0
    res_sub = [lat_full[i] for i in active_idx]
    scores: list[ImageCandidateScore] = []
    for rec in line_records:
        opx = rec.get("line_opaque_token")
        if not opx:
            continue
        pat = generate_line_ss_lattice(str(opx), _LINE_SS_GW, _LINE_SS_GH)
        pat_sub = [pat[i] for i in active_idx]
        corr = _pearson_corr(res_sub, pat_sub)
        z = corr * math.sqrt(len(active_idx))
        scores.append(
            ImageCandidateScore(
                watermark_id=str(rec.get("watermark_record_id") or rec.get("line_watermark_id") or ""),
                opaque_token=str(opx),
                recipient_id=str(rec["recipient_id"]),
                document_id=str(rec["document_id"]),
                correlation=corr,
                z_score=z,
            )
        )
    ctrl_max_z = 0.0
    for ctrl_i in range(4):
        ctrl_pat = _generate_ss_lattice(f"000000000000000{ctrl_i}", _LINE_SS_GW, domain=b"PG-LCTRL|")[: _LINE_SS_GW * _LINE_SS_GH]
        ctrl_sub = [ctrl_pat[i] for i in active_idx]
        cz = _pearson_corr(res_sub, ctrl_sub) * math.sqrt(len(active_idx))
        if cz > ctrl_max_z:
            ctrl_max_z = cz
    scores.sort(key=lambda s: s.correlation, reverse=True)
    return scores, ctrl_max_z


def _evaluate_multi_line_bands(
    *,
    doc_id: str,
    aligned_full_y: Image.Image,
    ref_img: Image.Image,
    active_box: tuple[int, int, int, int],
    doc_lines: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score every visible registered line band independently against all recipient line tokens."""
    ref_y = ref_img.convert("L")
    rw, rh = ref_y.size
    gx0, gy0, gx1, gy1 = active_box
    x0_frac, y0_frac, x1_frac, y1_frac = gx0 / float(_SS_GRID_SIZE), gy0 / float(_SS_GRID_SIZE), gx1 / float(_SS_GRID_SIZE), gy1 / float(_SS_GRID_SIZE)
    rx0 = max(0, int(round(x0_frac * rw)))
    rx1 = min(rw, max(rx0 + 16, int(round(x1_frac * rw))))
    col_start = max(0, min(_LINE_SS_GW - 1, int(round(x0_frac * _LINE_SS_GW))))
    col_end = max(col_start + 1, min(_LINE_SS_GW, int(round(x1_frac * _LINE_SS_GW))))

    by_line: dict[int, list[dict[str, Any]]] = {}
    for rec in doc_lines:
        by_line.setdefault(int(rec["line_index"]), []).append(rec)

    matched_by_rec: dict[str, list[int]] = {}
    missing_or_invalid: list[int] = []
    line_verdicts: list[dict[str, Any]] = []
    best_line_score: ImageCandidateScore | None = None
    best_line_ctrl_z = 0.0
    best_ctrl_z = 0.0

    for l_idx in sorted(by_line.keys()):
        recs = by_line[l_idx]
        bbox = recs[0].get("band_bbox") or {}
        by0_f = float(bbox.get("y0_frac", 0.0))
        by1_f = float(bbox.get("y1_frac", 0.0))
        if by1_f <= by0_f:
            continue
        overlap = max(0.0, min(y1_frac, by1_f) - max(y0_frac, by0_f))
        if overlap < (by1_f - by0_f) * 0.55:
            continue
        ry0 = max(0, min(rh - 2, int(round(by0_f * rh))))
        ry1 = max(ry0 + 2, min(rh, int(round(by1_f * rh))))
        sus_strip = aligned_full_y.crop((rx0, ry0, rx1, ry1))
        ref_strip = ref_y.crop((rx0, ry0, rx1, ry1))
        lat_full, act_idx = _extract_band_residual_lattice(
            sus_strip, ref_strip, col_start=col_start, col_end=col_end
        )
        sc_list, ctrl_z = _score_line_candidates(lat_full, act_idx, recs)
        if ctrl_z > best_ctrl_z:
            best_ctrl_z = ctrl_z
        if not sc_list:
            continue
        top = sc_list[0]
        runner = sc_list[1] if len(sc_list) > 1 else None
        margin = (top.correlation - runner.correlation) if runner else top.correlation
        strong = (
            top.correlation >= 0.30
            and top.z_score >= 3.0
            and (top.z_score - ctrl_z) >= 1.1
            and (runner is None or margin >= 0.07)
        )
        if strong:
            matched_by_rec.setdefault(top.recipient_id, []).append(l_idx)
            line_verdicts.append(
                {
                    "line_index": l_idx,
                    "recipient_id": top.recipient_id,
                    "opaque_token": top.opaque_token,
                    "correlation": round(top.correlation, 4),
                    "z_score": round(top.z_score, 2),
                }
            )
            if best_line_score is None or top.correlation > best_line_score.correlation:
                best_line_score = top
                best_line_ctrl_z = ctrl_z
        else:
            missing_or_invalid.append(l_idx)

    strong_recs = [rid for rid, lines in matched_by_rec.items() if lines]
    tampering_detected = False
    tampering_reasons: list[str] = []
    if len(strong_recs) > 1:
        tampering_detected = True
        tampering_reasons.append("cross_recipient_line_splice")

    return {
        "matched_by_recipient": matched_by_rec,
        "missing_or_invalid_lines": missing_or_invalid,
        "line_verdicts": line_verdicts,
        "best_line_score": best_line_score,
        "best_line_ctrl_z": best_line_ctrl_z,
        "control_max_z": best_ctrl_z,
        "tampering_detected": tampering_detected,
        "tampering_reasons": tampering_reasons,
        "total_registered_lines": len(by_line),
    }


def _evaluate_single_or_partial_line_strips(
    sus_img: Image.Image,
    *,
    document_originals: list[tuple[str, bytes]],
    candidate_lines_by_doc: dict[str, list[dict[str, Any]]],
) -> ImageAttributionAnalysis | None:
    """
    Search single-line crops, tilted single-line phone photos, and UI screenshots containing
    only a single line against every registered PGW4 band across candidate documents.
    """
    raw_l = sus_img.convert("L")
    views: list[tuple[Image.Image, list[str]]] = [(raw_l, ["single_line_strip"])]
    trimmed, did_trim = _trim_uniform_borders(sus_img)
    if did_trim:
        tl = trimmed.convert("L")
        if tl.size[0] >= 20 and tl.size[1] >= 8:
            views.append((tl, ["single_line_strip", "border_frame_trimmed"]))
            ink = _find_ink_bbox_crop(tl)
            if ink is not None:
                views.append((ink, ["single_line_strip", "border_frame_trimmed", "single_line_ink_localized"]))
    else:
        ink = _find_ink_bbox_crop(raw_l)
        if ink is not None:
            views.append((ink, ["single_line_strip", "single_line_ink_localized"]))

    ref_cache: dict[str, Image.Image] = {}
    band_groups_by_doc: dict[str, dict[int, list[dict[str, Any]]]] = {}
    for doc_id, orig_bytes in document_originals:
        doc_lines = candidate_lines_by_doc.get(doc_id)
        if not doc_lines:
            continue
        ri = _load_canonical_image(orig_bytes)
        if ri is None:
            continue
        ref_cache[doc_id] = ri.convert("L")
        grp: dict[int, list[dict[str, Any]]] = {}
        for rec in doc_lines:
            grp.setdefault(int(rec["line_index"]), []).append(rec)
        band_groups_by_doc[doc_id] = grp

    if not band_groups_by_doc:
        return None

    # Find top candidate (doc_id, line_index, view, rx0, rx1, ry0, ry1, base_angle, vis_corr)
    candidates: list[tuple[float, str, int, Image.Image, list[str], int, int, int, int, int]] = []
    for doc_id, grp in band_groups_by_doc.items():
        ref_y = ref_cache[doc_id]
        rw, rh = ref_y.size
        for l_idx, recs in grp.items():
            bbox = recs[0].get("band_bbox") or {}
            by0_f = float(bbox.get("y0_frac", 0.0))
            by1_f = float(bbox.get("y1_frac", 0.0))
            if by1_f <= by0_f:
                continue
            ry0 = max(0, min(rh - 4, int(round(by0_f * rh))))
            ry1 = max(ry0 + 4, min(rh, int(round(by1_f * rh))))
            full_band = ref_y.crop((0, ry0, rw, ry1))
            ix0, ix1 = _horizontal_ink_span(full_band)
            sub_rects: list[tuple[int, int, int, int]] = [(0, ry0, rw, ry1)]
            if (ix0, ix1) != (0, rw):
                sub_rects.append((ix0, ry0, ix1, ry1))

            for x0, y0, x1, y1 in sub_rects:
                ref_sub = ref_y.crop((x0, y0, x1, y1))
                ref_48 = [float(p) for p in ref_sub.resize((48, 8), Image.Resampling.BILINEAR).getdata()]
                if (max(ref_48) - min(ref_48)) < 2.0:
                    continue
                for view_l, v_xforms in views:
                    vw, vh = view_l.size
                    if vw < vh * 0.7:
                        continue
                    for ang in (0, 180):
                        v_use = view_l.rotate(180) if ang == 180 else view_l
                        v_48 = [float(p) for p in v_use.resize((48, 8), Image.Resampling.BILINEAR).getdata()]
                        vc = _pearson_corr(v_48, ref_48)
                        if vc >= 0.56:
                            xf = list(v_xforms) + (["rotated_180"] if ang == 180 else [])
                            candidates.append((vc, doc_id, l_idx, v_use, xf, x0, y0, x1, y1, ang))

    if not candidates:
        # Retry with coarse de-tilt angles (-6..-2.5, +2.5..+6) for tilted single-line phone photos/crops
        def _crop_flat_rows(im_l: Image.Image, fill_val: int) -> Image.Image:
            rw, rh = im_l.size
            if rh <= 16:
                return im_l
            px = list(im_l.getdata())
            top = 0
            while top < rh - 10:
                row = px[top * rw : (top + 1) * rw]
                if max(abs(v - fill_val) for v in row) <= 2:
                    top += 1
                else:
                    break
            bot = rh
            while bot > top + 10:
                row = px[(bot - 1) * rw : bot * rw]
                if max(abs(v - fill_val) for v in row) <= 2:
                    bot -= 1
                else:
                    break
            if (bot - top) < rh and (bot - top) >= 10:
                return im_l.crop((0, top, rw, bot))
            return im_l

        tilt_views: list[tuple[Image.Image, Image.Image, list[str], float]] = []
        for view_l, v_xforms in views[:2]:
            bg_est = int(sorted(view_l.getdata())[len(list(view_l.getdata())) // 2])
            for td in (-5.0, -2.5, 2.5, 5.0):
                rot_v = _crop_flat_rows(
                    view_l.rotate(td, resample=Image.Resampling.BILINEAR, expand=False, fillcolor=bg_est),
                    bg_est,
                )
                tilt_views.append(
                    (
                        view_l,
                        rot_v,
                        list(v_xforms) + ["tilt_corrected"],
                        td,
                    )
                )
        for doc_id, grp in band_groups_by_doc.items():
            ref_y = ref_cache[doc_id]
            rw, rh = ref_y.size
            for l_idx, recs in grp.items():
                bbox = recs[0].get("band_bbox") or {}
                by0_f = float(bbox.get("y0_frac", 0.0))
                by1_f = float(bbox.get("y1_frac", 0.0))
                if by1_f <= by0_f:
                    continue
                ry0 = max(0, min(rh - 4, int(round(by0_f * rh))))
                ry1 = max(ry0 + 4, min(rh, int(round(by1_f * rh))))
                full_band = ref_y.crop((0, ry0, rw, ry1))
                ix0, ix1 = _horizontal_ink_span(full_band)
                sub_rects = [(0, ry0, rw, ry1)]
                if (ix0, ix1) != (0, rw):
                    sub_rects.append((ix0, ry0, ix1, ry1))
                for x0, y0, x1, y1 in sub_rects:
                    ref_48 = [
                        float(p)
                        for p in ref_y.crop((x0, y0, x1, y1)).resize((48, 8), Image.Resampling.BILINEAR).getdata()
                    ]
                    if (max(ref_48) - min(ref_48)) < 2.0:
                        continue
                    for raw_v, tv, t_xforms, td in tilt_views:
                        v_48 = [float(p) for p in tv.resize((48, 8), Image.Resampling.BILINEAR).getdata()]
                        vc = _pearson_corr(v_48, ref_48)
                        if vc >= 0.56:
                            candidates.append((vc, doc_id, l_idx, raw_v, t_xforms, x0, y0, x1, y1, td))
    if not candidates:
        return None

    candidates.sort(key=lambda t: t[0], reverse=True)
    # Deduplicate by (doc_id, line_index) and refine top 2 visual matches
    best_overall_result: ImageAttributionAnalysis | None = None
    best_overall_z = -999.0
    tried_keys: set[tuple[str, int]] = set()

    for vc, doc_id, l_idx, v_use, xf, x0, y0, x1, y1, coarse_ang in candidates:
        if (doc_id, l_idx) in tried_keys:
            continue
        tried_keys.add((doc_id, l_idx))
        if len(tried_keys) > 4:
            break

        ref_y = ref_cache[doc_id]
        rw, rh = ref_y.size
        recs = band_groups_by_doc[doc_id][l_idx]

        # Single-pass tilt refinement around coarse_ang (-5..+5 or fine delta) and vertical band edge (-3..+3 px)
        bg_val = int(sorted(v_use.getdata())[len(list(v_use.getdata())) // 2])
        ref_base = ref_y.crop((x0, y0, x1, y1))
        ref_base_vec = [float(p) for p in ref_base.resize((48, 12), Image.Resampling.BILINEAR).getdata()]
        def _rot_and_trim(img_src: Image.Image, angle_val: float) -> Image.Image:
            if angle_val == 0.0:
                return img_src
            r_img = img_src.rotate(angle_val, resample=Image.Resampling.BILINEAR, expand=False, fillcolor=bg_val)
            rw2, rh2 = r_img.size
            if rh2 <= 16:
                return r_img
            px2 = list(r_img.getdata())
            top2 = 0
            while top2 < rh2 - 10 and max(abs(v - bg_val) for v in px2[top2 * rw2 : (top2 + 1) * rw2]) <= 2:
                top2 += 1
            bot2 = rh2
            while bot2 > top2 + 10 and max(abs(v - bg_val) for v in px2[(bot2 - 1) * rw2 : bot2 * rw2]) <= 2:
                bot2 -= 1
            return r_img.crop((0, top2, rw2, bot2)) if (bot2 - top2) < rh2 and (bot2 - top2) >= 10 else r_img

        best_strip = (
            _rot_and_trim(v_use, float(coarse_ang))
            if coarse_ang in (-5.0, -2.5, 2.5, 5.0)
            else v_use
        )
        best_ref_strip = ref_base
        best_vis = _pearson_corr([float(p) for p in best_strip.resize((48, 12), Image.Resampling.BILINEAR).getdata()], ref_base_vec)
        used_tilt = coarse_ang in (-5.0, -2.5, 2.5, 5.0)
        best_ry0, best_ry1 = y0, y1

        tilt_offsets = (-1.0, 1.0) if used_tilt else (-5.0, -2.5, 0.0, 2.5, 5.0)
        base_ang_f = float(coarse_ang) if used_tilt else 0.0
        for d_ang in tilt_offsets:
            total_a = base_ang_f + d_ang
            cand_v = _rot_and_trim(v_use, total_a)
            sc = _pearson_corr([float(p) for p in cand_v.resize((48, 12), Image.Resampling.BILINEAR).getdata()], ref_base_vec)
            if sc > best_vis + (0.02 if not used_tilt else 0.03):
                best_vis = sc
                best_strip = cand_v
                used_tilt = True

        for dy0 in (-3, -1, 0, 1, 3):
            for dy1 in (-3, -1, 0, 1, 3):
                ny0 = max(0, min(rh - 4, y0 + dy0))
                ny1 = max(ny0 + 4, min(rh, y1 + dy1))
                rs = ref_y.crop((x0, ny0, x1, ny1))
                sc = _pearson_corr(
                    [float(p) for p in best_strip.resize((48, 12), Image.Resampling.BILINEAR).getdata()],
                    [float(p) for p in rs.resize((48, 12), Image.Resampling.BILINEAR).getdata()],
                )
                if sc > best_vis + 0.005:
                    best_vis = sc
                    best_ref_strip = rs
                    best_ry0, best_ry1 = ny0, ny1

        col_start = max(0, min(_LINE_SS_GW - 1, int(round((x0 / float(rw)) * _LINE_SS_GW))))
        col_end = max(col_start + 1, min(_LINE_SS_GW, int(round((x1 / float(rw)) * _LINE_SS_GW))))
        lat_full, act_idx = _extract_band_residual_lattice(
            best_strip, best_ref_strip, col_start=col_start, col_end=col_end
        )
        scores, ctrl_max_z = _score_line_candidates(lat_full, act_idx, recs)
        final_xf = list(xf)
        if used_tilt and "tilt_corrected" not in final_xf:
            final_xf.append("tilt_corrected")
        if sus_img.size != ref_y.size and "resized" not in final_xf:
            final_xf.append("resized")

        top = scores[0] if scores else None
        runner = scores[1] if len(scores) > 1 else None
        top_z = top.z_score if top else -999.0
        strong = bool(
            top is not None
            and top.correlation >= 0.30
            and top.z_score >= 2.95
            and (top.z_score - ctrl_max_z) >= 1.25
            and (runner is None or (top.correlation - runner.correlation) >= 0.08)
        )
        vis_hi = _pearson_corr(
            [float(p) for p in best_strip.resize((64, 16), Image.Resampling.BILINEAR).getdata()],
            [float(p) for p in best_ref_strip.resize((64, 16), Image.Resampling.BILINEAR).getdata()],
        )
        bw, bh = best_strip.size
        mid_crop = best_strip.crop((max(0, bw // 5), max(0, bh // 3), max(2, (bw * 4) // 5), max(2, (bh * 2) // 3)))
        mid_px = list(mid_crop.getdata())
        ref_bw, ref_bh = best_ref_strip.size
        ref_mid_px = list(best_ref_strip.crop((max(0, ref_bw // 5), max(0, ref_bh // 3), max(2, (ref_bw * 4) // 5), max(2, (ref_bh * 2) // 3))).getdata())
        has_flat_box_mismatch = (mid_px and ref_mid_px and (max(mid_px) - min(mid_px)) < 12 and (max(ref_mid_px) - min(ref_mid_px)) > 40)
        if not strong and (vis_hi < 0.78 or has_flat_box_mismatch):
            continue
        details = {
            "mode": "single_line_image",
            "matched_line_indices": [l_idx] if strong else [],
            "authenticated_lines": (
                [
                    {
                        "line_index": l_idx,
                        "recipient_id": top.recipient_id,
                        "opaque_token": top.opaque_token,
                        "correlation": round(top.correlation, 4),
                        "z_score": round(top.z_score, 2),
                    }
                ]
                if strong and top is not None
                else []
            ),
            "missing_or_invalid_lines": [] if strong else [l_idx],
            "total_registered_lines": len(band_groups_by_doc[doc_id]),
            "insufficient_evidence": not strong,
            "tampering_detected": False,
            "tampering_reasons": [],
            "aligned_band_rect": [x0, best_ry0, x1, best_ry1],
        }
        analysis = ImageAttributionAnalysis(
            document_matched=True,
            document_similarity=best_vis,
            matched_document_id=doc_id,
            transformations_detected=final_xf,
            best_score=top,
            runner_up_score=runner,
            all_scores=scores,
            control_max_z=ctrl_max_z,
            line_match_details=details,
        )
        if top_z > best_overall_z:
            best_overall_z = top_z
            best_overall_result = analysis
        if strong:
            return analysis

    return best_overall_result


def evaluate_suspected_image_against_candidates(
    suspected_bytes: bytes,
    *,
    document_originals: list[tuple[str, bytes]],
    candidate_watermarks_by_doc: dict[str, list[dict[str, Any]]],
    candidate_lines_by_doc: dict[str, list[dict[str, Any]]] | None = None,
) -> ImageAttributionAnalysis:
    """
    Full photographic & pixel-domain attribution pipeline:
    1) Identify candidate original document visually across rotations/crops/perspective.
    2) Retrieve EVERY registered recipient watermark & line-level token for that document.
    3) Align suspected image geometrically & photometrically against the original.
    4) Score document-level AND per-line spread-spectrum lattices, including single-line
       cropped screenshots/photos and cross-recipient splice tamper checks.
    """
    sus_img = _load_canonical_image(suspected_bytes)
    if sus_img is None:
        return ImageAttributionAnalysis(
            document_matched=False,
            document_similarity=0.0,
            matched_document_id=None,
            transformations_detected=[],
            best_score=None,
            runner_up_score=None,
        )

    best_doc_id: str | None = None
    best_doc_sim = -1.0
    best_aligned_img: Image.Image | None = None
    best_aligned_full: Image.Image | None = None
    best_ref_img: Image.Image | None = None
    best_box = (0, 0, _SS_GRID_SIZE, _SS_GRID_SIZE)
    best_xforms: list[str] = []

    for doc_id, orig_bytes in document_originals:
        ref_img = _load_canonical_image(orig_bytes)
        if ref_img is None:
            continue
        aligned, aligned_full, sim, box, xforms = _fine_align_to_reference_full(sus_img, ref_img)
        if sim > best_doc_sim:
            best_doc_sim = sim
            best_doc_id = doc_id
            best_aligned_img = aligned
            best_aligned_full = aligned_full
            best_ref_img = ref_img
            best_box = box
            best_xforms = xforms

    # Try single-line / sub-50% strip verification if global document alignment failed or is weak
    if candidate_lines_by_doc and (best_doc_id is None or best_doc_sim < 0.78):
        line_hit = _evaluate_single_or_partial_line_strips(
            sus_img,
            document_originals=document_originals,
            candidate_lines_by_doc=candidate_lines_by_doc,
        )
        if line_hit is not None:
            line_ok = bool(
                line_hit.best_score is not None
                and line_hit.best_score.correlation >= 0.30
                and line_hit.best_score.z_score >= 2.95
                and not line_hit.line_match_details.get("insufficient_evidence")
            )
            if line_ok or best_doc_id is None or best_doc_sim < 0.60:
                return line_hit

    if best_doc_id is None or best_aligned_img is None or best_ref_img is None or best_doc_sim < 0.60:
        return ImageAttributionAnalysis(
            document_matched=False,
            document_similarity=max(0.0, best_doc_sim),
            matched_document_id=None,
            transformations_detected=best_xforms,
            best_score=None,
            runner_up_score=None,
        )

    # Extract document-level residual and correlate against EVERY recipient watermark for best_doc_id
    lat_res, active_idx = _extract_photometric_residual_lattice(best_aligned_img, best_ref_img, best_box)
    if len(active_idx) < 64:
        return ImageAttributionAnalysis(
            document_matched=True,
            document_similarity=best_doc_sim,
            matched_document_id=best_doc_id,
            transformations_detected=best_xforms + ["insufficient_crop_area"],
            best_score=None,
            runner_up_score=None,
        )

    res_sub = [lat_res[i] for i in active_idx]
    scores: list[ImageCandidateScore] = []
    for wm in candidate_watermarks_by_doc.get(best_doc_id, []):
        opx = wm.get("opaque_token")
        if not opx:
            continue
        pat = _generate_ss_lattice(str(opx), _SS_GRID_SIZE)
        pat_sub = [pat[i] for i in active_idx]
        corr = _pearson_corr(res_sub, pat_sub)
        z = corr * math.sqrt(len(active_idx))
        scores.append(
            ImageCandidateScore(
                watermark_id=str(wm["watermark_id"]),
                opaque_token=str(opx),
                recipient_id=str(wm["recipient_id"]),
                document_id=best_doc_id,
                correlation=corr,
                z_score=z,
            )
        )

    # Also measure 4 random orthogonal control patterns to ensure noise floor sanity
    ctrl_max_z = 0.0
    for ctrl_i in range(4):
        ctrl_pat = _generate_ss_lattice(f"000000000000000{ctrl_i}", _SS_GRID_SIZE, domain=b"PG-CTRL|")
        ctrl_sub = [ctrl_pat[i] for i in active_idx]
        cz = _pearson_corr(res_sub, ctrl_sub) * math.sqrt(len(active_idx))
        if cz > ctrl_max_z:
            ctrl_max_z = cz

    scores.sort(key=lambda s: s.correlation, reverse=True)

    # Multi-line PGW4 band verification & cross-recipient splice detection
    line_details: dict[str, Any] = {}
    doc_lines = (candidate_lines_by_doc or {}).get(best_doc_id)
    if doc_lines and best_aligned_full is not None:
        ml = _evaluate_multi_line_bands(
            doc_id=best_doc_id,
            aligned_full_y=best_aligned_full,
            ref_img=best_ref_img,
            active_box=best_box,
            doc_lines=doc_lines,
        )
        matched_by_rec: dict[str, list[int]] = ml["matched_by_recipient"]
        best_doc_rec = scores[0].recipient_id if scores else None
        matched_lines_for_top = matched_by_rec.get(best_doc_rec, []) if best_doc_rec else []
        line_details = {
            "mode": "multi_line_image",
            "matched_line_indices": matched_lines_for_top,
            "authenticated_lines": ml["line_verdicts"],
            "missing_or_invalid_lines": ml["missing_or_invalid_lines"],
            "total_registered_lines": ml["total_registered_lines"],
            "tampering_detected": ml["tampering_detected"],
            "tampering_reasons": ml["tampering_reasons"],
            "matched_by_recipient": {k: len(v) for k, v in matched_by_rec.items()},
        }
        # Boost fallback when full doc signal was borderline but consistent lines verified a single recipient
        if not ml["tampering_detected"] and len(matched_by_rec) == 1 and scores:
            only_rec = next(iter(matched_by_rec))
            if (scores[0].correlation < 0.28 or scores[0].z_score < 3.4) and ml["best_line_score"] is not None:
                best_ls = ml["best_line_score"]
                if best_ls.recipient_id == only_rec:
                    # Synthesize aggregate winner from authenticated lines when doc grid diluted partial crop
                    scores = [best_ls] + [s for s in scores if s.recipient_id != only_rec]
                    ctrl_max_z = float(ml.get("best_line_ctrl_z") or ml["control_max_z"])

    return ImageAttributionAnalysis(
        document_matched=True,
        document_similarity=best_doc_sim,
        matched_document_id=best_doc_id,
        transformations_detected=best_xforms,
        best_score=scores[0] if scores else None,
        runner_up_score=scores[1] if len(scores) > 1 else None,
        all_scores=scores,
        control_max_z=ctrl_max_z,
        line_match_details=line_details,
    )


def _derive_forensic_ref_key(document_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"pg-forensic-ref-v1",
        info=f"doc:{document_id}".encode("utf-8"),
    ).derive(settings.watermark_hmac_secret.encode("utf-8"))


def _render_pdf_text_forensic_ref(raw_bytes: bytes) -> list[bytes]:
    """Render compact grayscale reference image for text-only PDFs aligned with PGW4 PDF bands."""
    text_lines = _extract_pdf_text_lines(raw_bytes)
    if not text_lines:
        return []
    im = Image.new("L", (480, 621), 255)
    draw = ImageDraw.Draw(im)
    try:
        font = ImageFont.truetype("arial.ttf", 14)
    except Exception:
        font = ImageFont.load_default()
    count = max(4, min(12, len(text_lines)))
    band_h = 533.0 / float(count)
    for r_idx in range(min(count, len(text_lines))):
        y_px = int(round(41.0 + r_idx * band_h + band_h * 0.25))
        draw.text((28, y_px), text_lines[r_idx][:90], fill=20, font=font)
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return [buf.getvalue()]


def build_encrypted_forensic_references(
    raw_bytes: bytes,
    *,
    file_extension: str,
    document_id: str,
) -> bytes | None:
    """
    Build an AES-256-GCM encrypted canonical grayscale alignment reference for leak attribution
    so original plaintext files can still be deleted immediately after distribution.
    """
    ext = file_extension.lower().lstrip(".")
    if ext in ("png", "jpg", "jpeg"):
        source_imgs = [raw_bytes]
    elif ext in ("docx", "pdf", "xlsx", "pptx"):
        source_imgs = extract_embedded_images_from_document(raw_bytes, file_extension=ext)
        if ext == "pdf" and not source_imgs:
            source_imgs = _render_pdf_text_forensic_ref(raw_bytes)
    else:
        return None

    refs_b64: list[str] = []
    for img_bytes in source_imgs[:8]:
        im = _load_canonical_image(img_bytes)
        if im is None:
            continue
        gray = im.convert("L")
        w, h = gray.size
        max_dim = 640
        if max(w, h) > max_dim:
            scale = max_dim / float(max(w, h))
            gray = gray.resize(
                (max(8, int(round(w * scale))), max(8, int(round(h * scale)))),
                Image.Resampling.BILINEAR,
            )
        buf = io.BytesIO()
        gray.save(buf, format="PNG")
        refs_b64.append(base64.b64encode(buf.getvalue()).decode("ascii"))

    if not refs_b64:
        return None

    payload = json.dumps({"v": 1, "refs": refs_b64}, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(12)
    key = _derive_forensic_ref_key(document_id)
    ct = AESGCM(key).encrypt(nonce, payload, document_id.encode("utf-8"))
    return b"PGFR1" + nonce + ct


def decrypt_forensic_references(blob: bytes, *, document_id: str) -> list[bytes]:
    """Decrypt canonical grayscale alignment references inside admin leak investigation."""
    if not blob.startswith(b"PGFR1") or len(blob) <= 17:
        return []
    nonce = blob[5:17]
    ct = blob[17:]
    try:
        key = _derive_forensic_ref_key(document_id)
        pt = AESGCM(key).decrypt(nonce, ct, document_id.encode("utf-8"))
        data = json.loads(pt.decode("utf-8"))
        return [base64.b64decode(item) for item in data.get("refs", []) if isinstance(item, str)]
    except Exception:
        return []
