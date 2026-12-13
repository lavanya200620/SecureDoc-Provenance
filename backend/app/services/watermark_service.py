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
from PIL import Image, ImageChops, ImageEnhance, ImageFilter, ImageOps

from app.core.config import settings

logger = logging.getLogger("provenance_guard.forensic_watermark")

WATERMARK_SUPPORTED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "docx", "txt"}
WATERMARK_VERSION = "3.1"
WATERMARK_MAC_BITS = 128
LEGACY_PGW3_MAC_BITS = 32

# Legacy V1/V2 regexes preserved solely for verifying historical pre-V3 artifacts
_LEGACY_TOKEN_RE = re.compile(rb"MPGWM1\.([A-Za-z0-9_-]+)\.([0-9a-f]{32})")
# Match current 32-hex (128-bit), legacy 8-hex (32-bit), or altered MAC lengths after PGW3.<16hex>.
_PGW3_TEXT_RE = re.compile(rb"PGW3\.([0-9a-f]{16})\.([0-9a-fA-F]{1,64})")
_PGW3_PDF_COMMENT_RE = re.compile(rb"%PG-WM3:([0-9a-f]{16})\.([0-9a-fA-F]{1,64})")

_ZW_START = "\u2060"
_ZW_ZERO = "\u200b"
_ZW_ONE = "\u200c"
_FRAME_MAGIC = b"PG"
_FRAME_BITS_128 = 208
_FRAME_BITS_LEGACY_32 = 112
_SS_GRID_SIZE = 20
_CANONICAL_ALIGN_SIZE = 120


class CorruptedDocumentError(Exception):
    """Raised when a supported format fails basic container structure checks."""


@dataclass(frozen=True)
class WatermarkEmbedResult:
    supported: bool
    status: str  # EMBEDDED | UNAVAILABLE
    algorithm: str
    derivative_bytes: bytes
    opaque_token: str | None = None
    perceptual_hash: str | None = None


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


def _generate_ss_lattice(seed_hex: str, size: int = _SS_GRID_SIZE, domain: bytes = b"PG-IMG-SS|") -> list[float]:
    """Generate a deterministic zero-mean +-1 orthogonal spread-spectrum lattice."""
    raw_chips: list[float] = []
    counter = 0
    needed = size * size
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

def _embed_image_invisible(raw_bytes: bytes, *, ext: str, token: str, opaque_hex: str) -> bytes | None:
    """
    Embed a dual invisible recipient-specific forensic signal directly into luminance pixels:
    1) Smooth 32x32 zero-mean band-limited spread-spectrum pattern W_i (resilient to resize,
       JPEG compression, blur, brightness/contrast shifts, screenshots & perspective photos).
    2) Redundant 112-bit differential block-QIM payload (blind recovery without original file).
    Never renders visible text or embeds PII/recipient IDs.
    """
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
    edges = y_band.filter(ImageFilter.FIND_EDGES).filter(ImageFilter.BoxBlur(2))
    edge_px = list(edges.getdata())

    # 2. Upsample 32x32 orthogonal spread-spectrum pattern cleanly using bilinear interpolation
    lattice = _generate_ss_lattice(opaque_hex, _SS_GRID_SIZE)
    lat_u8 = [max(0, min(255, int(round(128 + c * 64.0)))) for c in lattice]
    lat_img = Image.new("L", (_SS_GRID_SIZE, _SS_GRID_SIZE))
    lat_img.putdata(lat_u8)
    upsampled_ss = lat_img.resize((w, h), Image.Resampling.BILINEAR)
    ss_px = list(upsampled_ss.getdata())

    y_float = [float(v) for v in y_px]
    for idx in range(w * h):
        ss_val = (ss_px[idx] - 128.0) / 64.0  # approx [-1, +1]
        activity = min(1.0, edge_px[idx] / 48.0)
        amp = 4.2 + 3.2 * activity
        y_float[idx] = max(0.0, min(255.0, y_float[idx] + ss_val * amp))

    # 3. Redundant Blind 208-bit (128-bit HMAC) Differential Macro-Block QIM in complementary sub-quadrants
    #    Orthogonal to smooth spread-spectrum lattice (sum over each block is zero).
    bits = _bytes_to_bits(pack_opaque_frame(opaque_hex))  # 208 bits
    block_size = 8 if ((w // 8) * (h // 8) >= len(bits)) else 4
    cols = w // block_size
    rows = h // block_size
    half = block_size // 2
    if cols * rows >= len(bits):
        target_diff = 9.0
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

def _embed_pdf_invisible(raw_bytes: bytes, *, token: str, opaque_hex: str) -> bytes:
    """
    Embed recipient-specific invisible forensic watermarks into PDF:
    - Real PDFs (containing %%EOF and /Type /Page): appends a standard PDF Incremental Update
      injecting an imperceptible low-alpha (ca=0.018) spatial lattice on every page plus
      compressed opaque PGW3 token comment so both direct PDF extraction AND screenshots/photos
      retain recipient-specific signals while text & printing remain visually unchanged.
    - Minimal single-line synthetic PDFs: appends opaque PDF comment %PG-WM3:<opaque>.<mac>.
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

    # Fallback cleanly for synthetic minimal test PDFs or compressed-xref PDFs
    if not startxref_matches or not valid_pages or b"/Type /XRef" in raw_bytes or b"/Type/XRef" in raw_bytes:
        return raw_bytes + comment_marker

    prev_xref = int(startxref_matches[-1].group(1))
    # Build imperceptible spatial vector stream derived from recipient's 32x32 lattice
    lattice = _generate_ss_lattice(opaque_hex, _SS_GRID_SIZE)
    gs_obj_num = max_obj_num + 1
    next_obj_num = max_obj_num + 2

    # Build vector cells in normalized unit square scaled to typical 612x792 page coordinates
    # Only shade positive lattice cells with ca=0.018 gray tint (~4 luminance steps -> invisible)
    draw_cmds = [f"%PG-WM3:{opaque_part}", "q", "/PGWMGS gs", "0.25 0.35 0.55 rg"]
    cell_w = 612.0 / _SS_GRID_SIZE
    cell_h = 792.0 / _SS_GRID_SIZE
    for r in range(_SS_GRID_SIZE):
        for c in range(_SS_GRID_SIZE):
            if lattice[r * _SS_GRID_SIZE + c] > 0:
                x = c * cell_w
                y = ( _SS_GRID_SIZE - 1 - r ) * cell_h
                draw_cmds.append(f"{x:.1f} {y:.1f} {cell_w:.1f} {cell_h:.1f} re f")
    draw_cmds.append("Q")
    stream_raw = ("\n".join(draw_cmds)).encode("ascii")
    stream_comp = zlib.compress(stream_raw)

    chunks: list[bytes] = []
    if not raw_bytes.endswith(b"\n"):
        chunks.append(b"\n")

    offsets: dict[int, int] = {}
    base_len = len(raw_bytes) + sum(len(c) for c in chunks)

    # ExtGState object
    offsets[gs_obj_num] = base_len
    gs_obj = f"{gs_obj_num} 0 obj\n<< /Type /ExtGState /ca 0.018 /CA 0.018 >>\nendobj\n".encode("ascii")
    chunks.append(gs_obj)

    # Shared overlay stream object
    stream_obj_num = next_obj_num
    next_obj_num += 1
    offsets[stream_obj_num] = len(raw_bytes) + sum(len(c) for c in chunks)
    stream_hdr = (
        f"{stream_obj_num} 0 obj\n<< /Length {len(stream_comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
    )
    chunks.extend([stream_hdr, stream_comp, b"\nendstream\nendobj\n"])

    # Update each page object to append stream_obj_num and ensure /ExtGState << /PGWMGS gs_obj_num 0 R >>
    for p_num, p_body in valid_pages:
        updated_body = p_body
        # Append stream to /Contents
        arr_m = re.search(rb"/Contents\s*\[([^\]]*)\]", updated_body)
        ref_m = re.search(rb"/Contents\s+(\d+)\s+(\d+)\s+R", updated_body)
        if arr_m:
            new_arr = arr_m.group(1).strip() + f" {stream_obj_num} 0 R".encode("ascii")
            updated_body = (
                updated_body[: arr_m.start(1)] + new_arr + updated_body[arr_m.end(1) :]
            )
        elif ref_m:
            orig_ref = f"{ref_m.group(1).decode('ascii')} {ref_m.group(2).decode('ascii')} R"
            updated_body = (
                updated_body[: ref_m.start()]
                + f"/Contents [{orig_ref} {stream_obj_num} 0 R]".encode("ascii")
                + updated_body[ref_m.end() :]
            )
        else:
            continue

        # Inject /PGWMGS into /Resources /ExtGState if Resources is inline dict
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

    # Preserve /Root reference from last trailer
    root_m = re.findall(rb"/Root\s+\d+\s+\d+\s+R", raw_bytes)
    root_entry = root_m[-1].decode("ascii") if root_m else "/Root 1 0 R"
    trailer = (
        f"trailer\n<< /Size {total_size} {root_entry} /Prev {prev_xref} >>\n"
        f"%PG-WM3:{opaque_part}\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii")
    return raw_bytes + b"".join(chunks) + b"".join(xref_lines) + trailer


def _encode_bits_zerowidth(frame: bytes) -> str:
    bits = _bytes_to_bits(frame)
    return _ZW_START + "".join(_ZW_ONE if b else _ZW_ZERO for b in bits) + _ZW_START


def _extract_bits_zerowidth(text: str) -> tuple[bool, bool, str | None, int]:
    """
    Extract zero-width Unicode binary frames from UTF-8 text / DOCX XML.
    Searches 208-bit (128-bit HMAC) frames first, then falls back to legacy 112-bit (32-bit HMAC).
    """
    for frame_bits, allow_legacy in ((_FRAME_BITS_128, False), (_FRAME_BITS_LEGACY_32, True)):
        pattern = (
            re.escape(_ZW_START)
            + r"(["
            + re.escape(_ZW_ZERO)
            + re.escape(_ZW_ONE)
            + r"]{"
            + str(frame_bits)
            + r"})"
            + re.escape(_ZW_START)
        )
        for m in re.finditer(pattern, text):
            seq = m.group(1)
            bits = [1 if ch == _ZW_ONE else 0 for ch in seq]
            magic_ok, hmac_ok, opaque_hex, mac_bits = unpack_opaque_frame_details(
                _bits_to_bytes(bits),
                allow_legacy=allow_legacy,
            )
            if magic_ok:
                return True, hmac_ok, opaque_hex, (mac_bits or frame_bits)
    # Unframed fallback (in case copy/paste trimmed boundary U+2060)
    zw_only = "".join(ch for ch in text if ch in (_ZW_ZERO, _ZW_ONE))
    for frame_bits, allow_legacy in ((_FRAME_BITS_128, False), (_FRAME_BITS_LEGACY_32, True)):
        for i in range(0, max(0, len(zw_only) - frame_bits + 1)):
            chunk = zw_only[i : i + frame_bits]
            bits = [1 if ch == _ZW_ONE else 0 for ch in chunk]
            magic_ok, hmac_ok, opaque_hex, mac_bits = unpack_opaque_frame_details(
                _bits_to_bytes(bits),
                allow_legacy=allow_legacy,
            )
            if magic_ok and hmac_ok:
                return True, True, opaque_hex, mac_bits
    return False, False, None, 0


def _pgw3_result(
    *,
    found: bool,
    hmac_valid: bool,
    opaque_token: str | None,
    mac_bits: int,
    algorithm: str,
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
                "v": 3,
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
    )


def _embed_txt_invisible(raw_bytes: bytes, *, opaque_hex: str) -> bytes:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorruptedDocumentError("TXT file is not valid UTF-8.") from exc
    zw_payload = _encode_bits_zerowidth(pack_opaque_frame(opaque_hex))
    # Append trailing zero-width Unicode frame so visible text stays contiguous and unchanged
    return (text + zw_payload).encode("utf-8")


def _embed_docx_invisible(raw_bytes: bytes, *, token: str, opaque_hex: str) -> bytes:
    try:
        zin = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise CorruptedDocumentError("Invalid DOCX archive.") from exc

    with zin:
        names = zin.namelist()
        if "word/document.xml" not in names:
            raise CorruptedDocumentError("DOCX missing word/document.xml.")

        zw_payload = _encode_bits_zerowidth(pack_opaque_frame(opaque_hex))
        out_buf = io.BytesIO()
        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "word/document.xml":
                    root = ET.fromstring(data)
                    # Insert invisible zero-width watermark into first non-empty text node (or create one)
                    injected = False
                    for elem in root.iter():
                        if elem.tag.endswith("}t") and elem.text:
                            elem.text = elem.text + zw_payload
                            injected = True
                            break
                    if not injected:
                        for elem in root.iter():
                            if elem.tag.endswith("}t"):
                                elem.text = zw_payload
                                injected = True
                                break
                    data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                elif item.filename.startswith("word/media/") and item.filename.lower().endswith(
                    (".png", ".jpg", ".jpeg")
                ):
                    img_ext = item.filename.rsplit(".", 1)[-1].lower()
                    wm_img = _embed_image_invisible(
                        data, ext=("png" if img_ext == "png" else "jpeg"), token=token, opaque_hex=opaque_hex
                    )
                    if wm_img is not None:
                        data = wm_img
                zout.writestr(item, data)
            # Store opaque server-authenticated token inside customXml without PII
            custom_xml = f'<?xml version="1.0" encoding="UTF-8"?><provenanceGuardWatermark>{token}</provenanceGuardWatermark>'.encode(
                "utf-8"
            )
            zout.writestr("customXml/pgWatermark.xml", custom_xml)
    return out_buf.getvalue()


def extract_embedded_images_from_document(raw_bytes: bytes, *, file_extension: str) -> list[bytes]:
    """Extract embedded raster images (PNG/JPEG) from DOCX or PDF containers for perceptual matching."""
    ext = file_extension.lower().lstrip(".")
    images: list[bytes] = []
    if ext == "docx":
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin:
                for name in zin.namelist():
                    if name.startswith("word/media/") and name.lower().endswith((".png", ".jpg", ".jpeg")):
                        images.append(zin.read(name))
        except Exception:
            pass
    elif ext == "pdf":
        # Extract embedded JPEG (/DCTDecode) streams cleanly by scanning JPEG SOI..EOI inside PDF streams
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
    """Embed an imperceptible recipient-specific forensic watermark into supported document formats."""
    _ = visible_label  # Intentionally unused: visible recipient PII watermarks are disabled.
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
        derivative = _embed_pdf_invisible(raw_bytes, token=token, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="PDF-INVISIBLE-SPATIAL-HMAC-V3",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
        )

    if ext == "txt":
        derivative = _embed_txt_invisible(raw_bytes, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="TXT-ZW-UNICODE-HMAC-V3",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
        )

    if ext == "docx":
        derivative = _embed_docx_invisible(raw_bytes, token=token, opaque_hex=opaque_hex)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="DOCX-ZW-MEDIA-PIXEL-HMAC-V3",
            derivative_bytes=derivative,
            opaque_token=opaque_hex,
        )

    if ext == "png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise CorruptedDocumentError("Invalid PNG signature.")
        rendered = _embed_image_invisible(raw_bytes, ext="png", token=token, opaque_hex=opaque_hex)
        if rendered is not None:
            prof = compute_image_perceptual_profile(raw_bytes)
            return WatermarkEmbedResult(
                supported=True,
                status="EMBEDDED",
                algorithm="PNG-PIXEL-SS-QIM-HMAC-V3",
                derivative_bytes=rendered,
                opaque_token=opaque_hex,
                perceptual_hash=prof["perceptual_hash"] if prof else None,
            )
        # Synthetic minimal PNG (<16x16) fallback with opaque PGW3 token only (no PII)
        length = struct.pack(">I", len(b"PGW3_TOK\x00" + token.encode("ascii")))
        chunk_body = b"tEXt" + b"PGW3_TOK\x00" + token.encode("ascii")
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

    # jpg / jpeg
    if not raw_bytes.startswith(b"\xff\xd8"):
        raise CorruptedDocumentError("Invalid JPEG SOI marker.")
    rendered = _embed_image_invisible(raw_bytes, ext="jpeg", token=token, opaque_hex=opaque_hex)
    if rendered is not None:
        prof = compute_image_perceptual_profile(raw_bytes)
        return WatermarkEmbedResult(
            supported=True,
            status="EMBEDDED",
            algorithm="JPEG-PIXEL-SS-QIM-HMAC-V3",
            derivative_bytes=rendered,
            opaque_token=opaque_hex,
            perceptual_hash=prof["perceptual_hash"] if prof else None,
        )
    # Synthetic minimal JPEG (<16x16) fallback with opaque PGW3 token only
    com_payload = token.encode("ascii")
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
    """Blind extraction & HMAC verification for PNG, JPEG, PDF, DOCX, and TXT files."""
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
        alg = "PDF-INVISIBLE-SPATIAL-HMAC-V3"
        # Search raw PDF + decompressed FlateDecode streams for opaque PGW3 marker
        search_blobs = [raw_bytes]
        for sm in re.finditer(rb"stream\r?\n([\s\S]{1,100000}?)\r?\n?endstream", raw_bytes):
            try:
                search_blobs.append(zlib.decompress(sm.group(1)))
            except Exception:
                pass
        for blob in search_blobs:
            m_pg = _PGW3_PDF_COMMENT_RE.search(blob) or _PGW3_TEXT_RE.search(blob)
            if m_pg:
                tok = f"PGW3.{m_pg.group(1).decode('ascii')}.{m_pg.group(2).decode('ascii')}"
                ok, opaque_hex, mac_bits = verify_opaque_watermark_token_details(tok, allow_legacy=True)
                return _pgw3_result(
                    found=True,
                    hmac_valid=ok,
                    opaque_token=opaque_hex,
                    mac_bits=mac_bits,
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
                algorithm="PDF-LEGACY-COMMENT-HMAC",
            )
        return WatermarkExtractionResult(supported=True, token_found=False, hmac_valid=False, watermark_id=None, algorithm=alg)

    if ext == "txt":
        try:
            text = unicodedata.normalize("NFC", raw_bytes.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise CorruptedDocumentError("File is not valid UTF-8 text.") from exc
        found, ok, opaque_hex, mac_bits = _extract_bits_zerowidth(text)
        return _pgw3_result(
            found=found,
            hmac_valid=ok,
            opaque_token=opaque_hex,
            mac_bits=mac_bits,
            algorithm="TXT-ZW-UNICODE-HMAC-V3",
        )

    if ext == "docx":
        try:
            zin = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
        except zipfile.BadZipFile as exc:
            raise CorruptedDocumentError("Invalid DOCX archive.") from exc
        with zin:
            if "word/document.xml" not in zin.namelist():
                raise CorruptedDocumentError("DOCX missing word/document.xml.")
            xml_text = zin.read("word/document.xml").decode("utf-8", errors="ignore")
            found, ok, opaque_hex, mac_bits = _extract_bits_zerowidth(xml_text)
            if found:
                return _pgw3_result(
                    found=True,
                    hmac_valid=ok,
                    opaque_token=opaque_hex,
                    mac_bits=mac_bits,
                    algorithm="DOCX-ZW-MEDIA-PIXEL-HMAC-V3",
                )
            if "customXml/pgWatermark.xml" in zin.namelist():
                c_bytes = zin.read("customXml/pgWatermark.xml")
                m = _PGW3_TEXT_RE.search(c_bytes)
                if m:
                    tok = m.group(0).decode("ascii")
                    ok2, opx, mb2 = verify_opaque_watermark_token_details(tok, allow_legacy=True)
                    return _pgw3_result(
                        found=True,
                        hmac_valid=ok2,
                        opaque_token=opx,
                        mac_bits=mb2,
                        algorithm="DOCX-ZW-MEDIA-PIXEL-HMAC-V3",
                    )
            for media_name in zin.namelist():
                if media_name.startswith("word/media/") and media_name.lower().endswith((".png", ".jpg", ".jpeg")):
                    img = _load_canonical_image(zin.read(media_name))
                    if img is not None:
                        m_found, h_ok, opx, mb3 = _decode_blind_qim_from_image(img)
                        if m_found:
                            return _pgw3_result(
                                found=True,
                                hmac_valid=h_ok,
                                opaque_token=opx,
                                mac_bits=mb3,
                                algorithm="DOCX-MEDIA-PIXEL-HMAC-V3",
                            )
        return WatermarkExtractionResult(
            supported=True, token_found=False, hmac_valid=False, watermark_id=None, algorithm="DOCX-ZW-MEDIA-PIXEL-HMAC-V3"
        )

    # png / jpg / jpeg
    if ext == "png" and not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise CorruptedDocumentError("File does not have a valid PNG signature.")
    if ext in ("jpg", "jpeg") and not raw_bytes.startswith(b"\xff\xd8"):
        raise CorruptedDocumentError("File does not have a valid JPEG SOI marker.")

    alg = "PNG-PIXEL-SS-QIM-HMAC-V3" if ext == "png" else "JPEG-PIXEL-SS-QIM-HMAC-V3"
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


def _fine_align_to_reference(
    suspected_img: Image.Image,
    ref_img: Image.Image,
) -> tuple[Image.Image, float, tuple[int, int, int, int], list[str]]:
    """
    Align suspected image (after rotation, tilt, crop, screenshot framing, or perspective skew)
    to reference original image coordinates and return (aligned_y, sim_score, active_box_32, transforms).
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
    return aligned_work.resize((_CANONICAL_ALIGN_SIZE, _CANONICAL_ALIGN_SIZE), Image.Resampling.BILINEAR), best_score, active_box, transforms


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


def evaluate_suspected_image_against_candidates(
    suspected_bytes: bytes,
    *,
    document_originals: list[tuple[str, bytes]],
    candidate_watermarks_by_doc: dict[str, list[dict[str, Any]]],
) -> ImageAttributionAnalysis:
    """
    Full photographic & pixel-domain attribution pipeline:
    1) Identify candidate original document visually across rotations/crops/perspective.
    2) Retrieve EVERY registered recipient watermark for that document.
    3) Align suspected image geometrically & photometrically against the original.
    4) Score every recipient's orthogonal spread-spectrum lattice against the residual + controls.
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

    # First evaluate visual similarity against all candidate original images (multi-doc search)
    best_doc_id: str | None = None
    best_doc_sim = -1.0
    best_aligned_img: Image.Image | None = None
    best_ref_img: Image.Image | None = None
    best_box = (0, 0, _SS_GRID_SIZE, _SS_GRID_SIZE)
    best_xforms: list[str] = []

    for doc_id, orig_bytes in document_originals:
        ref_img = _load_canonical_image(orig_bytes)
        if ref_img is None:
            continue
        aligned, sim, box, xforms = _fine_align_to_reference(sus_img, ref_img)
        if sim > best_doc_sim:
            best_doc_sim = sim
            best_doc_id = doc_id
            best_aligned_img = aligned
            best_ref_img = ref_img
            best_box = box
            best_xforms = xforms

    if best_doc_id is None or best_aligned_img is None or best_ref_img is None or best_doc_sim < 0.60:
        return ImageAttributionAnalysis(
            document_matched=False,
            document_similarity=max(0.0, best_doc_sim),
            matched_document_id=None,
            transformations_detected=best_xforms,
            best_score=None,
            runner_up_score=None,
        )

    # Extract residual and correlate against EVERY recipient watermark for best_doc_id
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
    return ImageAttributionAnalysis(
        document_matched=True,
        document_similarity=best_doc_sim,
        matched_document_id=best_doc_id,
        transformations_detected=best_xforms,
        best_score=scores[0] if scores else None,
        runner_up_score=scores[1] if len(scores) > 1 else None,
        all_scores=scores,
        control_max_z=ctrl_max_z,
    )


def _derive_forensic_ref_key(document_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"pg-forensic-ref-v1",
        info=f"doc:{document_id}".encode("utf-8"),
    ).derive(settings.watermark_hmac_secret.encode("utf-8"))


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
    elif ext in ("docx", "pdf"):
        source_imgs = extract_embedded_images_from_document(raw_bytes, file_extension=ext)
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
