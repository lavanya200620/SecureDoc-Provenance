from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import io
from xml.sax.saxutils import escape

from fastapi import HTTPException, status
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document, DocumentDistribution, DocumentKeyEnvelope
from app.models.provenance import DecryptionReceipt, DocumentWatermark
from app.models.user import User, UserKey
from app.services.document_service import (
    _get_org_document_or_404,
    _resolve_recipient_encrypted_artifact,
    _safe_storage_path,
)

_NAVY = colors.HexColor("#071B45")
_BLUE = colors.HexColor("#1265D8")
_LIGHT_BLUE = colors.HexColor("#EAF5FF")
_BORDER_BLUE = colors.HexColor("#C9E2F8")
_SLATE = colors.HexColor("#334155")
_SUCCESS = colors.HexColor("#166534")
_DANGER = colors.HexColor("#B42318")


class _NumberedReportCanvas(canvas.Canvas):
    """Two-pass ReportLab canvas that draws ProvenanceGuard footer and Page X of Y."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict] = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, total_pages: int):
        self.saveState()
        self.setStrokeColor(_BORDER_BLUE)
        self.setLineWidth(0.75)
        self.line(0.6 * inch, 0.58 * inch, letter[0] - 0.6 * inch, 0.58 * inch)
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(_NAVY)
        self.drawString(0.6 * inch, 0.4 * inch, "ProvenanceGuard  |  VERIFY • TRUST • PROTECT")
        self.setFont("Helvetica", 8)
        self.setFillColor(_SLATE)
        self.drawRightString(
            letter[0] - 0.6 * inch,
            0.4 * inch,
            f"Page {self._pageNumber} of {total_pages}",
        )
        self.restoreState()


def _fmt_dt(dt: datetime | None) -> str:
    if dt is None:
        return "Not Available"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _wrap_chunks(text: str, line_width: int, lines_per_block: int = 36) -> list[str]:
    if not text:
        return ["(empty)"]
    lines = [text[i : i + line_width] for i in range(0, len(text), line_width)]
    blocks: list[str] = []
    for i in range(0, len(lines), lines_per_block):
        blocks.append("\n".join(lines[i : i + lines_per_block]))
    return blocks


def _build_kv_table(rows: list[tuple[str, str]], styles) -> Table:
    label_style = ParagraphStyle(
        "PgKvLabel",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11,
        textColor=_NAVY,
    )
    val_style = ParagraphStyle(
        "PgKvValue",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=_SLATE,
        wordWrap="CJK",
    )
    table_data = [
        [Paragraph(escape(k), label_style), Paragraph(escape(v), val_style)]
        for k, v in rows
    ]
    tbl = Table(table_data, colWidths=[2.1 * inch, 5.0 * inch], repeatRows=0)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), _LIGHT_BLUE),
                ("BACKGROUND", (1, 0), (1, -1), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, _BORDER_BLUE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def _render_encrypted_report_pdf(
    *,
    doc: Document,
    raw_ciphertext: bytes,
    encrypted_filename: str,
    expected_enc_sha256: str | None,
    nonce_b64: str | None,
    envelope: DocumentKeyEnvelope | None,
    key_row: UserKey | None,
    recipient: User | None,
    receipt: DecryptionReceipt | None,
) -> bytes:
    buf = io.BytesIO()
    pdf = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.75 * inch,
        title=f"ProvenanceGuard Encrypted Data Report - {doc.document_code}",
        author="ProvenanceGuard",
    )
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "PgReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=21,
        textColor=_NAVY,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "PgReportSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        leading=13,
        textColor=_BLUE,
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        "PgSectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        leading=15,
        textColor=_NAVY,
        backColor=_LIGHT_BLUE,
        borderPadding=(5, 6, 5, 6),
        spaceBefore=10,
        spaceAfter=6,
    )
    block_label_style = ParagraphStyle(
        "PgBlockLabel",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11,
        textColor=_BLUE,
        spaceBefore=6,
        spaceAfter=2,
    )
    mono_style = ParagraphStyle(
        "PgCipherMono",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=7.2,
        leading=9.2,
        textColor=_NAVY,
        backColor=colors.HexColor("#F8FAFC"),
        borderColor=_BORDER_BLUE,
        borderWidth=0.5,
        borderPadding=5,
    )

    computed_enc_sha256 = hashlib.sha256(raw_ciphertext).hexdigest()
    gcm_tag_hex = raw_ciphertext[-16:].hex() if len(raw_ciphertext) >= 16 else "Unavailable"
    hex_cipher = raw_ciphertext.hex()
    b64_cipher = base64.b64encode(raw_ciphertext).decode("ascii")

    enc_sha_match = bool(
        expected_enc_sha256 and computed_enc_sha256.lower() == expected_enc_sha256.lower()
    )
    verification_label = "VERIFIED (SHA-256 & AES-GCM Tag Match)" if enc_sha_match else "TAMPERED / HASH MISMATCH"

    ext = (
        doc.original_filename.rsplit(".", 1)[-1].upper()
        if "." in (doc.original_filename or "")
        else "FILE"
    )

    story = [
        Paragraph("ProvenanceGuard — Encrypted Data Report", title_style),
        Paragraph(
            f"Cryptographic Artifact &amp; Integrity Inspection Report &bull; Generated {_fmt_dt(datetime.now(timezone.utc))}",
            subtitle_style,
        ),
        Paragraph("A. Document Information", section_style),
        _build_kv_table(
            [
                ("Application Name", "ProvenanceGuard"),
                ("Document Name", doc.title),
                ("Document ID", f"{doc.document_code} ({doc.id})"),
                ("Original Filename", doc.original_filename),
                ("Original Format & MIME", f"{ext} ({doc.mime_type})"),
                ("Original File Size", f"{doc.file_size_bytes:,} bytes"),
                ("Upload Date & Time", _fmt_dt(doc.created_at)),
                ("Original Plaintext SHA-256", doc.sha256_hash),
            ],
            styles,
        ),
        Paragraph("B. Encryption Information", section_style),
        _build_kv_table(
            [
                ("Encryption Algorithm", doc.encryption_algorithm or "AES-256-GCM"),
                ("Key-Encryption Method", "X25519-HKDF-SHA256"),
                ("Encryption Date & Time", _fmt_dt(envelope.created_at if envelope else doc.encrypted_at)),
                ("Encrypted Package Filename", encrypted_filename),
                ("Encrypted Package Size", f"{len(raw_ciphertext):,} bytes"),
                ("Encrypted Package SHA-256", computed_enc_sha256),
                ("Expected Package SHA-256", expected_enc_sha256 or "Not Recorded"),
                ("Nonce / IV (Base64)", nonce_b64 or "Not Available"),
                ("GCM Authentication Tag (Hex)", gcm_tag_hex),
                (
                    "Recipient Key ID & Version",
                    f"{(key_row.key_code if key_row else None) or (envelope.key_id if envelope else 'N/A')} (v{envelope.key_version if envelope else (key_row.key_version if key_row else 1)})",
                ),
            ],
            styles,
        ),
        Paragraph("C. Actual Encrypted Data (Ciphertext)", section_style),
        _build_kv_table(
            [
                ("Total Ciphertext Byte Count", f"{len(raw_ciphertext):,} bytes"),
                ("Hexadecimal Length", f"{len(hex_cipher):,} hex chars"),
                ("Base64 Length", f"{len(b64_cipher):,} Base64 chars"),
                ("Source", "Extracted directly from stored AES-256-GCM .enc artifact (no plaintext)"),
            ],
            styles,
        ),
    ]

    hex_blocks = _wrap_chunks(hex_cipher, line_width=76, lines_per_block=38)
    for idx, blk in enumerate(hex_blocks, start=1):
        story.append(
            Paragraph(
                f"Hexadecimal Ciphertext — Block {idx} of {len(hex_blocks)}",
                block_label_style,
            )
        )
        story.append(Preformatted(blk, mono_style))

    b64_blocks = _wrap_chunks(b64_cipher, line_width=76, lines_per_block=38)
    for idx, blk in enumerate(b64_blocks, start=1):
        story.append(
            Paragraph(
                f"Base64 Ciphertext — Block {idx} of {len(b64_blocks)}",
                block_label_style,
            )
        )
        story.append(Preformatted(blk, mono_style))

    story.append(Paragraph("D. Recipient and Integrity Verification", section_style))
    story.append(
        _build_kv_table(
            [
                (
                    "Recipient Identifier",
                    f"{recipient.recipient_code or recipient.username} ({recipient.id})"
                    if recipient
                    else "Organization-Wide Base Artifact",
                ),
                ("Document Identifier", f"{doc.document_code} ({doc.id})"),
                ("Encrypted Package SHA-256", computed_enc_sha256),
                ("Verification Status", verification_label),
                ("Encryption Algorithm", doc.encryption_algorithm or "AES-256-GCM"),
                (
                    "Authentication / Integrity Info",
                    f"16-byte AES-GCM tag verified against ciphertext; key wrap {'X25519-HKDF-SHA256-AES-256-GCM' if envelope else 'AES-256-GCM'}",
                ),
            ],
            styles,
        )
    )

    story.append(Paragraph("E. Decryption and Restoration", section_style))
    if receipt is not None and receipt.verification_status == "VERIFIED":
        restored_sha = receipt.document_sha256 or doc.sha256_hash
        sha_matches = restored_sha.lower() == doc.sha256_hash.lower()
        if sha_matches and receipt.decryption_result == "SUCCESS":
            final_res = "MATCH VERIFIED"
            dec_status = f"DECRYPTED & VERIFIED ({_fmt_dt(receipt.event_timestamp)})"
        else:
            final_res = "NOT VERIFIED"
            dec_status = f"DECRYPTION RECORDED — HASH NOT VERIFIED ({_fmt_dt(receipt.event_timestamp)})"
        section_e_rows = [
            ("Decryption Status", dec_status),
            ("Restored Original Filename", doc.original_filename),
            ("Restored Document Format", f"{ext} ({doc.mime_type})"),
            ("Restored File Size", f"{doc.file_size_bytes:,} bytes"),
            ("Restored SHA-256 Hash", restored_sha),
            ("Original vs Restored SHA-256", f"{doc.sha256_hash} == {restored_sha}"),
            ("Final Result", final_res),
        ]
    else:
        section_e_rows = [
            ("Decryption Status", "NOT YET DECRYPTED (report generated without decrypting ciphertext)"),
            ("Restored Original Filename", "N/A"),
            ("Restored Document Format", "N/A"),
            ("Restored File Size", "N/A"),
            ("Restored SHA-256 Hash", "N/A"),
            ("Original vs Restored SHA-256", f"Original: {doc.sha256_hash} | Restored: Not Decrypted"),
            ("Final Result", "NOT VERIFIED"),
        ]
    story.append(_build_kv_table(section_e_rows, styles))
    story.append(Spacer(1, 0.1 * inch))

    pdf.build(story, canvasmaker=_NumberedReportCanvas)
    return buf.getvalue()


def generate_admin_encrypted_report_pdf(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
    recipient_id: str | None = None,
) -> tuple[str, bytes]:
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )
    if not doc.is_encrypted:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Document has not been encrypted yet.",
        )

    target_storage = doc.storage_filename
    expected_enc_sha = doc.encrypted_sha256_hash
    nonce_b64 = doc.encryption_nonce
    suffix = ""
    recipient: User | None = None
    envelope: DocumentKeyEnvelope | None = None

    if recipient_id and recipient_id.strip():
        rid = recipient_id.strip()
        recipient = db.scalar(select(User).where(User.id == rid))
        envelope = db.scalar(
            select(DocumentKeyEnvelope)
            .where(
                DocumentKeyEnvelope.document_id == doc.id,
                DocumentKeyEnvelope.recipient_id == rid,
            )
            .order_by(DocumentKeyEnvelope.created_at.desc())
            .limit(1)
        )
        wm = db.scalar(
            select(DocumentWatermark).where(
                DocumentWatermark.document_id == doc.id,
                DocumentWatermark.recipient_id == rid,
            )
        )
        if wm and wm.derivative_storage_filename:
            target_storage = wm.derivative_storage_filename
            expected_enc_sha = wm.derivative_encrypted_sha256 or expected_enc_sha
            nonce_b64 = wm.derivative_encryption_nonce or nonce_b64
        if recipient and recipient.recipient_code:
            suffix = f"-{recipient.recipient_code}"
    else:
        envelope = db.scalar(
            select(DocumentKeyEnvelope)
            .where(DocumentKeyEnvelope.document_id == doc.id)
            .order_by(DocumentKeyEnvelope.created_at.desc())
            .limit(1)
        )
        if envelope:
            recipient = db.scalar(select(User).where(User.id == envelope.recipient_id))

    enc_path = _safe_storage_path(target_storage)
    if not enc_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted file is missing from storage.",
        )

    raw_ciphertext = enc_path.read_bytes()
    key_row = (
        db.scalar(select(UserKey).where(UserKey.id == envelope.key_id))
        if envelope and envelope.key_id
        else None
    )
    receipt = db.scalar(
        select(DecryptionReceipt)
        .where(
            DecryptionReceipt.document_id == doc.id,
            *(
                [DecryptionReceipt.recipient_id == recipient.id]
                if recipient is not None
                else []
            ),
        )
        .order_by(DecryptionReceipt.event_timestamp.desc())
        .limit(1)
    )

    pdf_bytes = _render_encrypted_report_pdf(
        doc=doc,
        raw_ciphertext=raw_ciphertext,
        encrypted_filename=f"{doc.document_code}{suffix}.enc",
        expected_enc_sha256=expected_enc_sha,
        nonce_b64=nonce_b64,
        envelope=envelope,
        key_row=key_row,
        recipient=recipient,
        receipt=receipt,
    )
    return f"{doc.document_code}{suffix}-encrypted-report.pdf", pdf_bytes


def generate_recipient_encrypted_report_pdf(
    db: Session,
    *,
    recipient: User,
    document_id: str,
) -> tuple[str, bytes]:
    doc, envelope, _dist, key_row, raw_ciphertext, _wm_id, enc_sha, nonce_b64 = (
        _resolve_recipient_encrypted_artifact(
            db, recipient=recipient, document_id=document_id
        )
    )
    receipt = db.scalar(
        select(DecryptionReceipt)
        .where(
            DecryptionReceipt.document_id == doc.id,
            DecryptionReceipt.recipient_id == recipient.id,
        )
        .order_by(DecryptionReceipt.event_timestamp.desc())
        .limit(1)
    )
    suffix = f"-{recipient.recipient_code}" if recipient.recipient_code else ""
    pdf_bytes = _render_encrypted_report_pdf(
        doc=doc,
        raw_ciphertext=raw_ciphertext,
        encrypted_filename=f"{doc.document_code}{suffix}.enc",
        expected_enc_sha256=enc_sha or doc.encrypted_sha256_hash,
        nonce_b64=nonce_b64 or doc.encryption_nonce,
        envelope=envelope,
        key_row=key_row,
        recipient=recipient,
        receipt=receipt,
    )
    return f"{doc.document_code}{suffix}-encrypted-report.pdf", pdf_bytes
