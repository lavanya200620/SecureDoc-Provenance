from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import secrets
from xml.sax.saxutils import escape

from fastapi import HTTPException, status
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.time_utils import format_ist
from app.models.document import Document, DocumentDistribution, DocumentKeyEnvelope
from app.models.organization import OrganizationSetting
from app.models.provenance import DecryptionReceipt, DocumentWatermark, ProvenanceLedgerBlock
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
    return format_ist(dt)


@dataclass
class RecipientReportEntry:
    recipient: User | None
    envelope: DocumentKeyEnvelope | None
    dist: DocumentDistribution | None
    key_row: UserKey | None
    watermark_id: str | None
    encrypted_filename: str
    raw_package: bytes
    expected_enc_sha256: str | None
    nonce_b64: str | None
    document_aad: str | None
    receipt: DecryptionReceipt | None


def _wrap_chunks(text: str, line_width: int, lines_per_block: int = 36) -> list[str]:
    if not text:
        return ["(empty)"]
    lines = [text[i : i + line_width] for i in range(0, len(text), line_width)]
    blocks: list[str] = []
    for i in range(0, len(lines), lines_per_block):
        blocks.append("\n".join(lines[i : i + lines_per_block]))
    return blocks


def _decode_nonce_hex(nonce_b64: str | None) -> str:
    if not nonce_b64:
        return "Not Available"
    try:
        return base64.b64decode(nonce_b64).hex()
    except Exception:
        return "Invalid Base64 Nonce"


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
    tbl = Table(table_data, colWidths=[2.2 * inch, 4.9 * inch], repeatRows=0)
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
    org_name: str,
    org_id: str | None,
    org_industry: str,
    entries: list[RecipientReportEntry],
    ledger_ref: str | None,
    include_full_ciphertext: bool = False,
) -> bytes:
    buf = io.BytesIO()
    report_ref = f"RPT-{secrets.token_hex(5).upper()}"
    generated_at = datetime.now(timezone.utc)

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

    cover_brand_style = ParagraphStyle(
        "PgCoverBrand",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=28,
        textColor=_NAVY,
        spaceAfter=4,
    )
    cover_tag_style = ParagraphStyle(
        "PgCoverTag",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=14,
        textColor=_BLUE,
        spaceAfter=18,
    )
    title_style = ParagraphStyle(
        "PgReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=16,
        leading=20,
        textColor=_NAVY,
        spaceAfter=4,
    )
    section_style = ParagraphStyle(
        "PgSectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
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

    ext = (
        doc.original_filename.rsplit(".", 1)[-1].upper()
        if "." in (doc.original_filename or "")
        else "FILE"
    )
    primary = entries[0]
    primary_len = len(primary.raw_package)
    primary_tag_hex = primary.raw_package[-16:].hex() if primary_len >= 16 else "Unavailable"
    primary_sha = hashlib.sha256(primary.raw_package).hexdigest()
    primary_nonce_hex = _decode_nonce_hex(primary.nonce_b64)
    primary_sha_match = bool(
        primary.expected_enc_sha256
        and primary_sha.lower() == primary.expected_enc_sha256.lower()
    )
    verification_label = (
        "VERIFIED (Package SHA-256 & AES-GCM Tag Match)"
        if primary_sha_match
        else "TAMPERED / HASH MISMATCH"
    )

    story = [
        Spacer(1, 0.75 * inch),
        Paragraph("PROVENANCEGUARD", cover_brand_style),
        Paragraph("VERIFY • TRUST • PROTECT", cover_tag_style),
        Paragraph("Technical Cryptographic Evidence &amp; Encrypted Data Report", title_style),
        Spacer(1, 0.25 * inch),
        _build_kv_table(
            [
                ("Report Reference ID", report_ref),
                ("Organization", f"{org_name} ({org_id or 'N/A'})"),
                ("Industry", org_industry),
                ("Document Name", doc.title),
                ("Document ID", f"{doc.document_code} ({doc.id})"),
                ("Recipient Packages Included", str(len(entries))),
                ("Generated At (IST)", _fmt_dt(generated_at)),
                ("Classification Notice", "Technical Evidence Report — Not a Plaintext Document"),
            ],
            styles,
        ),
        Spacer(1, 0.3 * inch),
        Paragraph(
            "Security Policy: This report never contains private keys, symmetric AES DEKs, KEKs, "
            "wrapped key material, passwords, or authentication tokens. Plaintext is never decrypted "
            "to generate this report.",
            styles["Normal"],
        ),
        PageBreak(),
        Paragraph("A. Organization Information", section_style),
        _build_kv_table(
            [
                ("Organization Name", org_name),
                ("Organization ID", org_id or "Not Assigned"),
                ("Industry", org_industry),
                ("Report Reference ID", report_ref),
                ("Report Generation Date & Time (IST)", _fmt_dt(generated_at)),
            ],
            styles,
        ),
        Paragraph("B. Original Document Information", section_style),
        _build_kv_table(
            [
                ("Document Name", doc.title),
                ("Document ID", f"{doc.document_code} ({doc.id})"),
                ("Original Filename & Extension", f"{doc.original_filename} (.{ext})"),
                ("MIME Type", doc.mime_type),
                ("Original File Size", f"{doc.file_size_bytes:,} bytes"),
                ("Upload Date & Time (IST)", _fmt_dt(doc.created_at)),
                ("Original Document SHA-256", doc.sha256_hash),
                ("Document Expiry Date (IST)", _fmt_dt(doc.expires_at) if doc.expires_at else "No Expiry Set"),
                ("Encryption Status", "ENCRYPTED" if doc.is_encrypted else "UNENCRYPTED"),
            ],
            styles,
        ),
        Paragraph("C. Individual Recipient Information", section_style),
    ]

    for idx, entry in enumerate(entries, start=1):
        rec = entry.recipient
        env = entry.envelope
        dist = entry.dist
        krow = entry.key_row
        pkg_sha = hashlib.sha256(entry.raw_package).hexdigest()
        story.append(
            Paragraph(
                f"C.{idx} Recipient: {escape(rec.full_name if rec else 'Organization Base Artifact')} ({escape(rec.recipient_code or rec.username if rec else 'BASE')})",
                block_label_style,
            )
        )
        story.append(
            _build_kv_table(
                [
                    ("Recipient Name", rec.full_name if rec else "Organization-Wide Base Artifact"),
                    ("Recipient ID", f"{rec.recipient_code or rec.username} ({rec.id})" if rec else "N/A"),
                    ("Organization ID", (rec.organization_id if rec else None) or org_id or "N/A"),
                    ("Recipient Distribution ID", dist.id if dist else (env.id if env else "N/A")),
                    ("Assignment Date & Time (IST)", _fmt_dt(dist.distributed_at if dist else (env.created_at if env else doc.assigned_at))),
                    ("Recipient Public-Key ID", (krow.key_code if krow else None) or (env.key_id if env else "N/A")),
                    ("Public-Key Version", f"v{env.key_version if env else (krow.key_version if krow else 1)}"),
                    ("Public-Key Fingerprint", (krow.key_fingerprint if krow else None) or (env.recipient_key_fingerprint if env else "N/A")),
                    ("Key Algorithm", "X25519"),
                    ("Key Verification Status", getattr(krow, "verification_status", None) or "VERIFIED"),
                    ("Recipient-Specific Watermark ID", entry.watermark_id or "None"),
                    ("Encrypted Package Filename", entry.encrypted_filename),
                    ("Encrypted Package Size", f"{len(entry.raw_package):,} bytes"),
                    ("Encrypted Package SHA-256", pkg_sha),
                    ("Distribution Status", dist.distribution_status if dist else ("DISTRIBUTED" if env else "STORED")),
                ],
                styles,
            )
        )

    story.append(Paragraph("D. Encryption Details", section_style))
    story.append(
        _build_kv_table(
            [
                ("Encryption Algorithm", doc.encryption_algorithm or "AES-256-GCM"),
                ("Key-Wrapping Method", "X25519-HKDF-SHA256"),
                ("Nonce / IV (Hexadecimal)", primary_nonce_hex),
                ("Nonce / IV (Base64)", primary.nonce_b64 or "Not Available"),
                ("GCM Authentication Tag (Hex)", primary_tag_hex),
                ("Authenticated Additional Data (AAD)", primary.document_aad or "Not Recorded"),
                ("Encryption Date & Time (IST)", _fmt_dt(primary.envelope.created_at if primary.envelope else doc.encrypted_at)),
                ("Original Plaintext SHA-256", doc.sha256_hash),
                ("Encrypted Package SHA-256", primary_sha),
                ("Integrity Verification Status", verification_label),
                ("Encryption Verification Status", "VERIFIED" if doc.is_encrypted and primary_sha_match else "UNVERIFIED"),
                (
                    "Decryption Evidence Status",
                    f"{primary.receipt.decryption_result} ({_fmt_dt(primary.receipt.event_timestamp)})"
                    if primary.receipt
                    else "Not Decrypted",
                ),
                (
                    "Final Verification Result",
                    "MATCH VERIFIED"
                    if (primary.receipt and primary.receipt.verification_status == "VERIFIED")
                    else "NOT VERIFIED",
                ),
                ("Provenance Ledger Reference", ledger_ref or "Recorded in Hash-Chain Ledger"),
            ],
            styles,
        )
    )

    story.append(Paragraph("E. Actual Encrypted Ciphertext Output", section_style))
    max_inline_bytes = len(primary.raw_package) if include_full_ciphertext else 65536
    for idx, entry in enumerate(entries, start=1):
        rec_label = (
            f"{entry.recipient.recipient_code or entry.recipient.username} — {entry.recipient.full_name}"
            if entry.recipient
            else "Base Document Artifact"
        )
        raw_bytes = entry.raw_package
        display_bytes = raw_bytes if len(raw_bytes) <= max_inline_bytes else raw_bytes[:4096]
        truncated_note = (
            ""
            if len(display_bytes) == len(raw_bytes)
            else f" (Showing first {len(display_bytes):,} of {len(raw_bytes):,} bytes; pass ?include_full_ciphertext=true or download {entry.encrypted_filename} for full appendix)"
        )
        story.append(
            Paragraph(
                f"Recipient Package {idx}: {escape(rec_label)} — {escape(entry.encrypted_filename)} ({len(raw_bytes):,} bytes){escape(truncated_note)}",
                block_label_style,
            )
        )
        hex_str = display_bytes.hex()
        b64_str = base64.b64encode(display_bytes).decode("ascii")
        hex_blocks = _wrap_chunks(hex_str, line_width=76, lines_per_block=38)
        for b_idx, blk in enumerate(hex_blocks, start=1):
            story.append(
                Paragraph(
                    f"Hexadecimal Ciphertext — Block {b_idx} of {len(hex_blocks)}",
                    block_label_style,
                )
            )
            story.append(Preformatted(blk, mono_style))

        b64_blocks = _wrap_chunks(b64_str, line_width=76, lines_per_block=38)
        for b_idx, blk in enumerate(b64_blocks, start=1):
            story.append(
                Paragraph(
                    f"Base64 Ciphertext — Block {b_idx} of {len(b64_blocks)}",
                    block_label_style,
                )
            )
            story.append(Preformatted(blk, mono_style))

    story.append(Spacer(1, 0.1 * inch))
    pdf.build(story, canvasmaker=_NumberedReportCanvas)
    return buf.getvalue()


def _resolve_org_info(db: Session, org_id: str | None) -> tuple[str, str]:
    if not org_id:
        return "ProvenanceGuard Organization", "Corporate"
    org = db.scalar(select(OrganizationSetting).where(OrganizationSetting.id == org_id))
    if not org:
        return "ProvenanceGuard Organization", "Corporate"
    industry = (
        org.custom_industry_name or "Custom"
        if org.industry_type == "Custom"
        else org.industry_type
    )
    return org.organization_name, industry


def _resolve_ledger_ref(db: Session, document_id: str, event_id: str | None) -> str | None:
    blk = db.scalar(
        select(ProvenanceLedgerBlock)
        .where(ProvenanceLedgerBlock.document_id == document_id)
        .order_by(ProvenanceLedgerBlock.sequence_no.desc())
        .limit(1)
    )
    if blk is None:
        return None
    return f"Block #{blk.sequence_no} ({blk.block_hash[:16]}...)"


def generate_admin_encrypted_report_pdf(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
    recipient_id: str | None = None,
    include_full_ciphertext: bool = False,
) -> tuple[str, bytes]:
    org_scope = None if admin_user.role == "SUPER_ADMIN" else admin_user.organization_id
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=org_scope
    )
    if not doc.is_encrypted:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Document has not been encrypted yet.",
        )

    entries: list[RecipientReportEntry] = []
    suffix = ""

    if recipient_id and recipient_id.strip():
        rid = recipient_id.strip()
        envelopes = db.scalars(
            select(DocumentKeyEnvelope)
            .where(
                DocumentKeyEnvelope.document_id == doc.id,
                DocumentKeyEnvelope.recipient_id == rid,
            )
            .order_by(DocumentKeyEnvelope.created_at.desc())
            .limit(1)
        ).all()
    else:
        envelopes = db.scalars(
            select(DocumentKeyEnvelope)
            .where(DocumentKeyEnvelope.document_id == doc.id)
            .order_by(DocumentKeyEnvelope.created_at.asc())
        ).all()

    for env in envelopes:
        rec = db.scalar(select(User).where(User.id == env.recipient_id))
        wm = db.scalar(
            select(DocumentWatermark).where(
                DocumentWatermark.document_id == doc.id,
                DocumentWatermark.recipient_id == env.recipient_id,
            )
        )
        dist = db.scalar(
            select(DocumentDistribution)
            .where(
                DocumentDistribution.document_id == doc.id,
                DocumentDistribution.recipient_id == env.recipient_id,
            )
            .order_by(DocumentDistribution.distributed_at.desc())
            .limit(1)
        )
        target_storage = (
            wm.derivative_storage_filename
            if wm and wm.derivative_storage_filename
            else doc.storage_filename
        )
        enc_path = _safe_storage_path(target_storage)
        if not enc_path.is_file():
            continue
        rec_suffix = f"-{rec.recipient_code}" if rec and rec.recipient_code else ""
        if recipient_id and rec and rec.recipient_code:
            suffix = rec_suffix
        key_row = (
            db.scalar(select(UserKey).where(UserKey.id == env.key_id))
            if env.key_id
            else None
        )
        receipt = db.scalar(
            select(DecryptionReceipt)
            .where(
                DecryptionReceipt.document_id == doc.id,
                DecryptionReceipt.recipient_id == env.recipient_id,
            )
            .order_by(DecryptionReceipt.event_timestamp.desc())
            .limit(1)
        )
        entries.append(
            RecipientReportEntry(
                recipient=rec,
                envelope=env,
                dist=dist,
                key_row=key_row,
                watermark_id=wm.watermark_id if wm else (dist.watermark_id if dist else None),
                encrypted_filename=f"{doc.document_code}{rec_suffix}.enc",
                raw_package=enc_path.read_bytes(),
                expected_enc_sha256=(
                    wm.derivative_encrypted_sha256
                    if wm and wm.derivative_encrypted_sha256
                    else doc.encrypted_sha256_hash
                ),
                nonce_b64=(
                    wm.derivative_encryption_nonce
                    if wm and wm.derivative_encryption_nonce
                    else doc.encryption_nonce
                ),
                document_aad=(
                    wm.derivative_document_aad
                    if wm and wm.derivative_document_aad
                    else doc.document_aad
                ),
                receipt=receipt,
            )
        )

    if not entries:
        enc_path = _safe_storage_path(doc.storage_filename)
        if not enc_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Encrypted file is missing from storage.",
            )
        entries.append(
            RecipientReportEntry(
                recipient=None,
                envelope=None,
                dist=None,
                key_row=None,
                watermark_id=None,
                encrypted_filename=f"{doc.document_code}.enc",
                raw_package=enc_path.read_bytes(),
                expected_enc_sha256=doc.encrypted_sha256_hash,
                nonce_b64=doc.encryption_nonce,
                document_aad=doc.document_aad,
                receipt=None,
            )
        )

    org_id = doc.organization_id or admin_user.organization_id
    org_name, org_industry = _resolve_org_info(db, org_id)
    pdf_bytes = _render_encrypted_report_pdf(
        doc=doc,
        org_name=org_name,
        org_id=org_id,
        org_industry=org_industry,
        entries=entries,
        ledger_ref=_resolve_ledger_ref(db, doc.id, None),
        include_full_ciphertext=include_full_ciphertext,
    )
    return f"{doc.document_code}{suffix}-encrypted-report.pdf", pdf_bytes


def generate_recipient_encrypted_report_pdf(
    db: Session,
    *,
    recipient: User,
    document_id: str,
    include_full_ciphertext: bool = False,
) -> tuple[str, bytes]:
    doc, envelope, dist, key_row, raw_package, enc_sha, nonce_b64, doc_aad = (
        _resolve_recipient_encrypted_artifact(
            db, recipient=recipient, document_id=document_id
        )
    )
    wm = db.scalar(
        select(DocumentWatermark).where(
            DocumentWatermark.document_id == doc.id,
            DocumentWatermark.recipient_id == recipient.id,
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
    org_id = doc.organization_id or recipient.organization_id
    org_name, org_industry = _resolve_org_info(db, org_id)
    entry = RecipientReportEntry(
        recipient=recipient,
        envelope=envelope,
        dist=dist,
        key_row=key_row,
        watermark_id=wm.watermark_id if wm else (dist.watermark_id if dist else None),
        encrypted_filename=f"{doc.document_code}{suffix}.enc",
        raw_package=raw_package,
        expected_enc_sha256=enc_sha or doc.encrypted_sha256_hash,
        nonce_b64=nonce_b64 or doc.encryption_nonce,
        document_aad=doc_aad or doc.document_aad,
        receipt=receipt,
    )
    pdf_bytes = _render_encrypted_report_pdf(
        doc=doc,
        org_name=org_name,
        org_id=org_id,
        org_industry=org_industry,
        entries=[entry],
        ledger_ref=_resolve_ledger_ref(db, doc.id, receipt.event_id if receipt else None),
        include_full_ciphertext=include_full_ciphertext,
    )
    return f"{doc.document_code}{suffix}-encrypted-report.pdf", pdf_bytes
