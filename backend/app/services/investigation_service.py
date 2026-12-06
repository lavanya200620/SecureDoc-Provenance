from datetime import datetime, timezone
import hashlib
import io
import json
import secrets
from typing import Any
import uuid
from xml.sax.saxutils import escape

from fastapi import HTTPException, UploadFile, status
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document, DocumentDistribution
from app.models.provenance import (
    DecryptionActivityEvent,
    DocumentWatermark,
    LeakInvestigation,
)
from app.models.user import User
from app.schemas.investigation import (
    InvestigationReportOut,
    LeakInvestigationOut,
)
from app.services.audit_service import record_activity
from app.services.document_service import _sanitize_original_filename
from app.services.ledger_service import append_ledger_block
from app.services.watermark_service import (
    CorruptedDocumentError,
    extract_forensic_watermark,
)

ATTRIBUTION_DISCLAIMER = (
    "A forensic watermark match indicates cryptographic association with a recipient-specific "
    "distributed copy. It is not definitive proof of the physical person who leaked the file."
)

KNOWN_LIMITATIONS = [
    "Forensic watermarks may be stripped or degraded by screenshots, printing/rescanning, aggressive re-encoding, cropping, or manual document reconstruction.",
    "Watermarking is currently supported for PDF, PNG, and JPEG formats; other formats are marked UNAVAILABLE without modifying file contents.",
    "A watermark match associates a leaked copy with a recipient-specific distribution record, not definitive proof of the human operator.",
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_investigation_out(inv: LeakInvestigation) -> LeakInvestigationOut:
    try:
        evidence = json.loads(inv.evidence_json)
    except Exception:
        evidence = {}

    return LeakInvestigationOut(
        id=inv.id,
        investigation_code=inv.investigation_code,
        investigator_id=inv.investigator_id,
        investigator_name=inv.investigator.full_name if inv.investigator else "",
        suspected_filename=inv.suspected_filename,
        file_extension=inv.file_extension,
        file_size_bytes=inv.file_size_bytes,
        suspected_sha256=inv.suspected_sha256,
        outcome=inv.outcome,  # type: ignore[arg-type]
        extracted_watermark_id=inv.extracted_watermark_id,
        matched_document_id=inv.matched_document_id,
        matched_document_code=inv.matched_document.document_code if inv.matched_document else None,
        matched_document_title=inv.matched_document.title if inv.matched_document else None,
        matched_recipient_id=inv.matched_recipient_id,
        matched_recipient_code=(
            inv.matched_recipient.recipient_code if inv.matched_recipient else None
        ),
        matched_recipient_name=inv.matched_recipient.full_name if inv.matched_recipient else None,
        matched_manifest_id=inv.matched_manifest_id,
        evidence=evidence,
        attribution_note=ATTRIBUTION_DISCLAIMER,
        created_at=inv.created_at,
    )


async def run_leak_investigation(
    db: Session,
    *,
    admin_user: User,
    file: UploadFile,
) -> LeakInvestigationOut:
    """Analyze a suspected leaked document for recipient-specific forensic watermarks."""
    original_filename, ext = _sanitize_original_filename(file.filename)
    max_bytes = settings.max_document_size_bytes
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Suspected leaked file is empty.",
        )
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {max_bytes} bytes.",
        )

    suspected_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    inv_code = f"INV-{secrets.token_hex(5).upper()}"
    inv_id = str(uuid.uuid4())

    append_ledger_block(
        db,
        event_type="LEAK_INVESTIGATION_STARTED",
        event_ref=f"INV_START:{inv_id}",
        document_id=None,
        actor_id=admin_user.id,
        payload={
            "investigation_code": inv_code,
            "suspected_sha256": suspected_sha256,
            "file_extension": ext,
        },
    )

    outcome: str
    extracted_wid: str | None = None
    matched_doc_id: str | None = None
    matched_rec_id: str | None = None
    matched_manifest_id: str | None = None
    evidence: dict[str, Any] = {
        "suspected_sha256": suspected_sha256,
        "file_extension": ext,
        "file_size_bytes": len(raw_bytes),
    }

    try:
        extraction = extract_forensic_watermark(raw_bytes, file_extension=ext)
        evidence["supported_format"] = extraction.supported
        evidence["algorithm"] = extraction.algorithm
        evidence["token_found"] = extraction.token_found
        evidence["hmac_valid"] = extraction.hmac_valid
        if extraction.extracted_text_refs:
            evidence["extracted_text_refs"] = extraction.extracted_text_refs

        wm_row: DocumentWatermark | None = None
        match_tier = "NO_RELIABLE_MATCH"
        confidence = 0.0

        if not extraction.supported:
            outcome = "UNSUPPORTED_FORMAT"
        elif extraction.token_found and extraction.hmac_valid and extraction.watermark_id and extraction.parsed_payload:
            extracted_wid = extraction.watermark_id
            candidate = db.scalar(
                select(DocumentWatermark).where(
                    DocumentWatermark.watermark_id == extracted_wid
                )
            )
            if (
                candidate is not None
                and candidate.document_id == extraction.parsed_payload.get("did")
                and candidate.recipient_id == extraction.parsed_payload.get("rid")
            ):
                wm_row = candidate
                outcome = "MATCH_FOUND"
                match_tier = "VERIFIED_MATCH"
                confidence = 1.0
            else:
                outcome = "NO_MATCH_FOUND"
                evidence["reason"] = "Watermark ID not found in distribution records or metadata mismatch."
        else:
            # Fallback 1: exact SHA-256 match against distributed watermarked derivative
            sha_wm = db.scalar(
                select(DocumentWatermark).where(
                    DocumentWatermark.derivative_sha256 == suspected_sha256
                )
            )
            if sha_wm is not None:
                wm_row = sha_wm
                extracted_wid = sha_wm.watermark_id
                outcome = "MATCH_FOUND"
                match_tier = "VERIFIED_MATCH"
                confidence = 1.0
                evidence["matched_via"] = "EXACT_DERIVATIVE_SHA256"
            elif extraction.extracted_text_refs and extraction.extracted_text_refs.get("watermark_id"):
                ocr_wid = extraction.extracted_text_refs["watermark_id"]
                ocr_wm = db.scalar(
                    select(DocumentWatermark).where(DocumentWatermark.watermark_id == ocr_wid)
                )
                if ocr_wm is not None:
                    wm_row = ocr_wm
                    extracted_wid = ocr_wm.watermark_id
                    outcome = "POSSIBLE_MATCH"
                    match_tier = "POSSIBLE_MATCH"
                    confidence = 0.78
                    evidence["matched_via"] = "VISIBLE_WATERMARK_OCR"
                elif extraction.token_found:
                    outcome = "NO_MATCH_FOUND"
                    evidence["reason"] = "Forensic watermark token failed HMAC verification or was altered."
                else:
                    outcome = "WATERMARK_NOT_DETECTED"
            elif extraction.token_found:
                outcome = "NO_MATCH_FOUND"
                evidence["reason"] = "Forensic watermark token failed HMAC verification or was altered."
            else:
                outcome = "WATERMARK_NOT_DETECTED"

        if wm_row is not None:
            doc_obj = db.scalar(select(Document).where(Document.id == wm_row.document_id))
            if (
                admin_user.organization_id is not None
                and doc_obj is not None
                and doc_obj.organization_id != admin_user.organization_id
            ):
                wm_row = None
                extracted_wid = None
                outcome = "NO_MATCH_FOUND"
                match_tier = "NO_RELIABLE_MATCH"
                confidence = 0.0
                evidence["reason"] = "Matched watermark belongs to another organization."
            else:
                matched_doc_id = wm_row.document_id
                matched_rec_id = wm_row.recipient_id
                matched_manifest_id = wm_row.manifest_id
                evidence["match_tier"] = match_tier
                evidence["matching_confidence"] = confidence
                evidence["original_document_sha256"] = wm_row.original_sha256
                evidence["distributed_derivative_sha256"] = wm_row.derivative_sha256
                evidence["exact_derivative_hash_match"] = secrets.compare_digest(
                    suspected_sha256, wm_row.derivative_sha256
                )

                dist_row = db.scalar(
                    select(DocumentDistribution)
                    .where(
                        DocumentDistribution.document_id == matched_doc_id,
                        DocumentDistribution.recipient_id == matched_rec_id,
                    )
                    .order_by(DocumentDistribution.distributed_at.desc())
                    .limit(1)
                )
                if dist_row is not None:
                    evidence["distribution_id"] = dist_row.id
                    evidence["key_id"] = dist_row.key_id
                    evidence["key_version"] = dist_row.key_version

                dec_evt = db.scalar(
                    select(DecryptionActivityEvent)
                    .where(
                        DecryptionActivityEvent.document_id == matched_doc_id,
                        DecryptionActivityEvent.recipient_id == matched_rec_id,
                        DecryptionActivityEvent.decryption_result == "SUCCESS",
                    )
                    .order_by(DecryptionActivityEvent.decrypted_at_utc.desc())
                    .limit(1)
                )
                if dec_evt is not None:
                    evidence["related_decryption_at_utc"] = dec_evt.decrypted_at_utc.isoformat()
                    evidence["related_receipt_id"] = dec_evt.receipt_id or dec_evt.event_id
                    evidence["related_ledger_reference"] = dec_evt.ledger_reference
                    evidence["related_key_code"] = dec_evt.key_code
                    evidence["related_key_version"] = dec_evt.key_version

                append_ledger_block(
                    db,
                    event_type="LEAK_WATERMARK_MATCHED",
                    event_ref=f"INV_MATCH:{inv_id}",
                    document_id=matched_doc_id,
                    actor_id=admin_user.id,
                    payload={
                        "investigation_code": inv_code,
                        "watermark_id": extracted_wid,
                        "match_tier": match_tier,
                        "confidence": confidence,
                        "matched_recipient_id": matched_rec_id,
                        "matched_manifest_id": matched_manifest_id,
                    },
                )
        else:
            evidence["match_tier"] = match_tier
            evidence["matching_confidence"] = confidence
    except CorruptedDocumentError as exc:
        outcome = "ANALYSIS_FAILED"
        evidence["error"] = str(exc)

    inv = LeakInvestigation(
        id=inv_id,
        investigation_code=inv_code,
        investigator_id=admin_user.id,
        organization_id=admin_user.organization_id,
        suspected_filename=original_filename,
        file_extension=ext,
        file_size_bytes=len(raw_bytes),
        suspected_sha256=suspected_sha256,
        outcome=outcome,
        extracted_watermark_id=extracted_wid,
        matched_document_id=matched_doc_id,
        matched_recipient_id=matched_rec_id,
        matched_manifest_id=matched_manifest_id,
        evidence_json=json.dumps(evidence, separators=(",", ":"), sort_keys=True),
    )
    db.add(inv)
    db.flush()

    append_ledger_block(
        db,
        event_type="LEAK_INVESTIGATION_COMPLETED",
        event_ref=f"INV_DONE:{inv_id}",
        document_id=matched_doc_id,
        actor_id=admin_user.id,
        payload={
            "investigation_code": inv_code,
            "outcome": outcome,
            "suspected_sha256": suspected_sha256,
        },
    )
    record_activity(
        db,
        action="LEAK_INVESTIGATION_COMPLETED",
        actor_id=admin_user.id,
        target_user_id=matched_rec_id,
        details={
            "investigation_id": inv.id,
            "investigation_code": inv_code,
            "outcome": outcome,
        },
    )
    db.commit()
    db.refresh(inv)
    return _to_investigation_out(inv)


def list_investigations(
    db: Session, *, limit: int = 50, organization_id: str | None = None
) -> list[LeakInvestigationOut]:
    stmt = select(LeakInvestigation).order_by(LeakInvestigation.created_at.desc()).limit(limit)
    if organization_id is not None:
        stmt = stmt.where(LeakInvestigation.organization_id == organization_id)
    rows = db.scalars(stmt).all()
    return [_to_investigation_out(r) for r in rows]


def export_investigation_report(
    db: Session, *, investigation_id: str, organization_id: str | None = None
) -> InvestigationReportOut:
    inv = db.scalar(select(LeakInvestigation).where(LeakInvestigation.id == investigation_id))
    if inv is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation record not found.",
        )
    if organization_id is not None and inv.organization_id != organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Investigation belongs to another organization.",
        )
    return InvestigationReportOut(
        generated_at=_utc_now().isoformat().replace("+00:00", "Z"),
        investigation=_to_investigation_out(inv),
        limitations=KNOWN_LIMITATIONS,
    )


def export_investigation_report_pdf(
    db: Session, *, investigation_id: str, organization_id: str | None = None
) -> tuple[str, bytes]:
    report = export_investigation_report(
        db, investigation_id=investigation_id, organization_id=organization_id
    )
    inv = report.investigation
    ev = inv.evidence or {}
    buf = io.BytesIO()
    pdf = SimpleDocTemplate(
        buf,
        pagesize=letter,
        title=f"ProvenanceGuard Leak Verification Report - {inv.investigation_code}",
    )
    styles = getSampleStyleSheet()
    story = [
        Paragraph("ProvenanceGuard — Photographic Leak Verification Report", styles["Title"]),
        Paragraph(
            f"VERIFY • TRUST • PROTECT | Investigation: {escape(inv.investigation_code)} | Generated: {escape(report.generated_at)}",
            styles["Normal"],
        ),
        Spacer(1, 12),
        Paragraph(f"<b>Outcome:</b> {escape(inv.outcome)} ({escape(str(ev.get('match_tier', inv.outcome)))})", styles["Normal"]),
        Paragraph(f"<b>Matching Confidence:</b> {escape(str(ev.get('matching_confidence', 0.0)))}", styles["Normal"]),
        Paragraph(f"<b>Suspected Filename:</b> {escape(inv.suspected_filename)} ({inv.file_size_bytes:,} bytes)", styles["Normal"]),
        Paragraph(f"<b>Uploaded Evidence SHA-256:</b> {escape(inv.suspected_sha256)}", styles["Normal"]),
        Paragraph(f"<b>Extracted Watermark ID:</b> {escape(inv.extracted_watermark_id or 'None')}", styles["Normal"]),
        Paragraph(f"<b>Matched Document:</b> {escape(inv.matched_document_code or 'None')} — {escape(inv.matched_document_title or '')}", styles["Normal"]),
        Paragraph(f"<b>Suspected Recipient:</b> {escape(inv.matched_recipient_code or 'None')} — {escape(inv.matched_recipient_name or '')}", styles["Normal"]),
        Paragraph(f"<b>Related Decryption Timestamp:</b> {escape(str(ev.get('related_decryption_at_utc', 'N/A')))}", styles["Normal"]),
        Paragraph(f"<b>Related Key / Version:</b> {escape(str(ev.get('related_key_code') or ev.get('key_id') or 'N/A'))} (v{escape(str(ev.get('related_key_version') or ev.get('key_version') or '?'))})", styles["Normal"]),
        Paragraph(f"<b>Related Receipt ID:</b> {escape(str(ev.get('related_receipt_id', 'N/A')))}", styles["Normal"]),
        Paragraph(f"<b>Ledger Reference:</b> {escape(str(ev.get('related_ledger_reference', 'N/A')))}", styles["Normal"]),
        Spacer(1, 10),
        Paragraph(f"<b>Attribution Notice:</b> {escape(inv.attribution_note)}", styles["Italic"]),
    ]
    pdf.build(story)
    return f"{inv.investigation_code}-leak-verification-report.pdf", buf.getvalue()
