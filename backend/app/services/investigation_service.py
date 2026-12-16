from datetime import datetime, timezone
import hashlib
import io
import json
import logging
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
from app.core.time_utils import format_ist
from app.models.audit import ActivityLog
from app.models.document import Document, DocumentDistribution
from app.models.organization import OrganizationSetting
from app.models.provenance import (
    DecryptionActivityEvent,
    DecryptionReceipt,
    DocumentAccessRequest,
    DocumentExpiryExtension,
    DocumentLineWatermark,
    DocumentWatermark,
    DownloadActivityEvent,
    LeakInvestigation,
    ProvenanceLedgerBlock,
)
from app.models.user import RecipientDevice, User, UserKey
from app.schemas.investigation import (
    InvestigationReportOut,
    LeakInvestigationOut,
)
from app.services.audit_service import record_activity
from app.services.document_service import _safe_storage_path, _sanitize_original_filename
from app.services.ledger_service import append_ledger_block
from app.services.watermark_service import (
    CorruptedDocumentError,
    decrypt_forensic_references,
    evaluate_suspected_image_against_candidates,
    extract_embedded_images_from_document,
    extract_forensic_watermark,
)

logger = logging.getLogger("provenance_guard.investigation")

ATTRIBUTION_DISCLAIMER = (
    "A verified forensic watermark identifies cryptographic association with a recipient-specific "
    "distributed copy. Attribution identifies the distributed copy, not definitive proof of the "
    "physical individual who photographed or disclosed the file."
)

KNOWN_LIMITATIONS = [
    "Spread-spectrum and QIM image watermarks survive moderate JPEG recompression, resizing, 90/180/270 and moderate tilt rotation, cropping including sufficiently clear single-line crops/screenshots, brightness/contrast shifts, screenshots, and perspective camera captures; extreme blur, severe compression, or heavily degraded tiny excerpts may yield INSUFFICIENT_EVIDENCE or WATERMARK_NOT_DETECTED.",
    "Editable format line-level watermarks (TXT, DOCX, XLSX, PPTX, PDF) bind each line independently with server-side 128-bit HMAC tags and normalized content hashes; editing, reordering, deleting, or splicing lines across recipients is flagged as TAMPERING_DETECTED.",
    "Supported forensic formats are PNG, JPG/JPEG, PDF, DOCX, TXT, XLSX, and PPTX; legacy binary Office formats (.doc, .xls, .ppt) and other formats return UNSUPPORTED_FORMAT without fabricating matches.",
    "SHA-256 or visual similarity alone NEVER attributes a leak to a recipient without authenticated watermark verification.",
]

_MIN_SS_RHO = 0.16
_MIN_SS_Z = 4.2
_MIN_RUNNER_UP_MARGIN = 0.08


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


def _build_recipient_attribution_history(
    db: Session,
    *,
    wm_row: DocumentWatermark,
    doc_obj: Document | None,
    recipient_obj: User | None,
    current_investigation_id: str,
) -> dict[str, Any]:
    """Assemble full recorded recipient, distribution, permission, decryption, download & audit history."""
    org_obj = (
        db.scalar(select(OrganizationSetting).where(OrganizationSetting.id == doc_obj.organization_id))
        if doc_obj and doc_obj.organization_id
        else None
    )

    dist_row = db.scalar(
        select(DocumentDistribution)
        .where(
            DocumentDistribution.document_id == wm_row.document_id,
            DocumentDistribution.recipient_id == wm_row.recipient_id,
        )
        .order_by(DocumentDistribution.distributed_at.desc())
        .limit(1)
    )

    # Expiry extension history
    extensions = (
        db.scalars(
            select(DocumentExpiryExtension)
            .where(DocumentExpiryExtension.document_id == wm_row.document_id)
            .order_by(DocumentExpiryExtension.created_at.desc())
            .limit(20)
        ).all()
    )

    # Permission history for (document_id, recipient_id)
    perms = db.scalars(
        select(DocumentAccessRequest)
        .where(
            DocumentAccessRequest.document_id == wm_row.document_id,
            DocumentAccessRequest.recipient_id == wm_row.recipient_id,
        )
        .order_by(DocumentAccessRequest.requested_at.desc())
        .limit(20)
    ).all()

    # Decryption activity & signed receipts
    dec_events = db.scalars(
        select(DecryptionActivityEvent)
        .where(
            DecryptionActivityEvent.document_id == wm_row.document_id,
            DecryptionActivityEvent.recipient_id == wm_row.recipient_id,
        )
        .order_by(DecryptionActivityEvent.decrypted_at_utc.desc())
        .limit(30)
    ).all()
    receipts = db.scalars(
        select(DecryptionReceipt)
        .where(
            DecryptionReceipt.document_id == wm_row.document_id,
            DecryptionReceipt.recipient_id == wm_row.recipient_id,
        )
        .order_by(DecryptionReceipt.received_at.desc())
        .limit(20)
    ).all()

    # Download activity (encrypted + decrypted)
    downloads = db.scalars(
        select(DownloadActivityEvent)
        .where(
            DownloadActivityEvent.document_id == wm_row.document_id,
            DownloadActivityEvent.user_id == wm_row.recipient_id,
        )
        .order_by(DownloadActivityEvent.downloaded_at_utc.desc())
        .limit(30)
    ).all()

    # Recorded devices & fingerprints
    devices = db.scalars(
        select(RecipientDevice)
        .where(RecipientDevice.user_id == wm_row.recipient_id)
        .order_by(RecipientDevice.last_seen_at.desc())
        .limit(10)
    ).all()

    # Revocations & key status
    key_obj = (
        db.scalar(select(UserKey).where(UserKey.id == dist_row.key_id))
        if dist_row and dist_row.key_id
        else None
    )

    # Related security anomalies
    anomalies = [
        {
            "event_id": e.event_id,
            "result": e.decryption_result,
            "failure_reason": e.failure_reason,
            "timestamp_ist": format_ist(e.decrypted_at_utc),
            "device_reference": e.device_reference or "Unavailable",
        }
        for e in dec_events
        if e.is_suspicious
    ]

    # Ledger events & audit logs referencing this document/recipient
    ledger_rows = db.scalars(
        select(ProvenanceLedgerBlock)
        .where(ProvenanceLedgerBlock.document_id == wm_row.document_id)
        .order_by(ProvenanceLedgerBlock.sequence_no.desc())
        .limit(25)
    ).all()

    audit_rows = db.scalars(
        select(ActivityLog)
        .where(
            (ActivityLog.actor_id == wm_row.recipient_id)
            | (ActivityLog.target_user_id == wm_row.recipient_id)
        )
        .order_by(ActivityLog.created_at.desc())
        .limit(25)
    ).all()

    prior_invs = db.scalars(
        select(LeakInvestigation)
        .where(
            LeakInvestigation.matched_document_id == wm_row.document_id,
            LeakInvestigation.matched_recipient_id == wm_row.recipient_id,
            LeakInvestigation.id != current_investigation_id,
        )
        .order_by(LeakInvestigation.created_at.desc())
        .limit(10)
    ).all()

    revocations: list[dict[str, Any]] = []
    if doc_obj and getattr(doc_obj, "access_revoked", False):
        revocations.append(
            {
                "type": "DOCUMENT_ACCESS_REVOKED",
                "reason": doc_obj.access_revocation_reason or "Unavailable",
                "revoked_at_ist": format_ist(doc_obj.access_revoked_at) if doc_obj.access_revoked_at else "Unavailable",
            }
        )
    if key_obj and key_obj.key_status in ("REVOKED", "COMPROMISED"):
        revocations.append(
            {
                "type": f"KEY_{key_obj.key_status}",
                "reason": key_obj.revocation_reason or key_obj.compromise_reason or "Unavailable",
                "revoked_at_ist": format_ist(key_obj.revoked_at or key_obj.compromised_at)
                if (key_obj.revoked_at or key_obj.compromised_at)
                else "Unavailable",
            }
        )
    for p in perms:
        if p.status == "REVOKED":
            revocations.append(
                {
                    "type": "PERMISSION_REVOKED",
                    "reason": p.decision_reason or "Unavailable",
                    "revoked_at_ist": format_ist(p.decided_at) if p.decided_at else "Unavailable",
                }
            )

    admin_ids = {p.decided_by_admin_id for p in perms if p.decided_by_admin_id}
    admin_map = (
        {
            u.id: u.full_name
            for u in db.scalars(select(User).where(User.id.in_(admin_ids))).all()
        }
        if admin_ids
        else {}
    )
    return {
        "recipient_details": {
            "recipient_id": wm_row.recipient_id,
            "recipient_code": recipient_obj.recipient_code if recipient_obj else "Unavailable",
            "recipient_name": recipient_obj.full_name if recipient_obj else "Unavailable",
            "organization_name": org_obj.organization_name if org_obj else "Unavailable",
            "organization_id": doc_obj.organization_id if doc_obj else "Unavailable",
            "account_status": recipient_obj.status if recipient_obj else "Unavailable",
        },
        "document_and_distribution": {
            "document_id": wm_row.document_id,
            "document_code": doc_obj.document_code if doc_obj else "Unavailable",
            "document_name": doc_obj.title if doc_obj else "Unavailable",
            "original_filename": doc_obj.original_filename if doc_obj else "Unavailable",
            "distribution_id": dist_row.id if dist_row else "Unavailable",
            "assigned_at_ist": format_ist(dist_row.distributed_at) if dist_row else "Unavailable",
            "watermark_id": wm_row.watermark_id,
            "watermark_version": wm_row.algorithm_version,
            "watermark_algorithm": wm_row.algorithm,
            "watermark_created_at_ist": format_ist(wm_row.created_at),
            "watermark_verification_status": wm_row.verification_status,
            "expires_at_ist": format_ist(doc_obj.expires_at) if doc_obj and doc_obj.expires_at else "Unavailable",
            "expiry_extensions": [
                {
                    "previous_expiry_ist": format_ist(ext.previous_expiry) if ext.previous_expiry else "None",
                    "new_expiry_ist": format_ist(ext.new_expiry) if ext.new_expiry else "None",
                    "reason": ext.reason or "Unavailable",
                    "created_at_ist": format_ist(ext.created_at),
                }
                for ext in extensions
            ],
        },
        "permission_history": [
            {
                "request_id": p.id,
                "status": p.status,
                "requested_at_ist": format_ist(p.requested_at),
                "decided_at_ist": format_ist(p.decided_at) if p.decided_at else "Unavailable",
                "decided_by_name": (
                    admin_map.get(p.decided_by_admin_id, "Unavailable")
                    if p.decided_by_admin_id
                    else "Unavailable"
                ),
                "reason": p.decision_reason or p.reason or "Unavailable",
            }
            for p in perms
        ],
        "decryption_and_download_history": {
            "decryption_events": [
                {
                    "event_id": e.event_id,
                    "result": e.decryption_result,
                    "timestamp_ist": format_ist(e.decrypted_at_utc),
                    "is_offline": bool(e.is_offline),
                    "device_reference": e.device_reference or "Unavailable",
                    "receipt_id": e.receipt_id or "Unavailable",
                }
                for e in dec_events
            ],
            "signed_receipt_count": len(receipts),
            "downloads": [
                {
                    "download_type": d.download_type,
                    "filename": d.filename,
                    "save_status": d.save_status,
                    "timestamp_ist": format_ist(d.downloaded_at_utc),
                }
                for d in downloads
            ],
        },
        "security_and_audit_history": {
            "recorded_ip_address": "Unavailable",
            "devices": [
                {
                    "device_name": dv.device_name,
                    "platform": dv.platform,
                    "device_fingerprint": dv.device_fingerprint or "Unavailable",
                    "last_seen_at_ist": format_ist(dv.last_seen_at),
                }
                for dv in devices
            ],
            "security_anomalies": anomalies,
            "revocations": revocations,
            "ledger_events": [
                {
                    "sequence_no": lb.sequence_no,
                    "event_type": lb.event_type,
                    "event_ref": lb.event_ref,
                    "timestamp_ist": format_ist(lb.created_at),
                }
                for lb in ledger_rows
            ],
            "audit_events": [
                {
                    "action": al.action,
                    "timestamp_ist": format_ist(al.created_at),
                }
                for al in audit_rows
            ],
            "previous_investigations": [
                {
                    "investigation_code": pi.investigation_code,
                    "outcome": pi.outcome,
                    "created_at_ist": format_ist(pi.created_at),
                }
                for pi in prior_invs
            ],
        },
    }


async def run_leak_investigation(
    db: Session,
    *,
    admin_user: User,
    file: UploadFile,
) -> LeakInvestigationOut:
    """Analyze a suspected leaked image, screenshot, photo, or document across ALL recipient distributions."""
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
    org_scope = None if admin_user.role == "SUPER_ADMIN" else admin_user.organization_id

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

    outcome: str = "WATERMARK_NOT_DETECTED"
    extracted_wid: str | None = None
    matched_doc_id: str | None = None
    matched_rec_id: str | None = None
    matched_manifest_id: str | None = None
    wm_row: DocumentWatermark | None = None
    match_tier = "NO_RELIABLE_MATCH"
    confidence = 0.0
    evidence: dict[str, Any] = {
        "suspected_sha256": suspected_sha256,
        "suspected_filename": original_filename,
        "file_extension": ext,
        "file_size_bytes": len(raw_bytes),
        "transformations_detected": [],
    }

    try:
        logger.info(
            "Leak investigation started: inv=%s ext=%s size_bytes=%d org_scoped=%s",
            inv_code,
            ext,
            len(raw_bytes),
            org_scope is not None,
        )
        extraction = extract_forensic_watermark(raw_bytes, file_extension=ext)
        evidence["supported_format"] = extraction.supported
        evidence["algorithm"] = extraction.algorithm
        evidence["token_found"] = extraction.token_found
        evidence["hmac_valid"] = extraction.hmac_valid
        logger.info(
            "Blind extraction stage: inv=%s supported=%s alg=%s token_found=%s hmac_valid=%s mac_bits=%s",
            inv_code,
            extraction.supported,
            extraction.algorithm,
            extraction.token_found,
            extraction.hmac_valid,
            extraction.mac_bits,
        )

        pgw4_line_signals = [s for s in (extraction.line_signals or []) if s.is_line_token]
        if not extraction.supported:
            outcome = "UNSUPPORTED_FORMAT"
            evidence["token_auth_status"] = "UNSUPPORTED_FORMAT"
        elif pgw4_line_signals and (not extraction.token_found or extraction.hmac_valid):
            # PGW4 line-level extraction and tamper/splice/edit/reorder verification
            line_signals = pgw4_line_signals
            invalid_line_indices = [s.line_index for s in line_signals if not s.hmac_valid]
            valid_line_matches: list[tuple[Any, DocumentLineWatermark]] = []
            unknown_line_indices: list[int] = []
            cross_org_blocked = False

            for sig in line_signals:
                if not sig.hmac_valid or not sig.opaque_token:
                    continue
                dlw = db.scalar(
                    select(DocumentLineWatermark).where(
                        DocumentLineWatermark.line_opaque_token == sig.opaque_token
                    )
                )
                if dlw is None:
                    unknown_line_indices.append(sig.line_index)
                    continue
                if org_scope is not None and dlw.organization_id is not None and dlw.organization_id != org_scope:
                    cross_org_blocked = True
                    continue
                valid_line_matches.append((sig, dlw))

            if cross_org_blocked and not valid_line_matches:
                outcome = "DOCUMENT_NOT_IDENTIFIED"
                evidence["token_auth_status"] = "ORG_ISOLATION_BLOCKED"
                evidence["reason"] = "Matched line-level watermark belongs to another organization."
            elif invalid_line_indices and not valid_line_matches:
                outcome = "INVALID_WATERMARK"
                evidence["token_auth_status"] = "INVALID_HMAC"
                evidence["missing_or_invalid_lines"] = invalid_line_indices
                evidence["reason"] = "Line-level watermark token failed HMAC authentication."
            elif unknown_line_indices and not valid_line_matches:
                outcome = "INVALID_WATERMARK"
                evidence["token_auth_status"] = "UNKNOWN_TOKEN"
                evidence["missing_or_invalid_lines"] = unknown_line_indices
                evidence["reason"] = "Line-level watermark token does not match any registered record."
            elif valid_line_matches:
                distinct_recs = {dlw.recipient_id for _, dlw in valid_line_matches}
                distinct_docs = {dlw.document_id for _, dlw in valid_line_matches}
                tamper_reasons: list[str] = list(extraction.tampering_reasons)

                if len(distinct_recs) > 1:
                    tamper_reasons.append("cross_recipient_line_splice")
                if len(distinct_docs) > 1:
                    tamper_reasons.append("cross_document_line_splice")
                if invalid_line_indices:
                    tamper_reasons.append("line_hmac_verification_failed")
                if unknown_line_indices:
                    tamper_reasons.append("unregistered_line_token")

                # Check doc-level vs line-level recipient mismatch
                doc_cand: DocumentWatermark | None = None
                if extraction.token_found and extraction.hmac_valid and extraction.opaque_token:
                    doc_cand = db.scalar(
                        select(DocumentWatermark).where(
                            DocumentWatermark.opaque_token == extraction.opaque_token
                        )
                    )
                    if doc_cand is not None and doc_cand.recipient_id not in distinct_recs:
                        tamper_reasons.append("doc_line_recipient_mismatch")

                # Pick primary candidate watermark record to check line content hashes, deletions & order
                primary_dlw = valid_line_matches[0][1]
                primary_wm = db.scalar(
                    select(DocumentWatermark).where(
                        DocumentWatermark.id == primary_dlw.watermark_record_id
                    )
                )
                registered_lines = db.scalars(
                    select(DocumentLineWatermark)
                    .where(DocumentLineWatermark.watermark_record_id == primary_dlw.watermark_record_id)
                    .order_by(DocumentLineWatermark.line_index.asc())
                ).all()
                total_reg = len(registered_lines)

                content_mismatch_lines: list[int] = []
                for sig, dlw in valid_line_matches:
                    if (
                        sig.content_hash_observed
                        and dlw.line_content_hash
                        and sig.content_hash_observed != dlw.line_content_hash
                    ):
                        content_mismatch_lines.append(dlw.line_index)
                if content_mismatch_lines:
                    tamper_reasons.append("line_content_modified")

                observed_indices = [dlw.line_index for _, dlw in valid_line_matches]
                if len(observed_indices) >= 2 and observed_indices != sorted(observed_indices):
                    tamper_reasons.append("line_order_modified")

                if (
                    extraction.token_found
                    and ext in ("txt", "docx", "xlsx", "pptx")
                    and total_reg >= 2
                    and len(valid_line_matches) < total_reg
                    and not invalid_line_indices
                ):
                    tamper_reasons.append("lines_deleted_or_missing")

                dedup_reasons = list(dict.fromkeys(tamper_reasons))
                auth_lines_out = [
                    {
                        "line_index": dlw.line_index,
                        "page_number": dlw.page_number,
                        "recipient_id": dlw.recipient_id,
                        "line_watermark_id": dlw.line_watermark_id,
                        "hmac_valid": sig.hmac_valid,
                        "content_intact": dlw.line_index not in content_mismatch_lines,
                    }
                    for sig, dlw in valid_line_matches
                ]
                matched_line_set = {dlw.line_index for _, dlw in valid_line_matches}
                missing_lines = sorted(
                    {
                        *[r.line_index for r in registered_lines if r.line_index not in matched_line_set],
                        *invalid_line_indices,
                        *unknown_line_indices,
                        *content_mismatch_lines,
                    }
                )
                evidence["matched_line_indices"] = [dlw.line_index for _, dlw in valid_line_matches]
                evidence["authenticated_lines"] = auth_lines_out
                evidence["missing_or_invalid_lines"] = missing_lines
                evidence["total_registered_lines"] = total_reg
                evidence["tampering_reasons"] = dedup_reasons
                evidence["tampering_detected"] = bool(dedup_reasons)

                if dedup_reasons:
                    outcome = "TAMPERING_DETECTED"
                    match_tier = "TAMPERING_DETECTED"
                    confidence = 0.0
                    matched_doc_id = primary_dlw.document_id
                    evidence["token_auth_status"] = "TAMPERING_DETECTED"
                    evidence["conflicting_recipient_ids"] = sorted(distinct_recs)
                    evidence["reason"] = (
                        "Document or line-level tampering detected (" + ", ".join(dedup_reasons) + ")."
                    )
                elif primary_wm is not None:
                    wm_row = primary_wm
                    extracted_wid = primary_wm.watermark_id
                    outcome = "VERIFIED_RECIPIENT_MATCH"
                    match_tier = "VERIFIED_MATCH"
                    confidence = 1.0
                    evidence["token_auth_status"] = "HMAC_128BIT_VERIFIED"
                    evidence["line_auth_status"] = "PGW4_LINE_HMAC_128BIT_VERIFIED"
                    evidence["legacy_token_compat"] = False
                    evidence["mac_bits"] = 128
                    evidence["matched_via"] = (
                        "SINGLE_LINE_WATERMARK_EXTRACTION"
                        if len(valid_line_matches) == 1 and total_reg > 1
                        else "LINE_LEVEL_WATERMARK_EXTRACTION"
                    )
                else:
                    outcome = "INVALID_WATERMARK"
                    evidence["token_auth_status"] = "UNKNOWN_TOKEN"
        elif extraction.token_found and not extraction.hmac_valid:
            outcome = "INVALID_WATERMARK"
            evidence["token_auth_status"] = "INVALID_HMAC"
            evidence["reason"] = "Forensic watermark token failed HMAC authentication or was modified."
        elif extraction.token_found and extraction.hmac_valid:
            candidate: DocumentWatermark | None = None
            if extraction.opaque_token:
                candidate = db.scalar(
                    select(DocumentWatermark).where(
                        DocumentWatermark.opaque_token == extraction.opaque_token
                    )
                )
            elif extraction.watermark_id:
                candidate = db.scalar(
                    select(DocumentWatermark).where(
                        DocumentWatermark.watermark_id == extraction.watermark_id
                    )
                )
            if candidate is None:
                outcome = "INVALID_WATERMARK"
                evidence["token_auth_status"] = "UNKNOWN_TOKEN"
                evidence["reason"] = "Watermark token does not match any registered recipient distribution."
            else:
                doc_chk = db.scalar(select(Document).where(Document.id == candidate.document_id))
                if org_scope is not None and doc_chk is not None and doc_chk.organization_id != org_scope:
                    outcome = "DOCUMENT_NOT_IDENTIFIED"
                    evidence["token_auth_status"] = "ORG_ISOLATION_BLOCKED"
                    evidence["reason"] = "Matched watermark belongs to another organization."
                else:
                    is_legacy_32 = bool(extraction.legacy_token or extraction.mac_bits == 32)
                    cand_det: dict[str, Any] = {}
                    if candidate.watermark_details:
                        try:
                            parsed_det = json.loads(candidate.watermark_details)
                            if isinstance(parsed_det, dict):
                                cand_det = parsed_det
                        except Exception:
                            cand_det = {}
                    ver_tuple = tuple(
                        int(part)
                        for part in str(candidate.algorithm_version or "0").split(".")
                        if part.isdigit()
                    )
                    requires_128bit = cand_det.get("mac_bits") == 128 or ver_tuple >= (3, 1)
                    if is_legacy_32 and requires_128bit:
                        outcome = "INVALID_WATERMARK"
                        evidence["token_auth_status"] = "LEGACY_MAC_DOWNGRADE_REJECTED"
                        evidence["reason"] = (
                            "Watermark record requires a 128-bit HMAC tag; truncated 32-bit legacy tag was rejected."
                        )
                    else:
                        wm_row = candidate
                        extracted_wid = candidate.watermark_id
                        outcome = "VERIFIED_RECIPIENT_MATCH"
                        match_tier = "VERIFIED_MATCH"
                        confidence = 1.0
                        evidence["token_auth_status"] = (
                            "HMAC_LEGACY_32BIT_VERIFIED" if is_legacy_32 else "HMAC_128BIT_VERIFIED"
                        )
                        evidence["legacy_token_compat"] = is_legacy_32
                        evidence["mac_bits"] = extraction.mac_bits or (32 if is_legacy_32 else 128)
                        evidence["matched_via"] = "BLIND_WATERMARK_EXTRACTION"
        elif ext in ("png", "jpg", "jpeg"):
            # Photographic / transformed / single-line image pipeline across ALL org docs & line records
            doc_stmt = select(Document).where(Document.is_encrypted.is_(True))
            if org_scope is not None:
                doc_stmt = doc_stmt.where(Document.organization_id == org_scope)
            org_docs = db.scalars(doc_stmt).all()

            document_originals: list[tuple[str, bytes]] = []
            candidate_watermarks_by_doc: dict[str, list[dict[str, Any]]] = {}
            candidate_lines_by_doc: dict[str, list[dict[str, Any]]] = {}
            for d in org_docs:
                wms = db.scalars(
                    select(DocumentWatermark).where(
                        DocumentWatermark.document_id == d.id,
                        DocumentWatermark.watermark_status == "EMBEDDED",
                    )
                ).all()
                if not wms:
                    continue
                wm_list = [
                    {
                        "watermark_id": w.watermark_id,
                        "opaque_token": w.opaque_token,
                        "recipient_id": w.recipient_id,
                    }
                    for w in wms
                    if w.opaque_token
                ]
                if not wm_list:
                    continue
                line_rows = db.scalars(
                    select(DocumentLineWatermark).where(
                        DocumentLineWatermark.document_id == d.id
                    )
                ).all()
                if line_rows:
                    wm_hex_by_rec_id = {w.id: w.watermark_id for w in wms}
                    line_dicts: list[dict[str, Any]] = []
                    for lr in line_rows:
                        try:
                            bbox_d = json.loads(lr.band_bbox_json) if lr.band_bbox_json else {}
                        except Exception:
                            bbox_d = {}
                        line_dicts.append(
                            {
                                "watermark_record_id": wm_hex_by_rec_id.get(lr.watermark_record_id, lr.watermark_record_id),
                                "document_id": lr.document_id,
                                "recipient_id": lr.recipient_id,
                                "line_index": lr.line_index,
                                "line_watermark_id": lr.line_watermark_id,
                                "line_opaque_token": lr.line_opaque_token,
                                "band_bbox": bbox_d,
                            }
                        )
                    candidate_lines_by_doc[d.id] = line_dicts

                d_ext = (d.file_extension or "").lower().lstrip(".")
                fref_name: str | None = None
                for w in wms:
                    if w.watermark_details:
                        try:
                            det = json.loads(w.watermark_details)
                            if isinstance(det, dict) and det.get("forensic_ref_filename"):
                                fref_name = str(det["forensic_ref_filename"])
                                break
                        except Exception:
                            pass
                if fref_name:
                    fref_path = _safe_storage_path(fref_name)
                    if fref_path.is_file():
                        for ref_img_bytes in decrypt_forensic_references(
                            fref_path.read_bytes(), document_id=d.id
                        ):
                            document_originals.append((d.id, ref_img_bytes))
                            candidate_watermarks_by_doc[d.id] = wm_list
                        continue
                p = _safe_storage_path(d.storage_filename)
                if not p.is_file() or d.storage_filename.endswith(".enc"):
                    continue
                orig_raw = p.read_bytes()
                if d_ext in ("png", "jpg", "jpeg"):
                    document_originals.append((d.id, orig_raw))
                    candidate_watermarks_by_doc[d.id] = wm_list
                elif d_ext in ("docx", "pdf", "xlsx", "pptx"):
                    for emb_img in extract_embedded_images_from_document(orig_raw, file_extension=d_ext):
                        document_originals.append((d.id, emb_img))
                        candidate_watermarks_by_doc[d.id] = wm_list

            logger.info(
                "Photographic/screenshot search: inv=%s org_docs=%d ref_candidates=%d line_docs=%d",
                inv_code,
                len(org_docs),
                len(document_originals),
                len(candidate_lines_by_doc),
            )
            analysis = evaluate_suspected_image_against_candidates(
                raw_bytes,
                document_originals=document_originals,
                candidate_watermarks_by_doc=candidate_watermarks_by_doc,
                candidate_lines_by_doc=candidate_lines_by_doc,
            )
            evidence["document_similarity"] = round(analysis.document_similarity, 4)
            evidence["transformations_detected"] = analysis.transformations_detected
            evidence["control_max_z"] = round(analysis.control_max_z, 3)
            line_details = analysis.line_match_details or {}
            if line_details:
                evidence["line_match_details"] = line_details
                evidence["matched_line_indices"] = line_details.get("matched_line_indices", [])
                evidence["authenticated_lines"] = line_details.get("authenticated_lines", [])
                evidence["missing_or_invalid_lines"] = line_details.get("missing_or_invalid_lines", [])
                evidence["total_registered_lines"] = line_details.get("total_registered_lines")
                evidence["tampering_detected"] = bool(line_details.get("tampering_detected", False))
                evidence["tampering_reasons"] = line_details.get("tampering_reasons", [])
            logger.info(
                "Photographic/screenshot alignment: inv=%s matched=%s sim=%.4f ctrl_z=%.3f best_rho=%.4f best_z=%.3f mode=%s xforms=%s",
                inv_code,
                analysis.document_matched,
                analysis.document_similarity,
                analysis.control_max_z,
                analysis.best_score.correlation if analysis.best_score else 0.0,
                analysis.best_score.z_score if analysis.best_score else 0.0,
                line_details.get("mode", "full"),
                analysis.transformations_detected,
            )

            if line_details.get("tampering_detected") and analysis.matched_document_id is not None:
                matched_doc_id = analysis.matched_document_id
                outcome = "TAMPERING_DETECTED"
                match_tier = "TAMPERING_DETECTED"
                evidence["token_auth_status"] = "CROSS_RECIPIENT_LINE_SPLICE"
                evidence["reason"] = (
                    "Lines inside the submitted image authenticated cleanly to different recipients "
                    "(cross-recipient splice tampering detected)."
                )
            elif not analysis.document_matched or analysis.matched_document_id is None:
                outcome = "DOCUMENT_NOT_IDENTIFIED"
                evidence["token_auth_status"] = "NOT_DETECTED"
                evidence["reason"] = "Uploaded image could not be confidently matched to a registered original document."
            else:
                matched_doc_id = analysis.matched_document_id
                best = analysis.best_score
                runner = analysis.runner_up_score
                evidence["candidate_scores"] = [
                    {
                        "watermark_id": sc.watermark_id,
                        "recipient_id": sc.recipient_id,
                        "correlation": round(sc.correlation, 4),
                        "z_score": round(sc.z_score, 3),
                    }
                    for sc in analysis.all_scores
                ]

                is_single_line_mode = line_details.get("mode") == "single_line_image"
                if is_single_line_mode:
                    strong_signal = (
                        not line_details.get("insufficient_evidence")
                        and best is not None
                        and best.correlation >= 0.30
                        and best.z_score >= 2.95
                        and best.z_score > analysis.control_max_z + 1.25
                    )
                else:
                    matched_line_cnt = len(line_details.get("matched_line_indices") or [])
                    strong_signal = best is not None and (
                        (
                            best.correlation >= _MIN_SS_RHO
                            and best.z_score >= _MIN_SS_Z
                            and best.z_score > analysis.control_max_z + 1.8
                        )
                        or (
                            matched_line_cnt >= 2
                            and best.correlation >= 0.25
                            and best.z_score >= 3.2
                            and best.z_score > analysis.control_max_z + 1.4
                        )
                    )

                if not strong_signal or best is None:
                    has_borderline_partial = (
                        "insufficient_crop_area" in analysis.transformations_detected
                        or (is_single_line_mode and best is not None and best.z_score >= 2.1)
                        or (not is_single_line_mode and best is not None and best.z_score >= 2.6)
                    )
                    if has_borderline_partial:
                        outcome = "INSUFFICIENT_EVIDENCE"
                        evidence["token_auth_status"] = "INSUFFICIENT_EVIDENCE"
                        evidence["reason"] = (
                            "Document region matched visually, but surviving line/pixel evidence is below the "
                            "statistical authentication threshold to attribute a recipient safely."
                        )
                    else:
                        outcome = "WATERMARK_NOT_DETECTED"
                        evidence["token_auth_status"] = "NOT_DETECTED"
                        evidence["reason"] = (
                            "Original document appearance matched, but no recipient-specific watermark signal "
                            "passed statistical authentication. Perceptual similarity alone never attributes a leak."
                        )
                else:
                    margin = (
                        best.correlation - max(runner.correlation, 0.0)
                        if runner is not None
                        else best.correlation
                    )
                    min_req_rho = 0.30 if is_single_line_mode else _MIN_SS_RHO
                    if runner is not None and runner.correlation >= min_req_rho and margin < _MIN_RUNNER_UP_MARGIN:
                        outcome = "AMBIGUOUS_MATCH"
                        evidence["token_auth_status"] = "AMBIGUOUS"
                        evidence["ambiguous_candidates"] = [
                            {"watermark_id": best.watermark_id, "recipient_id": best.recipient_id, "correlation": round(best.correlation, 4)},
                            {"watermark_id": runner.watermark_id, "recipient_id": runner.recipient_id, "correlation": round(runner.correlation, 4)},
                        ]
                        evidence["reason"] = "Multiple candidate watermarks scored within the ambiguity margin; refusing arbitrary attribution."
                    else:
                        cand_wm = db.scalar(
                            select(DocumentWatermark).where(
                                DocumentWatermark.watermark_id == best.watermark_id,
                                DocumentWatermark.document_id == matched_doc_id,
                                DocumentWatermark.watermark_status == "EMBEDDED",
                            )
                        )
                        if cand_wm is not None and cand_wm.opaque_token:
                            wm_row = cand_wm
                            extracted_wid = cand_wm.watermark_id
                            outcome = "VERIFIED_RECIPIENT_MATCH"
                            match_tier = "VERIFIED_MATCH"
                            confidence = round(min(0.99, max(0.75, best.correlation)), 4)
                            evidence["token_auth_status"] = (
                                "SINGLE_LINE_SPREAD_SPECTRUM_AUTHENTICATED"
                                if is_single_line_mode
                                else "SPREAD_SPECTRUM_HMAC_AUTHENTICATED"
                            )
                            evidence["matched_via"] = (
                                "SINGLE_LINE_IMAGE_ATTRIBUTION"
                                if is_single_line_mode
                                else "PHOTOGRAPHIC_SPREAD_SPECTRUM_ATTRIBUTION"
                            )
                        else:
                            outcome = "WATERMARK_NOT_DETECTED"
                            evidence["token_auth_status"] = "NOT_DETECTED"
        else:
            # Non-image formats (PDF/DOCX/TXT) with no extracted token -> check exact watermarked derivative only
            sha_wm = db.scalar(
                select(DocumentWatermark).where(
                    DocumentWatermark.derivative_sha256 == suspected_sha256,
                    DocumentWatermark.watermark_status == "EMBEDDED",
                    DocumentWatermark.derivative_sha256 != DocumentWatermark.original_sha256,
                )
            )
            if sha_wm is not None:
                doc_chk = db.scalar(select(Document).where(Document.id == sha_wm.document_id))
                if org_scope is None or doc_chk is None or doc_chk.organization_id == org_scope:
                    wm_row = sha_wm
                    extracted_wid = sha_wm.watermark_id
                    outcome = "VERIFIED_RECIPIENT_MATCH"
                    match_tier = "VERIFIED_MATCH"
                    confidence = 1.0
                    evidence["token_auth_status"] = "DERIVATIVE_VERIFIED"
                    evidence["matched_via"] = "EXACT_DERIVATIVE_SHA256"
                else:
                    outcome = "DOCUMENT_NOT_IDENTIFIED"
            else:
                outcome = "WATERMARK_NOT_DETECTED"
                evidence["token_auth_status"] = "NOT_DETECTED"

        if wm_row is not None and outcome == "VERIFIED_RECIPIENT_MATCH":
            doc_obj = db.scalar(select(Document).where(Document.id == wm_row.document_id))
            rec_obj = db.scalar(select(User).where(User.id == wm_row.recipient_id))
            matched_doc_id = wm_row.document_id
            matched_rec_id = wm_row.recipient_id
            matched_manifest_id = wm_row.manifest_id
            evidence["match_tier"] = match_tier
            evidence["matching_confidence"] = confidence
            evidence["watermark_version"] = wm_row.algorithm_version
            evidence["original_document_sha256"] = wm_row.original_sha256
            evidence["distributed_derivative_sha256"] = wm_row.derivative_sha256
            evidence["recipient_history"] = _build_recipient_attribution_history(
                db,
                wm_row=wm_row,
                doc_obj=doc_obj,
                recipient_obj=rec_obj,
                current_investigation_id=inv_id,
            )
            dist_info = evidence["recipient_history"]["document_and_distribution"]
            evidence["distribution_id"] = dist_info.get("distribution_id")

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
    logger.info(
        "Leak investigation completed: inv=%s outcome=%s auth_status=%s doc_id=%s",
        inv_code,
        outcome,
        evidence.get("token_auth_status"),
        matched_doc_id or "none",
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
    rh = ev.get("recipient_history") or {}
    rec_det = rh.get("recipient_details") or {}
    doc_dist = rh.get("document_and_distribution") or {}
    dec_dl = rh.get("decryption_and_download_history") or {}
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
        Paragraph(f"<b>Outcome:</b> {escape(inv.outcome)}", styles["Normal"]),
        Paragraph(f"<b>Token Authentication:</b> {escape(str(ev.get('token_auth_status', 'N/A')))}", styles["Normal"]),
        Paragraph(f"<b>Matching Confidence:</b> {escape(str(ev.get('matching_confidence', 0.0)))}", styles["Normal"]),
        Paragraph(f"<b>Suspected File:</b> {escape(inv.suspected_filename)} ({inv.file_extension.upper()}, {inv.file_size_bytes:,} bytes)", styles["Normal"]),
        Paragraph(f"<b>Uploaded Evidence SHA-256:</b> {escape(inv.suspected_sha256)}", styles["Normal"]),
        Paragraph(f"<b>Detected Transformations:</b> {escape(', '.join(ev.get('transformations_detected') or ['None']))}", styles["Normal"]),
        Paragraph(f"<b>Matched Document:</b> {escape(inv.matched_document_code or 'None')} — {escape(inv.matched_document_title or 'None')}", styles["Normal"]),
        Paragraph(f"<b>Suspected Recipient:</b> {escape(inv.matched_recipient_code or 'None')} — {escape(inv.matched_recipient_name or 'None')}", styles["Normal"]),
        Paragraph(f"<b>Organization:</b> {escape(str(rec_det.get('organization_name', 'Unavailable')))}", styles["Normal"]),
        Paragraph(f"<b>Distribution ID & Assigned At (IST):</b> {escape(str(doc_dist.get('distribution_id', 'Unavailable')))} ({escape(str(doc_dist.get('assigned_at_ist', 'Unavailable')))})", styles["Normal"]),
        Paragraph(f"<b>Watermark Version & Token Ref:</b> v{escape(str(ev.get('watermark_version', 'N/A')))} / {escape(inv.extracted_watermark_id or 'None')}", styles["Normal"]),
        Paragraph(
            f"<b>Line-Level Verification:</b> matched={escape(str(ev.get('matched_line_indices', [])))} | missing/invalid={escape(str(ev.get('missing_or_invalid_lines', [])))} | tamper_detected={escape(str(bool(ev.get('tampering_detected', False))))}",
            styles["Normal"],
        ),
        Paragraph(f"<b>Decryption Events / Downloads Recorded:</b> {len(dec_dl.get('decryption_events', []))} decryptions, {len(dec_dl.get('downloads', []))} downloads", styles["Normal"]),
        Spacer(1, 10),
        Paragraph(f"<b>Attribution Notice:</b> {escape(inv.attribution_note)}", styles["Italic"]),
    ]
    pdf.build(story)
    return f"{inv.investigation_code}-leak-verification-report.pdf", buf.getvalue()
