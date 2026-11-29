import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import secrets
from typing import Any
import uuid

from fastapi import HTTPException, status
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document, DocumentKeyEnvelope
from app.models.provenance import (
    DecryptionReceipt,
    DocumentDistributionManifest,
    DocumentWatermark,
    LeakInvestigation,
    ProvenanceLedgerBlock,
    VerificationReport,
)
from app.models.user import RecipientDevice, User, UserKey
from app.schemas.report import (
    VerificationCheckOut,
    VerificationReportOut,
    VerificationReportSummaryOut,
)
from app.services.audit_service import record_activity
from app.services.crypto_service import verify_ed25519_signature
from app.services.document_service import _safe_storage_path
from app.services.ledger_service import append_ledger_block, verify_ledger_integrity

REPORT_VERSION = "1.0"

REPORT_LIMITATIONS = [
    "Server-side verification cannot decrypt AES-256-GCM payloads or verify plaintext inside encrypted derivatives without the recipient's private X25519 key.",
    "A valid Ed25519 decryption receipt proves the registered device key signed the event, not the physical identity of the human operator.",
    "Forensic watermarks may not survive screenshots, print/scan cycles, or manual document reconstruction.",
    "Offline devices cannot receive real-time revocation updates until they reconnect.",
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _sha256_file(path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonicalize_evidence(evidence: dict[str, Any]) -> str:
    return json.dumps(evidence, separators=(",", ":"), sort_keys=True)


def compute_evidence_sha256(evidence: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize_evidence(evidence).encode("utf-8")).hexdigest()


def generate_verification_report(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
) -> VerificationReportOut:
    """Run comprehensive cryptographic & provenance checks and persist an evidence report."""
    doc = db.scalar(select(Document).where(Document.id == document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    if admin_user.organization_id is not None and doc.organization_id != admin_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Document belongs to another organization.",
        )

    checks: list[VerificationCheckOut] = []

    # 1. Original Document SHA-256
    if not doc.is_encrypted:
        actual_orig = _sha256_file(_safe_storage_path(doc.storage_filename))
        if actual_orig is None:
            checks.append(
                VerificationCheckOut(
                    check_name="original_document_hash",
                    status="FAILED",
                    summary="Unencrypted original file is missing from server storage.",
                    details={"expected_sha256": doc.sha256_hash},
                )
            )
        elif secrets.compare_digest(actual_orig, doc.sha256_hash):
            checks.append(
                VerificationCheckOut(
                    check_name="original_document_hash",
                    status="VERIFIED",
                    summary="Stored plaintext file matches original registered SHA-256.",
                    details={"sha256_hash": doc.sha256_hash},
                )
            )
        else:
            checks.append(
                VerificationCheckOut(
                    check_name="original_document_hash",
                    status="FAILED",
                    summary="Stored plaintext file SHA-256 mismatch (tampering detected).",
                    details={"expected_sha256": doc.sha256_hash, "actual_sha256": actual_orig},
                )
            )
    else:
        checks.append(
            VerificationCheckOut(
                check_name="original_document_hash",
                status="VERIFIED",
                summary="Original plaintext was securely removed after encryption; original SHA-256 preserved in metadata & manifest.",
                details={"original_sha256": doc.sha256_hash},
            )
        )

    # 2. Encrypted Document SHA-256 & AES-GCM metadata
    if not doc.is_encrypted:
        checks.append(
            VerificationCheckOut(
                check_name="encrypted_document_integrity",
                status="NOT_APPLICABLE",
                summary="Document has not been encrypted yet.",
            )
        )
        checks.append(
            VerificationCheckOut(
                check_name="aes_gcm_package_authenticity",
                status="NOT_APPLICABLE",
                summary="Document is not encrypted.",
            )
        )
    else:
        actual_enc = _sha256_file(_safe_storage_path(doc.storage_filename))
        if actual_enc is None:
            checks.append(
                VerificationCheckOut(
                    check_name="encrypted_document_integrity",
                    status="FAILED",
                    summary="Encrypted document blob is missing from server storage.",
                )
            )
        elif doc.encrypted_sha256_hash and secrets.compare_digest(actual_enc, doc.encrypted_sha256_hash):
            checks.append(
                VerificationCheckOut(
                    check_name="encrypted_document_integrity",
                    status="VERIFIED",
                    summary="Encrypted ciphertext blob matches registered encrypted SHA-256.",
                    details={"encrypted_sha256": doc.encrypted_sha256_hash},
                )
            )
        else:
            checks.append(
                VerificationCheckOut(
                    check_name="encrypted_document_integrity",
                    status="FAILED",
                    summary="Encrypted ciphertext blob SHA-256 mismatch.",
                    details={
                        "expected": doc.encrypted_sha256_hash,
                        "actual": actual_enc,
                    },
                )
            )

        has_gcm_meta = bool(doc.encryption_algorithm == "AES-256-GCM" and doc.encryption_nonce and doc.document_aad)
        checks.append(
            VerificationCheckOut(
                check_name="aes_gcm_package_authenticity",
                status="NOT_AVAILABLE" if has_gcm_meta else "FAILED",
                summary=(
                    "AES-256-GCM metadata (nonce, AAD) present; full GCM tag decryption requires recipient private key (not held by server)."
                    if has_gcm_meta
                    else "Missing AES-256-GCM encryption metadata."
                ),
                details={"algorithm": doc.encryption_algorithm, "has_nonce": bool(doc.encryption_nonce)},
            )
        )

    # 3. Distribution Manifest & Officer Identity
    manifest = db.scalar(
        select(DocumentDistributionManifest).where(DocumentDistributionManifest.document_id == doc.id)
    )
    if manifest is None:
        checks.append(
            VerificationCheckOut(
                check_name="distribution_manifest_signature",
                status="NOT_AVAILABLE",
                summary="No distribution manifest created yet.",
            )
        )
        checks.append(
            VerificationCheckOut(
                check_name="officer_signing_identity",
                status="NOT_AVAILABLE",
                summary="No distribution manifest officer key to verify.",
            )
        )
    else:
        officer_key = db.scalar(
            select(UserKey).where(
                UserKey.user_id == manifest.officer_id,
                UserKey.key_fingerprint == manifest.officer_key_fingerprint,
            )
        )
        if officer_key is None:
            checks.append(
                VerificationCheckOut(
                    check_name="distribution_manifest_signature",
                    status="FAILED",
                    summary="Officer signing key not found for distribution manifest.",
                )
            )
            checks.append(
                VerificationCheckOut(
                    check_name="officer_signing_identity",
                    status="FAILED",
                    summary="Officer signing key missing.",
                )
            )
        else:
            sig_ok = verify_ed25519_signature(
                signing_public_key_b64=officer_key.signing_public_key,
                message_bytes=manifest.manifest_json.encode("utf-8"),
                signature_b64=manifest.officer_signature,
            )
            checks.append(
                VerificationCheckOut(
                    check_name="distribution_manifest_signature",
                    status="VERIFIED" if sig_ok else "FAILED",
                    summary=(
                        "Officer Ed25519 distribution manifest signature is valid."
                        if sig_ok
                        else "Officer Ed25519 distribution manifest signature is INVALID."
                    ),
                    details={"manifest_id": manifest.id, "manifest_sha256": manifest.manifest_sha256},
                )
            )
            checks.append(
                VerificationCheckOut(
                    check_name="officer_signing_identity",
                    status="VERIFIED" if officer_key.is_active else "WARNING",
                    summary=(
                        "Officer signing key is active."
                        if officer_key.is_active
                        else "Officer signing key has been revoked/deactivated since issuance."
                    ),
                    details={"officer_key_fingerprint": manifest.officer_key_fingerprint},
                )
            )

    # 4. Recipient Envelopes, Devices & Key PoP
    envelopes = db.scalars(
        select(DocumentKeyEnvelope).where(DocumentKeyEnvelope.document_id == doc.id)
    ).all()
    if not envelopes:
        checks.append(
            VerificationCheckOut(
                check_name="recipient_envelopes_and_authorization",
                status="NOT_AVAILABLE",
                summary="No recipient key envelopes distributed.",
            )
        )
    else:
        revoked_rec = 0
        unverified_pop = 0
        for env in envelopes:
            rec = env.recipient
            if rec is None or rec.status != "ACTIVE" or not env.is_active:
                revoked_rec += 1
            rec_key = db.scalar(
                select(UserKey).where(
                    UserKey.user_id == env.recipient_id,
                    UserKey.key_fingerprint == env.recipient_key_fingerprint,
                )
            )
            if rec_key is None or not rec_key.is_pop_verified:
                unverified_pop += 1

        if revoked_rec > 0 or unverified_pop > 0:
            checks.append(
                VerificationCheckOut(
                    check_name="recipient_envelopes_and_authorization",
                    status="WARNING",
                    summary=f"{len(envelopes)} envelope(s) present; {revoked_rec} inactive/revoked recipient(s), {unverified_pop} key(s) without PoP verification.",
                    details={
                        "envelope_count": len(envelopes),
                        "revoked_or_inactive": revoked_rec,
                        "unverified_pop": unverified_pop,
                    },
                )
            )
        else:
            checks.append(
                VerificationCheckOut(
                    check_name="recipient_envelopes_and_authorization",
                    status="VERIFIED",
                    summary=f"All {len(envelopes)} recipient key envelope(s) belong to active recipients with PoP-verified keys.",
                    details={"envelope_count": len(envelopes)},
                )
            )

    # 5. Recipient-Specific Watermark Derivatives
    watermarks = db.scalars(
        select(DocumentWatermark).where(DocumentWatermark.document_id == doc.id)
    ).all()
    if not watermarks:
        checks.append(
            VerificationCheckOut(
                check_name="recipient_watermark_derivatives",
                status="NOT_AVAILABLE",
                summary="No watermark records exist for this document.",
            )
        )
    else:
        embedded = [w for w in watermarks if w.watermark_status == "EMBEDDED"]
        if not embedded:
            checks.append(
                VerificationCheckOut(
                    check_name="recipient_watermark_derivatives",
                    status="NOT_APPLICABLE",
                    summary=f"Watermarking unavailable for format '.{doc.file_extension}'.",
                )
            )
        else:
            bad_deriv = 0
            for w in embedded:
                if not w.derivative_storage_filename or not w.derivative_encrypted_sha256:
                    bad_deriv += 1
                    continue
                actual_d = _sha256_file(_safe_storage_path(w.derivative_storage_filename))
                if actual_d is None or not secrets.compare_digest(actual_d, w.derivative_encrypted_sha256):
                    bad_deriv += 1
            checks.append(
                VerificationCheckOut(
                    check_name="recipient_watermark_derivatives",
                    status="VERIFIED" if bad_deriv == 0 else "FAILED",
                    summary=(
                        f"All {len(embedded)} watermarked encrypted derivative(s) verified on disk."
                        if bad_deriv == 0
                        else f"{bad_deriv} watermarked encrypted derivative(s) missing or hash mismatch."
                    ),
                    details={"embedded_count": len(embedded), "failed_count": bad_deriv},
                )
            )

    # 6. Decryption Receipts (Signatures & Sequences)
    receipts = db.scalars(
        select(DecryptionReceipt)
        .where(DecryptionReceipt.document_id == doc.id)
        .order_by(DecryptionReceipt.device_sequence_no.asc())
    ).all()
    if not receipts:
        checks.append(
            VerificationCheckOut(
                check_name="decryption_receipt_signatures",
                status="NOT_AVAILABLE",
                summary="No recipient decryption receipts recorded yet.",
            )
        )
        checks.append(
            VerificationCheckOut(
                check_name="receipt_sequence_and_sync",
                status="NOT_AVAILABLE",
                summary="No decryption receipts recorded yet.",
            )
        )
    else:
        invalid_sig_count = 0
        gap_count = 0
        for r in receipts:
            signer_key = db.scalar(
                select(UserKey).where(
                    UserKey.user_id == r.recipient_id,
                    UserKey.key_fingerprint == r.signer_key_fingerprint,
                )
            )
            if signer_key is None or not verify_ed25519_signature(
                signing_public_key_b64=signer_key.signing_public_key,
                message_bytes=r.canonical_payload.encode("utf-8"),
                signature_b64=r.recipient_signature,
            ):
                invalid_sig_count += 1
            if r.verification_status == "SEQUENCE_GAP_DETECTED":
                gap_count += 1

        checks.append(
            VerificationCheckOut(
                check_name="decryption_receipt_signatures",
                status="VERIFIED" if invalid_sig_count == 0 else "FAILED",
                summary=(
                    f"All {len(receipts)} decryption receipt Ed25519 signature(s) verified."
                    if invalid_sig_count == 0
                    else f"{invalid_sig_count} decryption receipt signature(s) FAILED verification."
                ),
                details={"receipt_count": len(receipts), "invalid_signatures": invalid_sig_count},
            )
        )
        checks.append(
            VerificationCheckOut(
                check_name="receipt_sequence_and_sync",
                status="VERIFIED" if gap_count == 0 else "WARNING",
                summary=(
                    f"All {len(receipts)} receipt sequence numbers valid."
                    if gap_count == 0
                    else f"{gap_count} receipt(s) flagged with SEQUENCE_GAP_DETECTED."
                ),
                details={"sequence_gaps": gap_count},
            )
        )

    # 7. Provenance Ledger & Trusted Checkpoint
    ledger_ver = verify_ledger_integrity(db, record_audit=False)
    checks.append(
        VerificationCheckOut(
            check_name="provenance_ledger_chain",
            status="VERIFIED" if ledger_ver.valid else "FAILED",
            summary=(
                f"Provenance ledger chain valid ({ledger_ver.verified_blocks}/{ledger_ver.total_blocks} blocks)."
                if ledger_ver.valid
                else f"Ledger integrity FAILED at sequence {ledger_ver.earliest_failure_sequence_no}: {ledger_ver.earliest_failure_reason}"
            ),
            details={
                "total_blocks": ledger_ver.total_blocks,
                "verified_blocks": ledger_ver.verified_blocks,
                "earliest_failure_sequence_no": ledger_ver.earliest_failure_sequence_no,
            },
        )
    )
    cp = ledger_ver.checkpoint
    checks.append(
        VerificationCheckOut(
            check_name="trusted_checkpoint_hmac",
            status="VERIFIED" if (cp.exists and cp.hmac_valid and cp.matches_ledger) else "FAILED" if cp.exists else "WARNING",
            summary=(
                f"External HMAC-SHA256 checkpoint valid at sequence #{cp.latest_sequence_no}."
                if (cp.exists and cp.hmac_valid and cp.matches_ledger)
                else ("Checkpoint mismatch or invalid HMAC." if cp.exists else "No external checkpoint file found.")
            ),
            details={"exists": cp.exists, "hmac_valid": cp.hmac_valid, "matches_ledger": cp.matches_ledger},
        )
    )

    # 8. Leak Investigations
    investigations = db.scalars(
        select(LeakInvestigation)
        .where(LeakInvestigation.matched_document_id == doc.id)
        .order_by(LeakInvestigation.created_at.desc())
    ).all()
    if investigations:
        checks.append(
            VerificationCheckOut(
                check_name="leak_investigations",
                status="WARNING",
                summary=f"{len(investigations)} leak investigation(s) matched copies of this document.",
                details={"investigation_codes": [i.investigation_code for i in investigations]},
            )
        )
    else:
        checks.append(
            VerificationCheckOut(
                check_name="leak_investigations",
                status="NOT_APPLICABLE",
                summary="No leak investigations matched this document.",
            )
        )

    # Determine overall status:
    # - Any FAILED check -> FAILED
    # - Any WARNING check or missing critical lifecycle evidence (manifest/receipts) -> WARNING
    # - Otherwise -> VERIFIED
    statuses = {c.status for c in checks}
    by_name = {c.check_name: c.status for c in checks}
    missing_critical_lifecycle = (
        by_name.get("distribution_manifest_signature") == "NOT_AVAILABLE"
        or by_name.get("decryption_receipt_signatures") == "NOT_AVAILABLE"
    )
    if "FAILED" in statuses:
        overall = "FAILED"
    elif "WARNING" in statuses or missing_critical_lifecycle:
        overall = "WARNING"
    else:
        overall = "VERIFIED"

    doc_blocks = db.scalars(
        select(ProvenanceLedgerBlock)
        .where(ProvenanceLedgerBlock.document_id == doc.id)
        .order_by(ProvenanceLedgerBlock.sequence_no.asc())
    ).all()

    report_id = str(uuid.uuid4())
    report_code = f"REP-{secrets.token_hex(5).upper()}"
    generated_at = _utc_now()
    generated_at_iso = generated_at.isoformat().replace("+00:00", "Z")

    evidence: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "report_id": report_id,
        "report_code": report_code,
        "generated_at": generated_at_iso,
        "generated_by": {"id": admin_user.id, "username": admin_user.username, "full_name": admin_user.full_name},
        "overall_status": overall,
        "document": {
            "id": doc.id,
            "document_code": doc.document_code,
            "title": doc.title,
            "document_type": doc.document_type,
            "original_filename": doc.original_filename,
            "file_extension": doc.file_extension,
            "file_size_bytes": doc.file_size_bytes,
            "original_sha256": doc.sha256_hash,
            "is_encrypted": doc.is_encrypted,
            "encryption_algorithm": doc.encryption_algorithm,
            "encrypted_sha256": doc.encrypted_sha256_hash,
            "created_at": doc.created_at.isoformat(),
        },
        "checks": [c.model_dump() for c in checks],
        "manifest": (
            {
                "id": manifest.id,
                "officer_id": manifest.officer_id,
                "officer_key_fingerprint": manifest.officer_key_fingerprint,
                "manifest_sha256": manifest.manifest_sha256,
                "officer_signature": manifest.officer_signature,
                "created_at": manifest.created_at.isoformat(),
            }
            if manifest
            else None
        ),
        "recipients_and_envelopes": [
            {
                "recipient_id": env.recipient_id,
                "recipient_code": env.recipient.recipient_code if env.recipient else None,
                "recipient_name": env.recipient.full_name if env.recipient else None,
                "recipient_status": env.recipient.status if env.recipient else None,
                "key_fingerprint": env.recipient_key_fingerprint,
                "envelope_active": env.is_active,
                "created_at": env.created_at.isoformat(),
            }
            for env in envelopes
        ],
        "watermarks": [
            {
                "watermark_id": w.watermark_id,
                "recipient_id": w.recipient_id,
                "status": w.watermark_status,
                "algorithm": w.algorithm,
                "original_sha256": w.original_sha256,
                "derivative_sha256": w.derivative_sha256,
            }
            for w in watermarks
        ],
        "receipts": [
            {
                "event_id": r.event_id,
                "recipient_id": r.recipient_id,
                "device_id": r.device_id,
                "device_sequence_no": r.device_sequence_no,
                "decryption_result": r.decryption_result,
                "signature_verified": r.signature_verified,
                "verification_status": r.verification_status,
                "client_event_timestamp": r.event_timestamp.isoformat(),
                "server_received_at": r.received_at.isoformat(),
                "recipient_signature": r.recipient_signature,
            }
            for r in receipts
        ],
        "ledger_history": [
            {
                "sequence_no": b.sequence_no,
                "event_type": b.event_type,
                "event_ref": b.event_ref,
                "event_timestamp": b.event_timestamp,
                "previous_hash": b.previous_hash,
                "block_hash": b.block_hash,
            }
            for b in doc_blocks
        ],
        "ledger_verification": ledger_ver.model_dump(),
        "leak_investigations": [
            {
                "investigation_code": inv.investigation_code,
                "outcome": inv.outcome,
                "matched_recipient_id": inv.matched_recipient_id,
                "suspected_sha256": inv.suspected_sha256,
                "created_at": inv.created_at.isoformat(),
            }
            for inv in investigations
        ],
        "limitations": REPORT_LIMITATIONS,
    }

    canonical_json = canonicalize_evidence(evidence)
    evidence_sha256 = compute_evidence_sha256(evidence)

    report_row = VerificationReport(
        id=report_id,
        report_code=report_code,
        report_version=REPORT_VERSION,
        document_id=doc.id,
        generated_by=admin_user.id,
        overall_status=overall,
        evidence_sha256=evidence_sha256,
        report_json=canonical_json,
        created_at=generated_at,
    )
    db.add(report_row)
    db.flush()

    record_activity(
        db,
        action="VERIFICATION_REPORT_GENERATED",
        actor_id=admin_user.id,
        details={
            "report_id": report_id,
            "report_code": report_code,
            "document_id": doc.id,
            "overall_status": overall,
            "evidence_sha256": evidence_sha256,
        },
    )
    append_ledger_block(
        db,
        event_type="VERIFICATION_REPORT_GENERATED",
        event_ref=f"REPORT:{report_id}",
        document_id=doc.id,
        actor_id=admin_user.id,
        payload={
            "report_code": report_code,
            "overall_status": overall,
            "evidence_sha256": evidence_sha256,
        },
    )
    db.commit()
    db.refresh(report_row)

    return VerificationReportOut(
        id=report_row.id,
        report_code=report_row.report_code,
        report_version=report_row.report_version,
        document_id=report_row.document_id,
        generated_by=report_row.generated_by,
        overall_status=report_row.overall_status,  # type: ignore[arg-type]
        evidence_sha256=report_row.evidence_sha256,
        created_at=report_row.created_at,
        evidence=evidence,
    )


def list_verification_reports(
    db: Session,
    *,
    document_id: str | None = None,
    limit: int = 50,
    organization_id: str | None = None,
) -> list[VerificationReportSummaryOut]:
    stmt = select(VerificationReport).order_by(VerificationReport.created_at.desc()).limit(limit)
    if organization_id is not None:
        org_doc_ids = select(Document.id).where(Document.organization_id == organization_id)
        stmt = stmt.where(VerificationReport.document_id.in_(org_doc_ids))
    if document_id:
        stmt = stmt.where(VerificationReport.document_id == document_id)
    rows = db.scalars(stmt).all()
    return [
        VerificationReportSummaryOut(
            id=r.id,
            report_code=r.report_code,
            report_version=r.report_version,
            document_id=r.document_id,
            document_code=r.document.document_code if r.document else "",
            document_title=r.document.title if r.document else "",
            generated_by=r.generated_by,
            generator_name=r.generator.full_name if r.generator else "",
            overall_status=r.overall_status,  # type: ignore[arg-type]
            evidence_sha256=r.evidence_sha256,
            created_at=r.created_at,
        )
        for r in rows
    ]


def get_verification_report(
    db: Session, *, report_id: str, organization_id: str | None = None
) -> VerificationReportOut:
    row = db.scalar(select(VerificationReport).where(VerificationReport.id == report_id))
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Verification report not found."
        )
    if organization_id is not None and row.document and row.document.organization_id != organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verification report belongs to another organization.",
        )
    return VerificationReportOut(
        id=row.id,
        report_code=row.report_code,
        report_version=row.report_version,
        document_id=row.document_id,
        generated_by=row.generated_by,
        overall_status=row.overall_status,  # type: ignore[arg-type]
        evidence_sha256=row.evidence_sha256,
        created_at=row.created_at,
        evidence=json.loads(row.report_json),
    )


def render_report_csv(report: VerificationReportOut) -> str:
    ev = report.evidence
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Section", "Key / Actor", "Status / Outcome", "Timestamp", "Details / Hash"])
    doc = ev.get("document", {})
    writer.writerow(
        [
            "DOCUMENT",
            doc.get("document_code", ""),
            ev.get("overall_status", ""),
            doc.get("created_at", ""),
            doc.get("original_sha256", ""),
        ]
    )
    for chk in ev.get("checks", []):
        writer.writerow(
            ["CHECK", chk.get("check_name", ""), chk.get("status", ""), ev.get("generated_at", ""), chk.get("summary", "")]
        )
    for rec in ev.get("recipients_and_envelopes", []):
        writer.writerow(
            [
                "RECIPIENT",
                rec.get("recipient_code", ""),
                rec.get("recipient_status", ""),
                rec.get("created_at", ""),
                rec.get("key_fingerprint", ""),
            ]
        )
    for rcp in ev.get("receipts", []):
        writer.writerow(
            [
                "RECEIPT",
                rcp.get("event_id", ""),
                rcp.get("verification_status", ""),
                f"client={rcp.get('client_event_timestamp','')} | server={rcp.get('server_received_at','')}",
                f"seq={rcp.get('device_sequence_no','')}",
            ]
        )
    for blk in ev.get("ledger_history", []):
        writer.writerow(
            [
                "LEDGER",
                f"#{blk.get('sequence_no','')} {blk.get('event_type','')}",
                "CHAINED",
                blk.get("event_timestamp", ""),
                blk.get("block_hash", ""),
            ]
        )
    return buf.getvalue()


def render_report_pdf(report: VerificationReportOut) -> bytes:
    ev = report.evidence
    doc = ev.get("document", {})
    buf = io.BytesIO()
    pdf = SimpleDocTemplate(buf, pagesize=letter, title=f"Verification Report {report.report_code}")
    styles = getSampleStyleSheet()
    story: list[Any] = []

    story.append(Paragraph("Maritime ProvenanceGuard — Official Verification Report", styles["Title"]))
    story.append(Spacer(1, 8))
    story.append(
        Paragraph(
            f"<b>Report Code:</b> {report.report_code} &nbsp;&nbsp; <b>Version:</b> {report.report_version} &nbsp;&nbsp; <b>Overall Status:</b> {report.overall_status}",
            styles["Normal"],
        )
    )
    story.append(Paragraph(f"<b>Generated At (UTC):</b> {ev.get('generated_at', '')}", styles["Normal"]))
    story.append(Paragraph(f"<b>Evidence SHA-256:</b> {report.evidence_sha256}", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("Document Summary", styles["Heading2"]))
    story.append(
        Paragraph(
            f"<b>Document ID:</b> {doc.get('document_code', '')} | <b>Title:</b> {doc.get('title', '')} | <b>File:</b> {doc.get('original_filename', '')}",
            styles["Normal"],
        )
    )
    story.append(Paragraph(f"<b>Original SHA-256:</b> {doc.get('original_sha256', '')}", styles["Normal"]))
    story.append(
        Paragraph(
            f"<b>Encryption:</b> {doc.get('encryption_algorithm') or 'None'} | <b>Encrypted SHA-256:</b> {doc.get('encrypted_sha256') or 'N/A'}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 12))

    story.append(Paragraph("Cryptographic & Provenance Checks", styles["Heading2"]))
    table_data = [["Check", "Status", "Summary"]]
    for chk in ev.get("checks", []):
        table_data.append(
            [
                Paragraph(str(chk.get("check_name", "")), styles["Normal"]),
                Paragraph(str(chk.get("status", "")), styles["Normal"]),
                Paragraph(str(chk.get("summary", "")), styles["Normal"]),
            ]
        )
    tbl = Table(table_data, colWidths=[150, 90, 290])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#102a43")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 12))

    story.append(Paragraph("Findings & Limitations", styles["Heading2"]))
    for lim in ev.get("limitations", []):
        story.append(Paragraph(f"- {lim}", styles["Normal"]))

    pdf.build(story)
    return buf.getvalue()
