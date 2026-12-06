from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import secrets
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.provenance import DecryptionActivityEvent
from app.models.user import User, UserKey


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def record_decryption_activity_event(
    db: Session,
    *,
    event_id: str | None = None,
    receipt_id: str | None = None,
    organization_id: str | None = None,
    recipient: User | None = None,
    doc: Document | None = None,
    key_row: UserKey | None = None,
    key_id: str | None = None,
    key_version: int | None = None,
    device_reference: str | None = None,
    decryption_result: str,
    failure_reason: str | None = None,
    plaintext_sha256_verified: bool = False,
    receipt_signature_verified: bool = False,
    ledger_reference: str | None = None,
    is_offline: bool = False,
    is_suspicious: bool = False,
    decrypted_at_utc: datetime | None = None,
    synced_at_utc: datetime | None = None,
) -> DecryptionActivityEvent:
    eid = (event_id or "").strip() or f"DEC-EVT-{secrets.token_hex(6).upper()}"
    existing = db.scalar(
        select(DecryptionActivityEvent).where(DecryptionActivityEvent.event_id == eid)
    )
    if existing is not None:
        return existing

    resolved_key = key_row or (
        db.scalar(select(UserKey).where(UserKey.id == key_id)) if key_id else None
    )
    row = DecryptionActivityEvent(
        event_id=eid,
        receipt_id=receipt_id,
        organization_id=organization_id
        or (doc.organization_id if doc else None)
        or (recipient.organization_id if recipient else None),
        recipient_id=recipient.id if recipient else None,
        recipient_code=recipient.recipient_code if recipient else None,
        recipient_name=recipient.full_name if recipient else None,
        document_id=doc.id if doc else None,
        document_code=doc.document_code if doc else None,
        document_name=doc.title if doc else None,
        key_id=resolved_key.id if resolved_key else key_id,
        key_code=resolved_key.key_code if resolved_key else None,
        key_version=key_version or (resolved_key.key_version if resolved_key else None),
        key_fingerprint=resolved_key.key_fingerprint if resolved_key else None,
        device_reference=device_reference,
        encryption_algorithm=(doc.encryption_algorithm if doc else None) or "AES-256-GCM",
        decryption_result=decryption_result,
        failure_reason=failure_reason,
        plaintext_sha256_verified=plaintext_sha256_verified,
        receipt_signature_verified=receipt_signature_verified,
        ledger_reference=ledger_reference,
        is_offline=is_offline,
        is_suspicious=is_suspicious,
        decrypted_at_utc=decrypted_at_utc or _utc_now(),
        synced_at_utc=synced_at_utc,
    )
    db.add(row)
    db.flush()
    return row


def query_admin_decryption_activity(
    db: Session,
    *,
    admin_user: User,
    q: str | None = None,
    result_filter: str | None = None,
    suspicious_only: bool = False,
    date_from: str | None = None,
    date_to: str | None = None,
    limit: int = 200,
) -> dict:
    stmt = select(DecryptionActivityEvent)
    if admin_user.organization_id is not None:
        stmt = stmt.where(DecryptionActivityEvent.organization_id == admin_user.organization_id)
    rows = db.scalars(
        stmt.order_by(DecryptionActivityEvent.decrypted_at_utc.desc()).limit(limit)
    ).all()

    filtered: list[DecryptionActivityEvent] = []
    q_clean = (q or "").strip().lower()
    for row in rows:
        if result_filter and row.decryption_result != result_filter:
            continue
        if suspicious_only and not row.is_suspicious:
            continue
        ts_iso = row.decrypted_at_utc.isoformat()
        if date_from and ts_iso[:10] < date_from:
            continue
        if date_to and ts_iso[:10] > date_to:
            continue
        if q_clean:
            hay = " ".join(
                [
                    row.recipient_code or "",
                    row.recipient_name or "",
                    row.document_code or "",
                    row.document_name or "",
                    row.key_code or "",
                    row.key_id or "",
                    row.event_id or "",
                ]
            ).lower()
            if q_clean not in hay:
                continue
        filtered.append(row)

    total = len(filtered)
    successful = sum(1 for r in filtered if r.decryption_result == "SUCCESS")
    failed = sum(1 for r in filtered if r.decryption_result != "SUCCESS")
    unique_recipients = len({r.recipient_id for r in filtered if r.recipient_id})
    docs_accessed = len({r.document_id for r in filtered if r.document_id})
    suspicious = sum(1 for r in filtered if r.is_suspicious)

    return {
        "summary": {
            "total_decryptions": total,
            "successful_decryptions": successful,
            "failed_attempts": failed,
            "unique_recipients": unique_recipients,
            "documents_accessed": docs_accessed,
            "suspicious_events": suspicious,
        },
        "events": [
            {
                "id": r.id,
                "event_id": r.event_id,
                "receipt_id": r.receipt_id,
                "organization_id": r.organization_id,
                "recipient_id": r.recipient_id,
                "recipient_code": r.recipient_code,
                "recipient_name": r.recipient_name,
                "document_id": r.document_id,
                "document_code": r.document_code,
                "document_name": r.document_name,
                "key_id": r.key_id,
                "key_code": r.key_code,
                "key_version": r.key_version,
                "key_fingerprint": r.key_fingerprint,
                "device_reference": r.device_reference,
                "encryption_algorithm": r.encryption_algorithm,
                "decryption_result": r.decryption_result,
                "failure_reason": r.failure_reason,
                "plaintext_sha256_verified": r.plaintext_sha256_verified,
                "receipt_signature_verified": r.receipt_signature_verified,
                "ledger_reference": r.ledger_reference,
                "is_offline": r.is_offline,
                "is_suspicious": r.is_suspicious,
                "decrypted_at_utc": r.decrypted_at_utc.isoformat(),
                "synced_at_utc": r.synced_at_utc.isoformat() if r.synced_at_utc else None,
            }
            for r in filtered
        ],
    }


def export_decryption_activity_csv(data: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "event_id",
            "receipt_id",
            "decrypted_at_utc",
            "synced_at_utc",
            "recipient_code",
            "recipient_name",
            "document_code",
            "document_name",
            "key_code",
            "key_version",
            "key_fingerprint",
            "device_reference",
            "encryption_algorithm",
            "decryption_result",
            "failure_reason",
            "plaintext_sha256_verified",
            "receipt_signature_verified",
            "ledger_reference",
            "is_offline",
            "is_suspicious",
        ]
    )
    for e in data["events"]:
        writer.writerow(
            [
                e["event_id"],
                e["receipt_id"] or "",
                e["decrypted_at_utc"],
                e["synced_at_utc"] or "",
                e["recipient_code"] or "",
                e["recipient_name"] or "",
                e["document_code"] or "",
                e["document_name"] or "",
                e["key_code"] or "",
                e["key_version"] or "",
                e["key_fingerprint"] or "",
                e["device_reference"] or "",
                e["encryption_algorithm"],
                e["decryption_result"],
                e["failure_reason"] or "",
                e["plaintext_sha256_verified"],
                e["receipt_signature_verified"],
                e["ledger_reference"] or "",
                e["is_offline"],
                e["is_suspicious"],
            ]
        )
    return buf.getvalue()


def export_decryption_activity_pdf(data: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title="ProvenanceGuard Decryption Activity Report")
    styles = getSampleStyleSheet()
    summary = data["summary"]
    story = [
        Paragraph("ProvenanceGuard — Decryption Activity &amp; Key Tracking Report", styles["Title"]),
        Paragraph(
            f"VERIFY • TRUST • PROTECT | Total: {summary['total_decryptions']} | "
            f"Success: {summary['successful_decryptions']} | Failed: {summary['failed_attempts']} | "
            f"Suspicious: {summary['suspicious_events']}",
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]
    for e in data["events"]:
        story.append(
            Paragraph(
                f"<b>{escape(e['event_id'])}</b> — {escape(e['decryption_result'])} | "
                f"Recipient: {escape(e['recipient_code'] or 'N/A')} ({escape(e['recipient_name'] or '')}) | "
                f"Doc: {escape(e['document_code'] or 'N/A')} | "
                f"Key: {escape(e['key_code'] or e['key_id'] or 'N/A')} v{escape(str(e['key_version'] or '?'))} | "
                f"UTC: {escape(e['decrypted_at_utc'])} | Offline: {e['is_offline']}",
                styles["Normal"],
            )
        )
        if e["failure_reason"]:
            story.append(Paragraph(f"Failure Reason: {escape(e['failure_reason'])}", styles["Italic"]))
        story.append(Spacer(1, 6))
    doc.build(story)
    return buf.getvalue()
