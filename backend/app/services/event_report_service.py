import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import secrets
from typing import Any
from xml.sax.saxutils import escape

from fastapi import HTTPException, status
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit import ActivityLog
from app.models.provenance import ProvenanceLedgerBlock
from app.models.user import User
from app.services.document_service import list_document_distributions

_SENSITIVE_KEY_FRAGMENTS = ("password", "private", "secret", "token", "wrapped_dek")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(details, dict):
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if any(frag in str(k).lower() for frag in _SENSITIVE_KEY_FRAGMENTS):
            continue
        clean[str(k)] = v
    return clean


def _render_simple_pdf(title: str, subtitle: str, rows: list[tuple[str, str]]) -> bytes:
    buf = io.BytesIO()
    pdf = SimpleDocTemplate(buf, pagesize=letter, title=title)
    styles = getSampleStyleSheet()
    story: list[Any] = [
        Paragraph(f"ProvenanceGuard — {escape(title)}", styles["Title"]),
        Spacer(1, 6),
        Paragraph(escape(subtitle), styles["Normal"]),
        Spacer(1, 12),
    ]
    for label, val in rows:
        story.append(
            Paragraph(f"<b>{escape(label)}:</b> {escape(val)}", styles["Normal"])
        )
        story.append(Spacer(1, 4))
    pdf.build(story)
    return buf.getvalue()


def list_organization_events(
    db: Session,
    *,
    admin_user: User,
    action: str | None = None,
    q: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    stmt = select(ActivityLog).order_by(ActivityLog.created_at.desc())
    if admin_user.organization_id is not None:
        org_user_ids = select(User.id).where(User.organization_id == admin_user.organization_id)
        stmt = stmt.where(
            ActivityLog.actor_id.in_(org_user_ids)
            | ActivityLog.target_user_id.in_(org_user_ids)
        )
    if action and action.strip():
        stmt = stmt.where(ActivityLog.action == action.strip().upper())

    logs = db.scalars(stmt.limit(limit)).all()
    user_cache: dict[str, User | None] = {}

    def _get_user(uid: str | None) -> User | None:
        if not uid:
            return None
        if uid not in user_cache:
            user_cache[uid] = db.scalar(select(User).where(User.id == uid))
        return user_cache[uid]

    items: list[dict[str, Any]] = []
    for log in logs:
        actor = _get_user(log.actor_id)
        target = _get_user(log.target_user_id)
        safe_details = _sanitize_details(log.details_json)
        item = {
            "event_id": log.id,
            "action": log.action,
            "actor_id": log.actor_id,
            "actor_name": actor.full_name if actor else "System",
            "target_user_id": log.target_user_id,
            "target_name": target.full_name if target else None,
            "target_code": target.recipient_code if target else None,
            "document_id": safe_details.get("document_id"),
            "document_code": safe_details.get("document_code"),
            "organization": admin_user.organization or "Organization",
            "details": safe_details,
            "created_at": log.created_at.isoformat(),
        }
        if q and q.strip():
            needle = q.strip().lower()
            haystack = json.dumps(item).lower()
            if needle not in haystack:
                continue
        items.append(item)
    return items


def export_single_event_report(
    db: Session,
    *,
    admin_user: User,
    event_id: str,
    fmt: str,
) -> tuple[str, str, bytes]:
    log = db.scalar(select(ActivityLog).where(ActivityLog.id == event_id))
    if log is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")

    if admin_user.organization_id is not None:
        org_user_ids = set(
            db.scalars(
                select(User.id).where(User.organization_id == admin_user.organization_id)
            ).all()
        )
        if log.actor_id not in org_user_ids and log.target_user_id not in org_user_ids:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Event belongs to another organization.",
            )

    safe_details = _sanitize_details(log.details_json)
    doc_id = safe_details.get("document_id")
    ledger_block = None
    if doc_id:
        ledger_block = db.scalar(
            select(ProvenanceLedgerBlock)
            .where(ProvenanceLedgerBlock.document_id == str(doc_id))
            .order_by(ProvenanceLedgerBlock.sequence_no.desc())
            .limit(1)
        )

    actor = db.scalar(select(User).where(User.id == log.actor_id)) if log.actor_id else None
    target = (
        db.scalar(select(User).where(User.id == log.target_user_id))
        if log.target_user_id
        else None
    )
    report_id = f"RPT-EV-{secrets.token_hex(4).upper()}"
    generated_at = _utc_now_iso()

    payload = {
        "report_id": report_id,
        "report_type": "EVENT_REPORT",
        "generated_at": generated_at,
        "organization": admin_user.organization or "Organization",
        "event_id": log.id,
        "event_type": log.action,
        "event_timestamp": log.created_at.isoformat(),
        "actor_id": log.actor_id,
        "actor_name": actor.full_name if actor else "System",
        "recipient_id": target.recipient_code if target and target.recipient_code else log.target_user_id,
        "document_id": safe_details.get("document_code") or doc_id or "Not Applicable",
        "sha256_hashes": {
            k: v for k, v in safe_details.items() if "sha256" in k.lower() or "hash" in k.lower()
        },
        "ledger_reference": (
            f"Block #{ledger_block.sequence_no} ({ledger_block.block_hash})"
            if ledger_block
            else "Not Applicable"
        ),
        "details": safe_details,
    }
    report_sha = hashlib.sha256(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    payload["report_sha256"] = report_sha

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return (
            f"{report_id}.json",
            "application/json",
            json.dumps(payload, indent=2).encode("utf-8"),
        )
    if fmt_lower == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Field", "Value"])
        for k, v in payload.items():
            writer.writerow([k, json.dumps(v) if isinstance(v, (dict, list)) else str(v or "")])
        return f"{report_id}.csv", "text/csv", buf.getvalue().encode("utf-8")
    if fmt_lower == "pdf":
        rows = [
            ("Report ID", report_id),
            ("Generated At", generated_at),
            ("Organization", str(payload["organization"])),
            ("Event ID", str(payload["event_id"])),
            ("Event Type", str(payload["event_type"])),
            ("Event Timestamp", str(payload["event_timestamp"])),
            ("Authorized Actor", str(payload["actor_name"])),
            ("Document ID", str(payload["document_id"])),
            ("Recipient ID", str(payload["recipient_id"] or "Not Applicable")),
            ("Ledger Reference", str(payload["ledger_reference"])),
            ("Details", json.dumps(safe_details)),
            ("Report SHA-256", report_sha),
        ]
        pdf_bytes = _render_simple_pdf(
            f"Event Report {report_id}",
            f"Audited Event: {log.action} ({log.created_at.isoformat()})",
            rows,
        )
        return f"{report_id}.pdf", "application/pdf", pdf_bytes
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported format.")


def export_distributions_report(
    db: Session,
    *,
    admin_user: User,
    document_id: str | None = None,
    recipient_id: str | None = None,
    fmt: str = "pdf",
) -> tuple[str, str, bytes]:
    dists = list_document_distributions(
        db,
        organization_id=admin_user.organization_id,
        document_id=document_id,
        recipient_id=recipient_id,
    )
    report_id = f"RPT-DIST-{secrets.token_hex(4).upper()}"
    generated_at = _utc_now_iso()

    records = [d.model_dump(mode="json") for d in dists]
    payload = {
        "report_id": report_id,
        "report_type": "DISTRIBUTION_REPORT",
        "generated_at": generated_at,
        "organization": admin_user.organization or "Organization",
        "total_records": len(records),
        "distributions": records,
    }

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return (
            f"{report_id}.json",
            "application/json",
            json.dumps(payload, indent=2).encode("utf-8"),
        )
    if fmt_lower == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Distribution ID",
                "Document Code",
                "Document Title",
                "Recipient Code",
                "Recipient Name",
                "Watermark ID",
                "Key ID",
                "Key Version",
                "Original SHA-256",
                "Derivative SHA-256",
                "Encrypted SHA-256",
                "Algorithm",
                "Distribution Status",
                "Decryption Status",
                "Distributed At",
            ]
        )
        for r in records:
            writer.writerow(
                [
                    r["id"],
                    r["document_code"],
                    r["document_title"],
                    r["recipient_code"],
                    r["recipient_name"],
                    r["watermark_id"] or "",
                    r["key_id"] or "",
                    r["key_version"],
                    r["original_sha256"],
                    r["derivative_sha256"] or "",
                    r["encrypted_sha256"] or "",
                    r["encryption_algorithm"] or "",
                    r["distribution_status"],
                    r["decryption_status"],
                    r["distributed_at"],
                ]
            )
        return f"{report_id}.csv", "text/csv", buf.getvalue().encode("utf-8")
    if fmt_lower == "pdf":
        rows: list[tuple[str, str]] = [
            ("Report ID", report_id),
            ("Generated At", generated_at),
            ("Organization", admin_user.organization or "Organization"),
            ("Total Distribution Records", str(len(records))),
        ]
        for r in records[:40]:
            rows.append(
                (
                    f"{r['document_code']} -> {r['recipient_code']}",
                    f"Status={r['distribution_status']}, Decryption={r['decryption_status']}, "
                    f"WM={r['watermark_id'] or 'N/A'}, DerivSHA={str(r['derivative_sha256'] or '')[:16]}..., "
                    f"EncSHA={str(r['encrypted_sha256'] or '')[:16]}...",
                )
            )
        pdf_bytes = _render_simple_pdf(
            f"Distribution Report {report_id}",
            f"Per-Recipient Encrypted Distribution Summary ({len(records)} records)",
            rows,
        )
        return f"{report_id}.pdf", "application/pdf", pdf_bytes
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported format.")


def export_audit_history_report(
    db: Session,
    *,
    admin_user: User,
    fmt: str = "pdf",
) -> tuple[str, str, bytes]:
    events = list_organization_events(db, admin_user=admin_user, limit=300)
    report_id = f"RPT-AUDIT-{secrets.token_hex(4).upper()}"
    generated_at = _utc_now_iso()
    payload = {
        "report_id": report_id,
        "report_type": "AUDIT_HISTORY_EXPORT",
        "generated_at": generated_at,
        "organization": admin_user.organization or "Organization",
        "total_events": len(events),
        "events": events,
    }

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return (
            f"{report_id}.json",
            "application/json",
            json.dumps(payload, indent=2).encode("utf-8"),
        )
    if fmt_lower == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            ["Event ID", "Action", "Actor", "Recipient", "Document", "Timestamp", "Details"]
        )
        for ev in events:
            writer.writerow(
                [
                    ev["event_id"],
                    ev["action"],
                    ev["actor_name"],
                    ev["target_code"] or ev["target_name"] or "",
                    ev["document_code"] or ev["document_id"] or "",
                    ev["created_at"],
                    json.dumps(ev["details"]),
                ]
            )
        return f"{report_id}.csv", "text/csv", buf.getvalue().encode("utf-8")
    if fmt_lower == "pdf":
        rows: list[tuple[str, str]] = [
            ("Report ID", report_id),
            ("Generated At", generated_at),
            ("Organization", admin_user.organization or "Organization"),
            ("Total Audited Events", str(len(events))),
        ]
        for ev in events[:50]:
            rows.append(
                (
                    f"{ev['created_at']} | {ev['action']}",
                    f"Actor={ev['actor_name']}, Doc={ev['document_code'] or 'N/A'}, EventID={ev['event_id']}",
                )
            )
        pdf_bytes = _render_simple_pdf(
            f"Audit History {report_id}",
            f"Complete Organization Audit Log ({len(events)} events)",
            rows,
        )
        return f"{report_id}.pdf", "application/pdf", pdf_bytes
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported format.")


def export_key_lifecycle_report(
    db: Session,
    *,
    admin_user: User,
    fmt: str = "pdf",
) -> tuple[str, str, bytes]:
    """Export organization recipient key lifecycle & document-key mapping report (no private keys)."""
    from app.models.document import Document, DocumentDistribution
    from app.models.user import UserKey

    stmt = (
        select(UserKey, User)
        .join(User, User.id == UserKey.user_id)
        .where(User.role == "RECIPIENT")
        .order_by(UserKey.created_at.desc())
    )
    if admin_user.organization_id is not None:
        stmt = stmt.where(User.organization_id == admin_user.organization_id)
    key_rows = db.execute(stmt).all()

    dist_stmt = (
        select(DocumentDistribution, Document, User, UserKey)
        .join(Document, Document.id == DocumentDistribution.document_id)
        .join(User, User.id == DocumentDistribution.recipient_id)
        .outerjoin(UserKey, UserKey.id == DocumentDistribution.key_id)
        .order_by(DocumentDistribution.distributed_at.desc())
    )
    if admin_user.organization_id is not None:
        dist_stmt = dist_stmt.where(DocumentDistribution.organization_id == admin_user.organization_id)
    dist_rows = db.execute(dist_stmt).all()

    report_id = f"RPT-KEYS-{secrets.token_hex(4).upper()}"
    generated_at = _utc_now_iso()

    key_items = [
        {
            "key_id": k.id,
            "key_code": k.key_code or f"KEY-{k.id[:8].upper()}",
            "key_version": k.key_version,
            "key_type": k.key_type,
            "key_fingerprint": k.key_fingerprint,
            "recipient_code": rec.recipient_code or "",
            "recipient_name": rec.full_name,
            "verification_status": k.verification_status,
            "key_status": k.key_status,
            "is_active": k.is_active,
            "created_at": k.created_at.isoformat(),
            "verified_at": k.verified_at.isoformat() if k.verified_at else None,
            "retired_at": k.retired_at.isoformat() if k.retired_at else None,
            "retirement_reason": k.retirement_reason,
            "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
            "revocation_reason": k.revocation_reason,
            "compromised_at": k.compromised_at.isoformat() if k.compromised_at else None,
            "compromise_reason": k.compromise_reason,
        }
        for k, rec in key_rows
    ]
    mappings = [
        {
            "distribution_id": d.id,
            "document_code": doc.document_code,
            "document_title": doc.title,
            "recipient_code": rec.recipient_code or "",
            "recipient_name": rec.full_name,
            "key_code": k.key_code if k else None,
            "key_version": d.key_version,
            "key_fingerprint": d.key_fingerprint or (k.key_fingerprint if k else None),
            "key_status": k.key_status if k else "UNKNOWN",
            "distribution_status": d.distribution_status,
            "distributed_at": d.distributed_at.isoformat(),
        }
        for d, doc, rec, k in dist_rows
    ]

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        payload = {
            "report_id": report_id,
            "report_type": "KEY_LIFECYCLE_AND_MAPPING",
            "generated_at": generated_at,
            "organization": admin_user.organization or "Organization",
            "total_keys": len(key_items),
            "total_mappings": len(mappings),
            "keys": key_items,
            "document_key_mappings": mappings,
        }
        return f"{report_id}.json", "application/json", json.dumps(payload, indent=2).encode("utf-8")

    if fmt_lower == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Record Type",
                "Key Code",
                "Key Version",
                "Key Status",
                "Verification Status",
                "Fingerprint",
                "Recipient Code",
                "Recipient Name",
                "Document Code",
                "Document Title",
                "Timestamp",
                "Reason / Notes",
            ]
        )
        for item in key_items:
            reason = item["compromise_reason"] or item["revocation_reason"] or item["retirement_reason"] or ""
            writer.writerow(
                [
                    "KEY_LIFECYCLE",
                    item["key_code"],
                    item["key_version"],
                    item["key_status"],
                    item["verification_status"],
                    item["key_fingerprint"],
                    item["recipient_code"],
                    item["recipient_name"],
                    "",
                    "",
                    item["created_at"],
                    reason,
                ]
            )
        for m in mappings:
            writer.writerow(
                [
                    "DOCUMENT_KEY_MAPPING",
                    m["key_code"] or "",
                    m["key_version"],
                    m["key_status"],
                    "",
                    m["key_fingerprint"] or "",
                    m["recipient_code"],
                    m["recipient_name"],
                    m["document_code"],
                    m["document_title"],
                    m["distributed_at"],
                    m["distribution_status"],
                ]
            )
        return f"{report_id}.csv", "text/csv", buf.getvalue().encode("utf-8")

    if fmt_lower == "pdf":
        rows: list[tuple[str, str]] = [
            ("Report ID", report_id),
            ("Generated At", generated_at),
            ("Organization", admin_user.organization or "Organization"),
            ("Total Recipient Keys", str(len(key_items))),
            ("Document-Key Mappings", str(len(mappings))),
        ]
        for item in key_items[:30]:
            rows.append(
                (
                    f"{item['key_code']} (v{item['key_version']}) - {item['recipient_code']}",
                    f"Status={item['key_status']}, Verify={item['verification_status']}, FP={item['key_fingerprint'][:16]}...",
                )
            )
        for m in mappings[:30]:
            rows.append(
                (
                    f"Map: {m['document_code']} -> {m['recipient_code']}",
                    f"Key={m['key_code']} v{m['key_version']} ({m['key_status']}), Distributed={m['distributed_at']}",
                )
            )
        pdf_bytes = _render_simple_pdf(
            f"Key Lifecycle Report {report_id}",
            "Recipient Key Versions, Status Transitions & Document-Key Mappings",
            rows,
        )
        return f"{report_id}.pdf", "application/pdf", pdf_bytes

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported format.")


def export_key_incidents_report(
    db: Session,
    *,
    admin_user: User,
    fmt: str = "pdf",
) -> tuple[str, str, bytes]:
    """Export compromised-key security incidents and affected document lists."""
    from app.services.recipient_service import list_key_security_incidents

    incidents = list_key_security_incidents(db, admin_user=admin_user)
    report_id = f"RPT-KEYINC-{secrets.token_hex(4).upper()}"
    generated_at = _utc_now_iso()

    inc_dicts = [inc.model_dump(mode="json") for inc in incidents]
    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        payload = {
            "report_id": report_id,
            "report_type": "KEY_COMPROMISE_INCIDENTS",
            "generated_at": generated_at,
            "organization": admin_user.organization or "Organization",
            "total_incidents": len(inc_dicts),
            "incidents": inc_dicts,
        }
        return f"{report_id}.json", "application/json", json.dumps(payload, indent=2).encode("utf-8")

    if fmt_lower == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Incident Code",
                "Severity",
                "Key Code",
                "Key Version",
                "Recipient Code",
                "Recipient Name",
                "Affected Documents",
                "Redistribution Status",
                "Replacement Key",
                "Reported At",
                "Reason",
                "Limitation Notice",
            ]
        )
        for inc in inc_dicts:
            writer.writerow(
                [
                    inc["incident_code"],
                    inc["severity"],
                    inc["key_code"],
                    inc["key_version"],
                    inc["recipient_code"],
                    inc["recipient_name"],
                    inc["affected_document_count"],
                    inc["redistribution_status"],
                    inc["replacement_key_code"] or "",
                    inc["reported_at"],
                    inc["reason"],
                    inc["limitation_notice"],
                ]
            )
        return f"{report_id}.csv", "text/csv", buf.getvalue().encode("utf-8")

    if fmt_lower == "pdf":
        rows: list[tuple[str, str]] = [
            ("Report ID", report_id),
            ("Generated At", generated_at),
            ("Organization", admin_user.organization or "Organization"),
            ("Total Incidents", str(len(inc_dicts))),
        ]
        for inc in inc_dicts[:40]:
            rows.append(
                (
                    f"{inc['incident_code']} ({inc['severity']}) - {inc['key_code']} v{inc['key_version']}",
                    f"Recipient={inc['recipient_code']}, AffectedDocs={inc['affected_document_count']}, Status={inc['redistribution_status']}, Reason={inc['reason']}",
                )
            )
        pdf_bytes = _render_simple_pdf(
            f"Key Security Incidents {report_id}",
            "Compromised Key Incident Log & Redistribution Status",
            rows,
        )
        return f"{report_id}.pdf", "application/pdf", pdf_bytes

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported format.")
