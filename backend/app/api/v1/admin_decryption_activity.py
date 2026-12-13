from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_admin_or_super_admin
from app.core.config import settings
from app.db.session import get_db
from app.models.document import Document
from app.models.provenance import DocumentExpiryExtension, DownloadActivityEvent
from app.models.user import User
from app.services.audit_service import record_activity
from app.services.ledger_service import append_ledger_block
from app.services.decryption_activity_service import (
    detect_security_anomalies,
    export_decryption_activity_csv,
    export_decryption_activity_pdf,
    query_admin_decryption_activity,
)
from app.services.document_service import _get_org_document_or_404

router = APIRouter(prefix="/admin", tags=["admin-decryption-tracking"])


class DocumentAccessPolicyRequest(BaseModel):
    expires_at: datetime | None = None
    max_access_attempts: int | None = None
    access_revoked: bool = False
    access_revocation_reason: str | None = None


@router.get("/security-anomalies")
def admin_list_security_anomalies(
    admin_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> dict:
    """List organization-scoped (or platform-wide for Super Admin) security anomaly alerts."""
    return detect_security_anomalies(db, admin_user=admin_user)


@router.get("/decryption-activity")
def admin_list_decryption_activity(
    q: str | None = Query(default=None),
    result: str | None = Query(default=None),
    suspicious_only: bool = Query(default=False),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """List organization-scoped decryption activity & key tracking events (Admin only)."""
    return query_admin_decryption_activity(
        db,
        admin_user=admin_user,
        q=q,
        result_filter=result,
        suspicious_only=suspicious_only,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
    )


@router.get("/decryption-activity/export.csv")
def admin_export_decryption_activity_csv(
    q: str | None = Query(default=None),
    result: str | None = Query(default=None),
    suspicious_only: bool = Query(default=False),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    data = query_admin_decryption_activity(
        db,
        admin_user=admin_user,
        q=q,
        result_filter=result,
        suspicious_only=suspicious_only,
        date_from=date_from,
        date_to=date_to,
        limit=500,
    )
    csv_text = export_decryption_activity_csv(data)
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="decryption-activity-report.csv"'},
    )


@router.get("/decryption-activity/export.pdf")
def admin_export_decryption_activity_pdf(
    q: str | None = Query(default=None),
    result: str | None = Query(default=None),
    suspicious_only: bool = Query(default=False),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    data = query_admin_decryption_activity(
        db,
        admin_user=admin_user,
        q=q,
        result_filter=result,
        suspicious_only=suspicious_only,
        date_from=date_from,
        date_to=date_to,
        limit=500,
    )
    pdf_bytes = export_decryption_activity_pdf(data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="decryption-activity-report.pdf"'},
    )


@router.patch("/documents/{document_id}/access-policy")
def admin_update_document_access_policy(
    document_id: str,
    payload: DocumentAccessPolicyRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Configure document expiry, max access attempts, and admin access revocation."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )
    if payload.max_access_attempts is not None and payload.max_access_attempts < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="max_access_attempts must be >= 1.",
        )
    doc.expires_at = payload.expires_at
    doc.max_access_attempts = payload.max_access_attempts
    doc.access_revoked = payload.access_revoked
    doc.access_revoked_at = datetime.now(timezone.utc) if payload.access_revoked else None
    doc.access_revocation_reason = (
        payload.access_revocation_reason.strip()
        if payload.access_revocation_reason
        else None
    )
    record_activity(
        db,
        action="DOCUMENT_ACCESS_POLICY_UPDATED",
        actor_id=admin_user.id,
        details={
            "document_id": doc.id,
            "document_code": doc.document_code,
            "expires_at": doc.expires_at.isoformat() if doc.expires_at else None,
            "max_access_attempts": doc.max_access_attempts,
            "access_revoked": doc.access_revoked,
        },
    )
    db.commit()
    return {
        "document_id": doc.id,
        "expires_at": doc.expires_at.isoformat() if doc.expires_at else None,
        "max_access_attempts": doc.max_access_attempts,
        "failed_access_attempts": doc.failed_access_attempts,
        "access_revoked": doc.access_revoked,
        "access_revoked_at": doc.access_revoked_at.isoformat() if doc.access_revoked_at else None,
        "access_revocation_reason": doc.access_revocation_reason,
    }


class DocumentExpiryUpdateRequest(BaseModel):
    new_expires_at: datetime | None = None
    reason: str | None = None
    revoke_access: bool | None = None


def _normalize_utc_naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    aware = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return aware.replace(tzinfo=None)


@router.get("/expiry-overview")
def admin_expiry_overview(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[dict]:
    """List organization documents with expiry status, original expiry, and extension count."""
    docs = (
        db.query(Document)
        .filter(Document.organization_id == admin_user.organization_id)
        .order_by(Document.created_at.desc())
        .all()
    )
    now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    ext_counts: dict[str, int] = {}
    if docs:
        doc_ids = [d.id for d in docs]
        for row in (
            db.query(DocumentExpiryExtension.document_id)
            .filter(DocumentExpiryExtension.document_id.in_(doc_ids))
            .all()
        ):
            ext_counts[row[0]] = ext_counts.get(row[0], 0) + 1

    items: list[dict] = []
    for d in docs:
        exp = _normalize_utc_naive(d.expires_at)
        orig = _normalize_utc_naive(d.original_expires_at)
        remaining_seconds: int | None = None
        if d.access_revoked:
            status_label = "REVOKED"
        elif exp is None:
            status_label = "NO_EXPIRY"
        elif now_naive > exp:
            status_label = "EXPIRED"
            remaining_seconds = 0
        else:
            status_label = "ACTIVE"
            remaining_seconds = int((exp - now_naive).total_seconds())
        items.append(
            {
                "document_id": d.id,
                "document_code": d.document_code,
                "title": d.title,
                "original_filename": d.original_filename,
                "is_encrypted": bool(d.is_encrypted),
                "original_expires_at": (orig.replace(tzinfo=timezone.utc).isoformat() if orig else None),
                "expires_at": (exp.replace(tzinfo=timezone.utc).isoformat() if exp else None),
                "access_revoked": bool(d.access_revoked),
                "extension_count": ext_counts.get(d.id, 0),
                "status": status_label,
                "remaining_seconds": remaining_seconds,
                "created_at": d.created_at.isoformat() if d.created_at else None,
            }
        )
    return items


@router.patch("/documents/{document_id}/expiry")
def admin_update_document_expiry(
    document_id: str,
    payload: DocumentExpiryUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Set or extend document expiry UTC timestamp with signed audit trail."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )
    now_aware = datetime.now(timezone.utc)
    now_naive = now_aware.replace(tzinfo=None)
    new_exp_naive = _normalize_utc_naive(payload.new_expires_at)

    if new_exp_naive is not None and new_exp_naive <= now_naive:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New expiry timestamp must be in the future (UTC).",
        )

    prev_exp = _normalize_utc_naive(doc.expires_at)
    if doc.original_expires_at is None:
        doc.original_expires_at = prev_exp if prev_exp is not None else new_exp_naive

    doc.expires_at = new_exp_naive
    if new_exp_naive is not None:
        from app.models.provenance import DocumentAccessRequest

        approved_reqs = db.scalars(
            select(DocumentAccessRequest).where(
                DocumentAccessRequest.document_id == doc.id,
                DocumentAccessRequest.status == "APPROVED",
            )
        ).all()
        for req_row in approved_reqs:
            req_row.expires_at = new_exp_naive
    if payload.revoke_access is not None:
        doc.access_revoked = payload.revoke_access
        doc.access_revoked_at = now_aware if payload.revoke_access else None

    reason_clean = payload.reason.strip() if payload.reason and payload.reason.strip() else "Admin expiry update"
    sig_payload = (
        f"{doc.id}|{prev_exp.isoformat() if prev_exp else 'NONE'}|"
        f"{new_exp_naive.isoformat() if new_exp_naive else 'NONE'}|"
        f"{admin_user.id}|{now_aware.isoformat()}|{reason_clean}"
    )
    sig_hex = hmac.new(
        settings.jwt_secret_key.encode("utf-8"),
        sig_payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    ext = DocumentExpiryExtension(
        document_id=doc.id,
        organization_id=doc.organization_id,
        admin_id=admin_user.id,
        original_expiry=doc.original_expires_at,
        previous_expiry=prev_exp,
        new_expiry=new_exp_naive,
        reason=reason_clean,
        audit_signature=sig_hex,
    )
    db.add(ext)
    db.flush()

    record_activity(
        db,
        action="DOCUMENT_EXPIRY_UPDATED",
        actor_id=admin_user.id,
        details={
            "document_id": doc.id,
            "document_code": doc.document_code,
            "previous_expires_at": prev_exp.isoformat() if prev_exp else None,
            "new_expires_at": new_exp_naive.isoformat() if new_exp_naive else None,
            "original_expires_at": doc.original_expires_at.isoformat() if doc.original_expires_at else None,
            "reason": reason_clean,
            "extension_id": ext.id,
        },
    )
    append_ledger_block(
        db,
        event_type="DOCUMENT_EXPIRY_UPDATED",
        event_ref=f"EXP:{doc.id}:{ext.id[:8]}",
        actor_id=admin_user.id,
        payload={
            "document_id": doc.id,
            "document_code": doc.document_code,
            "organization_id": doc.organization_id,
            "previous_expires_at": prev_exp.isoformat() if prev_exp else None,
            "new_expires_at": new_exp_naive.isoformat() if new_exp_naive else None,
            "reason": reason_clean,
            "signature_hex": sig_hex,
        },
    )
    db.commit()
    return {
        "document_id": doc.id,
        "original_expires_at": (
            doc.original_expires_at.replace(tzinfo=timezone.utc).isoformat()
            if doc.original_expires_at
            else None
        ),
        "expires_at": (
            new_exp_naive.replace(tzinfo=timezone.utc).isoformat()
            if new_exp_naive
            else None
        ),
        "access_revoked": bool(doc.access_revoked),
        "extension_id": ext.id,
        "signature_hex": sig_hex,
    }


@router.get("/documents/{document_id}/expiry-history")
def admin_document_expiry_history(
    document_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[dict]:
    """Return chronological signed expiry extension history for an org document."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )
    rows = (
        db.query(DocumentExpiryExtension)
        .filter(DocumentExpiryExtension.document_id == doc.id)
        .order_by(DocumentExpiryExtension.created_at.desc())
        .all()
    )
    admin_ids = list({r.admin_id for r in rows if r.admin_id})
    admins = (
        {u.id: u for u in db.query(User).filter(User.id.in_(admin_ids)).all()}
        if admin_ids
        else {}
    )
    return [
        {
            "id": r.id,
            "document_id": r.document_id,
            "extended_by_admin_id": r.admin_id,
            "extended_by_name": admins[r.admin_id].full_name if r.admin_id and r.admin_id in admins else "Admin",
            "previous_expires_at": (
                _normalize_utc_naive(r.previous_expiry).replace(tzinfo=timezone.utc).isoformat()
                if r.previous_expiry
                else None
            ),
            "new_expires_at": (
                _normalize_utc_naive(r.new_expiry).replace(tzinfo=timezone.utc).isoformat()
                if r.new_expiry
                else None
            ),
            "reason": r.reason,
            "signature_hex": r.audit_signature,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/download-activity")
def admin_list_download_activity(
    download_type: str | None = Query(default=None),
    recipient_id: str | None = Query(default=None),
    document_id: str | None = Query(default=None),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """List organization-scoped encrypted and decrypted download events (Admin only)."""
    from app.core.time_utils import format_ist

    query = (
        db.query(DownloadActivityEvent)
        .filter(DownloadActivityEvent.organization_id == admin_user.organization_id)
    )
    if download_type:
        query = query.filter(DownloadActivityEvent.download_type == download_type.upper())
    if recipient_id:
        query = query.filter(DownloadActivityEvent.user_id == recipient_id)
    if document_id:
        query = query.filter(DownloadActivityEvent.document_id == document_id)
    rows = query.order_by(DownloadActivityEvent.downloaded_at_utc.desc()).limit(limit).all()

    doc_ids = list({r.document_id for r in rows if r.document_id})
    user_ids = list({r.user_id for r in rows if r.user_id})
    docs = {d.id: d for d in db.query(Document).filter(Document.id.in_(doc_ids)).all()} if doc_ids else {}
    users = {u.id: u for u in db.query(User).filter(User.id.in_(user_ids)).all()} if user_ids else {}

    q_norm = (q or "").strip().lower()
    events: list[dict] = []
    for r in rows:
        if r.downloaded_at_utc:
            iso_day = r.downloaded_at_utc.date().isoformat()
            if date_from and iso_day < date_from:
                continue
            if date_to and iso_day > date_to:
                continue
        doc = docs.get(r.document_id) if r.document_id else None
        usr = users.get(r.user_id) if r.user_id else None
        item = {
            "id": r.id,
            "organization_id": r.organization_id,
            "document_id": r.document_id or "",
            "document_code": r.document_code or (doc.document_code if doc else ""),
            "document_title": r.document_name or (doc.title if doc else ""),
            "recipient_id": r.user_id or "",
            "recipient_code": r.recipient_code or (usr.recipient_code if usr else ""),
            "recipient_name": r.recipient_name or (usr.full_name if usr else ""),
            "recipient_email": usr.email if usr else "",
            "download_type": r.download_type,
            "save_status": getattr(r, "save_status", "SUCCESS") or "SUCCESS",
            "error_detail": getattr(r, "error_detail", None),
            "filename": r.filename,
            "storage_path": r.storage_location,
            "file_size_bytes": r.byte_size,
            "sha256_hash": r.sha256_hash,
            "watermark_id": getattr(r, "watermark_id", None),
            "device_id": None,
            "created_at": r.downloaded_at_utc.isoformat() if r.downloaded_at_utc else None,
            "timestamp_ist": format_ist(r.downloaded_at_utc),
        }
        if q_norm:
            haystack = " ".join(
                [
                    item["document_code"],
                    item["document_title"],
                    item["recipient_code"] or "",
                    item["recipient_name"],
                    item["recipient_email"] or "",
                    item["filename"],
                    item["sha256_hash"] or "",
                ]
            ).lower()
            if q_norm not in haystack:
                continue
        events.append(item)

    return {
        "total": len(events),
        "encrypted_count": sum(1 for e in events if e["download_type"] == "ENCRYPTED" and e["save_status"] == "SUCCESS"),
        "decrypted_count": sum(1 for e in events if e["download_type"] == "DECRYPTED" and e["save_status"] == "SUCCESS"),
        "successful_count": sum(1 for e in events if e["save_status"] == "SUCCESS"),
        "failed_count": sum(1 for e in events if e["save_status"] == "FAILED"),
        "events": events,
    }


class AdminAccessDecisionRequest(BaseModel):
    decision: str  # APPROVED | REJECTED | REVOKED
    reason: str | None = None


@router.get("/access-requests")
def admin_list_access_requests(
    status_filter: str | None = Query(default=None, alias="status"),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[dict]:
    """List document access permission requests for this organization (Admin only)."""
    from app.services.permission_service import list_admin_access_requests

    return list_admin_access_requests(db, admin_user=admin_user, status_filter=status_filter)


@router.post("/access-requests/{request_id}/decision")
def admin_decide_access_request(
    request_id: str,
    payload: AdminAccessDecisionRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Approve, reject, or revoke a recipient's document decryption permission request."""
    from app.services.permission_service import decide_access_request

    decision_upper = payload.decision.strip().upper()
    if decision_upper not in ("APPROVED", "REJECTED", "REVOKED"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Decision must be APPROVED, REJECTED, or REVOKED.",
        )
    return decide_access_request(
        db,
        admin_user=admin_user,
        request_id=request_id,
        decision=decision_upper,  # type: ignore[arg-type]
        reason=payload.reason,
    )
