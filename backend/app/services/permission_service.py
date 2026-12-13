from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.time_utils import ensure_utc, format_ist, utc_now
from app.models.document import Document, DocumentKeyEnvelope
from app.models.provenance import DocumentAccessRequest
from app.models.user import User
from app.services.audit_service import record_activity
from app.services.ledger_service import append_ledger_block


def _sign_permission(
    *,
    request_id: str,
    document_id: str,
    recipient_id: str,
    organization_id: str | None,
    decided_at_iso: str,
) -> str:
    payload = f"{request_id}|{document_id}|{recipient_id}|{organization_id or ''}|{decided_at_iso}"
    return hmac.new(
        settings.jwt_secret_key.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _serialize_access_request(
    req: DocumentAccessRequest,
    *,
    doc: Document | None = None,
    recipient: User | None = None,
    admin: User | None = None,
) -> dict:
    return {
        "id": req.id,
        "organization_id": req.organization_id,
        "document_id": req.document_id,
        "document_code": doc.document_code if doc else "",
        "document_title": doc.title if doc else "",
        "original_filename": doc.original_filename if doc else "",
        "recipient_id": req.recipient_id,
        "recipient_code": recipient.recipient_code if recipient else "",
        "recipient_name": recipient.full_name if recipient else "",
        "recipient_email": recipient.email if recipient else None,
        "status": req.status,
        "reason": req.reason,
        "decision_reason": req.decision_reason,
        "decided_by_admin_id": req.decided_by_admin_id,
        "decided_by_admin_name": admin.full_name if admin else None,
        "requested_at": ensure_utc(req.requested_at).isoformat() if req.requested_at else None,
        "requested_at_ist": format_ist(req.requested_at),
        "decided_at": ensure_utc(req.decided_at).isoformat() if req.decided_at else None,
        "decided_at_ist": format_ist(req.decided_at) if req.decided_at else None,
        "expires_at": ensure_utc(req.expires_at).isoformat() if req.expires_at else None,
        "expires_at_ist": format_ist(req.expires_at) if req.expires_at else None,
        "authorization_signature": req.authorization_signature,
    }


def request_document_access(
    db: Session,
    *,
    recipient: User,
    document_id: str,
    reason: str | None = None,
) -> dict:
    doc = db.scalar(
        select(Document).where(
            Document.id == document_id,
            Document.organization_id == recipient.organization_id,
        )
    )
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found in recipient's organization.",
        )

    has_env = db.scalar(
        select(DocumentKeyEnvelope).where(
            DocumentKeyEnvelope.document_id == doc.id,
            DocumentKeyEnvelope.recipient_id == recipient.id,
        )
    )
    if has_env is None and doc.assigned_recipient_id != recipient.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipient is not assigned to this document.",
        )

    if getattr(doc, "access_revoked", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Document access has been revoked by Admin.",
        )
    if getattr(doc, "expires_at", None) is not None:
        exp = ensure_utc(doc.expires_at)
        if exp is not None and utc_now() > exp:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Document access has expired.",
            )

    existing_pending = db.scalar(
        select(DocumentAccessRequest).where(
            DocumentAccessRequest.document_id == doc.id,
            DocumentAccessRequest.recipient_id == recipient.id,
            DocumentAccessRequest.status == "PENDING",
        )
    )
    if existing_pending is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A permission request is already pending for this document.",
        )

    existing_approved = db.scalar(
        select(DocumentAccessRequest).where(
            DocumentAccessRequest.document_id == doc.id,
            DocumentAccessRequest.recipient_id == recipient.id,
            DocumentAccessRequest.status == "APPROVED",
        )
    )
    if existing_approved is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Access permission is already approved for this document.",
        )

    clean_reason = reason.strip()[:512] if reason and reason.strip() else None
    req = DocumentAccessRequest(
        organization_id=doc.organization_id,
        document_id=doc.id,
        recipient_id=recipient.id,
        status="PENDING",
        reason=clean_reason,
        expires_at=doc.expires_at,
    )
    db.add(req)
    db.flush()

    record_activity(
        db,
        action="DOCUMENT_ACCESS_REQUESTED",
        actor_id=recipient.id,
        details={
            "request_id": req.id,
            "document_id": doc.id,
            "document_code": doc.document_code,
            "recipient_id": recipient.id,
            "recipient_code": recipient.recipient_code,
            "reason": clean_reason,
        },
    )
    append_ledger_block(
        db,
        event_type="PERMISSION_REQUESTED",
        event_ref=f"PERM_REQ:{req.id}",
        document_id=doc.id,
        actor_id=recipient.id,
        payload={
            "request_id": req.id,
            "organization_id": doc.organization_id,
            "document_id": doc.id,
            "document_code": doc.document_code,
            "recipient_id": recipient.id,
            "recipient_code": recipient.recipient_code,
            "status": "PENDING",
            "reason": clean_reason,
        },
    )
    db.commit()
    db.refresh(req)
    return _serialize_access_request(req, doc=doc, recipient=recipient)


def list_admin_access_requests(
    db: Session,
    *,
    admin_user: User,
    status_filter: str | None = None,
) -> list[dict]:
    stmt = (
        select(DocumentAccessRequest)
        .where(DocumentAccessRequest.organization_id == admin_user.organization_id)
        .order_by(DocumentAccessRequest.requested_at.desc())
    )
    if status_filter and status_filter.upper() != "ALL":
        stmt = stmt.where(DocumentAccessRequest.status == status_filter.upper())
    rows = db.scalars(stmt).all()

    doc_ids = list({r.document_id for r in rows})
    user_ids = list({r.recipient_id for r in rows} | {r.decided_by_admin_id for r in rows if r.decided_by_admin_id})
    docs = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_(doc_ids))).all()} if doc_ids else {}
    users = {u.id: u for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()} if user_ids else {}

    now = utc_now()
    changed = False
    for r in rows:
        doc = docs.get(r.document_id)
        if r.status == "APPROVED" and doc and doc.expires_at is not None:
            exp = ensure_utc(doc.expires_at)
            if exp is not None and now > exp:
                r.status = "EXPIRED"
                changed = True
    if changed:
        db.commit()

    return [
        _serialize_access_request(
            r,
            doc=docs.get(r.document_id),
            recipient=users.get(r.recipient_id),
            admin=users.get(r.decided_by_admin_id) if r.decided_by_admin_id else None,
        )
        for r in rows
    ]


def list_recipient_access_requests(
    db: Session,
    *,
    recipient: User,
) -> list[dict]:
    rows = db.scalars(
        select(DocumentAccessRequest)
        .where(
            DocumentAccessRequest.recipient_id == recipient.id,
            DocumentAccessRequest.organization_id == recipient.organization_id,
        )
        .order_by(DocumentAccessRequest.requested_at.desc())
    ).all()
    doc_ids = list({r.document_id for r in rows})
    docs = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_(doc_ids))).all()} if doc_ids else {}
    return [
        _serialize_access_request(r, doc=docs.get(r.document_id), recipient=recipient)
        for r in rows
    ]


def decide_access_request(
    db: Session,
    *,
    admin_user: User,
    request_id: str,
    decision: Literal["APPROVED", "REJECTED", "REVOKED"],
    reason: str | None = None,
) -> dict:
    req = db.scalar(
        select(DocumentAccessRequest).where(
            DocumentAccessRequest.id == request_id,
            DocumentAccessRequest.organization_id == admin_user.organization_id,
        )
    )
    if req is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Access permission request not found for this organization.",
        )

    if decision in ("APPROVED", "REJECTED") and req.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot {decision.lower()} a request that is currently '{req.status}'.",
        )
    if decision == "REVOKED" and req.status != "APPROVED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only an APPROVED permission can be revoked.",
        )

    doc = db.scalar(select(Document).where(Document.id == req.document_id))
    recipient = db.scalar(select(User).where(User.id == req.recipient_id))

    now = utc_now()
    if decision == "APPROVED":
        if doc is not None and getattr(doc, "access_revoked", False):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot approve access for a revoked document.",
            )
        if doc is not None and getattr(doc, "expires_at", None) is not None:
            doc_exp = ensure_utc(doc.expires_at)
            if doc_exp is not None and now > doc_exp:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot approve access for an expired document. Extend the document expiry first.",
                )
    clean_reason = reason.strip()[:512] if reason and reason.strip() else None
    req.status = decision
    req.decision_reason = clean_reason
    req.decided_by_admin_id = admin_user.id
    req.decided_at = now
    if decision == "APPROVED":
        req.expires_at = doc.expires_at if doc else None
        req.authorization_signature = _sign_permission(
            request_id=req.id,
            document_id=req.document_id,
            recipient_id=req.recipient_id,
            organization_id=req.organization_id,
            decided_at_iso=now.isoformat(),
        )
    elif decision == "REVOKED":
        req.authorization_signature = None

    event_type = f"PERMISSION_{decision}"
    record_activity(
        db,
        action=event_type,
        actor_id=admin_user.id,
        target_user_id=req.recipient_id,
        details={
            "request_id": req.id,
            "document_id": req.document_id,
            "document_code": doc.document_code if doc else None,
            "recipient_id": req.recipient_id,
            "recipient_code": recipient.recipient_code if recipient else None,
            "decision": decision,
            "reason": clean_reason,
        },
    )
    append_ledger_block(
        db,
        event_type=event_type,
        event_ref=f"PERM_{decision}:{req.id}",
        document_id=req.document_id,
        actor_id=admin_user.id,
        payload={
            "request_id": req.id,
            "organization_id": req.organization_id,
            "document_id": req.document_id,
            "document_code": doc.document_code if doc else None,
            "recipient_id": req.recipient_id,
            "recipient_code": recipient.recipient_code if recipient else None,
            "status": decision,
            "reason": clean_reason,
        },
    )
    db.commit()
    db.refresh(req)
    return _serialize_access_request(req, doc=doc, recipient=recipient, admin=admin_user)


def verify_recipient_decryption_permission(
    db: Session,
    *,
    recipient: User,
    doc: Document,
) -> DocumentAccessRequest:
    req = db.scalar(
        select(DocumentAccessRequest)
        .where(
            DocumentAccessRequest.document_id == doc.id,
            DocumentAccessRequest.recipient_id == recipient.id,
        )
        .order_by(DocumentAccessRequest.requested_at.desc())
        .limit(1)
    )
    denial_reason: str | None = None
    if req is None:
        denial_reason = "Admin approval is required before decrypting this document. Submit a permission request first."
    elif req.status == "PENDING":
        denial_reason = "Permission request is still PENDING Admin approval."
    elif req.status == "REJECTED":
        denial_reason = "Permission request was REJECTED by Admin."
    elif req.status == "REVOKED":
        denial_reason = "Permission was REVOKED by Admin."
    elif req.status == "EXPIRED":
        denial_reason = "Permission has EXPIRED."
    elif req.status != "APPROVED" or not req.authorization_signature:
        denial_reason = "Valid signed Admin approval is required before decryption."

    if denial_reason is not None:
        from app.services.decryption_activity_service import record_decryption_activity_event

        record_decryption_activity_event(
            db,
            recipient=recipient,
            doc=doc,
            decryption_result="PERMISSION_DENIED",
            failure_reason=denial_reason,
            is_suspicious=True,
        )
        append_ledger_block(
            db,
            event_type="UNAUTHORIZED_DECRYPTION_ATTEMPT",
            event_ref=f"UNAUTH_DEC:{doc.id}:{recipient.id}:{secrets.token_hex(4)}",
            document_id=doc.id,
            actor_id=recipient.id,
            payload={
                "organization_id": doc.organization_id,
                "document_id": doc.id,
                "document_code": doc.document_code,
                "recipient_id": recipient.id,
                "recipient_code": recipient.recipient_code,
                "permission_status": req.status if req else "NONE",
                "reason": denial_reason,
            },
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=denial_reason)

    assert req is not None
    return req


def get_latest_permission_map(
    db: Session,
    *,
    recipient_id: str,
    document_ids: list[str],
) -> dict[str, DocumentAccessRequest]:
    if not document_ids:
        return {}
    rows = db.scalars(
        select(DocumentAccessRequest)
        .where(
            DocumentAccessRequest.recipient_id == recipient_id,
            DocumentAccessRequest.document_id.in_(document_ids),
        )
        .order_by(DocumentAccessRequest.requested_at.desc())
    ).all()
    latest: dict[str, DocumentAccessRequest] = {}
    for r in rows:
        if r.document_id not in latest:
            latest[r.document_id] = r
    return latest
