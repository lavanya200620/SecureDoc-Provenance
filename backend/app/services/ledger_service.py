from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import threading
from typing import Any
import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.time_utils import format_iso_ist
from app.models.provenance import ProvenanceLedgerBlock
from app.models.user import User
from app.schemas.ledger import (
    CheckpointStatusOut,
    LedgerBlockOut,
    LedgerOverviewOut,
    LedgerVerificationOut,
    ProvenanceReportOut,
)
from app.services.audit_service import record_activity
from app.services.witness_adapter import get_witness_adapter

GENESIS_PREV_HASH = "0" * 64
_ledger_write_lock = threading.Lock()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_block_hash(
    *,
    sequence_no: int,
    event_timestamp: str,
    event_type: str,
    document_id: str | None,
    actor_id: str | None,
    event_ref: str,
    payload_json: str,
    previous_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "v": 1,
            "sequence_no": sequence_no,
            "event_timestamp": event_timestamp,
            "event_type": event_type,
            "document_id": document_id,
            "actor_id": actor_id,
            "event_ref": event_ref,
            "payload_json": payload_json,
            "previous_hash": previous_hash,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_checkpoint_hmac(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "latest_sequence_no": payload["latest_sequence_no"],
            "block_id": payload["block_id"],
            "block_hash": payload["block_hash"],
            "timestamp": payload["timestamp"],
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hmac.new(
        settings.checkpoint_hmac_secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()


def _write_trusted_checkpoint(block: ProvenanceLedgerBlock) -> None:
    checkpoint_path = Path(settings.ledger_checkpoint_path).resolve()
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "latest_sequence_no": block.sequence_no,
        "block_id": block.id,
        "block_hash": block.block_hash,
        "timestamp": block.event_timestamp,
    }
    payload["hmac_sha256"] = _compute_checkpoint_hmac(payload)
    checkpoint_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    get_witness_adapter().publish_checkpoint(payload)


def _read_trusted_checkpoint() -> tuple[dict[str, Any] | None, bool, str | None]:
    checkpoint_path = Path(settings.ledger_checkpoint_path).resolve()
    if not checkpoint_path.is_file():
        return None, False, None
    try:
        data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        expected_hmac = _compute_checkpoint_hmac(data)
        provided_hmac = str(data.get("hmac_sha256", ""))
        hmac_ok = secrets.compare_digest(expected_hmac, provided_hmac)
        return data, hmac_ok, None if hmac_ok else "Trusted checkpoint HMAC-SHA256 verification failed."
    except Exception:
        return None, False, "Trusted checkpoint file is unreadable or malformed."


def append_ledger_block(
    db: Session,
    *,
    event_type: str,
    event_ref: str,
    document_id: str | None = None,
    actor_id: str | None = None,
    payload: dict[str, Any] | None = None,
    commit: bool = False,
) -> ProvenanceLedgerBlock:
    """Append a new hash-chained block to the provenance ledger in a serialized transaction."""
    clean_ref = event_ref.strip()
    canonical_payload = json.dumps(payload or {}, separators=(",", ":"), sort_keys=True)
    ts = _utc_now_iso()

    with _ledger_write_lock:
        if (
            db.scalar(
                select(ProvenanceLedgerBlock.id).where(ProvenanceLedgerBlock.event_ref == clean_ref)
            )
            is not None
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Duplicate provenance event reference '{clean_ref}'.",
            )

        latest = db.scalar(
            select(ProvenanceLedgerBlock)
            .order_by(ProvenanceLedgerBlock.sequence_no.desc())
            .limit(1)
        )
        next_seq = (latest.sequence_no + 1) if latest is not None else 1
        prev_hash = latest.block_hash if latest is not None else GENESIS_PREV_HASH
        block_id = str(uuid.uuid4())
        block_hash = compute_block_hash(
            sequence_no=next_seq,
            event_timestamp=ts,
            event_type=event_type,
            document_id=document_id,
            actor_id=actor_id,
            event_ref=clean_ref,
            payload_json=canonical_payload,
            previous_hash=prev_hash,
        )

        block = ProvenanceLedgerBlock(
            id=block_id,
            sequence_no=next_seq,
            event_timestamp=ts,
            event_type=event_type,
            document_id=document_id,
            actor_id=actor_id,
            event_ref=clean_ref,
            payload_json=canonical_payload,
            previous_hash=prev_hash,
            block_hash=block_hash,
        )
        try:
            db.add(block)
            db.flush()
            if commit:
                db.commit()
                db.refresh(block)
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Concurrent ledger conflict or duplicate event.",
            ) from exc

        _write_trusted_checkpoint(block)
        return block


def _to_block_out(block: ProvenanceLedgerBlock) -> LedgerBlockOut:
    try:
        parsed_payload = json.loads(block.payload_json)
    except Exception:
        parsed_payload = {}
    return LedgerBlockOut(
        id=block.id,
        sequence_no=block.sequence_no,
        event_timestamp=block.event_timestamp,
        event_type=block.event_type,
        document_id=block.document_id,
        actor_id=block.actor_id,
        event_ref=block.event_ref,
        payload_json=parsed_payload,
        previous_hash=block.previous_hash,
        block_hash=block.block_hash,
    )


def _evaluate_checkpoint(db: Session) -> CheckpointStatusOut:
    cp_data, hmac_ok, parse_err = _read_trusted_checkpoint()
    if cp_data is None and parse_err is None:
        return CheckpointStatusOut(
            exists=False,
            hmac_valid=False,
            latest_sequence_no=None,
            block_id=None,
            block_hash=None,
            timestamp=None,
            matches_ledger=True,
            issues=[],
        )

    issues: list[str] = []
    if parse_err:
        issues.append(parse_err)
    if cp_data is None:
        return CheckpointStatusOut(
            exists=True,
            hmac_valid=False,
            latest_sequence_no=None,
            block_id=None,
            block_hash=None,
            timestamp=None,
            matches_ledger=False,
            issues=issues,
        )

    cp_seq = int(cp_data.get("latest_sequence_no", 0))
    cp_block_id = str(cp_data.get("block_id", ""))
    cp_block_hash = str(cp_data.get("block_hash", ""))
    cp_ts = str(cp_data.get("timestamp", ""))

    latest_db = db.scalar(
        select(ProvenanceLedgerBlock).order_by(ProvenanceLedgerBlock.sequence_no.desc()).limit(1)
    )
    matches = True
    if latest_db is None:
        if cp_seq >= 1:
            matches = False
            issues.append(
                f"Ledger truncation/rollback detected: checkpoint expects sequence {cp_seq}, but ledger is empty."
            )
    else:
        if latest_db.sequence_no < cp_seq:
            matches = False
            issues.append(
                f"Ledger rollback/truncation detected: checkpoint sequence is {cp_seq}, but ledger ends at {latest_db.sequence_no}."
            )
        cp_block = db.scalar(
            select(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.sequence_no == cp_seq)
        )
        if cp_block is None:
            matches = False
            issues.append(f"Checkpoint block at sequence {cp_seq} is missing from ledger.")
        elif cp_block.id != cp_block_id or not secrets.compare_digest(
            cp_block.block_hash, cp_block_hash
        ):
            matches = False
            issues.append(
                f"Checkpoint mismatch at sequence {cp_seq}: ledger block ID/hash does not match trusted checkpoint."
            )

    return CheckpointStatusOut(
        exists=True,
        hmac_valid=hmac_ok,
        latest_sequence_no=cp_seq,
        block_id=cp_block_id,
        block_hash=cp_block_hash,
        timestamp=cp_ts,
        matches_ledger=matches and hmac_ok,
        issues=issues,
    )


def verify_ledger_integrity(
    db: Session,
    *,
    admin_user: User | None = None,
    record_audit: bool = True,
) -> LedgerVerificationOut:
    """Verify every block hash, previous-block linkage, sequence continuity, and HMAC checkpoint."""
    blocks = db.scalars(
        select(ProvenanceLedgerBlock).order_by(ProvenanceLedgerBlock.sequence_no.asc())
    ).all()

    issues: list[str] = []
    earliest_seq: int | None = None
    earliest_reason: str | None = None
    verified_count = 0

    expected_seq = 1
    expected_prev_hash = GENESIS_PREV_HASH

    for block in blocks:
        block_ok = True
        if block.sequence_no != expected_seq:
            msg = (
                f"Sequence gap/reordering at sequence {block.sequence_no}: expected {expected_seq}."
            )
            issues.append(msg)
            if earliest_seq is None:
                earliest_seq = expected_seq
                earliest_reason = msg
            block_ok = False

        if not secrets.compare_digest(block.previous_hash, expected_prev_hash):
            msg = (
                f"Broken previous_hash linkage at sequence {block.sequence_no} (block {block.id})."
            )
            issues.append(msg)
            if earliest_seq is None:
                earliest_seq = block.sequence_no
                earliest_reason = msg
            block_ok = False

        recomputed_hash = compute_block_hash(
            sequence_no=block.sequence_no,
            event_timestamp=block.event_timestamp,
            event_type=block.event_type,
            document_id=block.document_id,
            actor_id=block.actor_id,
            event_ref=block.event_ref,
            payload_json=block.payload_json,
            previous_hash=block.previous_hash,
        )
        if not secrets.compare_digest(recomputed_hash, block.block_hash):
            msg = f"Block hash mismatch at sequence {block.sequence_no}: block contents altered."
            issues.append(msg)
            if earliest_seq is None:
                earliest_seq = block.sequence_no
                earliest_reason = msg
            block_ok = False

        if block_ok:
            verified_count += 1

        expected_seq = block.sequence_no + 1
        expected_prev_hash = block.block_hash

    cp_status = _evaluate_checkpoint(db)
    for cp_issue in cp_status.issues:
        issues.append(cp_issue)
        if earliest_seq is None:
            earliest_seq = cp_status.latest_sequence_no
            earliest_reason = cp_issue

    valid = len(issues) == 0
    now_iso = _utc_now_iso()

    if record_audit and admin_user is not None:
        record_activity(
            db,
            action="LEDGER_VERIFIED" if valid else "LEDGER_TAMPER_DETECTED",
            actor_id=admin_user.id,
            details={
                "valid": valid,
                "total_blocks": len(blocks),
                "earliest_failure_sequence_no": earliest_seq,
                "issues": issues[:5],
            },
        )
        db.commit()

    return LedgerVerificationOut(
        valid=valid,
        total_blocks=len(blocks),
        verified_blocks=verified_count,
        earliest_failure_sequence_no=earliest_seq,
        earliest_failure_reason=earliest_reason,
        issues=issues,
        checkpoint=cp_status,
        verified_at=now_iso,
    )


def get_ledger_overview(
    db: Session,
    *,
    limit: int = 100,
    event_type: str | None = None,
    document_id: str | None = None,
    recipient_id: str | None = None,
    actor_id: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    q: str | None = None,
) -> LedgerOverviewOut:
    total = len(db.scalars(select(ProvenanceLedgerBlock.id)).all())
    stmt = select(ProvenanceLedgerBlock)
    if event_type:
        stmt = stmt.where(ProvenanceLedgerBlock.event_type == event_type.strip())
    if document_id:
        stmt = stmt.where(ProvenanceLedgerBlock.document_id == document_id.strip())
    if actor_id:
        stmt = stmt.where(ProvenanceLedgerBlock.actor_id == actor_id.strip())
    rows = db.scalars(stmt.order_by(ProvenanceLedgerBlock.sequence_no.desc())).all()

    filtered: list[ProvenanceLedgerBlock] = []
    q_norm = (q or "").strip().lower()
    rec_norm = (recipient_id or "").strip().lower()
    for b in rows:
        if date_from and b.event_timestamp < date_from:
            continue
        if date_to and b.event_timestamp > f"{date_to}T23:59:59Z":
            continue
        if rec_norm and rec_norm not in (b.payload_json or "").lower():
            continue
        if q_norm:
            hay = f"{b.event_type} {b.event_ref} {b.document_id or ''} {b.actor_id or ''} {b.payload_json or ''}".lower()
            if q_norm not in hay:
                continue
        filtered.append(b)
        if len(filtered) >= limit:
            break

    cp_status = _evaluate_checkpoint(db)
    latest_out = _to_block_out(filtered[0]) if filtered else None
    return LedgerOverviewOut(
        total_blocks=total,
        latest_block=latest_out,
        checkpoint=cp_status,
        blocks=[_to_block_out(b) for b in filtered],
    )


def get_ledger_block(db: Session, *, block_id: str) -> LedgerBlockOut:
    block = db.scalar(select(ProvenanceLedgerBlock).where(ProvenanceLedgerBlock.id == block_id))
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ledger block not found.")
    return _to_block_out(block)


def export_provenance_report(db: Session, *, admin_user: User) -> ProvenanceReportOut:
    verification = verify_ledger_integrity(db, admin_user=admin_user, record_audit=True)
    blocks = db.scalars(
        select(ProvenanceLedgerBlock).order_by(ProvenanceLedgerBlock.sequence_no.asc())
    ).all()
    return ProvenanceReportOut(
        generated_at=_utc_now_iso(),
        witness_mode="LocalDevWitnessAdapter (local development only; not an independent external witness)",
        verification=verification,
        blocks=[_to_block_out(b) for b in blocks],
    )


def export_ledger_csv(db: Session) -> str:
    import csv
    import io

    blocks = db.scalars(
        select(ProvenanceLedgerBlock).order_by(ProvenanceLedgerBlock.sequence_no.asc())
    ).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Block #",
            "Event ID",
            "Event Type",
            "Event Ref",
            "Document ID",
            "Actor ID",
            "Timestamp (UTC)",
            "Timestamp (IST)",
            "Previous Hash",
            "Block Hash",
        ]
    )
    for b in blocks:
        writer.writerow(
            [
                b.sequence_no,
                b.id,
                b.event_type,
                b.event_ref,
                b.document_id or "",
                b.actor_id or "",
                b.event_timestamp,
                format_iso_ist(b.event_timestamp),
                b.previous_hash,
                b.block_hash,
            ]
        )
    return buf.getvalue()


def export_ledger_pdf(db: Session, *, admin_user: User) -> bytes:
    import io
    from xml.sax.saxutils import escape
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    verification = verify_ledger_integrity(db, admin_user=admin_user, record_audit=False)
    blocks = db.scalars(
        select(ProvenanceLedgerBlock).order_by(ProvenanceLedgerBlock.sequence_no.desc()).limit(150)
    ).all()
    buf = io.BytesIO()
    pdf = SimpleDocTemplate(buf, pagesize=letter, title="ProvenanceGuard Hash-Chain Ledger")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("ProvenanceGuard — Complete Hash-Chain Activity Ledger", styles["Title"]),
        Spacer(1, 8),
        Paragraph(
            f"<b>Generated (IST):</b> {escape(format_iso_ist(_utc_now_iso()))} &nbsp; "
            f"<b>Status:</b> {'VERIFIED' if verification.valid else 'TAMPERED'} &nbsp; "
            f"<b>Total Blocks:</b> {verification.total_blocks}",
            styles["Normal"],
        ),
        Spacer(1, 10),
    ]
    for b in blocks:
        story.append(
            Paragraph(
                f"<b>#{b.sequence_no} {escape(b.event_type)}</b> — {escape(format_iso_ist(b.event_timestamp))} — "
                f"Doc: {escape(b.document_id or 'N/A')} — Hash: {escape(b.block_hash[:18])}...",
                styles["Normal"],
            )
        )
    pdf.build(story)
    return buf.getvalue()
