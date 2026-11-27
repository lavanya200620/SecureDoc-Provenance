from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.ledger import (
    LedgerBlockOut,
    LedgerOverviewOut,
    LedgerVerificationOut,
    ProvenanceReportOut,
)
from app.services.ledger_service import (
    export_provenance_report,
    get_ledger_block,
    get_ledger_overview,
    verify_ledger_integrity,
)

router = APIRouter(prefix="/admin/ledger", tags=["admin-ledger"])


@router.get("", response_model=LedgerOverviewOut)
def admin_get_ledger_overview(
    limit: int = Query(default=100, ge=1, le=500),
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LedgerOverviewOut:
    """View provenance ledger overview, latest block, checkpoint status, and blocks."""
    return get_ledger_overview(db, limit=limit)


@router.get("/blocks/{block_id}", response_model=LedgerBlockOut)
def admin_get_ledger_block(
    block_id: str,
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LedgerBlockOut:
    """Inspect a single provenance ledger block."""
    return get_ledger_block(db, block_id=block_id)


@router.post("/verify", response_model=LedgerVerificationOut)
def admin_verify_ledger(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LedgerVerificationOut:
    """Verify full hash chain, sequence continuity, and HMAC-SHA256 checkpoint."""
    return verify_ledger_integrity(db, admin_user=admin_user, record_audit=True)


@router.get("/export", response_model=ProvenanceReportOut)
def admin_export_provenance_report(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ProvenanceReportOut:
    """Export the full provenance ledger and verification report as JSON."""
    return export_provenance_report(db, admin_user=admin_user)
