from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
import json
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.report import VerificationReportOut, VerificationReportSummaryOut
from app.services.verification_service import (
    generate_verification_report,
    get_verification_report,
    list_verification_reports,
    render_report_csv,
    render_report_pdf,
)

router = APIRouter(prefix="/admin/reports", tags=["admin-reports"])


@router.post("/verify/{document_id}", response_model=VerificationReportOut)
def admin_verify_and_generate_report(
    document_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> VerificationReportOut:
    """Run comprehensive verification checks and persist a cryptographic evidence report."""
    return generate_verification_report(db, admin_user=admin_user, document_id=document_id)


@router.get("", response_model=list[VerificationReportSummaryOut])
def admin_list_reports(
    document_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[VerificationReportSummaryOut]:
    """List previously generated verification reports."""
    return list_verification_reports(db, document_id=document_id, limit=limit)


@router.get("/{report_id}", response_model=VerificationReportOut)
def admin_get_report(
    report_id: str,
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> VerificationReportOut:
    """Get a persisted verification report."""
    return get_verification_report(db, report_id=report_id)


@router.get("/{report_id}/export/json")
def admin_export_report_json(
    report_id: str,
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export machine-readable JSON evidence report with recalculable evidence_sha256."""
    report = get_verification_report(db, report_id=report_id)
    payload = json.dumps(
        {
            "report_version": report.report_version,
            "report_code": report.report_code,
            "evidence_sha256": report.evidence_sha256,
            "evidence": report.evidence,
        },
        indent=2,
    )
    return Response(
        content=payload,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{report.report_code}-evidence.json"'
        },
    )


@router.get("/{report_id}/export/csv")
def admin_export_report_csv(
    report_id: str,
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export CSV summary of checks, recipients, receipts, and ledger history."""
    report = get_verification_report(db, report_id=report_id)
    csv_text = render_report_csv(report)
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{report.report_code}-summary.csv"'},
    )


@router.get("/{report_id}/export/pdf")
def admin_export_report_pdf(
    report_id: str,
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export official PDF verification report."""
    report = get_verification_report(db, report_id=report_id)
    pdf_bytes = render_report_pdf(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report.report_code}-report.pdf"'},
    )
