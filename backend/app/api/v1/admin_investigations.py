from fastapi import APIRouter, Depends, File, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.investigation import InvestigationReportOut, LeakInvestigationOut
from app.services.investigation_service import (
    export_investigation_report,
    export_investigation_report_pdf,
    list_investigations,
    run_leak_investigation,
)

router = APIRouter(prefix="/admin/investigations", tags=["admin-investigations"])


@router.post("", response_model=LeakInvestigationOut, status_code=status.HTTP_201_CREATED)
async def admin_start_leak_investigation(
    file: UploadFile = File(...),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LeakInvestigationOut:
    """Upload a suspected leaked document for forensic watermark extraction and matching."""
    return await run_leak_investigation(db, admin_user=admin_user, file=file)


@router.get("", response_model=list[LeakInvestigationOut])
def admin_list_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[LeakInvestigationOut]:
    """List past leak investigations for this organization."""
    return list_investigations(db, limit=limit, organization_id=admin_user.organization_id)


@router.get("/{investigation_id}/export", response_model=InvestigationReportOut)
def admin_export_investigation_report(
    investigation_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> InvestigationReportOut:
    """Export a structured forensic leak investigation report."""
    return export_investigation_report(
        db, investigation_id=investigation_id, organization_id=admin_user.organization_id
    )


@router.get("/{investigation_id}/report-pdf")
def admin_export_investigation_report_pdf(
    investigation_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export a forensic leak verification evidence report as PDF."""
    filename, pdf_bytes = export_investigation_report_pdf(
        db, investigation_id=investigation_id, organization_id=admin_user.organization_id
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
