from fastapi import APIRouter, Depends, File, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_super_admin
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


def _org_scope(user: User) -> str | None:
    return None if user.role == "SUPER_ADMIN" else user.organization_id


@router.post("", response_model=LeakInvestigationOut, status_code=status.HTTP_201_CREATED)
async def admin_start_leak_investigation(
    file: UploadFile = File(...),
    admin_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> LeakInvestigationOut:
    """Upload a suspected leaked image, photo, screenshot, or document for forensic verification."""
    return await run_leak_investigation(db, admin_user=admin_user, file=file)


@router.get("", response_model=list[LeakInvestigationOut])
def admin_list_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    admin_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[LeakInvestigationOut]:
    """List past leak investigations scoped to the admin's organization (or all for Super Admin)."""
    return list_investigations(db, limit=limit, organization_id=_org_scope(admin_user))


@router.get("/{investigation_id}/export", response_model=InvestigationReportOut)
def admin_export_investigation_report(
    investigation_id: str,
    admin_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> InvestigationReportOut:
    """Export a structured forensic leak investigation report."""
    return export_investigation_report(
        db, investigation_id=investigation_id, organization_id=_org_scope(admin_user)
    )


@router.get("/{investigation_id}/report-pdf")
def admin_export_investigation_report_pdf(
    investigation_id: str,
    admin_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export a forensic leak verification evidence report as PDF."""
    filename, pdf_bytes = export_investigation_report_pdf(
        db, investigation_id=investigation_id, organization_id=_org_scope(admin_user)
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
