from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.organization import OrganizationSetting
from app.models.provenance import ProvenanceLedgerBlock
from app.models.user import AdminLoginHistory, User
from app.schemas.super_admin import (
    AdminLoginHistoryOut,
    SuperAdminIndustryCount,
    SuperAdminOrganizationOut,
    SuperAdminOverviewOut,
)


def get_super_admin_overview(db: Session) -> SuperAdminOverviewOut:
    orgs = db.scalars(select(OrganizationSetting)).all()
    total_orgs = len(orgs)
    total_admins = db.scalar(select(func.count(User.id)).where(User.role == "ADMIN")) or 0
    total_logins = (
        db.scalar(
            select(func.count(AdminLoginHistory.id)).where(
                AdminLoginHistory.login_status == "SUCCESS"
            )
        )
        or 0
    )
    total_docs = db.scalar(select(func.count(Document.id))) or 0
    total_recipients = db.scalar(select(func.count(User.id)).where(User.role == "RECIPIENT")) or 0
    total_ledger = db.scalar(select(func.count(ProvenanceLedgerBlock.id))) or 0

    ind_counts: dict[str, int] = {}
    for org in orgs:
        key = (
            org.custom_industry_name or "Custom"
            if org.industry_type == "Custom"
            else org.industry_type
        )
        ind_counts[key] = ind_counts.get(key, 0) + 1

    return SuperAdminOverviewOut(
        total_organizations=total_orgs,
        total_org_admins=int(total_admins),
        total_successful_logins=int(total_logins),
        total_documents_protected=int(total_docs),
        total_recipients_enrolled=int(total_recipients),
        total_ledger_blocks=int(total_ledger),
        industry_breakdown=[
            SuperAdminIndustryCount(industry_type=k, count=v)
            for k, v in sorted(ind_counts.items(), key=lambda x: (-x[1], x[0]))
        ],
    )


def list_super_admin_organizations(db: Session) -> list[SuperAdminOrganizationOut]:
    orgs = db.scalars(
        select(OrganizationSetting).order_by(OrganizationSetting.created_at.desc())
    ).all()
    result: list[SuperAdminOrganizationOut] = []
    for org in orgs:
        admin_user: User | None = None
        if org.admin_user_id:
            admin_user = db.scalar(select(User).where(User.id == org.admin_user_id))
        if admin_user is None:
            admin_user = db.scalar(
                select(User).where(User.organization_id == org.id, User.role == "ADMIN").limit(1)
            )
        doc_count = (
            db.scalar(select(func.count(Document.id)).where(Document.organization_id == org.id))
            or 0
        )
        rec_count = (
            db.scalar(
                select(func.count(User.id)).where(
                    User.organization_id == org.id, User.role == "RECIPIENT"
                )
            )
            or 0
        )
        result.append(
            SuperAdminOrganizationOut(
                id=org.id,
                organization_name=org.organization_name,
                industry_type=org.industry_type,
                custom_industry_name=org.custom_industry_name,
                organization_type=org.organization_type,
                department=org.department,
                setup_completed=org.setup_completed,
                admin_name=admin_user.full_name if admin_user else "Not Assigned",
                admin_username=admin_user.username if admin_user else "Not Assigned",
                admin_email=admin_user.email if admin_user else None,
                admin_phone=admin_user.phone if admin_user else None,
                document_count=int(doc_count),
                recipient_count=int(rec_count),
                created_at=org.created_at,
            )
        )
    return result


def list_admin_login_history(
    db: Session, *, limit: int = 100
) -> list[AdminLoginHistoryOut]:
    rows = db.scalars(
        select(AdminLoginHistory).order_by(AdminLoginHistory.login_at.desc()).limit(limit)
    ).all()
    return [
        AdminLoginHistoryOut(
            id=r.id,
            login_id=r.login_id,
            admin_name=r.admin_name,
            username=r.username,
            role=r.role,
            organization_name=r.organization_name,
            industry_type=r.industry_type,
            login_status=r.login_status,
            login_at=r.login_at,
        )
        for r in rows
    ]
