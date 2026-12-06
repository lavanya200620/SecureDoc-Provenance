from datetime import datetime, timezone
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.audit import ActivityLog
from app.models.document import Document
from app.models.organization import OrganizationSetting
from app.models.provenance import ProvenanceLedgerBlock
from app.models.user import AdminLoginHistory, User, UserSession
from app.schemas.super_admin import (
    AdminLoginHistoryOut,
    SuperAdminIndustryCount,
    SuperAdminOrganizationOut,
    SuperAdminOverviewOut,
)
from app.services.audit_service import record_activity
from app.services.organization_service import INDUSTRY_CATEGORY_PRESETS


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


def list_org_admins(db: Session) -> list[dict]:
    admins = db.scalars(
        select(User).where(User.role == "ADMIN").order_by(User.created_at.desc())
    ).all()
    org_ids = list({a.organization_id for a in admins if a.organization_id})
    orgs = (
        {
            o.id: o
            for o in db.scalars(
                select(OrganizationSetting).where(OrganizationSetting.id.in_(org_ids))
            ).all()
        }
        if org_ids
        else {}
    )
    return [
        {
            "id": a.id,
            "username": a.username,
            "full_name": a.full_name,
            "email": a.email,
            "phone": a.phone,
            "status": a.status,
            "organization_id": a.organization_id,
            "organization_name": orgs[a.organization_id].organization_name
            if a.organization_id and a.organization_id in orgs
            else (a.organization or "Unassigned"),
            "industry_type": orgs[a.organization_id].industry_type
            if a.organization_id and a.organization_id in orgs
            else "Corporate",
            "last_login_at": a.last_login_at.isoformat() if a.last_login_at else None,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in admins
    ]


def create_org_admin_account(
    db: Session,
    *,
    super_admin: User,
    username: str,
    full_name: str,
    password: str,
    email: str | None = None,
    phone: str | None = None,
    organization_id: str | None = None,
    organization_name: str | None = None,
    industry_type: str = "Corporate",
) -> dict:
    clean_username = username.strip()
    if len(clean_username) < 3:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admin username must be at least 3 characters.",
        )
    existing = db.scalar(select(User).where(User.username == clean_username))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{clean_username}' is already taken.",
        )
    clean_email = email.strip().lower() if email and email.strip() else None
    if clean_email:
        if db.scalar(select(User).where(User.email == clean_email)) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )

    org: OrganizationSetting | None = None
    if organization_id:
        org = db.scalar(
            select(OrganizationSetting).where(OrganizationSetting.id == organization_id)
        )
        if org is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Selected organization not found.",
            )
    else:
        org_title = (organization_name or "").strip()
        if not org_title:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Select an existing organization or provide a new organization name.",
            )
        cats = list(INDUSTRY_CATEGORY_PRESETS.get(industry_type, INDUSTRY_CATEGORY_PRESETS["Corporate"]))
        org = OrganizationSetting(
            organization_name=org_title,
            industry_type=industry_type,
            categories_json=cats,
            setup_completed=True,
        )
        db.add(org)
        db.flush()

    admin = User(
        username=clean_username,
        full_name=full_name.strip(),
        email=clean_email,
        phone=phone.strip() if phone and phone.strip() else None,
        organization_id=org.id,
        organization=org.organization_name,
        role="ADMIN",
        status="ACTIVE",
        password_hash=hash_password(password),
    )
    db.add(admin)
    db.flush()
    if org.admin_user_id is None:
        org.admin_user_id = admin.id

    record_activity(
        db,
        action="SUPER_ADMIN_CREATED_ORG_ADMIN",
        actor_id=super_admin.id,
        target_user_id=admin.id,
        details={
            "admin_username": admin.username,
            "organization_id": org.id,
            "organization_name": org.organization_name,
        },
    )
    db.commit()
    db.refresh(admin)
    return {
        "id": admin.id,
        "username": admin.username,
        "full_name": admin.full_name,
        "email": admin.email,
        "phone": admin.phone,
        "status": admin.status,
        "organization_id": org.id,
        "organization_name": org.organization_name,
        "industry_type": org.industry_type,
        "last_login_at": None,
        "created_at": admin.created_at.isoformat() if admin.created_at else None,
    }


def update_org_admin_status(
    db: Session,
    *,
    super_admin: User,
    admin_id: str,
    new_status: str,
) -> dict:
    if new_status not in ("ACTIVE", "INACTIVE"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Status must be ACTIVE or INACTIVE.",
        )
    admin = db.scalar(select(User).where(User.id == admin_id, User.role == "ADMIN"))
    if admin is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization Admin account not found.",
        )
    admin.status = new_status
    if new_status != "ACTIVE":
        now = datetime.now(timezone.utc)
        active_sessions = db.scalars(
            select(UserSession).where(
                UserSession.user_id == admin.id,
                UserSession.revoked_at.is_(None),
            )
        ).all()
        for sess in active_sessions:
            sess.revoked_at = now
    record_activity(
        db,
        action="SUPER_ADMIN_UPDATED_ORG_ADMIN_STATUS",
        actor_id=super_admin.id,
        target_user_id=admin.id,
        details={"admin_username": admin.username, "status": new_status},
    )
    db.commit()
    return {
        "id": admin.id,
        "username": admin.username,
        "full_name": admin.full_name,
        "status": admin.status,
    }


def list_platform_activity(db: Session, *, limit: int = 100) -> list[dict]:
    logs = db.scalars(
        select(ActivityLog).order_by(ActivityLog.created_at.desc()).limit(limit)
    ).all()
    actor_ids = list({l.actor_id for l in logs if l.actor_id})
    users = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(actor_ids))).all()}
        if actor_ids
        else {}
    )
    return [
        {
            "id": l.id,
            "action": l.action,
            "actor_id": l.actor_id,
            "actor_name": users[l.actor_id].full_name if l.actor_id and l.actor_id in users else "System",
            "actor_role": users[l.actor_id].role if l.actor_id and l.actor_id in users else "SYSTEM",
            "organization": users[l.actor_id].organization if l.actor_id and l.actor_id in users else None,
            "details": l.details_json,
            "created_at": l.created_at.isoformat() if l.created_at else None,
        }
        for l in logs
    ]
