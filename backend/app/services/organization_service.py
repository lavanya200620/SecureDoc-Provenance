from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.organization import OrganizationSetting
from app.models.user import User
from app.schemas.organization import (
    OrganizationSettingOut,
    OrganizationSettingUpdateRequest,
)
from app.services.audit_service import record_activity

INDUSTRY_CATEGORY_PRESETS: dict[str, list[str]] = {
    "Government": [
        "Policy Directive",
        "Public Record",
        "Regulatory Filing",
        "Inter-Agency Memo",
        "Compliance Audit",
        "Other",
    ],
    "Defence": [
        "Classified Brief",
        "Operations Order",
        "Logistics Manifest",
        "Technical Specification",
        "Security Clearance",
        "Other",
    ],
    "Healthcare": [
        "Patient Record",
        "Clinical Trial",
        "Lab Report",
        "HIPAA Consent",
        "Prescription",
        "Other",
    ],
    "Education": [
        "Academic Transcript",
        "Degree Certificate",
        "Exam Paper",
        "Research Grant",
        "Accreditation File",
        "Other",
    ],
    "Banking": [
        "Loan Agreement",
        "KYC Record",
        "Audit Statement",
        "Wire Authorization",
        "Risk Report",
        "Other",
    ],
    "Corporate": [
        "Board Resolution",
        "NDA / Contract",
        "Financial Statement",
        "HR Policy",
        "M&A Dossier",
        "Other",
    ],
    "Legal": [
        "Court Filing",
        "Contract",
        "Affidavit",
        "IP Patent",
        "Compliance Brief",
        "Other",
    ],
    "Research": [
        "Research Paper",
        "Dataset Manifest",
        "Lab Notebook",
        "Peer Review",
        "Patent Disclosure",
        "Other",
    ],
    "Custom": [
        "Confidential Document",
        "Internal Memo",
        "Policy",
        "Report",
        "Other",
    ],
}


def _to_org_out(setting: OrganizationSetting) -> OrganizationSettingOut:
    cats = list(setting.categories_json or [])
    if not cats:
        cats = list(INDUSTRY_CATEGORY_PRESETS.get(setting.industry_type, INDUSTRY_CATEGORY_PRESETS["Corporate"]))
    return OrganizationSettingOut(
        id=setting.id,
        organization_name=setting.organization_name,
        industry_type=setting.industry_type,
        custom_industry_name=setting.custom_industry_name,
        organization_type=setting.organization_type,
        department=setting.department,
        categories=cats,
        setup_completed=setting.setup_completed,
        updated_at=setting.updated_at,
        industry_presets=INDUSTRY_CATEGORY_PRESETS,
    )


def get_or_create_organization_settings(
    db: Session, *, admin_user: User | None = None
) -> OrganizationSettingOut:
    setting: OrganizationSetting | None = None
    if admin_user and admin_user.organization_id:
        setting = db.scalar(
            select(OrganizationSetting).where(OrganizationSetting.id == admin_user.organization_id)
        )
    if setting is None:
        if admin_user is None:
            setting = db.scalar(select(OrganizationSetting).limit(1))
        else:
            # Link legacy admin without organization_id to existing first org or create one
            setting = db.scalar(select(OrganizationSetting).limit(1))
            if setting is not None and setting.admin_user_id in (None, admin_user.id):
                admin_user.organization_id = setting.id
                if setting.admin_user_id is None:
                    setting.admin_user_id = admin_user.id
                db.commit()
                db.refresh(setting)
                return _to_org_out(setting)
            setting = None

    if setting is None:
        setting = OrganizationSetting(
            organization_name=(admin_user.organization if admin_user and admin_user.organization else "ProvenanceGuard Organization"),
            industry_type="Corporate",
            categories_json=list(INDUSTRY_CATEGORY_PRESETS["Corporate"]),
            setup_completed=False,
            admin_user_id=admin_user.id if admin_user else None,
        )
        db.add(setting)
        db.flush()
        if admin_user:
            admin_user.organization_id = setting.id
            if not admin_user.organization:
                admin_user.organization = setting.organization_name
        db.commit()
        db.refresh(setting)
    return _to_org_out(setting)


def update_organization_settings(
    db: Session,
    *,
    admin_user: User,
    payload: OrganizationSettingUpdateRequest,
) -> OrganizationSettingOut:
    if payload.industry_type == "Custom" and not (payload.custom_industry_name or "").strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a custom industry name when selecting Custom.",
        )

    setting: OrganizationSetting | None = None
    if admin_user.organization_id:
        setting = db.scalar(
            select(OrganizationSetting).where(OrganizationSetting.id == admin_user.organization_id)
        )
    if setting is None:
        setting = OrganizationSetting(admin_user_id=admin_user.id)
        db.add(setting)
        db.flush()
        admin_user.organization_id = setting.id

    clean_categories = [
        c.strip() for c in (payload.categories or []) if c and c.strip()
    ]
    if not clean_categories:
        clean_categories = list(
            INDUSTRY_CATEGORY_PRESETS.get(payload.industry_type, INDUSTRY_CATEGORY_PRESETS["Custom"])
        )

    setting.organization_name = payload.organization_name.strip()
    setting.industry_type = payload.industry_type
    setting.custom_industry_name = (
        payload.custom_industry_name.strip()
        if payload.industry_type == "Custom" and payload.custom_industry_name
        else None
    )
    if payload.organization_type is not None:
        setting.organization_type = (
            payload.organization_type.strip() if payload.organization_type.strip() else None
        )
    if payload.department is not None:
        setting.department = payload.department.strip() if payload.department.strip() else None
    setting.categories_json = clean_categories
    setting.setup_completed = True
    setting.updated_by = admin_user.id

    admin_user.organization = setting.organization_name

    record_activity(
        db,
        action="ORGANIZATION_SETTINGS_UPDATED",
        actor_id=admin_user.id,
        details={
            "organization_name": setting.organization_name,
            "industry_type": setting.industry_type,
            "categories_count": len(clean_categories),
        },
    )
    db.commit()
    db.refresh(setting)
    return _to_org_out(setting)
