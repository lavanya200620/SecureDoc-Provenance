from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.document import (
    AdminDashboardStatsOut,
    DocumentDistributionOut,
    WatermarkAssignmentOut,
)
from app.schemas.provenance import CryptographicActivityItemOut
from app.schemas.recipient import (
    ActivityLogOut,
    AdminKeyCompromiseRequest,
    AdminKeyManagementOut,
    AdminKeyRetireRequest,
    AdminKeyRevokeRequest,
    AdminKeyVerifyRequest,
    DeviceOut,
    DeviceRegisterRequest,
    KeyDocumentMappingOut,
    KeySecurityIncidentOut,
    RecipientCreateRequest,
    RecipientCreateResponse,
    RecipientDetailOut,
    RecipientResetPasswordRequest,
    RecipientStatusUpdateRequest,
    RecipientSummaryOut,
    RecipientUpdateRequest,
    RedistributeCompromisedResponse,
)
from app.services.document_service import (
    get_admin_dashboard_stats,
    list_document_distributions,
    list_watermark_assignments,
)
from app.services.provenance_service import list_cryptographic_activity
from app.services.recipient_service import (
    create_recipient,
    get_recipient_detail,
    list_key_associated_documents,
    list_key_security_incidents,
    list_organization_recipient_keys,
    list_recent_activity,
    list_recipients,
    redistribute_compromised_key_documents,
    register_device_for_user,
    report_compromised_key,
    reset_recipient_password,
    retire_recipient_key,
    revoke_recipient_key,
    update_recipient_details,
    update_recipient_status,
    verify_recipient_key,
)
from fastapi import HTTPException
from sqlalchemy import select

router = APIRouter(prefix="/admin", tags=["admin-recipients"])


@router.post(
    "/recipients",
    response_model=RecipientCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
def admin_create_recipient(
    payload: RecipientCreateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientCreateResponse:
    """Create a new Authorized Recipient with cryptographic keys and temp credentials."""
    return create_recipient(db, admin_user=admin_user, payload=payload)


@router.get("/recipients", response_model=list[RecipientSummaryOut])
def admin_list_recipients(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[RecipientSummaryOut]:
    """List all Authorized Recipients in the Admin's organization."""
    return list_recipients(db, organization_id=admin_user.organization_id)


@router.get("/recipients/{recipient_id}", response_model=RecipientDetailOut)
def admin_get_recipient(
    recipient_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientDetailOut:
    """Get detailed recipient status, public keys, devices, and activity."""
    return get_recipient_detail(
        db, recipient_id=recipient_id, organization_id=admin_user.organization_id
    )


@router.patch("/recipients/{recipient_id}", response_model=RecipientSummaryOut)
def admin_update_recipient_details(
    recipient_id: str,
    payload: RecipientUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientSummaryOut:
    """Update recipient personal/department/designation details."""
    return update_recipient_details(
        db,
        admin_user=admin_user,
        recipient_id=recipient_id,
        payload=payload,
    )


@router.post("/recipients/{recipient_id}/reset-password", response_model=RecipientSummaryOut)
def admin_reset_recipient_password(
    recipient_id: str,
    payload: RecipientResetPasswordRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientSummaryOut:
    """Reset a recipient's password and revoke active sessions."""
    return reset_recipient_password(
        db,
        admin_user=admin_user,
        recipient_id=recipient_id,
        payload=payload,
    )


@router.patch("/recipients/{recipient_id}/status", response_model=RecipientSummaryOut)
def admin_update_recipient_status(
    recipient_id: str,
    payload: RecipientStatusUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientSummaryOut:
    """Activate, deactivate, or revoke a recipient account."""
    return update_recipient_status(
        db,
        admin_user=admin_user,
        recipient_id=recipient_id,
        new_status=payload.status,
    )


@router.post(
    "/recipients/{recipient_id}/devices",
    response_model=DeviceOut,
    status_code=status.HTTP_201_CREATED,
)
def admin_register_recipient_device(
    recipient_id: str,
    payload: DeviceRegisterRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Register or update a device for a recipient."""
    target = db.scalar(select(User).where(User.id == recipient_id, User.role == "RECIPIENT"))
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")
    if admin_user.organization_id is not None and target.organization_id != admin_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipient belongs to another organization.",
        )
    return register_device_for_user(db, actor=admin_user, target_user=target, payload=payload)


@router.get("/activity", response_model=list[ActivityLogOut])
def admin_list_activity(
    limit: int = Query(default=50, ge=1, le=200),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[ActivityLogOut]:
    """View recent authentication and recipient lifecycle activity for this organization."""
    return list_recent_activity(db, limit=limit, organization_id=admin_user.organization_id)


@router.get("/cryptographic-activity", response_model=list[CryptographicActivityItemOut])
def admin_list_cryptographic_activity(
    limit: int = Query(default=50, ge=1, le=200),
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[CryptographicActivityItemOut]:
    """View recipient-signed Ed25519 decryption receipts & cryptographic attribution."""
    return list_cryptographic_activity(db, limit=limit)


@router.get("/watermarks", response_model=list[WatermarkAssignmentOut])
def admin_list_watermarks(
    q: str | None = Query(default=None),
    watermark_status: str | None = Query(default=None),
    recipient_id: str | None = Query(default=None),
    document_id: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[WatermarkAssignmentOut]:
    """List and filter recipient-specific forensic watermark assignments for this organization."""
    return list_watermark_assignments(
        db,
        q=q,
        watermark_status=watermark_status,
        recipient_id=recipient_id,
        document_id=document_id,
        organization_id=admin_user.organization_id,
    )


@router.get("/distributions", response_model=list[DocumentDistributionOut])
def admin_list_distributions(
    document_id: str | None = Query(default=None),
    recipient_id: str | None = Query(default=None),
    distribution_status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[DocumentDistributionOut]:
    """List per-recipient document distribution records for this organization."""
    return list_document_distributions(
        db,
        organization_id=admin_user.organization_id,
        document_id=document_id,
        recipient_id=recipient_id,
        distribution_status=distribution_status,
        q=q,
    )


@router.get("/dashboard/stats", response_model=AdminDashboardStatsOut)
def admin_dashboard_stats(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminDashboardStatsOut:
    """Return real database statistics and category distributions for this organization."""
    return get_admin_dashboard_stats(db, organization_id=admin_user.organization_id)


@router.get("/keys", response_model=list[AdminKeyManagementOut])
def admin_list_recipient_keys(
    recipient_id: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[AdminKeyManagementOut]:
    """List recipient public keys and version/revocation history for this organization."""
    return list_organization_recipient_keys(
        db, admin_user=admin_user, recipient_id=recipient_id
    )


@router.post("/keys/{key_id}/verify", response_model=AdminKeyManagementOut)
def admin_verify_recipient_key(
    key_id: str,
    payload: AdminKeyVerifyRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyManagementOut:
    """Approve or reject a recipient public key registration."""
    return verify_recipient_key(db, admin_user=admin_user, key_id=key_id, payload=payload)


@router.post("/keys/{key_id}/retire", response_model=AdminKeyManagementOut)
def admin_retire_recipient_key(
    key_id: str,
    payload: AdminKeyRetireRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyManagementOut:
    """Retire an active recipient public key during planned key rotation."""
    return retire_recipient_key(db, admin_user=admin_user, key_id=key_id, payload=payload)


@router.post("/keys/{key_id}/revoke", response_model=AdminKeyManagementOut)
def admin_revoke_recipient_key(
    key_id: str,
    payload: AdminKeyRevokeRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyManagementOut:
    """Revoke a recipient public key."""
    return revoke_recipient_key(db, admin_user=admin_user, key_id=key_id, payload=payload)


@router.post("/keys/{key_id}/compromise", response_model=KeySecurityIncidentOut)
def admin_report_compromised_key(
    key_id: str,
    payload: AdminKeyCompromiseRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> KeySecurityIncidentOut:
    """Report a recipient key as compromised, deactivate its envelopes, and create an incident."""
    return report_compromised_key(db, admin_user=admin_user, key_id=key_id, payload=payload)


@router.get("/keys/{key_id}/documents", response_model=list[KeyDocumentMappingOut])
def admin_list_key_documents(
    key_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[KeyDocumentMappingOut]:
    """List all document distributions historically mapped to this recipient key."""
    return list_key_associated_documents(db, admin_user=admin_user, key_id=key_id)


@router.get("/key-incidents", response_model=list[KeySecurityIncidentOut])
def admin_list_key_incidents(
    key_id: str | None = Query(default=None),
    recipient_id: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[KeySecurityIncidentOut]:
    """List key compromise security incidents for this organization."""
    return list_key_security_incidents(
        db, admin_user=admin_user, key_id=key_id, recipient_id=recipient_id
    )


@router.post(
    "/key-incidents/{incident_id}/redistribute",
    response_model=RedistributeCompromisedResponse,
)
def admin_redistribute_compromised_incident(
    incident_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RedistributeCompromisedResponse:
    """Evaluate/redistribute affected documents using the recipient's verified replacement key."""
    return redistribute_compromised_key_documents(
        db, admin_user=admin_user, incident_id=incident_id
    )
