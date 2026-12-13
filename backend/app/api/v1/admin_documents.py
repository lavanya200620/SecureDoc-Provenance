from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_admin_or_super_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.document import (
    DocumentAssignRequest,
    DocumentDetailOut,
    DocumentEncryptDistributeRequest,
    DocumentOut,
    DocumentVerificationOut,
    EncryptedDataViewerOut,
)
from app.schemas.provenance import ManifestVerifyOut
from app.services.document_service import (
    assign_document_recipient,
    encrypt_and_distribute_document,
    get_document_detail,
    get_encrypted_data_viewer,
    get_encrypted_download_bytes,
    list_documents,
    upload_document,
    verify_document_integrity,
)
from app.services.provenance_service import verify_distribution_manifest

router = APIRouter(prefix="/admin/documents", tags=["admin-documents"])


@router.post("", response_model=DocumentOut, status_code=status.HTTP_201_CREATED)
async def admin_upload_document(
    file: UploadFile = File(...),
    title: str = Form(...),
    document_type: str = Form("OTHER"),
    category: str | None = Form(None),
    vessel_imo: str | None = Form(None),
    voyage_ref: str | None = Form(None),
    assigned_recipient_id: str | None = Form(None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DocumentOut:
    """Upload a protected document, compute SHA-256, and store securely."""
    return await upload_document(
        db,
        admin_user=admin_user,
        file=file,
        title=title,
        document_type=document_type,
        category=category,
        vessel_imo=vessel_imo,
        voyage_ref=voyage_ref,
        assigned_recipient_id=assigned_recipient_id,
    )


@router.get("", response_model=list[DocumentOut])
def admin_list_documents(
    q: str | None = Query(default=None),
    document_type: str | None = Query(default=None),
    verification_status: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[DocumentOut]:
    """List and search documents in the Admin's organization."""
    return list_documents(
        db,
        q=q,
        document_type=document_type,
        verification_status=verification_status,
        organization_id=admin_user.organization_id,
    )


@router.get("/{document_id}", response_model=DocumentDetailOut)
def admin_get_document_detail(
    document_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DocumentDetailOut:
    """Get document metadata, integrity status, and audit trail."""
    return get_document_detail(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )


@router.patch("/{document_id}/assign", response_model=DocumentOut)
def admin_assign_document(
    document_id: str,
    payload: DocumentAssignRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DocumentOut:
    """Assign an official document to an existing recipient (metadata only; no key distribution)."""
    return assign_document_recipient(
        db,
        admin_user=admin_user,
        document_id=document_id,
        recipient_id=payload.recipient_id,
    )


@router.post("/{document_id}/verify", response_model=DocumentVerificationOut)
def admin_verify_document_integrity(
    document_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DocumentVerificationOut:
    """Recalculate SHA-256 of the stored file and compare with the original hash."""
    return verify_document_integrity(
        db,
        admin_user=admin_user,
        document_id=document_id,
    )


@router.post("/{document_id}/encrypt", response_model=DocumentDetailOut)
def admin_encrypt_and_distribute(
    document_id: str,
    payload: DocumentEncryptDistributeRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DocumentDetailOut:
    """Encrypt document with AES-256-GCM, wrap DEK per recipient, and remove plaintext."""
    return encrypt_and_distribute_document(
        db,
        admin_user=admin_user,
        document_id=document_id,
        recipient_ids=payload.recipient_ids,
        key_ids=payload.key_ids,
        key_selections=payload.key_selections,
        expires_at=payload.expires_at,
    )


@router.post("/{document_id}/verify-manifest", response_model=ManifestVerifyOut)
def admin_verify_distribution_manifest(
    document_id: str,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ManifestVerifyOut:
    """Verify the Main Officer's Ed25519 signature on a document's distribution manifest."""
    return verify_distribution_manifest(
        db,
        admin_user=admin_user,
        document_id=document_id,
    )


@router.get("/{document_id}/encrypted-data", response_model=EncryptedDataViewerOut)
def admin_get_encrypted_data_viewer(
    document_id: str,
    recipient_id: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> EncryptedDataViewerOut:
    """Inspect safe ciphertext preview, GCM tag, and per-recipient envelope metadata."""
    return get_encrypted_data_viewer(
        db,
        document_id=document_id,
        organization_id=admin_user.organization_id,
        recipient_id=recipient_id,
    )


@router.get("/{document_id}/encrypted-download")
def admin_download_encrypted_data(
    document_id: str,
    recipient_id: str | None = Query(default=None),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Download the encrypted ciphertext package (.enc) for an authorized Admin."""
    filename, data = get_encrypted_download_bytes(
        db, admin_user=admin_user, document_id=document_id, recipient_id=recipient_id
    )
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{document_id}/encrypted-report-pdf")
def admin_download_encrypted_report_pdf(
    document_id: str,
    recipient_id: str | None = Query(default=None),
    include_full_ciphertext: bool = Query(default=False),
    admin_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Download the readable ProvenanceGuard Encrypted Data Report (.pdf) for an authorized Admin."""
    from app.services.encrypted_report_pdf_service import generate_admin_encrypted_report_pdf

    filename, pdf_bytes = generate_admin_encrypted_report_pdf(
        db,
        admin_user=admin_user,
        document_id=document_id,
        recipient_id=recipient_id,
        include_full_ciphertext=include_full_ciphertext,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
