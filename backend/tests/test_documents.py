import hashlib
import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document


def _login_admin(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/admin/login",
        json={"username": "officer_test", "password": "OfficerStrongPassword!2026"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _make_minimal_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<document/>")
    return buf.getvalue()


def _make_minimal_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.txt", "cargo manifest")
    return buf.getvalue()


def test_supported_formats_sha256_duplicate_filenames_and_persistence(
    client: TestClient, db_session: Session
) -> None:
    token = _login_admin(client)
    headers = {"Authorization": f"Bearer {token}"}

    samples = [
        ("bill.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", "BILL_OF_LADING"),
        ("manifest.txt", b"Crew Manifest - MV Horizon\n", "CREW_MANIFEST"),
        ("photo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "INSPECTION_LOG"),
        ("scan.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF", "OTHER"),
        ("report.docx", _make_minimal_docx(), "PORT_CLEARANCE"),
        ("archive.zip", _make_minimal_zip(), "OTHER"),
        ("legacy.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1legacy-doc-body", "OTHER"),
    ]

    uploaded_ids: list[str] = []
    for filename, content, doc_type in samples:
        resp = client.post(
            "/api/v1/admin/documents",
            headers=headers,
            files={"file": (filename, content, "application/octet-stream")},
            data={"title": f"Test {filename}", "document_type": doc_type, "vessel_imo": "IMO9123456"},
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["document_code"].startswith("DOC-")
        assert body["sha256_hash"] == hashlib.sha256(content).hexdigest()
        assert body["is_encrypted"] is False
        assert "storage_filename" not in body
        uploaded_ids.append(body["id"])

    # Duplicate original filename should succeed with a distinct document_code
    dup_resp = client.post(
        "/api/v1/admin/documents",
        headers=headers,
        files={"file": ("manifest.txt", b"Updated manifest bytes\n", "text/plain")},
        data={"title": "Duplicate Name Manifest", "document_type": "CREW_MANIFEST"},
    )
    assert dup_resp.status_code == 201
    assert dup_resp.json()["id"] != uploaded_ids[1]
    assert dup_resp.json()["document_code"] != "DOC-INVALID"

    # Search and persistence check
    list_resp = client.get("/api/v1/admin/documents?q=manifest.txt", headers=headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 2
    assert db_session.scalar(select(Document).where(Document.id == uploaded_ids[0])) is not None


def test_invalid_files_path_traversal_and_large_files(
    client: TestClient, monkeypatch
) -> None:
    token = _login_admin(client)
    headers = {"Authorization": f"Bearer {token}"}

    # Disallowed extension
    bad_ext = client.post(
        "/api/v1/admin/documents",
        headers=headers,
        files={"file": ("payload.exe", b"MZ\x90\x00", "application/octet-stream")},
        data={"title": "Bad Executable"},
    )
    assert bad_ext.status_code == 400

    # Spoofed extension (binary NUL bytes in .txt)
    spoof_txt = client.post(
        "/api/v1/admin/documents",
        headers=headers,
        files={"file": ("fake.txt", b"MZ\x00\x01\x02", "text/plain")},
        data={"title": "Spoofed Text"},
    )
    assert spoof_txt.status_code == 400

    # Spoofed PDF header
    spoof_pdf = client.post(
        "/api/v1/admin/documents",
        headers=headers,
        files={"file": ("fake.pdf", b"not-a-real-pdf", "application/pdf")},
        data={"title": "Spoofed PDF"},
    )
    assert spoof_pdf.status_code == 400

    # Path traversal attempt in filename
    traversal = client.post(
        "/api/v1/admin/documents",
        headers=headers,
        files={"file": ("../../etc/passwd.txt", b"hello", "text/plain")},
        data={"title": "Traversal Attempt"},
    )
    assert traversal.status_code == 400

    # Oversized file enforcement
    monkeypatch.setattr(settings, "max_document_size_bytes", 16)
    too_large = client.post(
        "/api/v1/admin/documents",
        headers=headers,
        files={"file": ("big.txt", b"A" * 32, "text/plain")},
        data={"title": "Too Large"},
    )
    assert too_large.status_code == 413


def test_tampering_detection_and_recipient_authorization(
    client: TestClient, db_session: Session
) -> None:
    admin_token = _login_admin(client)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Create & enroll a recipient
    rec_resp = client.post(
        "/api/v1/admin/recipients",
        headers=admin_headers,
        json={"full_name": "Chief Mate Aria", "recipient_id": "RCP-DOC-TEST"},
    )
    assert rec_resp.status_code == 201
    rec_uuid = rec_resp.json()["recipient"]["id"]
    temp_cred = rec_resp.json()["temporary_credential"]

    enroll_resp = client.post(
        "/api/v1/auth/recipient/enroll",
        json={
            "recipient_id": "RCP-DOC-TEST",
            "temporary_credential": temp_cred,
            "new_password": "StrongRecipientPass!99",
        },
    )
    assert enroll_resp.status_code == 200
    rec_headers = {"Authorization": f"Bearer {enroll_resp.json()['access_token']}"}

    # Recipient cannot upload or list admin documents
    rec_upload = client.post(
        "/api/v1/admin/documents",
        headers=rec_headers,
        files={"file": ("note.txt", b"unauthorized", "text/plain")},
        data={"title": "Unauthorized Upload"},
    )
    assert rec_upload.status_code == 403
    assert client.get("/api/v1/admin/documents", headers=rec_headers).status_code == 403

    # Admin uploads document and assigns to recipient
    content = b"%PDF-1.4\nOfficial Maritime Clearance\n"
    up_resp = client.post(
        "/api/v1/admin/documents",
        headers=admin_headers,
        files={"file": ("clearance.pdf", content, "application/pdf")},
        data={"title": "Port Clearance", "document_type": "PORT_CLEARANCE"},
    )
    assert up_resp.status_code == 201
    doc_id = up_resp.json()["id"]

    assign_resp = client.patch(
        f"/api/v1/admin/documents/{doc_id}/assign",
        headers=admin_headers,
        json={"recipient_id": rec_uuid},
    )
    assert assign_resp.status_code == 200
    assert assign_resp.json()["assigned_recipient_code"] == "RCP-DOC-TEST"

    # Integrity verification passes before tampering
    verify_ok = client.post(f"/api/v1/admin/documents/{doc_id}/verify", headers=admin_headers)
    assert verify_ok.status_code == 200
    assert verify_ok.json()["status"] == "VERIFIED"
    assert verify_ok.json()["match"] is True

    # Simulate file tampering on disk
    doc_row = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc_row is not None
    stored_path = Path(settings.document_storage_dir) / doc_row.storage_filename
    stored_path.write_bytes(b"%PDF-1.4\nTAMPERED CONTENT\n")

    verify_tampered = client.post(f"/api/v1/admin/documents/{doc_id}/verify", headers=admin_headers)
    assert verify_tampered.status_code == 200
    assert verify_tampered.json()["status"] == "TAMPERED"
    assert verify_tampered.json()["match"] is False
    assert verify_tampered.json()["actual_sha256"] != verify_tampered.json()["expected_sha256"]

    # Audit trail records upload, assignment, and verification events
    detail_resp = client.get(f"/api/v1/admin/documents/{doc_id}", headers=admin_headers)
    assert detail_resp.status_code == 200
    actions = [entry["action"] for entry in detail_resp.json()["audit_trail"]]
    assert "DOCUMENT_UPLOADED" in actions
    assert "DOCUMENT_ASSIGNED" in actions
    assert "DOCUMENT_INTEGRITY_VERIFIED" in actions
    assert "DOCUMENT_INTEGRITY_FAILED" in actions
