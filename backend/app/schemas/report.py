from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

CheckStatus = Literal["VERIFIED", "FAILED", "WARNING", "NOT_AVAILABLE", "NOT_APPLICABLE"]
OverallReportStatus = Literal["VERIFIED", "FAILED", "WARNING"]


class VerificationCheckOut(BaseModel):
    check_name: str
    status: CheckStatus
    summary: str
    details: dict[str, Any] = {}


class VerificationReportSummaryOut(BaseModel):
    id: str
    report_code: str
    report_version: str
    document_id: str
    document_code: str
    document_title: str
    generated_by: str
    generator_name: str
    overall_status: OverallReportStatus
    evidence_sha256: str
    created_at: datetime


class VerificationReportOut(BaseModel):
    id: str
    report_code: str
    report_version: str
    document_id: str
    generated_by: str
    overall_status: OverallReportStatus
    evidence_sha256: str
    created_at: datetime
    evidence: dict[str, Any]
