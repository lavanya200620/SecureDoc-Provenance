from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

InvestigationOutcome = Literal[
    "VERIFIED_RECIPIENT_MATCH",
    "WATERMARK_NOT_DETECTED",
    "DOCUMENT_NOT_IDENTIFIED",
    "INVALID_WATERMARK",
    "AMBIGUOUS_MATCH",
    "TAMPERING_DETECTED",
    "INSUFFICIENT_EVIDENCE",
    "UNSUPPORTED_FORMAT",
    "ANALYSIS_FAILED",
    "MATCH_FOUND",
    "NO_MATCH_FOUND",
]


class WatermarkSummaryOut(BaseModel):
    id: str
    watermark_id: str
    document_id: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    manifest_id: str | None
    watermark_status: str
    algorithm: str
    algorithm_version: str
    original_sha256: str
    derivative_sha256: str
    created_at: datetime


class LeakInvestigationOut(BaseModel):
    id: str
    investigation_code: str
    investigator_id: str
    investigator_name: str
    suspected_filename: str
    file_extension: str
    file_size_bytes: int
    suspected_sha256: str
    outcome: InvestigationOutcome
    extracted_watermark_id: str | None
    matched_document_id: str | None
    matched_document_code: str | None
    matched_document_title: str | None
    matched_recipient_id: str | None
    matched_recipient_code: str | None
    matched_recipient_name: str | None
    matched_manifest_id: str | None
    evidence: dict[str, Any]
    attribution_note: str
    created_at: datetime


class InvestigationReportOut(BaseModel):
    generated_at: str
    investigation: LeakInvestigationOut
    limitations: list[str]
