from typing import Any

from pydantic import BaseModel


class LedgerBlockOut(BaseModel):
    id: str
    sequence_no: int
    event_timestamp: str
    event_type: str
    document_id: str | None
    actor_id: str | None
    event_ref: str
    payload_json: dict[str, Any]
    previous_hash: str
    block_hash: str


class CheckpointStatusOut(BaseModel):
    exists: bool
    hmac_valid: bool
    latest_sequence_no: int | None
    block_id: str | None
    block_hash: str | None
    timestamp: str | None
    matches_ledger: bool
    issues: list[str]


class LedgerVerificationOut(BaseModel):
    valid: bool
    total_blocks: int
    verified_blocks: int
    earliest_failure_sequence_no: int | None
    earliest_failure_reason: str | None
    issues: list[str]
    checkpoint: CheckpointStatusOut
    verified_at: str


class LedgerOverviewOut(BaseModel):
    total_blocks: int
    latest_block: LedgerBlockOut | None
    checkpoint: CheckpointStatusOut
    blocks: list[LedgerBlockOut]


class ProvenanceReportOut(BaseModel):
    generated_at: str
    witness_mode: str
    verification: LedgerVerificationOut
    blocks: list[LedgerBlockOut]
