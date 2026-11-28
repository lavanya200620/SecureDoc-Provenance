export type UserRole = "ADMIN" | "RECIPIENT";

export type AccountStatus = "ACTIVE" | "PENDING_ENROLLMENT" | "INACTIVE" | "REVOKED";

export interface AuthenticatedUser {
  id: string;
  username: string;
  full_name: string;
  email: string | null;
  role: UserRole;
  status: AccountStatus;
  recipient_code: string | null;
  vessel_or_unit: string | null;
  last_login_at: string | null;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  user: AuthenticatedUser;
}

export interface PublicKeyInfo {
  id: string;
  signing_public_key: string;
  encryption_public_key: string;
  key_fingerprint: string;
  is_active: boolean;
  revoked_at: string | null;
  created_at: string;
}

export interface DeviceInfo {
  id: string;
  device_identifier: string;
  device_name: string;
  platform: string;
  is_active: boolean;
  last_seen_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface ActivityLogEntry {
  id: string;
  actor_id: string | null;
  target_user_id: string | null;
  action: string;
  details_json: Record<string, unknown>;
  created_at: string;
}

export interface RecipientSummary {
  id: string;
  recipient_code: string;
  username: string;
  full_name: string;
  email: string | null;
  vessel_or_unit: string | null;
  status: AccountStatus;
  key_fingerprint: string | null;
  device_count: number;
  last_login_at: string | null;
  created_at: string;
}

export interface RecipientCreateResponse {
  recipient: RecipientSummary;
  temporary_credential: string;
  enrollment_expires_at: string;
  public_key_fingerprint: string;
}

export interface RecipientDetail {
  recipient: RecipientSummary;
  public_keys: PublicKeyInfo[];
  devices: DeviceInfo[];
  recent_activity: ActivityLogEntry[];
}

export interface RecipientProfile {
  id: string;
  recipient_code: string;
  username: string;
  full_name: string;
  email: string | null;
  vessel_or_unit: string | null;
  status: AccountStatus;
  last_login_at: string | null;
  created_at: string;
  public_keys: PublicKeyInfo[];
  devices: DeviceInfo[];
}

export interface RecipientDecryptionHistoryItem {
  id: string;
  event_id: string;
  document_id: string;
  document_code: string;
  document_title: string;
  device_name: string;
  device_sequence_no: number;
  decryption_result: string;
  signature_verified: boolean;
  verification_status: string;
  event_timestamp: string;
  received_at: string;
}

export interface RecipientActivityResponse {
  decryption_history: RecipientDecryptionHistoryItem[];
  account_activity: ActivityLogEntry[];
}

export type VerificationStatus = "UNVERIFIED" | "VERIFIED" | "TAMPERED" | "MISSING";

export interface DocumentEnvelopeSummary {
  id: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  recipient_key_fingerprint: string;
  key_wrap_algorithm: string;
  is_active: boolean;
  created_at: string;
}

export interface DocumentItem {
  id: string;
  document_code: string;
  title: string;
  document_type: string;
  vessel_imo: string | null;
  voyage_ref: string | null;
  original_filename: string;
  file_extension: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  uploaded_by: string;
  uploader_username: string;
  uploader_full_name: string;
  assigned_recipient_id: string | null;
  assigned_recipient_code: string | null;
  assigned_recipient_name: string | null;
  assigned_at: string | null;
  last_verified_at: string | null;
  last_verification_status: VerificationStatus;
  is_encrypted: boolean;
  encryption_algorithm: string | null;
  encryption_nonce: string | null;
  encrypted_sha256_hash: string | null;
  encrypted_size_bytes: number | null;
  encrypted_at: string | null;
  envelope_count: number;
  created_at: string;
  updated_at: string;
}

export interface DistributionManifest {
  id: string;
  document_id: string;
  officer_id: string;
  officer_name: string;
  officer_key_fingerprint: string;
  manifest_json: string;
  manifest_sha256: string;
  officer_signature: string;
  created_at: string;
}

export interface ManifestVerifyResult {
  document_id: string;
  manifest_id: string;
  officer_key_fingerprint: string;
  signature_valid: boolean;
  verified_at: string;
}

export interface DecryptionReceiptCreate {
  event_id: string;
  document_id: string;
  device_identifier: string;
  device_sequence_no: number;
  document_sha256: string;
  encrypted_sha256: string;
  decryption_result: "SUCCESS" | "AUTH_FAILED" | "HASH_MISMATCH";
  event_timestamp: string;
  recipient_signature: string;
}

export interface DecryptionReceiptOut {
  id: string;
  event_id: string;
  document_id: string;
  recipient_id: string;
  device_id: string;
  device_sequence_no: number;
  decryption_result: string;
  signature_verified: boolean;
  verification_status: string;
  event_timestamp: string;
  received_at: string;
}

export interface ReceiptSyncItemResult {
  event_id: string;
  device_sequence_no: number;
  status: "SYNCED_VERIFIED" | "ALREADY_SYNCED" | "REJECTED";
  verification_status: string;
  conflict_reason: string | null;
  server_received_at: string | null;
}

export interface ReceiptSyncBatchResponse {
  synced_count: number;
  already_synced_count: number;
  rejected_count: number;
  server_time: string;
  results: ReceiptSyncItemResult[];
}

export interface RecipientSyncStatus {
  recipient_id: string;
  recipient_code: string;
  recipient_status: string;
  device_identifier: string | null;
  device_active: boolean;
  max_device_sequence_no: number;
  server_time: string;
}

export interface CryptographicActivityItem {
  id: string;
  event_id: string;
  document_id: string;
  document_code: string;
  document_title: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  device_id: string;
  device_identifier: string;
  device_name: string;
  device_platform: string;
  device_sequence_no: number;
  decryption_result: string;
  signature_verified: boolean;
  verification_status: string;
  signer_key_fingerprint: string;
  event_timestamp: string;
  received_at: string;
}

export interface WatermarkSummary {
  id: string;
  watermark_id: string;
  document_id: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  manifest_id: string | null;
  watermark_status: string;
  algorithm: string;
  algorithm_version: string;
  original_sha256: string;
  derivative_sha256: string;
  created_at: string;
}

export type InvestigationOutcome =
  | "MATCH_FOUND"
  | "NO_MATCH_FOUND"
  | "WATERMARK_NOT_DETECTED"
  | "UNSUPPORTED_FORMAT"
  | "ANALYSIS_FAILED";

export interface LeakInvestigation {
  id: string;
  investigation_code: string;
  investigator_id: string;
  investigator_name: string;
  suspected_filename: string;
  file_extension: string;
  file_size_bytes: number;
  suspected_sha256: string;
  outcome: InvestigationOutcome;
  extracted_watermark_id: string | null;
  matched_document_id: string | null;
  matched_document_code: string | null;
  matched_document_title: string | null;
  matched_recipient_id: string | null;
  matched_recipient_code: string | null;
  matched_recipient_name: string | null;
  matched_manifest_id: string | null;
  evidence: Record<string, unknown>;
  attribution_note: string;
  created_at: string;
}

export interface InvestigationReport {
  generated_at: string;
  investigation: LeakInvestigation;
  limitations: string[];
}

export type CheckStatus =
  | "VERIFIED"
  | "FAILED"
  | "WARNING"
  | "NOT_AVAILABLE"
  | "NOT_APPLICABLE";

export interface VerificationCheck {
  check_name: string;
  status: CheckStatus;
  summary: string;
  details: Record<string, unknown>;
}

export interface VerificationReportSummary {
  id: string;
  report_code: string;
  report_version: string;
  document_id: string;
  document_code: string;
  document_title: string;
  generated_by: string;
  generator_name: string;
  overall_status: "VERIFIED" | "FAILED" | "WARNING";
  evidence_sha256: string;
  created_at: string;
}

export interface VerificationReport {
  id: string;
  report_code: string;
  report_version: string;
  document_id: string;
  generated_by: string;
  overall_status: "VERIFIED" | "FAILED" | "WARNING";
  evidence_sha256: string;
  created_at: string;
  evidence: {
    checks: VerificationCheck[];
    limitations: string[];
    [key: string]: unknown;
  };
}

export interface DocumentDetail {
  document: DocumentItem;
  envelopes: DocumentEnvelopeSummary[];
  distribution_manifest: DistributionManifest | null;
  watermarks: WatermarkSummary[];
  audit_trail: ActivityLogEntry[];
}

export interface LedgerBlock {
  id: string;
  sequence_no: number;
  event_timestamp: string;
  event_type: string;
  document_id: string | null;
  actor_id: string | null;
  event_ref: string;
  payload_json: Record<string, unknown>;
  previous_hash: string;
  block_hash: string;
}

export interface CheckpointStatus {
  exists: boolean;
  hmac_valid: boolean;
  latest_sequence_no: number | null;
  block_id: string | null;
  block_hash: string | null;
  timestamp: string | null;
  matches_ledger: boolean;
  issues: string[];
}

export interface LedgerVerificationResult {
  valid: boolean;
  total_blocks: number;
  verified_blocks: number;
  earliest_failure_sequence_no: number | null;
  earliest_failure_reason: string | null;
  issues: string[];
  checkpoint: CheckpointStatus;
  verified_at: string;
}

export interface LedgerOverview {
  total_blocks: number;
  latest_block: LedgerBlock | null;
  checkpoint: CheckpointStatus;
  blocks: LedgerBlock[];
}

export interface ProvenanceReport {
  generated_at: string;
  witness_mode: string;
  verification: LedgerVerificationResult;
  blocks: LedgerBlock[];
}

export interface RecipientDocumentSummary {
  id: string;
  document_code: string;
  title: string;
  document_type: string;
  vessel_imo: string | null;
  voyage_ref: string | null;
  original_filename: string;
  file_extension: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  is_encrypted: boolean;
  encryption_algorithm: string | null;
  encrypted_at: string | null;
  watermark_status?: string;
  watermark_algorithm?: string | null;
  watermark_id?: string | null;
  derivative_sha256?: string | null;
}

export interface RecipientKeyEnvelope {
  id: string;
  document_id: string;
  recipient_id: string;
  recipient_key_fingerprint: string;
  key_wrap_algorithm: string;
  ephemeral_public_key: string;
  wrap_nonce: string;
  wrapped_dek: string;
  envelope_aad: string;
}

export interface EncryptedDocumentPackage {
  package_version: number;
  document_id: string;
  document_code: string;
  title: string;
  document_type: string;
  original_filename: string;
  file_extension: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  original_sha256_hash?: string | null;
  watermark_status?: string;
  encrypted_sha256_hash: string;
  encryption_algorithm: string;
  encryption_nonce: string;
  document_aad: string;
  ciphertext_b64: string;
  envelope: RecipientKeyEnvelope;
}

export interface DocumentVerificationResult {
  document_id: string;
  document_code: string;
  status: VerificationStatus;
  match: boolean;
  expected_sha256: string;
  actual_sha256: string | null;
  verified_at: string;
}
