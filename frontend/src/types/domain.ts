export type UserRole = "SUPER_ADMIN" | "ADMIN" | "RECIPIENT";

export type AccountStatus = "ACTIVE" | "PENDING_ENROLLMENT" | "INACTIVE" | "REVOKED";

export interface AuthenticatedUser {
  id: string;
  username: string;
  full_name: string;
  email: string | null;
  phone?: string | null;
  organization_id?: string | null;
  organization?: string | null;
  department?: string | null;
  designation?: string | null;
  profile_picture?: string | null;
  role: UserRole;
  status: AccountStatus;
  recipient_code: string | null;
  vessel_or_unit: string | null;
  last_login_at: string | null;
}

export type IndustryType =
  | "Government"
  | "Defence"
  | "Healthcare"
  | "Education"
  | "Banking"
  | "Corporate"
  | "Legal"
  | "Research"
  | "Custom";

export interface OrganizationSetting {
  id: string;
  organization_name: string;
  industry_type: IndustryType;
  custom_industry_name: string | null;
  organization_type?: string | null;
  department?: string | null;
  categories: string[];
  setup_completed: boolean;
  updated_at: string;
  industry_presets: Record<string, string[]>;
}

export interface SuperAdminOverview {
  total_organizations: number;
  total_org_admins: number;
  total_successful_logins: number;
  total_documents_protected: number;
  total_recipients_enrolled: number;
  total_ledger_blocks: number;
  industry_breakdown: { industry_type: string; count: number }[];
}

export interface SuperAdminOrganization {
  id: string;
  organization_name: string;
  industry_type: string;
  custom_industry_name: string | null;
  organization_type: string | null;
  department: string | null;
  setup_completed: boolean;
  admin_name: string;
  admin_username: string;
  admin_email: string | null;
  admin_phone: string | null;
  document_count: number;
  recipient_count: number;
  created_at: string;
}

export interface AdminLoginHistoryEntry {
  id: string;
  login_id: string;
  admin_name: string;
  username: string;
  role: string;
  organization_name: string | null;
  industry_type: string | null;
  login_status: string;
  login_at: string;
}

export interface EnvelopeViewerSummary {
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  key_id: string | null;
  key_version: number;
  recipient_key_fingerprint: string;
  key_wrap_algorithm: string;
  ephemeral_public_key: string;
  wrap_nonce: string;
  envelope_aad: string;
  encrypted_file_reference: string | null;
  file_sha256: string | null;
}

export interface EncryptedDataViewer {
  document_id: string;
  document_code: string;
  title: string;
  original_filename: string;
  selected_recipient_id?: string | null;
  selected_recipient_code?: string | null;
  sha256_hash: string;
  derivative_sha256?: string | null;
  encrypted_sha256_hash: string | null;
  encryption_algorithm: string | null;
  key_reference_id: string | null;
  encryption_nonce: string | null;
  document_aad: string | null;
  gcm_auth_tag_hex?: string | null;
  gcm_auth_tag_b64?: string | null;
  integrity_verified?: boolean;
  encrypted_size_bytes: number | null;
  encrypted_at: string | null;
  encryption_status: "ENCRYPTED" | "UNENCRYPTED";
  ciphertext_preview_b64: string | null;
  ciphertext_preview_hex: string | null;
  envelopes?: EnvelopeViewerSummary[];
}

export interface DocumentDistributionItem {
  id: string;
  document_id: string;
  document_code: string;
  document_title: string;
  uploader_name: string;
  organization_id: string | null;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  key_id: string | null;
  key_version: number;
  watermark_id: string | null;
  original_sha256: string;
  derivative_sha256: string | null;
  encrypted_sha256: string | null;
  encryption_algorithm: string | null;
  distribution_status: string;
  verification_status: string;
  decryption_status: string;
  failure_reason: string | null;
  distributed_at: string;
}

export interface ReportableEventItem {
  event_id: string;
  action: string;
  actor_id: string | null;
  actor_name: string;
  target_user_id: string | null;
  target_name: string | null;
  target_code: string | null;
  document_id: string | null;
  document_code: string | null;
  organization: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface WatermarkAssignment {
  id: string;
  watermark_id: string;
  document_id: string;
  document_code: string;
  document_title: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  watermark_status: string;
  verification_status: string;
  algorithm: string;
  original_sha256: string;
  derivative_sha256: string;
  derivative_encrypted_sha256: string | null;
  file_reference: string;
  watermark_details: string | null;
  created_at: string;
}

export interface AdminDashboardStats {
  total_documents: number;
  encrypted_documents: number;
  unencrypted_documents: number;
  verified_documents: number;
  unverified_documents: number;
  tampered_documents: number;
  total_recipients: number;
  active_recipients: number;
  total_watermarks: number;
  embedded_watermarks: number;
  total_receipts: number;
  total_ledger_blocks: number;
  total_investigations: number;
  matched_investigations: number;
  documents_by_category: { category: string; count: number }[];
  documents_by_status: { status: string; count: number }[];
}

export interface RecipientDashboardStats {
  assigned_documents: number;
  encrypted_documents: number;
  verified_documents: number;
  decryption_receipts: number;
  active_devices: number;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  user: AuthenticatedUser;
}

export interface PublicOrganizationOption {
  id: string;
  organization_name: string;
  industry_type: string;
}

export interface PublicKeyInfo {
  id: string;
  key_code?: string | null;
  key_type?: string;
  key_version?: number;
  organization_id?: string | null;
  signing_public_key: string;
  encryption_public_key: string;
  key_fingerprint: string;
  is_pop_verified?: boolean;
  verification_status?: string;
  key_status?: string;
  is_active: boolean;
  verified_at?: string | null;
  revoked_at: string | null;
  revocation_reason?: string | null;
  assigned_document_id?: string | null;
  assigned_at?: string | null;
  assignment_status?: string;
  created_at: string;
}

export interface AdminKeyManagementItem {
  id: string;
  key_code: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  organization_id: string | null;
  organization_name: string;
  key_type: string;
  key_version: number;
  signing_public_key: string;
  encryption_public_key: string;
  key_fingerprint: string;
  is_pop_verified: boolean;
  verification_status: string;
  key_status: string;
  is_active: boolean;
  verified_at: string | null;
  retired_at?: string | null;
  retirement_reason?: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  compromised_at?: string | null;
  compromise_reason?: string | null;
  distribution_count?: number;
  last_distributed_at?: string | null;
  assigned_document_id?: string | null;
  assigned_document_code?: string | null;
  assigned_document_title?: string | null;
  assigned_at?: string | null;
  assignment_status?: string;
  created_at: string;
}

export interface KeyDocumentMappingItem {
  distribution_id: string;
  document_id: string;
  document_code: string;
  document_title: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  key_id: string;
  key_code: string;
  key_version: number;
  key_fingerprint: string | null;
  key_status: string;
  distribution_status: string;
  distributed_at: string;
}

export interface KeySecurityIncidentItem {
  id: string;
  incident_code: string;
  key_id: string;
  key_code: string;
  key_version: number;
  key_fingerprint: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  organization_id: string | null;
  incident_type: string;
  severity: string;
  reason: string;
  affected_document_count: number;
  affected_document_ids: string[];
  limitation_notice: string;
  replacement_key_id: string | null;
  replacement_key_code: string | null;
  redistribution_status: string;
  reported_at: string;
  resolved_at: string | null;
}

export interface RedistributeCompromisedResult {
  incident_id: string;
  incident_code: string;
  replacement_key_id: string;
  replacement_key_version: number;
  redistributed_document_ids: string[];
  skipped_document_ids: string[];
  redistribution_status: string;
}

export interface RecipientKeyDocumentItem {
  document_id: string;
  document_code: string;
  title: string;
  classification: string;
  distributed_at: string;
  distribution_status: string;
}

export interface RecipientKeyHistoryItem {
  id: string;
  key_code: string;
  key_type: string;
  key_version: number;
  key_fingerprint: string;
  verification_status: string;
  key_status: string;
  is_active: boolean;
  is_pop_verified: boolean;
  created_at: string;
  verified_at: string | null;
  retired_at?: string | null;
  retirement_reason?: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  compromised_at?: string | null;
  compromise_reason?: string | null;
  assigned_document_id?: string | null;
  assigned_document_code?: string | null;
  assigned_document_title?: string | null;
  assigned_at?: string | null;
  assignment_status?: string;
  associated_documents: RecipientKeyDocumentItem[];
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
  phone?: string | null;
  department?: string | null;
  designation?: string | null;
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
  phone?: string | null;
  department?: string | null;
  designation?: string | null;
  profile_picture?: string | null;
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
  event_type?: string;
  document_id: string;
  document_code: string;
  document_title: string;
  recipient_id?: string;
  distribution_id?: string | null;
  key_id?: string | null;
  key_code?: string | null;
  key_version?: number | null;
  device_name: string;
  device_sequence_no: number;
  decryption_result: string;
  failure_category?: string | null;
  ciphertext_integrity_verified?: boolean;
  authentication_verified?: boolean;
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
  category?: string | null;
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
  key_reference_id?: string | null;
  encryption_nonce: string | null;
  encrypted_sha256_hash: string | null;
  encrypted_size_bytes: number | null;
  encrypted_at: string | null;
  expires_at?: string | null;
  original_expires_at?: string | null;
  access_revoked?: boolean;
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
  | "VERIFIED_RECIPIENT_MATCH"
  | "WATERMARK_NOT_DETECTED"
  | "DOCUMENT_NOT_IDENTIFIED"
  | "INVALID_WATERMARK"
  | "AMBIGUOUS_MATCH"
  | "TAMPERING_DETECTED"
  | "INSUFFICIENT_EVIDENCE"
  | "MATCH_FOUND"
  | "POSSIBLE_MATCH"
  | "NO_MATCH_FOUND"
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
  distributions?: DocumentDistributionItem[];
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
  category?: string | null;
  vessel_imo: string | null;
  voyage_ref: string | null;
  original_filename: string;
  file_extension: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash?: string | null;
  is_encrypted: boolean;
  encryption_algorithm?: string | null;
  encrypted_at: string | null;
  distribution_id?: string | null;
  distribution_status?: string | null;
  distributed_at?: string | null;
  key_id?: string | null;
  key_code?: string | null;
  key_version?: number | null;
  expires_at?: string | null;
  original_expires_at?: string | null;
  access_revoked?: boolean;
  watermark_id?: string | null;
  encrypted_size_bytes?: number | null;
  encrypted_sha256_hash?: string | null;
  permission_status?: "NONE" | "PENDING" | "APPROVED" | "REJECTED" | "REVOKED" | "EXPIRED";
  permission_request_id?: string | null;
  permission_requested_at?: string | null;
  permission_decided_at?: string | null;
}

export interface DocumentAccessRequestItem {
  id: string;
  organization_id: string | null;
  document_id: string;
  document_code: string;
  document_title: string;
  original_filename: string;
  recipient_id: string;
  recipient_code: string;
  recipient_name: string;
  recipient_email: string | null;
  status: "PENDING" | "APPROVED" | "REJECTED" | "REVOKED" | "EXPIRED";
  reason: string | null;
  decision_reason: string | null;
  decided_by_admin_id: string | null;
  decided_by_admin_name: string | null;
  requested_at: string | null;
  requested_at_ist: string | null;
  decided_at: string | null;
  decided_at_ist: string | null;
  expires_at: string | null;
  expires_at_ist: string | null;
  authorization_signature: string | null;
}

export interface RecipientKeyEnvelope {
  id: string;
  document_id: string;
  recipient_id: string;
  distribution_id?: string | null;
  key_id?: string | null;
  key_code?: string | null;
  key_version?: number | null;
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
  encrypted_sha256_hash: string;
  encryption_algorithm: string;
  encryption_nonce: string;
  document_aad: string;
  ciphertext_b64: string;
  envelope: RecipientKeyEnvelope;
  expires_at?: string | null;
  server_time_utc?: string | null;
  authorization_signature?: string | null;
}

export interface DocumentExpiryOverviewItem {
  document_id: string;
  document_code: string;
  title: string;
  original_filename: string;
  is_encrypted: boolean;
  original_expires_at: string | null;
  expires_at: string | null;
  access_revoked: boolean;
  extension_count: number;
  status: "REVOKED" | "EXPIRED" | "ACTIVE" | "NO_EXPIRY";
  remaining_seconds: number | null;
  created_at: string | null;
}

export interface DocumentExpiryExtensionItem {
  id: string;
  document_id: string;
  extended_by_admin_id: string;
  extended_by_name: string;
  previous_expires_at: string | null;
  new_expires_at: string | null;
  reason: string | null;
  signature_hex: string | null;
  created_at: string | null;
}

export interface DownloadActivityEventItem {
  id: string;
  document_id: string;
  document_code: string;
  document_title: string;
  recipient_id: string;
  recipient_code: string | null;
  recipient_name: string;
  recipient_email: string;
  download_type: "ENCRYPTED" | "DECRYPTED" | "REPORT_PDF" | "VERIFICATION_PDF";
  save_status?: "SUCCESS" | "FAILED";
  error_detail?: string | null;
  filename: string;
  storage_path: string | null;
  file_size_bytes: number | null;
  sha256_hash: string | null;
  watermark_id: string | null;
  device_id: string | null;
  created_at: string | null;
  timestamp_ist?: string;
}

export interface DownloadActivityResponse {
  total: number;
  encrypted_count: number;
  decrypted_count: number;
  successful_count?: number;
  failed_count?: number;
  events: DownloadActivityEventItem[];
}

export interface RecipientEncryptedViewer {
  document_id: string;
  document_code: string;
  title: string;
  original_filename: string;
  file_extension: string;
  mime_type: string;
  original_file_size_bytes: number;
  encrypted_file_size_bytes: number | null;
  encrypted_file_format: string;
  encrypted_sha256?: string | null;
  encryption_algorithm?: string | null;
  encryption_timestamp?: string | null;
  encryption_nonce?: string | null;
  document_aad?: string | null;
  gcm_auth_tag_hex?: string | null;
  gcm_auth_tag_b64?: string | null;
  integrity_verified: boolean;
  is_decrypted: boolean;
  distribution_id?: string | null;
  key_id?: string | null;
  key_code?: string | null;
  key_version?: number | null;
  recipient_key_fingerprint?: string | null;
  key_wrap_algorithm?: string | null;
  envelope_aad?: string | null;
  wrap_nonce?: string | null;
  ciphertext_preview_b64: string | null;
  ciphertext_preview_hex: string | null;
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
