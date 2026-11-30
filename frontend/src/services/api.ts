import { Capacitor } from "@capacitor/core";
import type {
  ActivityLogEntry,
  AdminDashboardStats,
  AdminKeyManagementItem,
  KeyDocumentMappingItem,
  KeySecurityIncidentItem,
  RecipientKeyHistoryItem,
  RedistributeCompromisedResult,
  AdminLoginHistoryEntry,
  AuthenticatedUser,
  CryptographicActivityItem,
  DecryptionReceiptCreate,
  DecryptionReceiptOut,
  DocumentDetail,
  DocumentDistributionItem,
  DocumentItem,
  DocumentVerificationResult,
  EncryptedDataViewer,
  EncryptedDocumentPackage,
  IndustryType,
  InvestigationReport,
  LeakInvestigation,
  LedgerBlock,
  LedgerOverview,
  LedgerVerificationResult,
  ManifestVerifyResult,
  OrganizationSetting,
  ProvenanceReport,
  PublicKeyInfo,
  PublicOrganizationOption,
  ReceiptSyncBatchResponse,
  RecipientActivityResponse,
  RecipientCreateResponse,
  RecipientDashboardStats,
  RecipientDetail,
  RecipientEncryptedViewer,
  RecipientDocumentSummary,
  RecipientProfile,
  RecipientSummary,
  RecipientSyncStatus,
  ReportableEventItem,
  SuperAdminOrganization,
  SuperAdminOverview,
  TokenResponse,
  VerificationReport,
  VerificationReportSummary,
  WatermarkAssignment,
} from "../types/domain";
import { getStoredToken } from "./authStorage";

const MOBILE_API_URL_STORAGE_KEY = "pg_mobile_api_base_url";

function normalizeApiBase(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  return trimmed.endsWith("/api/v1") ? trimmed : `${trimmed}/api/v1`;
}

export function getApiBaseUrl(): string {
  const metaEnv = (import.meta as { env?: Record<string, unknown> }).env;
  const rawEnvUrl = metaEnv && typeof metaEnv.VITE_API_BASE_URL === "string"
    ? metaEnv.VITE_API_BASE_URL
    : "";
  const envUrl = rawEnvUrl ? normalizeApiBase(rawEnvUrl) : "";
  if (envUrl) return envUrl;

  if (Capacitor.isNativePlatform()) {
    const saved =
      typeof localStorage !== "undefined"
        ? normalizeApiBase(localStorage.getItem(MOBILE_API_URL_STORAGE_KEY) || "")
        : "";
    return saved;
  }

  return "/api/v1";
}

export function getConfiguredMobileServerUrl(): string {
  if (typeof localStorage === "undefined") return "";
  return localStorage.getItem(MOBILE_API_URL_STORAGE_KEY) || "";
}

export function setConfiguredMobileServerUrl(url: string): void {
  if (typeof localStorage === "undefined") return;
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!trimmed) {
    localStorage.removeItem(MOBILE_API_URL_STORAGE_KEY);
  } else {
    localStorage.setItem(MOBILE_API_URL_STORAGE_KEY, trimmed);
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const apiBase = getApiBaseUrl();
  if (!apiBase) {
    throw new ApiError(
      "Backend Server URL is not configured for mobile. Enter your backend URL (e.g. http://<server-ip>:8000) and retry.",
      0
    );
  }

  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body && !(init.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let response: Response;
  try {
    response = await fetch(`${apiBase}${path}`, {
      ...init,
      headers,
    });
  } catch {
    throw new ApiError(
      `Unable to reach backend server (${apiBase}). Verify the server is running and reachable from this device.`,
      0
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const contentType = (response.headers.get("content-type") || "").toLowerCase();
  if (contentType.includes("text/html")) {
    throw new ApiError(
      "Received HTML instead of API JSON. Check that your Backend Server URL points to the FastAPI backend.",
      response.status || 502
    );
  }

  const rawText = await response.text();
  let data: unknown = {};
  if (rawText) {
    try {
      data = JSON.parse(rawText);
    } catch {
      if (!response.ok) {
        throw new ApiError(`Request failed (${response.status}).`, response.status);
      }
      throw new ApiError("Invalid JSON response received from backend.", 502);
    }
  }

  if (!response.ok) {
    const detail =
      data && typeof data === "object" && "detail" in data && typeof (data as { detail?: unknown }).detail === "string"
        ? (data as { detail: string }).detail
        : `Request failed (${response.status}).`;
    throw new ApiError(detail, response.status);
  }
  return data as T;
}

export function parseOrganizationsPayload(payload: unknown): PublicOrganizationOption[] {
  const rawList = Array.isArray(payload)
    ? payload
    : payload &&
      typeof payload === "object" &&
      "organizations" in payload &&
      Array.isArray((payload as { organizations?: unknown }).organizations)
    ? (payload as { organizations: unknown[] }).organizations
    : null;

  if (!rawList) {
    throw new ApiError("Invalid organizations response format from backend.", 502);
  }

  return rawList.filter(
    (item): item is PublicOrganizationOption =>
      Boolean(item) &&
      typeof item === "object" &&
      typeof (item as { id?: unknown }).id === "string" &&
      typeof (item as { organization_name?: unknown }).organization_name === "string"
  );
}

export const authApi = {
  async listOrganizations(): Promise<PublicOrganizationOption[]> {
    const raw = await request<unknown>("/auth/organizations");
    return parseOrganizationsPayload(raw);
  },
  adminLogin(username: string, password: string): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/admin/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },
  registerOrganization(payload: {
    organization_name: string;
    industry_type: IndustryType;
    custom_industry_name?: string | null;
    organization_type?: string | null;
    department?: string | null;
    admin_full_name: string;
    admin_username: string;
    email?: string | null;
    phone?: string | null;
    password: string;
    confirm_password: string;
  }): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/organization/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  superAdminLogin(username: string, password: string): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/super-admin/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },
  recipientLogin(payload: {
    organization_id?: string;
    recipient_id: string;
    password: string;
    device_identifier?: string;
    device_name?: string;
    platform?: "WEB" | "ANDROID";
  }): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/recipient/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  recipientEnroll(payload: {
    organization_id?: string;
    recipient_id: string;
    temporary_credential: string;
    new_password: string;
    device_identifier?: string;
    device_name?: string;
    platform?: "WEB" | "ANDROID";
  }): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/recipient/enroll", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  me(): Promise<AuthenticatedUser> {
    return request<AuthenticatedUser>("/auth/me");
  },
  logout(): Promise<void> {
    return request<void>("/auth/logout", { method: "POST" });
  },
  logoutWithToken(token: string): Promise<void> {
    return request<void>("/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
  },
  updateAdminProfile(payload: {
    full_name: string;
    username: string;
    email?: string | null;
    phone?: string | null;
    organization?: string | null;
    department?: string | null;
    designation?: string | null;
    profile_picture?: string | null;
  }): Promise<AuthenticatedUser> {
    return request<AuthenticatedUser>("/auth/admin/profile", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  updateRecipientProfile(payload: {
    full_name: string;
    email?: string | null;
    phone?: string | null;
    department?: string | null;
    designation?: string | null;
    profile_picture?: string | null;
  }): Promise<AuthenticatedUser> {
    return request<AuthenticatedUser>("/auth/recipient/profile", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  changePassword(current_password: string, new_password: string): Promise<void> {
    return request<void>("/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    });
  },
};

export const adminApi = {
  getOrganization(): Promise<OrganizationSetting> {
    return request<OrganizationSetting>("/admin/organization");
  },
  updateOrganization(payload: {
    organization_name: string;
    industry_type: IndustryType;
    custom_industry_name?: string | null;
    organization_type?: string | null;
    department?: string | null;
    categories?: string[];
  }): Promise<OrganizationSetting> {
    return request<OrganizationSetting>("/admin/organization", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },
  getDashboardStats(): Promise<AdminDashboardStats> {
    return request<AdminDashboardStats>("/admin/dashboard/stats");
  },
  listWatermarks(params?: {
    q?: string;
    watermark_status?: string;
    recipient_id?: string;
    document_id?: string;
  }): Promise<WatermarkAssignment[]> {
    const sp = new URLSearchParams();
    if (params?.q) sp.set("q", params.q);
    if (params?.watermark_status) sp.set("watermark_status", params.watermark_status);
    if (params?.recipient_id) sp.set("recipient_id", params.recipient_id);
    if (params?.document_id) sp.set("document_id", params.document_id);
    const qs = sp.toString() ? `?${sp.toString()}` : "";
    return request<WatermarkAssignment[]>(`/admin/watermarks${qs}`);
  },
  getEncryptedDataViewer(documentId: string, recipientId?: string): Promise<EncryptedDataViewer> {
    const qs = recipientId ? `?recipient_id=${encodeURIComponent(recipientId)}` : "";
    return request<EncryptedDataViewer>(
      `/admin/documents/${encodeURIComponent(documentId)}/encrypted-data${qs}`
    );
  },
  async downloadEncryptedData(documentId: string, recipientId?: string): Promise<Blob> {
    const token = getStoredToken();
    const qs = recipientId ? `?recipient_id=${encodeURIComponent(recipientId)}` : "";
    const res = await fetch(
      `${getApiBaseUrl()}/admin/documents/${encodeURIComponent(documentId)}/encrypted-download${qs}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    );
    if (!res.ok) {
      throw new ApiError("Failed to download encrypted data.", res.status);
    }
    return res.blob();
  },
  async downloadEncryptedReportPdf(documentId: string, recipientId?: string): Promise<Blob> {
    const token = getStoredToken();
    const qs = recipientId ? `?recipient_id=${encodeURIComponent(recipientId)}` : "";
    const res = await fetch(
      `${getApiBaseUrl()}/admin/documents/${encodeURIComponent(documentId)}/encrypted-report-pdf${qs}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    );
    if (!res.ok) {
      throw new ApiError("Failed to download encrypted data report PDF.", res.status);
    }
    return res.blob();
  },
  listDistributions(params?: {
    document_id?: string;
    recipient_id?: string;
    distribution_status?: string;
    q?: string;
  }): Promise<DocumentDistributionItem[]> {
    const sp = new URLSearchParams();
    if (params?.document_id) sp.set("document_id", params.document_id);
    if (params?.recipient_id) sp.set("recipient_id", params.recipient_id);
    if (params?.distribution_status) sp.set("distribution_status", params.distribution_status);
    if (params?.q) sp.set("q", params.q);
    const qs = sp.toString() ? `?${sp.toString()}` : "";
    return request<DocumentDistributionItem[]>(`/admin/distributions${qs}`);
  },
  listReportableEvents(params?: { action?: string; q?: string }): Promise<ReportableEventItem[]> {
    const sp = new URLSearchParams();
    if (params?.action) sp.set("action", params.action);
    if (params?.q) sp.set("q", params.q);
    const qs = sp.toString() ? `?${sp.toString()}` : "";
    return request<ReportableEventItem[]>(`/admin/reports/events${qs}`);
  },
  async downloadEventReport(eventId: string, format: "pdf" | "csv" | "json"): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(
      `${getApiBaseUrl()}/admin/reports/events/${encodeURIComponent(eventId)}/export/${format}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    );
    if (!res.ok) throw new ApiError("Failed to download event report.", res.status);
    return res.blob();
  },
  async downloadDistributionsReport(
    format: "pdf" | "csv" | "json",
    documentId?: string,
    recipientId?: string
  ): Promise<Blob> {
    const token = getStoredToken();
    const sp = new URLSearchParams();
    if (documentId) sp.set("document_id", documentId);
    if (recipientId) sp.set("recipient_id", recipientId);
    const qs = sp.toString() ? `?${sp.toString()}` : "";
    const res = await fetch(`${getApiBaseUrl()}/admin/reports/distributions/export/${format}${qs}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new ApiError("Failed to download distribution report.", res.status);
    return res.blob();
  },
  async downloadAuditHistoryReport(format: "pdf" | "csv" | "json"): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(`${getApiBaseUrl()}/admin/reports/audit-history/export/${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new ApiError("Failed to download audit history report.", res.status);
    return res.blob();
  },
  async downloadKeyLifecycleReport(format: "pdf" | "csv" | "json"): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(`${getApiBaseUrl()}/admin/reports/key-lifecycle/export/${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new ApiError("Failed to download key lifecycle report.", res.status);
    return res.blob();
  },
  async downloadKeyIncidentsReport(format: "pdf" | "csv" | "json"): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(`${getApiBaseUrl()}/admin/reports/key-incidents/export/${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new ApiError("Failed to download key incidents report.", res.status);
    return res.blob();
  },
  listRecipients(): Promise<RecipientSummary[]> {
    return request<RecipientSummary[]>("/admin/recipients");
  },
  listRecipientKeys(recipientId?: string): Promise<AdminKeyManagementItem[]> {
    const qs = recipientId ? `?recipient_id=${encodeURIComponent(recipientId)}` : "";
    return request<AdminKeyManagementItem[]>(`/admin/keys${qs}`);
  },
  verifyRecipientKey(
    keyId: string,
    decision: "VERIFIED" | "REJECTED",
    reason?: string
  ): Promise<AdminKeyManagementItem> {
    return request<AdminKeyManagementItem>(`/admin/keys/${encodeURIComponent(keyId)}/verify`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    });
  },
  retireRecipientKey(keyId: string, reason: string): Promise<AdminKeyManagementItem> {
    return request<AdminKeyManagementItem>(`/admin/keys/${encodeURIComponent(keyId)}/retire`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  },
  revokeRecipientKey(keyId: string, reason?: string): Promise<AdminKeyManagementItem> {
    return request<AdminKeyManagementItem>(`/admin/keys/${encodeURIComponent(keyId)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  },
  reportCompromisedKey(keyId: string, reason: string): Promise<KeySecurityIncidentItem> {
    return request<KeySecurityIncidentItem>(`/admin/keys/${encodeURIComponent(keyId)}/compromise`, {
      method: "POST",
      body: JSON.stringify({ reason, confirm_compromise: true }),
    });
  },
  listKeyDocuments(keyId: string): Promise<KeyDocumentMappingItem[]> {
    return request<KeyDocumentMappingItem[]>(`/admin/keys/${encodeURIComponent(keyId)}/documents`);
  },
  listKeyIncidents(keyId?: string): Promise<KeySecurityIncidentItem[]> {
    const qs = keyId ? `?key_id=${encodeURIComponent(keyId)}` : "";
    return request<KeySecurityIncidentItem[]>(`/admin/key-incidents${qs}`);
  },
  redistributeKeyIncident(incidentId: string): Promise<RedistributeCompromisedResult> {
    return request<RedistributeCompromisedResult>(
      `/admin/key-incidents/${encodeURIComponent(incidentId)}/redistribute`,
      { method: "POST" }
    );
  },
  createRecipient(payload: {
    full_name: string;
    email?: string;
    recipient_id?: string;
    phone?: string;
    department?: string;
    designation?: string;
    vessel_or_unit?: string;
    initial_password?: string;
    status?: "ACTIVE" | "INACTIVE" | "PENDING_ENROLLMENT";
  }): Promise<RecipientCreateResponse> {
    return request<RecipientCreateResponse>("/admin/recipients", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  updateRecipient(
    recipientId: string,
    payload: {
      full_name?: string;
      email?: string | null;
      phone?: string | null;
      department?: string | null;
      designation?: string | null;
    }
  ): Promise<RecipientSummary> {
    return request<RecipientSummary>(`/admin/recipients/${encodeURIComponent(recipientId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  resetRecipientPassword(recipientId: string, new_password: string): Promise<RecipientSummary> {
    return request<RecipientSummary>(
      `/admin/recipients/${encodeURIComponent(recipientId)}/reset-password`,
      {
        method: "POST",
        body: JSON.stringify({ new_password }),
      }
    );
  },
  getRecipientDetail(recipientId: string): Promise<RecipientDetail> {
    return request<RecipientDetail>(`/admin/recipients/${encodeURIComponent(recipientId)}`);
  },
  updateRecipientStatus(
    recipientId: string,
    status: "ACTIVE" | "INACTIVE" | "REVOKED"
  ): Promise<RecipientSummary> {
    return request<RecipientSummary>(
      `/admin/recipients/${encodeURIComponent(recipientId)}/status`,
      {
        method: "PATCH",
        body: JSON.stringify({ status }),
      }
    );
  },
  listActivity(limit = 30): Promise<ActivityLogEntry[]> {
    return request<ActivityLogEntry[]>(`/admin/activity?limit=${limit}`);
  },
  listDocuments(q?: string): Promise<DocumentItem[]> {
    const query = q && q.trim() ? `?q=${encodeURIComponent(q.trim())}` : "";
    return request<DocumentItem[]>(`/admin/documents${query}`);
  },
  uploadDocument(formData: FormData): Promise<DocumentItem> {
    return request<DocumentItem>("/admin/documents", {
      method: "POST",
      body: formData,
    });
  },
  getDocumentDetail(documentId: string): Promise<DocumentDetail> {
    return request<DocumentDetail>(`/admin/documents/${encodeURIComponent(documentId)}`);
  },
  assignDocument(documentId: string, recipientId: string | null): Promise<DocumentItem> {
    return request<DocumentItem>(`/admin/documents/${encodeURIComponent(documentId)}/assign`, {
      method: "PATCH",
      body: JSON.stringify({ recipient_id: recipientId }),
    });
  },
  verifyDocument(documentId: string): Promise<DocumentVerificationResult> {
    return request<DocumentVerificationResult>(
      `/admin/documents/${encodeURIComponent(documentId)}/verify`,
      { method: "POST" }
    );
  },
  encryptAndDistribute(
    documentId: string,
    recipientIds: string[],
    keyIds?: Record<string, string>,
    keySelections?: Record<string, { key_id: string; key_version?: number; key_fingerprint?: string }>
  ): Promise<DocumentDetail> {
    return request<DocumentDetail>(
      `/admin/documents/${encodeURIComponent(documentId)}/encrypt`,
      {
        method: "POST",
        body: JSON.stringify({
          recipient_ids: recipientIds,
          ...(keyIds ? { key_ids: keyIds } : {}),
          ...(keySelections ? { key_selections: keySelections } : {}),
        }),
      }
    );
  },
  verifyManifest(documentId: string): Promise<ManifestVerifyResult> {
    return request<ManifestVerifyResult>(
      `/admin/documents/${encodeURIComponent(documentId)}/verify-manifest`,
      { method: "POST" }
    );
  },
  listCryptographicActivity(limit = 50): Promise<CryptographicActivityItem[]> {
    return request<CryptographicActivityItem[]>(`/admin/cryptographic-activity?limit=${limit}`);
  },
  getLedgerOverview(limit = 100): Promise<LedgerOverview> {
    return request<LedgerOverview>(`/admin/ledger?limit=${limit}`);
  },
  getLedgerBlock(blockId: string): Promise<LedgerBlock> {
    return request<LedgerBlock>(`/admin/ledger/blocks/${encodeURIComponent(blockId)}`);
  },
  verifyLedger(): Promise<LedgerVerificationResult> {
    return request<LedgerVerificationResult>("/admin/ledger/verify", { method: "POST" });
  },
  exportProvenanceReport(): Promise<ProvenanceReport> {
    return request<ProvenanceReport>("/admin/ledger/export");
  },
  startInvestigation(formData: FormData): Promise<LeakInvestigation> {
    return request<LeakInvestigation>("/admin/investigations", {
      method: "POST",
      body: formData,
    });
  },
  listInvestigations(limit = 50): Promise<LeakInvestigation[]> {
    return request<LeakInvestigation[]>(`/admin/investigations?limit=${limit}`);
  },
  exportInvestigationReport(investigationId: string): Promise<InvestigationReport> {
    return request<InvestigationReport>(
      `/admin/investigations/${encodeURIComponent(investigationId)}/export`
    );
  },
  verifyAndGenerateReport(documentId: string): Promise<VerificationReport> {
    return request<VerificationReport>(
      `/admin/reports/verify/${encodeURIComponent(documentId)}`,
      { method: "POST" }
    );
  },
  listReports(documentId?: string): Promise<VerificationReportSummary[]> {
    const qs = documentId ? `?document_id=${encodeURIComponent(documentId)}` : "";
    return request<VerificationReportSummary[]>(`/admin/reports${qs}`);
  },
  getReport(reportId: string): Promise<VerificationReport> {
    return request<VerificationReport>(`/admin/reports/${encodeURIComponent(reportId)}`);
  },
  async downloadReportExport(reportId: string, format: "json" | "csv" | "pdf"): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(
      `${getApiBaseUrl()}/admin/reports/${encodeURIComponent(reportId)}/export/${format}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    );
    if (!res.ok) {
      throw new ApiError("Failed to export verification report.", res.status);
    }
    return res.blob();
  },
};

export const recipientApi = {
  getProfile(): Promise<RecipientProfile> {
    return request<RecipientProfile>("/recipient/profile");
  },
  registerPublicKey(
    signingPublicKey: string,
    encryptionPublicKey: string,
    deviceIdentifier?: string,
    popSignature?: string
  ): Promise<PublicKeyInfo> {
    return request<PublicKeyInfo>("/recipient/keys/register", {
      method: "POST",
      body: JSON.stringify({
        signing_public_key: signingPublicKey,
        encryption_public_key: encryptionPublicKey,
        device_identifier: deviceIdentifier,
        pop_signature: popSignature,
      }),
    });
  },
  getKeyHistory(): Promise<RecipientKeyHistoryItem[]> {
    return request<RecipientKeyHistoryItem[]>("/recipient/keys/history");
  },
  listDocuments(): Promise<RecipientDocumentSummary[]> {
    return request<RecipientDocumentSummary[]>("/recipient/documents");
  },
  getDocumentPackage(documentId: string): Promise<EncryptedDocumentPackage> {
    return request<EncryptedDocumentPackage>(
      `/recipient/documents/${encodeURIComponent(documentId)}/package`
    );
  },
  getEncryptedViewer(documentId: string): Promise<RecipientEncryptedViewer> {
    return request<RecipientEncryptedViewer>(
      `/recipient/documents/${encodeURIComponent(documentId)}/encrypted-viewer`
    );
  },
  async downloadEncryptedArtifact(documentId: string): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(
      `${getApiBaseUrl()}/recipient/documents/${encodeURIComponent(documentId)}/encrypted-download`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    );
    if (!res.ok) {
      throw new ApiError("Failed to download encrypted document artifact.", res.status);
    }
    return res.blob();
  },
  async downloadEncryptedReportPdf(documentId: string): Promise<Blob> {
    const token = getStoredToken();
    const res = await fetch(
      `${getApiBaseUrl()}/recipient/documents/${encodeURIComponent(documentId)}/encrypted-report-pdf`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    );
    if (!res.ok) {
      throw new ApiError("Failed to download encrypted data report PDF.", res.status);
    }
    return res.blob();
  },
  submitReceipt(payload: DecryptionReceiptCreate): Promise<DecryptionReceiptOut> {
    return request<DecryptionReceiptOut>("/recipient/receipts", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  getSyncStatus(deviceIdentifier?: string): Promise<RecipientSyncStatus> {
    const qs = deviceIdentifier
      ? `?device_identifier=${encodeURIComponent(deviceIdentifier)}`
      : "";
    return request<RecipientSyncStatus>(`/recipient/sync/status${qs}`);
  },
  syncReceiptsBatch(receipts: DecryptionReceiptCreate[]): Promise<ReceiptSyncBatchResponse> {
    return request<ReceiptSyncBatchResponse>("/recipient/sync/receipts", {
      method: "POST",
      body: JSON.stringify({ receipts }),
    });
  },
  getActivity(): Promise<RecipientActivityResponse> {
    return request<RecipientActivityResponse>("/recipient/activity");
  },
  recordDecryptionAttempt(payload: {
    document_id: string;
    distribution_id?: string | null;
    key_id?: string | null;
    key_version?: number | null;
    event_type:
      | "DOCUMENT_DECRYPTION_SUCCESS"
      | "DOCUMENT_DECRYPTION_FAILED"
      | "WRONG_KEY_REJECTED"
      | "CIPHERTEXT_INTEGRITY_FAILED"
      | "AUTHENTICATION_TAG_FAILED";
    result: "SUCCESS" | "FAILED";
    failure_category?: string | null;
    ciphertext_integrity_verified: boolean;
    authentication_verified: boolean;
    detail?: string | null;
  }): Promise<ActivityLogEntry> {
    return request<ActivityLogEntry>("/recipient/decryption-attempts", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  getDashboardStats(): Promise<RecipientDashboardStats> {
    return request<RecipientDashboardStats>("/recipient/dashboard/stats");
  },
};

export const superAdminApi = {
  getOverview(): Promise<SuperAdminOverview> {
    return request<SuperAdminOverview>("/super-admin/overview");
  },
  listOrganizations(): Promise<SuperAdminOrganization[]> {
    return request<SuperAdminOrganization[]>("/super-admin/organizations");
  },
  listLoginHistory(limit = 100): Promise<AdminLoginHistoryEntry[]> {
    return request<AdminLoginHistoryEntry[]>(`/super-admin/login-history?limit=${limit}`);
  },
};
