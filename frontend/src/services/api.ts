import type {
  ActivityLogEntry,
  AuthenticatedUser,
  CryptographicActivityItem,
  DecryptionReceiptCreate,
  DecryptionReceiptOut,
  DocumentDetail,
  DocumentItem,
  DocumentVerificationResult,
  EncryptedDocumentPackage,
  InvestigationReport,
  LeakInvestigation,
  LedgerBlock,
  LedgerOverview,
  LedgerVerificationResult,
  ManifestVerifyResult,
  ProvenanceReport,
  PublicKeyInfo,
  ReceiptSyncBatchResponse,
  RecipientActivityResponse,
  RecipientCreateResponse,
  RecipientDetail,
  RecipientDocumentSummary,
  RecipientProfile,
  RecipientSummary,
  RecipientSyncStatus,
  TokenResponse,
  VerificationReport,
  VerificationReportSummary,
} from "../types/domain";
import { getStoredToken } from "./authStorage";

const API_BASE = "/api/v1";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = typeof data?.detail === "string" ? data.detail : "Request failed.";
    throw new ApiError(detail, response.status);
  }
  return data as T;
}

export const authApi = {
  adminLogin(username: string, password: string): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/admin/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },
  recipientLogin(payload: {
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
};

export const adminApi = {
  listRecipients(): Promise<RecipientSummary[]> {
    return request<RecipientSummary[]>("/admin/recipients");
  },
  createRecipient(payload: {
    full_name: string;
    email?: string;
    recipient_id?: string;
    vessel_or_unit?: string;
  }): Promise<RecipientCreateResponse> {
    return request<RecipientCreateResponse>("/admin/recipients", {
      method: "POST",
      body: JSON.stringify(payload),
    });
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
  encryptAndDistribute(documentId: string, recipientIds: string[]): Promise<DocumentDetail> {
    return request<DocumentDetail>(
      `/admin/documents/${encodeURIComponent(documentId)}/encrypt`,
      {
        method: "POST",
        body: JSON.stringify({ recipient_ids: recipientIds }),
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
      `${API_BASE}/admin/reports/${encodeURIComponent(reportId)}/export/${format}`,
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
  listDocuments(): Promise<RecipientDocumentSummary[]> {
    return request<RecipientDocumentSummary[]>("/recipient/documents");
  },
  getDocumentPackage(documentId: string): Promise<EncryptedDocumentPackage> {
    return request<EncryptedDocumentPackage>(
      `/recipient/documents/${encodeURIComponent(documentId)}/package`
    );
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
};
