import { useCallback, useEffect, useState } from "react";
import { DownloadsManagerSection } from "../../components/DownloadsManagerSection";
import { MobileSubsectionPager } from "../../components/MobileSubsectionPager";
import { ProfileSettingsSection } from "../../components/ProfileSettingsSection";
import {
  DecryptionFailure,
  decryptDocumentPackageLocally,
  generateClientKeypairs,
  signDecryptionReceipt,
  signKeyRegistrationPop,
} from "../../crypto/decryptPackage";
import { keyVault } from "../../crypto/keyVault";
import { ApiError, recipientApi } from "../../services/api";
import { getOrCreateDeviceIdentifier } from "../../services/authStorage";
import { buildRecipientFolderName, downloadService } from "../../services/downloadService";
import { ProtectedDocumentViewer } from "../../components/ProtectedDocumentViewer";
import { OfflineSyncSection } from "../../components/OfflineSyncSection";
import { formatIst } from "../../utils/timeIst";
import {
  clearScopedPreviews,
  getScopedPreview,
  setScopedPreview,
} from "../../utils/sectionPreview";
import { subscribeNetworkStatus } from "../../services/networkStatus";
import { syncService } from "../../services/syncService";
import { backupService } from "../../storage/backupService";
import {
  offlineStore,
  type CachedEncryptedPackageRecord,
  type DurableOfflineReceiptRecord,
} from "../../storage/offlineStore";
import type {
  AuthenticatedUser,
  EncryptedDocumentPackage,
  RecipientActivityResponse,
  RecipientDashboardStats,
  RecipientDocumentSummary,
  RecipientEncryptedViewer,
  RecipientKeyHistoryItem,
  RecipientProfile,
} from "../../types/domain";

interface Props {
  user: AuthenticatedUser;
  onUserUpdated?: (updated: AuthenticatedUser) => void;
  onSignOut?: () => void;
}

type RecipientSectionId =
  | "overview"
  | "documents"
  | "download"
  | "my_downloads"
  | "verification"
  | "keys"
  | "activity"
  | "decryption"
  | "offline"
  | "profile";

interface DecryptionFeedback {
  documentId: string;
  documentCode?: string;
  documentTitle?: string;
  status: "SUCCESS" | "ERROR";
  message: string;
  verifiedSha256?: string;
  downloadUrl?: string;
  filename?: string;
  mimeType?: string;
  textPreview?: string;
  plaintextBytes?: Uint8Array;
  watermarkId?: string | null;
  expiresAt?: string | null;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatRecipientDecryptError(err: unknown): string {
  if (err instanceof DecryptionFailure) {
    if (err.code === "HASH_MISMATCH") {
      return "Ciphertext or decrypted plaintext SHA-256 integrity verification failed.";
    }
    if (err.code === "CIPHERTEXT_AUTH_FAILED") {
      return "AES-256-GCM ciphertext authentication tag verification failed (tampered ciphertext or AAD).";
    }
    if (err.code === "ENVELOPE_AUTH_FAILED") {
      return "Key envelope authentication failed: the local private key does not match this document's encryption key or the envelope AAD was altered.";
    }
    return err.message;
  }
  if (err instanceof ApiError) {
    if (err.status === 404) return "Document or encrypted package unavailable.";
    if (err.status === 403) return "Unauthorized recipient or compromised/revoked key envelope.";
    return err.message;
  }
  return err instanceof Error ? err.message : "Decryption failed.";
}

const ACTIVITY_LABELS: Record<string, { title: string; description: string }> = {
  RECIPIENT_LOGIN_SUCCESS: {
    title: "Recipient Login Successful",
    description: "Authenticated into ProvenanceGuard recipient workspace.",
  },
  USER_LOGOUT: {
    title: "Session Logged Out",
    description: "Ended authenticated session.",
  },
  RECIPIENT_PUBLIC_KEY_REGISTERED: {
    title: "Public Key Registered",
    description: "Submitted new X25519 + Ed25519 public key pair for Admin verification.",
  },
  RECIPIENT_KEY_VERIFIED: {
    title: "Public Key Verified",
    description: "Organization Admin verified and activated the public key.",
  },
  RECIPIENT_KEY_REJECTED: {
    title: "Public Key Rejected",
    description: "Organization Admin rejected the public key registration.",
  },
  RECIPIENT_KEY_RETIRED: {
    title: "Key Retired (Rotation)",
    description: "Key was retired during planned key rotation; historical mappings preserved.",
  },
  RECIPIENT_KEY_REVOKED: {
    title: "Key Revoked",
    description: "Key was permanently revoked by Organization Admin.",
  },
  RECIPIENT_KEY_COMPROMISED: {
    title: "Key Compromise Security Incident",
    description: "Key was marked compromised and its active envelopes were deactivated.",
  },
  DOCUMENT_PACKAGE_FETCHED: {
    title: "Encrypted Package Retrieved",
    description: "Downloaded encrypted document package and key envelope for local verification.",
  },
  SYNC_BATCH_COMPLETED: {
    title: "Offline Receipts Synchronized",
    description: "Synchronized queued offline decryption receipts with the server.",
  },
  DECRYPTION_RECEIPT_VERIFIED: {
    title: "Decryption Receipt Verified",
    description: "Server verified Ed25519-signed decryption receipt.",
  },
  DOCUMENT_DECRYPTION_SUCCESS: {
    title: "Document Decrypted Successfully",
    description: "Client-side X25519 + AES-256-GCM decryption and integrity checks passed.",
  },
  DOCUMENT_DECRYPTION_FAILED: {
    title: "Document Decryption Failed",
    description: "Client-side decryption failed.",
  },
  WRONG_KEY_REJECTED: {
    title: "Wrong Key Rejected",
    description: "Required historical private key was missing or failed envelope authentication.",
  },
  CIPHERTEXT_INTEGRITY_FAILED: {
    title: "Ciphertext Integrity Check Failed",
    description: "SHA-256 integrity check failed on encrypted or decrypted payload.",
  },
  AUTHENTICATION_TAG_FAILED: {
    title: "AES-GCM Authentication Tag Failed",
    description: "Ciphertext or AAD authentication tag verification failed.",
  },
};

function describeActivityEvent(action: string, details: Record<string, unknown>) {
  const meta = ACTIVITY_LABELS[action] || {
    title: action.replace(/_/g, " "),
    description: "Recorded security audit event.",
  };
  const docRef =
    (details.document_code as string | undefined) ||
    (details.document_id as string | undefined) ||
    null;
  const keyRef =
    (details.key_code as string | undefined) ||
    (details.key_id as string | undefined) ||
    null;
  const keyVer = details.key_version ? `v${String(details.key_version)}` : null;
  const statusVal =
    (details.result as string | undefined) ||
    (details.key_status as string | undefined) ||
    (action.includes("FAILED") || action.includes("REJECTED") || action.includes("COMPROMISED")
      ? "ALERT"
      : "RECORDED");
  return { ...meta, docRef, keyRef, keyVer, statusVal };
}

export function RecipientDashboardPage({ user, onUserUpdated, onSignOut }: Props) {
  const recCode = (user?.recipient_code || user?.id || "RECIPIENT").toUpperCase();
  const deviceIdentifier = getOrCreateDeviceIdentifier();

  const [activeSection, setActiveSection] = useState<RecipientSectionId>(() => {
    try {
      const saved = sessionStorage.getItem("pg_recipient_section") as RecipientSectionId | null;
      return saved || "overview";
    } catch {
      return "overview";
    }
  });
  const [sectionHistory, setSectionHistory] = useState<RecipientSectionId[]>([]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [isOnline, setIsOnline] = useState<boolean>(navigator.onLine);
  const [profile, setProfile] = useState<RecipientProfile | null>(null);
  const [documents, setDocuments] = useState<RecipientDocumentSummary[]>([]);
  const [stats, setStats] = useState<RecipientDashboardStats | null>(null);
  const [serverActivity, setServerActivity] = useState<RecipientActivityResponse | null>(null);
  const [cachedPackages, setCachedPackages] = useState<CachedEncryptedPackageRecord[]>([]);
  const [receiptQueue, setReceiptQueue] = useState<DurableOfflineReceiptRecord[]>([]);
  const [hasLocalKeys, setHasLocalKeys] = useState<boolean>(false);
  const [lastSyncTime, setLastSyncTime] = useState<string | null>(null);

  const [keyInput, setKeyInput] = useState("");
  const [scopedPreviews, setScopedPreviews] = useState<Record<string, DecryptionFeedback>>({});
  const [busyDocId, setBusyDocId] = useState<string | null>(null);
  const [downloadingDocId, setDownloadingDocId] = useState<string | null>(null);
  const [registeringKey, setRegisteringKey] = useState(false);
  const [syncingReceipts, setSyncingReceipts] = useState(false);
  const [syncSummaryMsg, setSyncSummaryMsg] = useState<string | null>(null);
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [backupFeedback, setBackupFeedback] = useState<string | null>(null);
  const [keyHistory, setKeyHistory] = useState<RecipientKeyHistoryItem[]>([]);
  const [downloadStatusMap, setDownloadStatusMap] = useState<
    Record<string, { status: "READY" | "VERIFIED" | "FAILED"; message: string }>
  >({});
  const [encryptedViewer, setEncryptedViewer] = useState<RecipientEncryptedViewer | null>(null);
  const [viewerLoading, setViewerLoading] = useState(false);
  const [viewerError, setViewerError] = useState<string | null>(null);
  const [viewerPreviewMode, setViewerPreviewMode] = useState<"hex" | "base64">("hex");
  const [viewerKeyReady, setViewerKeyReady] = useState(false);
  const [downloadFeedback, setDownloadFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      setScopedPreviews((prev) => clearScopedPreviews(prev));
    };
  }, [user.id]);

  useEffect(() => {
    return subscribeNetworkStatus(setIsOnline);
  }, []);

  const loadLocalState = useCallback(async () => {
    const [cached, receipts, keysPresent, syncTs] = await Promise.all([
      offlineStore.listCachedPackages(recCode),
      offlineStore.listReceipts(recCode),
      keyVault.hasPrivateKeys(recCode),
      offlineStore.getLastSyncTime(recCode),
    ]);
    setCachedPackages(cached);
    setReceiptQueue(receipts);
    setHasLocalKeys(keysPresent);
    setLastSyncTime(syncTs);
  }, [recCode]);

  const loadOnlineData = useCallback(async () => {
    setError(null);
    try {
      const [prof, docs, act, dashStats, history] = await Promise.all([
        recipientApi.getProfile(),
        recipientApi.listDocuments(),
        recipientApi.getActivity(),
        recipientApi.getDashboardStats(),
        recipientApi.getKeyHistory(),
      ]);
      setProfile(prof);
      setDocuments(docs);
      setServerActivity(act);
      setStats(dashStats);
      setKeyHistory(history);
    } catch (err) {
      if (navigator.onLine) {
        setError(err instanceof ApiError ? err.message : "Offline or server unreachable.");
      }
    }
  }, []);

  useEffect(() => {
    void loadLocalState();
    if (isOnline) {
      void loadOnlineData();
    }
  }, [isOnline, loadLocalState, loadOnlineData]);

  useEffect(() => {
    const onCloseOverlay = (e: Event) => {
      if (mobileNavOpen) {
        setMobileNavOpen(false);
        e.preventDefault();
        return;
      }
      if (encryptedViewer) {
        setEncryptedViewer(null);
        e.preventDefault();
        return;
      }
      if (sectionHistory.length > 0) {
        const prev = sectionHistory[sectionHistory.length - 1];
        setSectionHistory((h) => h.slice(0, -1));
        setActiveSection(prev);
        try {
          sessionStorage.setItem("pg_recipient_section", prev);
        } catch {
          // Ignore
        }
        e.preventDefault();
        return;
      }
      if (activeSection !== "overview") {
        setActiveSection("overview");
        try {
          sessionStorage.setItem("pg_recipient_section", "overview");
        } catch {
          // Ignore
        }
        e.preventDefault();
      }
    };
    window.addEventListener("pg-close-overlay", onCloseOverlay);
    return () => window.removeEventListener("pg-close-overlay", onCloseOverlay);
  }, [activeSection, encryptedViewer, mobileNavOpen, sectionHistory]);

  async function handleGenerateClientKeys() {
    setRegisteringKey(true);
    setError(null);
    try {
      const kp = generateClientKeypairs();
      const popSig = signKeyRegistrationPop(
        kp.signingPrivateKey,
        user.id,
        deviceIdentifier,
        kp.signingPublicKey,
        kp.encryptionPublicKey
      );
      const registeredKey = await recipientApi.registerPublicKey(
        kp.signingPublicKey,
        kp.encryptionPublicKey,
        deviceIdentifier,
        popSig
      );
      await keyVault.savePrivateKeys(
        recCode,
        {
          x25519PrivateKey: kp.encryptionPrivateKey,
          ed25519PrivateKey: kp.signingPrivateKey,
        },
        [registeredKey.id, registeredKey.key_fingerprint]
      );
      await loadLocalState();
      await loadOnlineData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to register client keypair.");
    } finally {
      setRegisteringKey(false);
    }
  }

  async function handleSaveManualPrivateKey() {
    if (!keyInput.trim()) return;
    await keyVault.savePrivateKeys(recCode, {
      x25519PrivateKey: keyInput.trim(),
      ed25519PrivateKey: "",
    });
    setKeyInput("");
    await loadLocalState();
  }

  async function handleOpenEncryptedViewer(documentId: string) {
    setViewerLoading(true);
    setViewerError(null);
    setEncryptedViewer(null);
    setViewerKeyReady(false);
    try {
      const data = await recipientApi.getEncryptedViewer(documentId);
      setEncryptedViewer(data);
      const localKey = await keyVault.loadPrivateKeysForExactKey(recCode, [
        data.key_id,
        data.recipient_key_fingerprint,
      ]);
      setViewerKeyReady(Boolean(localKey?.x25519PrivateKey));
    } catch (err) {
      setViewerError(
        err instanceof ApiError ? err.message : "Failed to load encrypted document artifact."
      );
    } finally {
      setViewerLoading(false);
    }
  }

  async function handleRequestPermission(documentId: string, documentCode: string) {
    setBusyDocId(documentId);
    setError(null);
    setDownloadFeedback(null);
    try {
      await recipientApi.requestDocumentAccess(documentId);
      setDownloadFeedback(
        `Permission request submitted for ${documentCode}. Awaiting Organization Admin approval.`
      );
      await loadOnlineData();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to submit permission request."
      );
    } finally {
      setBusyDocId(null);
    }
  }

  async function handleDownloadEncryptedArtifact(
    documentId: string,
    documentCode: string,
    documentTitle?: string
  ) {
    setDownloadingDocId(documentId);
    setError(null);
    setDownloadFeedback(null);
    const targetFilename = `${documentCode}-${recCode}.enc`;
    const recFolder = buildRecipientFolderName(recCode, user.full_name);
    try {
      const blob = await recipientApi.downloadEncryptedArtifact(documentId);
      const saved = await downloadService.saveBlobDownload({
        ownerKey: recCode,
        roleFolder: "ProvenanceGuard",
        recipientFolder: recFolder,
        categoryFolder: "Encrypted",
        documentId,
        documentCode,
        documentTitle: documentTitle || documentCode,
        filename: targetFilename,
        mimeType: "application/octet-stream",
        blob,
      });
      if (isOnline) {
        await recipientApi
          .recordDownloadActivity({
            document_id: documentId,
            download_type: "ENCRYPTED",
            save_status: "SUCCESS",
            offline_event_id: saved.id,
            filename: saved.filename,
            storage_path: saved.relativePath,
            file_size_bytes: saved.byteSize,
            device_id: deviceIdentifier,
          })
          .catch(() => undefined);
      }
      setDownloadFeedback(
        `File saved successfully (${saved.filename}). Location: ${saved.storageLocation}`
      );
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Failed to download encrypted document artifact.";
      if (isOnline) {
        void recipientApi
          .recordDownloadActivity({
            document_id: documentId,
            download_type: "ENCRYPTED",
            save_status: "FAILED",
            error_detail: msg,
            filename: targetFilename,
            device_id: deviceIdentifier,
          })
          .catch(() => undefined);
      }
      setError(msg);
    } finally {
      setDownloadingDocId(null);
    }
  }

  async function handleDownloadEncryptedReportPdf(
    documentId: string,
    documentCode: string,
    documentTitle?: string
  ) {
    setDownloadingDocId(documentId);
    setError(null);
    setDownloadFeedback(null);
    const recFolder = buildRecipientFolderName(recCode, user.full_name);
    try {
      const blob = await recipientApi.downloadEncryptedReportPdf(documentId);
      const saved = await downloadService.saveBlobDownload({
        ownerKey: recCode,
        roleFolder: "ProvenanceGuard",
        recipientFolder: recFolder,
        categoryFolder: "Reports",
        documentId,
        documentCode,
        documentTitle: `${documentTitle || documentCode} (Encrypted Data Report)`,
        filename: `${documentCode}-${recCode}-encrypted-report.pdf`,
        mimeType: "application/pdf",
        blob,
      });
      if (isOnline) {
        void recipientApi
          .recordDownloadActivity({
            document_id: documentId,
            download_type: "REPORT_PDF",
            save_status: "SUCCESS",
            offline_event_id: saved.id,
            filename: saved.filename,
            storage_path: saved.relativePath,
            file_size_bytes: saved.byteSize,
            device_id: deviceIdentifier,
          })
          .catch(() => undefined);
      }
      setDownloadFeedback(
        `Encrypted Data Report PDF saved (${saved.filename}). Location: ${saved.storageLocation}`
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to download encrypted data report PDF."
      );
    } finally {
      setDownloadingDocId(null);
    }
  }

  async function handleVerifyPackageAuthenticity(doc: RecipientDocumentSummary) {
    setDownloadingDocId(doc.id);
    setError(null);
    try {
      const cached = await offlineStore.getCachedPackage(recCode, doc.id);
      const pkg = cached ? cached.packageData : await recipientApi.getDocumentPackage(doc.id);
      if (!cached) {
        await offlineStore.cacheEncryptedPackage(recCode, pkg);
        await loadLocalState();
      }
      // Verify encrypted ciphertext SHA-256 against package's expected encrypted_sha256_hash
      const bin = atob(pkg.ciphertext_b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const digestBuf = await window.crypto.subtle.digest("SHA-256", bytes.buffer);
      const actualEncSha = Array.from(new Uint8Array(digestBuf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      const encMatch =
        !pkg.encrypted_sha256_hash || actualEncSha === pkg.encrypted_sha256_hash;
      const envMatch =
        pkg.envelope.document_id === pkg.document_id &&
        pkg.envelope.recipient_id === user.id;

      if (encMatch && envMatch) {
        setDownloadStatusMap((prev) => ({
          ...prev,
          [doc.id]: {
            status: "VERIFIED",
            message: `Package authentic. Encrypted SHA-256 verified (${actualEncSha.slice(0, 16)}...) for Key ${pkg.envelope.key_code || "v" + (pkg.envelope.key_version ?? 1)}.`,
          },
        }));
      } else {
        setDownloadStatusMap((prev) => ({
          ...prev,
          [doc.id]: {
            status: "FAILED",
            message: "Encrypted package integrity or recipient envelope binding mismatch.",
          },
        }));
      }
    } catch (err) {
      setDownloadStatusMap((prev) => ({
        ...prev,
        [doc.id]: {
          status: "FAILED",
          message: formatRecipientDecryptError(err),
        },
      }));
    } finally {
      setDownloadingDocId(null);
    }
  }

  async function handleDownloadForOffline(doc: RecipientDocumentSummary) {
    setDownloadingDocId(doc.id);
    setError(null);
    try {
      const pkg = await recipientApi.getDocumentPackage(doc.id);
      await offlineStore.cacheEncryptedPackage(recCode, pkg);
      await loadLocalState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cache encrypted package.");
    } finally {
      setDownloadingDocId(null);
    }
  }

  async function handleRemoveCached(documentId: string) {
    await offlineStore.removeCachedPackage(recCode, documentId);
    await loadLocalState();
  }

  async function handleSyncReceipts(forceRetry = false) {
    setSyncingReceipts(true);
    setSyncSummaryMsg(null);
    setError(null);
    try {
      const summary = await syncService.syncPendingReceipts(recCode, deviceIdentifier, forceRetry);
      if (summary.revokedOrUnauthorized) {
        setError(summary.errorMessage ?? "Recipient or device authorization revoked.");
      } else if (summary.errorMessage) {
        setSyncSummaryMsg(
          `Sync interrupted (${summary.errorMessage}). ${summary.retryPendingCount} receipt(s) scheduled for retry.`
        );
      } else if (!summary.skippedConcurrent) {
        setSyncSummaryMsg(
          `Sync complete: ${summary.syncedCount} verified, ${summary.rejectedCount} rejected.`
        );
      }
      await loadLocalState();
      if (isOnline) {
        await loadOnlineData();
      }
    } finally {
      setSyncingReceipts(false);
    }
  }

  async function handleExportBackup() {
    setError(null);
    setBackupFeedback(null);
    try {
      const jsonStr = await backupService.createEncryptedBackup(
        recCode,
        deviceIdentifier,
        backupPassphrase
      );
      const blob = new Blob([jsonStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `mpg-backup-${recCode}-${new Date().toISOString().slice(0, 10)}.mpgbackup.json`;
      a.click();
      URL.revokeObjectURL(url);
      setBackupFeedback("Encrypted backup created (private keys excluded).");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create backup.");
    }
  }

  async function handleRestoreBackup(file: File | null) {
    if (!file) return;
    setError(null);
    setBackupFeedback(null);
    try {
      const text = await file.text();
      const res = await backupService.restoreEncryptedBackup(
        recCode,
        deviceIdentifier,
        backupPassphrase,
        text
      );
      setBackupFeedback(
        `Restore complete: ${res.restoredPackages} package(s), ${res.restoredReceipts} receipt(s), safe sequence #${res.safeSequenceNo}.`
      );
      await loadLocalState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to restore backup.");
    }
  }

  async function decryptPackageCore(
    pkg: EncryptedDocumentPackage,
    targetSection: RecipientSectionId
  ) {
    const scope = { role: user.role, userId: user.id, module: targetSection };
    // Monotonic server clock tracking & offline expiry enforcement
    const prevClockRaw = await offlineStore.getSyncMeta("last_seen_server_utc");
    let lastSeenMs = prevClockRaw ? Date.parse(prevClockRaw) : 0;
    if (Number.isNaN(lastSeenMs)) lastSeenMs = 0;
    if (pkg.server_time_utc) {
      const srvMs = Date.parse(pkg.server_time_utc);
      if (!Number.isNaN(srvMs) && srvMs > lastSeenMs) {
        lastSeenMs = srvMs;
        await offlineStore.saveSyncMeta("last_seen_server_utc", pkg.server_time_utc);
      }
    }
    if (pkg.expires_at) {
      const expMs = Date.parse(pkg.expires_at);
      const effectiveNow = Math.max(Date.now(), lastSeenMs);
      if (!Number.isNaN(expMs) && effectiveNow > expMs) {
        throw new Error(
          `Document access expired on ${new Date(expMs).toLocaleString()} and cannot be decrypted.`
        );
      }
    }

    const keyRefs = [pkg.envelope.key_id, pkg.envelope.recipient_key_fingerprint];
    const bundle = await keyVault.loadPrivateKeysForExactKey(recCode, keyRefs);
    if (!bundle?.x25519PrivateKey) {
      const keyLabel = pkg.envelope.key_code
        ? `${pkg.envelope.key_code} (v${pkg.envelope.key_version ?? "?"})`
        : pkg.envelope.recipient_key_fingerprint.slice(0, 12);
      const missingMsg = `Required private key ${keyLabel} is not available on this device. Historical documents encrypted with that key version cannot be decrypted without its matching private key.`;
      if (isOnline) {
        await recipientApi
          .recordDecryptionAttempt({
            document_id: pkg.document_id,
            distribution_id: pkg.envelope.distribution_id ?? null,
            key_id: pkg.envelope.key_id ?? null,
            key_version: pkg.envelope.key_version ?? null,
            event_type: "WRONG_KEY_REJECTED",
            result: "FAILED",
            failure_category: "MISSING_HISTORICAL_PRIVATE_KEY",
            ciphertext_integrity_verified: false,
            authentication_verified: false,
            detail: missingMsg,
          })
          .catch(() => undefined);
        await loadOnlineData();
      }
      throw new Error(missingMsg);
    }

    let result;
    try {
      result = await decryptDocumentPackageLocally(pkg, bundle.x25519PrivateKey);
    } catch (err) {
      if (isOnline) {
        let eventType:
          | "DOCUMENT_DECRYPTION_FAILED"
          | "WRONG_KEY_REJECTED"
          | "CIPHERTEXT_INTEGRITY_FAILED"
          | "AUTHENTICATION_TAG_FAILED" = "DOCUMENT_DECRYPTION_FAILED";
        let failureCat = "DECRYPTION_ERROR";
        let ctOk = false;
        if (err instanceof DecryptionFailure) {
          if (err.code === "ENVELOPE_AUTH_FAILED") {
            eventType = "WRONG_KEY_REJECTED";
            failureCat = "ENVELOPE_AUTH_FAILED";
          } else if (err.code === "CIPHERTEXT_AUTH_FAILED") {
            eventType = "AUTHENTICATION_TAG_FAILED";
            failureCat = "CIPHERTEXT_AUTH_FAILED";
          } else if (err.code === "HASH_MISMATCH") {
            eventType = "CIPHERTEXT_INTEGRITY_FAILED";
            failureCat = "HASH_MISMATCH";
          }
        }
        await recipientApi
          .recordDecryptionAttempt({
            document_id: pkg.document_id,
            distribution_id: pkg.envelope.distribution_id ?? null,
            key_id: pkg.envelope.key_id ?? null,
            key_version: pkg.envelope.key_version ?? null,
            event_type: eventType,
            result: "FAILED",
            failure_category: failureCat,
            ciphertext_integrity_verified: ctOk,
            authentication_verified: false,
            detail: formatRecipientDecryptError(err),
          })
          .catch(() => undefined);
        await loadOnlineData();
      }
      throw err;
    }

    const copy = new Uint8Array(result.plaintext.byteLength);
    copy.set(result.plaintext);
    const blob = new Blob([copy.buffer], { type: pkg.mime_type });
    const url = URL.createObjectURL(blob);

    let receiptNote = "";
    if (bundle.ed25519PrivateKey) {
      const eventId = crypto.randomUUID();
      const seq = await offlineStore.allocateNextDeviceSequence(deviceIdentifier);
      const eventTs = new Date().toISOString();
      const sig = signDecryptionReceipt(bundle.ed25519PrivateKey, {
        event_id: eventId,
        document_id: pkg.document_id,
        recipient_id: user.id,
        device_identifier: deviceIdentifier,
        device_sequence_no: seq,
        document_sha256: pkg.sha256_hash,
        encrypted_sha256: pkg.encrypted_sha256_hash,
        decryption_result: "SUCCESS",
        event_timestamp: eventTs,
      });

      const record: DurableOfflineReceiptRecord = {
        eventId,
        recipientCode: recCode,
        documentCode: pkg.document_code,
        syncStatus: "QUEUED_OFFLINE",
        receipt: {
          event_id: eventId,
          document_id: pkg.document_id,
          device_identifier: deviceIdentifier,
          device_sequence_no: seq,
          document_sha256: pkg.sha256_hash,
          encrypted_sha256: pkg.encrypted_sha256_hash,
          decryption_result: "SUCCESS",
          event_timestamp: eventTs,
          recipient_signature: sig,
        },
      };
      await offlineStore.saveReceipt(record);

      if (isOnline) {
        await handleSyncReceipts();
        receiptNote = " Signed receipt synced & verified.";
      } else {
        receiptNote = " Offline: signed receipt stored as QUEUED_OFFLINE.";
      }
    }

    if (isOnline) {
      await recipientApi
        .recordDecryptionAttempt({
          document_id: pkg.document_id,
          distribution_id: pkg.envelope.distribution_id ?? null,
          key_id: pkg.envelope.key_id ?? null,
          key_version: pkg.envelope.key_version ?? null,
          event_type: "DOCUMENT_DECRYPTION_SUCCESS",
          result: "SUCCESS",
          ciphertext_integrity_verified: true,
          authentication_verified: true,
          detail: `Verified SHA-256 ${result.actualSha256}`,
        })
        .catch(() => undefined);
      await loadOnlineData();
    }

    const textPreview =
      pkg.mime_type.startsWith("text/") || pkg.file_extension.toLowerCase() === "txt"
        ? new TextDecoder().decode(result.plaintext.slice(0, 8192))
        : undefined;

    const matchingDoc = documents.find((d) => d.id === pkg.document_id);
    await loadLocalState();
    setScopedPreviews((prev) =>
      setScopedPreview(prev, scope, {
        documentId: pkg.document_id,
        documentCode: pkg.document_code,
        documentTitle: pkg.title,
        status: "SUCCESS",
        message: `Decryption successful.${receiptNote}`,
        verifiedSha256: result.actualSha256,
        downloadUrl: url,
        filename: pkg.original_filename,
        mimeType: pkg.mime_type,
        textPreview,
        plaintextBytes: result.plaintext,
        watermarkId: matchingDoc?.watermark_id ?? null,
        expiresAt: pkg.expires_at ?? matchingDoc?.expires_at ?? null,
      })
    );
  }

  async function handleDecryptCached(
    record: CachedEncryptedPackageRecord,
    targetSection: RecipientSectionId = activeSection
  ) {
    const scope = { role: user.role, userId: user.id, module: targetSection };
    setBusyDocId(record.documentId);
    setScopedPreviews((prev) => setScopedPreview(prev, scope, null));
    try {
      await decryptPackageCore(record.packageData, targetSection);
    } catch (err) {
      setScopedPreviews((prev) =>
        setScopedPreview(prev, scope, {
          documentId: record.documentId,
          status: "ERROR",
          message: formatRecipientDecryptError(err),
        })
      );
    } finally {
      setBusyDocId(null);
    }
  }

  async function handleDecryptOnline(
    doc: RecipientDocumentSummary,
    targetSection: RecipientSectionId = activeSection
  ) {
    const scope = { role: user.role, userId: user.id, module: targetSection };
    setBusyDocId(doc.id);
    setScopedPreviews((prev) => setScopedPreview(prev, scope, null));
    try {
      const cached = await offlineStore.getCachedPackage(recCode, doc.id);
      const pkg = cached ? cached.packageData : await recipientApi.getDocumentPackage(doc.id);
      await decryptPackageCore(pkg, targetSection);
    } catch (err) {
      setScopedPreviews((prev) =>
        setScopedPreview(prev, scope, {
          documentId: doc.id,
          status: "ERROR",
          message: formatRecipientDecryptError(err),
        })
      );
    } finally {
      setBusyDocId(null);
    }
  }

  const queuedCount = receiptQueue.filter(
    (r) => r.syncStatus === "QUEUED_OFFLINE" || r.syncStatus === "RETRY_PENDING"
  ).length;
  const syncedCount = receiptQueue.filter((r) => r.syncStatus === "SYNCED_VERIFIED").length;
  const rejectedCount = receiptQueue.filter((r) => r.syncStatus === "REJECTED").length;
  const cachedBytes = cachedPackages.reduce((sum, item) => sum + item.cachedByteSize, 0);
  const cachedIds = new Set(cachedPackages.map((c) => c.documentId));

  const recipientSectionTitles: Record<RecipientSectionId, string> = {
    overview: "Dashboard Overview",
    documents: "My Assigned Documents",
    download: "Secure Download",
    my_downloads: "Encrypted Downloads",
    verification: "Document Verification",
    keys: "My Public–Private Key",
    activity: "My Activity History",
    decryption: "My Decryption History",
    offline: "Offline Vault & Backups",
    profile: "Profile & Settings",
  };

  function selectRecipientSection(sec: RecipientSectionId) {
    if (sec !== activeSection) {
      setSectionHistory((prev) => [...prev, activeSection]);
    }
    setActiveSection(sec);
    try {
      sessionStorage.setItem("pg_recipient_section", sec);
    } catch {
      // Ignore
    }
    setMobileNavOpen(false);
  }

  function renderSectionDecryptedPreview(section: RecipientSectionId) {
    const scope = { role: user.role, userId: user.id, module: section };
    const feedback = getScopedPreview(scopedPreviews, scope);
    if (!feedback) return null;

    if (feedback.status !== "SUCCESS") {
      return (
        <section className="card span-full" style={{ marginBottom: "0.75rem" }}>
          <div className="alert error" style={{ marginBottom: 0 }}>
            <div className="section-header">
              <div>
                <span className="status-tag tampered">Decryption Failed</span>{" "}
                <strong>{feedback.message}</strong>
              </div>
              <button
                type="button"
                className="btn small secondary"
                onClick={() => setScopedPreviews((prev) => setScopedPreview(prev, scope, null))}
              >
                Dismiss
              </button>
            </div>
          </div>
        </section>
      );
    }

    return (
      <ProtectedDocumentViewer
        payload={{
          documentId: feedback.documentId,
          documentCode: feedback.documentCode,
          documentTitle: feedback.documentTitle,
          filename: feedback.filename,
          mimeType: feedback.mimeType,
          verifiedSha256: feedback.verifiedSha256,
          downloadUrl: feedback.downloadUrl,
          textPreview: feedback.textPreview,
          plaintextBytes: feedback.plaintextBytes,
          recipientCode: recCode,
          recipientName: user.full_name,
          watermarkId: feedback.watermarkId ?? null,
          expiresAt: feedback.expiresAt ?? null,
          message: feedback.message,
        }}
        onDownloadDecrypted={
          feedback.plaintextBytes
            ? async () => {
                if (!feedback.plaintextBytes || feedback.plaintextBytes.byteLength === 0) {
                  throw new Error("Decrypted plaintext buffer is no longer in memory.");
                }
                const recFolder = buildRecipientFolderName(recCode, user.full_name);
                const saved = await downloadService.saveDownloadedFile({
                  ownerKey: recCode,
                  roleFolder: "ProvenanceGuard",
                  recipientFolder: recFolder,
                  categoryFolder: "Decrypted",
                  documentId: feedback.documentId,
                  documentCode: feedback.documentCode || feedback.documentId,
                  documentTitle: feedback.documentTitle || feedback.filename || "document",
                  filename: feedback.filename || "document.bin",
                  mimeType: feedback.mimeType || "application/octet-stream",
                  bytes: new Uint8Array(feedback.plaintextBytes),
                });
                if (isOnline) {
                  await recipientApi
                    .recordDownloadActivity({
                      document_id: feedback.documentId,
                      download_type: "DECRYPTED",
                      save_status: "SUCCESS",
                      offline_event_id: saved.id,
                      filename: saved.filename,
                      storage_path: saved.relativePath,
                      file_size_bytes: saved.byteSize,
                      sha256_hash: feedback.verifiedSha256,
                      watermark_id: feedback.watermarkId ?? null,
                      device_id: deviceIdentifier,
                    })
                    .catch(() => undefined);
                }
              }
            : undefined
        }
        onClose={() => setScopedPreviews((prev) => setScopedPreview(prev, scope, null))}
      />
    );
  }

  return (
    <div className="dashboard-layout">
      <div className="mobile-dash-bar">
        <button
          type="button"
          className="hamburger-btn"
          aria-label="Open navigation menu"
          aria-expanded={mobileNavOpen}
          onClick={() => setMobileNavOpen(true)}
        >
          <span />
          <span />
          <span />
        </button>
        <div className="mobile-dash-title">{recipientSectionTitles[activeSection]}</div>
        <button
          type="button"
          className="btn small secondary"
          onClick={() => selectRecipientSection("profile")}
        >
          Profile
        </button>
      </div>

      {mobileNavOpen && (
        <div
          className="mobile-drawer-backdrop"
          aria-hidden="true"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      <aside
        className={`sidebar ${mobileNavOpen ? "drawer-open" : ""}`}
        aria-label="Recipient Navigation"
      >
        <div className="sidebar-header">
          <div className="sidebar-top-row">
            <div className="auth-badge recipient">Authorized Recipient</div>
            <button
              type="button"
              className="mobile-drawer-close"
              aria-label="Close navigation menu"
              onClick={() => setMobileNavOpen(false)}
            >
              &times;
            </button>
          </div>
          <div className="sidebar-user">{user.full_name}</div>
          <div className="muted">
            <code>{recCode}</code>
          </div>
        </div>
        <nav className="sidebar-nav">
          <button
            type="button"
            className={`nav-btn ${activeSection === "overview" ? "active" : ""}`}
            onClick={() => selectRecipientSection("overview")}
          >
            Dashboard Overview
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "documents" ? "active" : ""}`}
            onClick={() => selectRecipientSection("documents")}
          >
            My Assigned Documents
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "download" ? "active" : ""}`}
            onClick={() => selectRecipientSection("download")}
          >
            Secure Download
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "my_downloads" ? "active" : ""}`}
            onClick={() => selectRecipientSection("my_downloads")}
          >
            My Downloads
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "verification" ? "active" : ""}`}
            onClick={() => selectRecipientSection("verification")}
          >
            Document Verification
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "keys" ? "active" : ""}`}
            onClick={() => selectRecipientSection("keys")}
          >
            My Public–Private Key
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "activity" ? "active" : ""}`}
            onClick={() => selectRecipientSection("activity")}
          >
            My Activity History
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "decryption" ? "active" : ""}`}
            onClick={() => selectRecipientSection("decryption")}
          >
            My Decryption History
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "offline" ? "active" : ""}`}
            onClick={() => selectRecipientSection("offline")}
          >
            Offline Vault &amp; Backups
          </button>
        </nav>
        <div className="sidebar-footer" style={{ marginTop: "auto" }}>
          <button
            type="button"
            className={`nav-btn ${activeSection === "profile" ? "active" : ""}`}
            onClick={() => selectRecipientSection("profile")}
            style={{ width: "100%", marginBottom: "0.4rem" }}
          >
            Profile &amp; Settings
          </button>
          {onSignOut && (
            <button
              type="button"
              className="nav-btn danger-link"
              onClick={() => {
                setMobileNavOpen(false);
                onSignOut();
              }}
              style={{ width: "100%", marginBottom: "0.4rem" }}
            >
              Sign Out
            </button>
          )}
          <div className="muted" style={{ fontSize: "0.8rem" }}>
            Last Sync: {lastSyncTime ? new Date(lastSyncTime).toLocaleString() : "Never"}
          </div>
        </div>
      </aside>

      <div className="dashboard-content">
        {!isOnline && (
          <div className="alert error">
            <strong>Offline Mode Active:</strong> Cached encrypted documents can be decrypted and
            receipts queued locally. Server-side account revocation cannot be checked in real time
            while disconnected.
          </div>
        )}
        {error && <div className="alert error">{error}</div>}
        {downloadFeedback && <div className="alert success">{downloadFeedback}</div>}

        {activeSection === "overview" && (
          <div className="dashboard-grid">
            <section className="card span-full">
              <h3>Recipient Dashboard Overview</h3>
              <p className="muted">
                Welcome, <strong>{user.full_name}</strong> ({recCode}). You only have access to
                documents assigned to your account within your organization.
              </p>
              <div className="kpi-row">
                <div className="kpi">
                  <span className="kpi-label">Assigned Documents</span>
                  <strong className="kpi-value">
                    {stats ? stats.assigned_documents : documents.length}
                  </strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Verified Encrypted Docs</span>
                  <strong className="kpi-value">
                    {stats ? stats.verified_documents : documents.length}
                  </strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Decryption Receipts</span>
                  <strong className="kpi-value">
                    {stats ? stats.decryption_receipts : receiptQueue.length}
                  </strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Active Devices</span>
                  <strong className="kpi-value">{stats ? stats.active_devices : 1}</strong>
                </div>
              </div>
              <div className="inline-actions" style={{ marginTop: "1rem" }}>
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => setActiveSection("documents")}
                >
                  View Assigned Documents
                </button>
                <button
                  type="button"
                  className="btn secondary"
                  onClick={() => setActiveSection("keys")}
                >
                  My Public–Private Key
                </button>
              </div>
            </section>
          </div>
        )}

        {activeSection === "my_downloads" && (
          <div className="dashboard-grid">
            {renderSectionDecryptedPreview("my_downloads")}
            <DownloadsManagerSection
              ownerKey={recCode}
              roleFolder="Recipient"
              title="My Downloads"
              subtitle="Authorized encrypted and decrypted files saved under Download/ProvenanceGuard/Recipient/."
              onOpenEncrypted={async (rec) => {
                const assignedDoc = documents.find((d) => d.id === rec.documentId);
                const cachedPkg = cachedPackages.find((c) => c.documentId === rec.documentId);
                if (!assignedDoc && !cachedPkg) {
                  throw new Error(
                    "You are not currently authorized to decrypt this document, or it is no longer assigned to you."
                  );
                }
                if (isOnline && assignedDoc) {
                  await handleDecryptOnline(assignedDoc, "my_downloads");
                } else if (cachedPkg) {
                  await handleDecryptCached(cachedPkg, "my_downloads");
                } else {
                  throw new Error(
                    "Document package is not cached for offline decryption. Connect to the server and try again."
                  );
                }
              }}
              onDownloadAgain={async (rec) => {
                if (rec.categoryFolder === "Encrypted") {
                  const blob = await recipientApi.downloadEncryptedArtifact(rec.documentId);
                  await downloadService.saveBlobDownload({
                    ownerKey: recCode,
                    roleFolder: "Recipient",
                    categoryFolder: "Encrypted",
                    documentId: rec.documentId,
                    documentCode: rec.documentCode,
                    documentTitle: rec.documentTitle,
                    filename: rec.filename,
                    mimeType: rec.mimeType,
                    blob,
                  });
                } else {
                  throw new Error(
                    "To re-save a decrypted file, decrypt the document in My Assigned Documents and confirm saving."
                  );
                }
              }}
            />
          </div>
        )}

        {activeSection === "documents" && (
          <div className="dashboard-grid">
            {renderSectionDecryptedPreview("documents")}
            <section className="card span-full">
              <div className="section-head">
                <div>
                  <h3>Encrypted Received — My Assigned Documents ({documents.length})</h3>
                  <p className="muted">
                    Encrypted AES-256-GCM packages assigned to your account. Inspect ciphertext,
                    download the raw <code>.enc</code> package, or choose <strong>Open Securely</strong>{" "}
                    to decrypt and verify in-app.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn small secondary"
                  onClick={() => void loadOnlineData()}
                >
                  Refresh
                </button>
              </div>
              {documents.length === 0 ? (
                <p className="muted">No encrypted documents assigned to you yet.</p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Document ID</th>
                        <th>Name &amp; File Type</th>
                        <th>Category</th>
                        <th>Assigned At</th>
                        <th>Distribution Status</th>
                        <th>Expiry &amp; Watermark</th>
                        <th>Encryption</th>
                        <th>Key Used</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {documents.map((doc) => (
                        <tr key={doc.id}>
                          <td>
                            <code>{doc.document_code}</code>
                          </td>
                          <td>
                            <div>{doc.title}</div>
                            <span className="muted small">
                              {doc.original_filename} ({(doc.file_extension || "FILE").toUpperCase()})
                            </span>
                          </td>
                          <td>{doc.category || doc.document_type}</td>
                          <td>
                            {doc.distributed_at
                              ? formatIst(doc.distributed_at)
                              : doc.encrypted_at
                                ? formatIst(doc.encrypted_at)
                                : "—"}
                          </td>
                          <td>
                            <span
                              className={`status-tag ${
                                doc.access_revoked ||
                                doc.permission_status === "REJECTED" ||
                                doc.permission_status === "REVOKED" ||
                                (doc.expires_at && new Date(doc.expires_at).getTime() <= Date.now())
                                  ? "tampered"
                                  : doc.permission_status === "APPROVED"
                                    ? "verified"
                                    : "unverified"
                              }`}
                            >
                              {doc.access_revoked
                                ? "PERMISSION REVOKED"
                                : doc.expires_at && new Date(doc.expires_at).getTime() <= Date.now()
                                  ? "EXPIRED"
                                  : doc.permission_status === "APPROVED"
                                    ? "PERMISSION APPROVED"
                                    : doc.permission_status === "PENDING"
                                      ? "PERMISSION PENDING"
                                      : doc.permission_status === "REJECTED"
                                        ? "PERMISSION REJECTED"
                                        : doc.permission_status === "REVOKED"
                                          ? "PERMISSION REVOKED"
                                          : "ENCRYPTED – AWAITING PERMISSION"}
                            </span>
                          </td>
                          <td className="small">
                            <div>
                              {doc.access_revoked ? (
                                <span className="status-tag tampered">REVOKED</span>
                              ) : doc.expires_at ? (
                                new Date(doc.expires_at).getTime() <= Date.now() ? (
                                  <span className="status-tag tampered">
                                    Expired {new Date(doc.expires_at).toLocaleDateString()}
                                  </span>
                                ) : (
                                  <span>
                                    Expires {new Date(doc.expires_at).toLocaleString()}
                                  </span>
                                )
                              ) : (
                                <span className="muted">No expiry</span>
                              )}
                            </div>
                            {doc.watermark_id && (
                              <div className="mono muted" style={{ fontSize: "0.75rem" }}>
                                WM: {doc.watermark_id}
                              </div>
                            )}
                          </td>
                          <td>{doc.encryption_algorithm || (doc.is_encrypted ? "AES-256-GCM" : "Pending")}</td>
                          <td className="mono small">
                            {doc.key_code
                              ? `${doc.key_code} (v${doc.key_version ?? 1})`
                              : doc.key_version
                                ? `v${doc.key_version}`
                                : "—"}
                          </td>
                          <td className="actions-cell">
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() => void handleOpenEncryptedViewer(doc.id)}
                              disabled={viewerLoading}
                            >
                              View Encrypted Document
                            </button>
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() =>
                                void handleDownloadEncryptedArtifact(doc.id, doc.document_code)
                              }
                              disabled={downloadingDocId === doc.id}
                            >
                              {downloadingDocId === doc.id
                                ? "Downloading..."
                                : "Download Encrypted Document"}
                            </button>
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() =>
                                void handleDownloadEncryptedReportPdf(
                                  doc.id,
                                  doc.document_code,
                                  doc.title
                                )
                              }
                              disabled={downloadingDocId === doc.id}
                            >
                              Download Encrypted Data Report (.pdf)
                            </button>
                            {doc.permission_status === "APPROVED" &&
                            !doc.access_revoked &&
                            !(doc.expires_at && new Date(doc.expires_at).getTime() <= Date.now()) ? (
                              <button
                                type="button"
                                className="btn small primary"
                                onClick={() => void handleDecryptOnline(doc)}
                                disabled={busyDocId === doc.id}
                              >
                                {busyDocId === doc.id ? "Decrypting..." : "Decrypt & Verify"}
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="btn small primary"
                                onClick={() =>
                                  void handleRequestPermission(doc.id, doc.document_code)
                                }
                                disabled={
                                  busyDocId === doc.id ||
                                  doc.permission_status === "PENDING" ||
                                  Boolean(doc.access_revoked)
                                }
                              >
                                {doc.permission_status === "PENDING"
                                  ? "Permission Pending"
                                  : busyDocId === doc.id
                                    ? "Requesting..."
                                    : "Request Admin Permission"}
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {(viewerLoading || viewerError || encryptedViewer) && (
              <section className="card span-full stack">
                <div className="section-head">
                  <div>
                    <h3>Recipient Encrypted Document Viewer</h3>
                    <p className="muted">
                      Inspects the actual recipient-specific AES-256-GCM ciphertext artifact and
                      key-envelope metadata prior to decryption. Plaintext is never displayed here.
                    </p>
                  </div>
                  {encryptedViewer && (
                    <button
                      type="button"
                      className="btn small secondary"
                      onClick={() => setEncryptedViewer(null)}
                    >
                      Close Viewer
                    </button>
                  )}
                </div>

                {viewerLoading && <div className="muted">Loading encrypted artifact...</div>}
                {viewerError && <div className="alert error">{viewerError}</div>}

                {encryptedViewer && (
                  <div className="stack">
                    <div className="inline-actions">
                      <span className="status-tag verified">Encrypted Artifact Available</span>
                      <span
                        className={`status-tag ${encryptedViewer.integrity_verified ? "verified" : "tampered"
                          }`}
                      >
                        {encryptedViewer.integrity_verified
                          ? "Integrity Verified"
                          : "Integrity Verification Failed"}
                      </span>
                      <span className="status-tag pending_enrollment">
                        Not Yet Decrypted — Plaintext Hidden
                      </span>
                      <span
                        className={`status-tag ${viewerKeyReady ? "verified" : "tampered"}`}
                      >
                        {viewerKeyReady
                          ? "Ready for Decryption"
                          : "Matching Historical Key Not in Local Vault"}
                      </span>
                    </div>

                    <div className="info-grid">
                      <div>
                        <span className="label">Document Name &amp; ID</span>
                        <div>
                          <strong>{encryptedViewer.title}</strong> (
                          <code>{encryptedViewer.document_code}</code>)
                        </div>
                      </div>
                      <div>
                        <span className="label">Original File Metadata</span>
                        <div>
                          {encryptedViewer.original_filename} (
                          {(encryptedViewer.file_extension || "FILE").toUpperCase()} ·{" "}
                          {formatBytes(encryptedViewer.original_file_size_bytes)})
                        </div>
                      </div>
                      <div>
                        <span className="label">Encrypted File Size &amp; Format</span>
                        <div>
                          {encryptedViewer.encrypted_file_format} ·{" "}
                          {encryptedViewer.encrypted_file_size_bytes != null
                            ? formatBytes(encryptedViewer.encrypted_file_size_bytes)
                            : "N/A"}
                        </div>
                      </div>
                      <div>
                        <span className="label">Encryption Algorithm &amp; Timestamp</span>
                        <div>
                          {encryptedViewer.encryption_algorithm} ·{" "}
                          {encryptedViewer.encryption_timestamp
                            ? new Date(encryptedViewer.encryption_timestamp).toLocaleString()
                            : "—"}
                        </div>
                      </div>
                      <div>
                        <span className="label">Encrypted File SHA-256</span>
                        <div className="mono hash-break">
                          {encryptedViewer.encrypted_sha256 || "—"}
                        </div>
                      </div>
                      <div>
                        <span className="label">Encryption Nonce &amp; GCM Auth Tag</span>
                        <div className="mono hash-break">
                          Nonce: {encryptedViewer.encryption_nonce || "—"}
                          <br />
                          Tag (Hex): {encryptedViewer.gcm_auth_tag_hex || "—"}
                        </div>
                      </div>
                      <div>
                        <span className="label">Recipient Key ID &amp; Exact Version</span>
                        <div className="mono">
                          {encryptedViewer.key_code || encryptedViewer.key_id || "—"} (v
                          {encryptedViewer.key_version})
                        </div>
                        <div className="mono small hash-break">
                          FP: {encryptedViewer.recipient_key_fingerprint}
                        </div>
                      </div>
                      <div>
                        <span className="label">Key Envelope (Public Metadata Only)</span>
                        <div className="small">Algorithm: {encryptedViewer.key_wrap_algorithm}</div>
                        <div className="mono small hash-break">
                          AAD: {encryptedViewer.envelope_aad}
                        </div>
                      </div>
                    </div>

                    <div className="stack">
                      <div className="section-head">
                        <h4>
                          Ciphertext Preview (
                          {viewerPreviewMode === "hex" ? "Hexadecimal" : "Base64"})
                        </h4>
                        <div className="inline-actions">
                          <button
                            type="button"
                            className={`btn small ${viewerPreviewMode === "hex" ? "primary" : "secondary"
                              }`}
                            onClick={() => setViewerPreviewMode("hex")}
                          >
                            Hex
                          </button>
                          <button
                            type="button"
                            className={`btn small ${viewerPreviewMode === "base64" ? "primary" : "secondary"
                              }`}
                            onClick={() => setViewerPreviewMode("base64")}
                          >
                            Base64
                          </button>
                        </div>
                      </div>
                      <pre
                        className="mono small"
                        style={{
                          padding: "0.75rem",
                          background: "#EAF5FF",
                          border: "1px solid #C9E2F8",
                          borderRadius: "8px",
                          maxHeight: "180px",
                          overflow: "auto",
                          wordBreak: "break-all",
                          whiteSpace: "pre-wrap",
                        }}
                      >
                        {viewerPreviewMode === "hex"
                          ? encryptedViewer.ciphertext_preview_hex || "Unavailable"
                          : encryptedViewer.ciphertext_preview_b64 || "Unavailable"}
                      </pre>
                    </div>

                    <div className="inline-actions">
                      <button
                        type="button"
                        className="btn secondary"
                        onClick={() =>
                          void handleDownloadEncryptedArtifact(
                            encryptedViewer.document_id,
                            encryptedViewer.document_code
                          )
                        }
                        disabled={downloadingDocId === encryptedViewer.document_id}
                      >
                        Download Encrypted Artifact (.enc)
                      </button>
                      <button
                        type="button"
                        className="btn secondary"
                        onClick={() =>
                          void handleDownloadEncryptedReportPdf(
                            encryptedViewer.document_id,
                            encryptedViewer.document_code,
                            encryptedViewer.title
                          )
                        }
                        disabled={downloadingDocId === encryptedViewer.document_id}
                      >
                        Download Encrypted Data Report (.pdf)
                      </button>
                      <button
                        type="button"
                        className="btn secondary"
                        onClick={() => void handleOpenEncryptedViewer(encryptedViewer.document_id)}
                      >
                        Re-verify Integrity
                      </button>
                      <button
                        type="button"
                        className="btn primary"
                        onClick={() => {
                          const targetDoc = documents.find(
                            (d) => d.id === encryptedViewer.document_id
                          );
                          if (targetDoc) void handleDecryptOnline(targetDoc);
                        }}
                        disabled={busyDocId === encryptedViewer.document_id}
                      >
                        {busyDocId === encryptedViewer.document_id
                          ? "Authenticating & Decrypting..."
                          : "Decrypt & View"}
                      </button>
                    </div>
                  </div>
                )}
              </section>
            )}
          </div>
        )}

        {activeSection === "download" && (
          <div className="dashboard-grid">
            {renderSectionDecryptedPreview("download")}
            <section className="card span-full">
              <div className="kpi-row">
                <div className="kpi">
                  <span className="kpi-label">Available Encrypted Packages</span>
                  <strong className="kpi-value">{documents.length}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Cached Locally</span>
                  <strong className="kpi-value">{cachedPackages.length}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Local Key Vault</span>
                  <strong className="kpi-value">
                    {hasLocalKeys ? "Ready" : "Not Provisioned"}
                  </strong>
                </div>
              </div>
            </section>

            {isOnline && (
              <section className="card span-full">
                <div className="section-head">
                  <div>
                    <h3>Secure Package Download &amp; Integrity Verification</h3>
                    <p className="muted">
                      Download encrypted packages, verify ciphertext SHA-256 and envelope
                      authenticity, and decrypt locally using the exact historical key.
                    </p>
                  </div>
                </div>
                {documents.length === 0 ? (
                  <p className="muted">No encrypted packages available for download.</p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Document ID</th>
                          <th>Package &amp; Key</th>
                          <th>Download / Verification Status</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {documents.map((doc) => {
                          const dlStatus = downloadStatusMap[doc.id];
                          return (
                            <tr key={doc.id}>
                              <td>
                                <code>{doc.document_code}</code>
                              </td>
                              <td>
                                <div>{doc.title}</div>
                                <div className="muted small">
                                  {doc.original_filename} ·{" "}
                                  {doc.key_code
                                    ? `${doc.key_code} v${doc.key_version ?? 1}`
                                    : `v${doc.key_version ?? 1}`}
                                </div>
                              </td>
                              <td>
                                <span
                                  className={`status-tag ${dlStatus?.status === "VERIFIED"
                                      ? "verified"
                                      : dlStatus?.status === "FAILED"
                                        ? "tampered"
                                        : cachedIds.has(doc.id)
                                          ? "verified"
                                          : "unverified"
                                    }`}
                                >
                                  {dlStatus?.status ||
                                    (cachedIds.has(doc.id) ? "CACHED OFFLINE" : "NOT DOWNLOADED")}
                                </span>
                                {dlStatus?.message && (
                                  <div className="muted small">{dlStatus.message}</div>
                                )}
                              </td>
                              <td className="actions-cell">
                                <button
                                  type="button"
                                  className="btn small secondary"
                                  onClick={() => void handleDownloadForOffline(doc)}
                                  disabled={downloadingDocId === doc.id}
                                >
                                  {downloadingDocId === doc.id
                                    ? "Downloading..."
                                    : cachedIds.has(doc.id)
                                      ? "Re-download Package"
                                      : "Download Package"}
                                </button>
                                <button
                                  type="button"
                                  className="btn small secondary"
                                  onClick={() => void handleVerifyPackageAuthenticity(doc)}
                                  disabled={downloadingDocId === doc.id}
                                >
                                  Verify Integrity
                                </button>
                                <button
                                  type="button"
                                  className="btn small primary"
                                  onClick={() => void handleDecryptOnline(doc)}
                                  disabled={busyDocId === doc.id}
                                >
                                  {busyDocId === doc.id ? "Decrypting..." : "Decrypt & Verify"}
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}

            <section className="card span-full">
              <h3>Cached Encrypted Packages ({cachedPackages.length})</h3>
              {cachedPackages.length === 0 ? (
                <p className="muted">
                  No encrypted packages cached locally. Download an assigned document while online.
                </p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Document ID</th>
                        <th>Title</th>
                        <th>Cached Size</th>
                        <th>Cached At</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cachedPackages.map((rec) => (
                        <tr key={rec.cacheKey}>
                          <td>
                            <code>{rec.documentCode}</code>
                          </td>
                          <td>
                            <div>{rec.title}</div>
                            <span className="muted">{rec.originalFilename}</span>
                          </td>
                          <td>{formatBytes(rec.cachedByteSize)}</td>
                          <td>{new Date(rec.cachedAt).toLocaleString()}</td>
                          <td className="actions-cell">
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() =>
                                void handleDownloadEncryptedReportPdf(
                                  rec.documentId,
                                  rec.documentCode,
                                  rec.title
                                )
                              }
                              disabled={downloadingDocId === rec.documentId}
                            >
                              Download Encrypted Data Report (.pdf)
                            </button>
                            <button
                              type="button"
                              className="btn small primary"
                              onClick={() => void handleDecryptCached(rec)}
                              disabled={busyDocId === rec.documentId}
                            >
                              {busyDocId === rec.documentId ? "Decrypting..." : "Decrypt Offline"}
                            </button>
                            <button
                              type="button"
                              className="btn small danger"
                              onClick={() => void handleRemoveCached(rec.documentId)}
                            >
                              Remove
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        )}

        {activeSection === "profile" && (
          <div className="stack">
            <ProfileSettingsSection
              user={user}
              onUserUpdated={(updated) => {
                onUserUpdated?.(updated);
                void loadOnlineData();
              }}
            />
            <div className="dashboard-grid">
              <section className="card">
                <h3>Recipient Profile Summary</h3>
                <div className="detail-grid">
                  <div>
                    <span className="muted">Full Name</span>
                    <div>
                      <strong>{profile?.full_name ?? user.full_name}</strong>
                    </div>
                  </div>
                  <div>
                    <span className="muted">Recipient ID</span>
                    <div>
                      <code>{profile?.recipient_code ?? recCode}</code>
                    </div>
                  </div>
                  <div>
                    <span className="muted">Login ID (Username)</span>
                    <div>
                      <code>{profile?.username ?? user.username}</code>
                    </div>
                  </div>
                  <div>
                    <span className="muted">Contact Email</span>
                    <div>{profile?.email ?? user.email ?? "Not configured"}</div>
                  </div>
                  <div>
                    <span className="muted">Assigned Vessel / Unit</span>
                    <div>{profile?.vessel_or_unit ?? user.vessel_or_unit ?? "Unassigned"}</div>
                  </div>
                </div>
              </section>

              <section className="card">
                <h3>Account &amp; Registered Devices</h3>
                <div className="detail-grid" style={{ marginBottom: "1rem" }}>
                  <div>
                    <span className="muted">Account Status</span>
                    <div>
                      <span
                        className={`status-tag ${(
                          profile?.status ?? user.status
                        ).toLowerCase()}`}
                      >
                        {profile?.status ?? user.status}
                      </span>
                    </div>
                  </div>
                  <div>
                    <span className="muted">Last Login</span>
                    <div>
                      {profile?.last_login_at
                        ? new Date(profile.last_login_at).toLocaleString()
                        : "Current Session"}
                    </div>
                  </div>
                  <div>
                    <span className="muted">Current Device ID</span>
                    <div className="mono-break">
                      <code>{deviceIdentifier}</code>
                    </div>
                  </div>
                </div>

                {profile && profile.devices.length > 0 && (
                  <>
                    <h4>Registered Devices ({profile.devices.length})</h4>
                    <ul className="activity-list">
                      {profile.devices.map((dev) => (
                        <li key={dev.id}>
                          <span>
                            <strong>{dev.device_name}</strong> ({dev.platform})
                          </span>
                          <span className="muted">
                            {dev.is_active ? "Active" : "Revoked"} •{" "}
                            {new Date(dev.last_seen_at).toLocaleString()}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </section>
            </div>
          </div>
        )}

        {activeSection === "offline" && (
          <MobileSubsectionPager
            storageKey="pg_recipient_sub_offline"
            desktopClassName="dashboard-grid"
            items={[
              {
                id: "key_protection",
                label: "Device Key Protection",
                render: () => (
                  <section className="card">
              <h3>Device Key Protection ({keyVault.getStorageBackend()})</h3>
              <p className="muted">
                Private keys are protected by Android Keystore on native Android or WebCrypto
                non-extractable wrapping in IndexedDB on web.
              </p>
              <div className="stack">
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => void handleGenerateClientKeys()}
                  disabled={registeringKey || !isOnline}
                >
                  {registeringKey
                    ? "Generating & Registering..."
                    : "Generate & Register Device Keypair"}
                </button>
                <div className="field">
                  <span>Or Import X25519 Private Key (Base64)</span>
                  <input
                    type="password"
                    value={keyInput}
                    onChange={(e) => setKeyInput(e.target.value)}
                    placeholder="Paste Base64 X25519 private key"
                  />
                </div>
                <button
                  type="button"
                  className="btn secondary"
                  onClick={() => void handleSaveManualPrivateKey()}
                  disabled={!keyInput.trim()}
                >
                  Protect Key in Local Vault
                </button>
              </div>
            </section>
                ),
              },
              {
                id: "cache_overview",
                label: "Cache & Storage Overview",
                render: () => (
                  <section className="card">
              <h3>Cache &amp; Storage Overview</h3>
              <div className="detail-grid">
                <div>
                  <span className="muted">Storage Engine</span>
                  <div>
                    <code>{offlineStore.getStorageEngineName()}</code>
                  </div>
                </div>
                <div>
                  <span className="muted">Cached Encrypted Packages</span>
                  <div>{cachedPackages.length}</div>
                </div>
                <div>
                  <span className="muted">Cache Storage Used</span>
                  <div>{formatBytes(cachedBytes)}</div>
                </div>
              </div>
            </section>
                ),
              },
              {
                id: "offline_backup",
                label: "Encrypted Offline Backup & Sync",
                render: () => (
                  <div className="stack">
                    <OfflineSyncSection role="RECIPIENT" ownerCode={recCode} />
                    <section className="card span-full">
              <h3>Disaster Recovery: Encrypted Offline Backup &amp; Restore</h3>
              <p className="muted">
                Exports encrypted document packages, signed receipts, and sequence counters
                protected with PBKDF2-HMAC-SHA256 + AES-256-GCM. Private keys are never exported.
              </p>
              {backupFeedback && <div className="alert success">{backupFeedback}</div>}
              <div className="grid-two">
                <label className="field">
                  <span>Backup Passphrase (min 8 chars)</span>
                  <input
                    type="password"
                    value={backupPassphrase}
                    onChange={(e) => setBackupPassphrase(e.target.value)}
                    placeholder="Enter strong passphrase"
                  />
                </label>
                <div
                  style={{
                    display: "flex",
                    gap: "0.75rem",
                    alignItems: "flex-end",
                    flexWrap: "wrap",
                  }}
                >
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => void handleExportBackup()}
                    disabled={backupPassphrase.length < 8}
                  >
                    Export Encrypted Backup
                  </button>
                  <label className="btn secondary" style={{ cursor: "pointer" }}>
                    Restore Backup
                    <input
                      type="file"
                      accept=".json,.mpgbackup.json"
                      style={{ display: "none" }}
                      onChange={(e) => void handleRestoreBackup(e.target.files?.[0] ?? null)}
                    />
                  </label>
                </div>
              </div>
            </section>
                  </div>
                ),
              },
            ]}
          />
        )}

        {activeSection === "verification" && (
          <section className="card stack">
            <h3>Document Verification Status</h3>
            <p className="muted">
              Verify document integrity and cryptographic signatures locally upon decryption.
            </p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Document ID</th>
                    <th>Title</th>
                    <th>Category</th>
                    <th>Encryption Algorithm</th>
                    <th>Document SHA-256</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {documents.map((doc) => (
                    <tr key={doc.id}>
                      <td className="mono">{doc.document_code}</td>
                      <td>{doc.title}</td>
                      <td>{doc.category || doc.document_type}</td>
                      <td>{doc.encryption_algorithm || "AES-256-GCM"}</td>
                      <td className="mono small">{doc.sha256_hash.slice(0, 18)}...</td>
                      <td>
                        <button
                          type="button"
                          className="btn small primary"
                          onClick={() => void handleDecryptOnline(doc)}
                          disabled={busyDocId === doc.id || !hasLocalKeys}
                        >
                          {busyDocId === doc.id ? "Verifying..." : "Decrypt & Verify"}
                        </button>
                      </td>
                    </tr>
                  ))}
                  {documents.length === 0 && (
                    <tr>
                      <td colSpan={6} className="muted">
                        No documents assigned to your account.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {activeSection === "keys" && (
          <div className="stack">
            <section className="card stack">
              <div className="section-header">
                <div>
                  <h3>My Public–Private Key ({keyVault.getStorageBackend()})</h3>
                  <p className="muted">
                    Generate your X25519 (key agreement) + Ed25519 (digital signature) keypair
                    locally. Your private key never leaves your device and is never sent to your
                    Organization Admin or stored in <code>localStorage</code>.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn primary"
                  disabled={registeringKey || !isOnline}
                  onClick={() => {
                    if (
                      hasLocalKeys &&
                      !window.confirm(
                        "You already have a local private key. Generating a new keypair will create a new key version; documents encrypted with older keys require your previous key backup. Continue?"
                      )
                    ) {
                      return;
                    }
                    void handleGenerateClientKeys();
                  }}
                >
                  {registeringKey
                    ? "Generating & Submitting..."
                    : hasLocalKeys
                      ? "Generate Replacement Keypair"
                      : "Generate & Submit Public Key"}
                </button>
              </div>

              <div className="alert info">
                <strong>Private Key Security &amp; Recovery Notice:</strong> On Web, private keys are
                wrapped with WebCrypto and stored in IndexedDB (not equivalent to hardware-backed
                Android Keystore). On Android, private keys are protected by{" "}
                <code>AndroidKeyStore</code>. Losing a non-exportable private key without an
                encrypted backup may make previously encrypted documents unrecoverable.
              </div>

              <div className="info-grid">
                <div>
                  <span className="label">Local Private Key Status</span>
                  <div>
                    <strong>{hasLocalKeys ? "Present in Secure Vault" : "Not Provisioned"}</strong>
                  </div>
                </div>
                <div>
                  <span className="label">Active Server Key ID</span>
                  <div className="mono">
                    {profile?.public_keys.find((k) => k.is_active)?.key_code || "Not Registered"}
                  </div>
                </div>
                <div>
                  <span className="label">Verification Status</span>
                  <div>
                    {profile?.public_keys.find((k) => k.is_active)?.verification_status || "Pending"}
                  </div>
                </div>
                <div>
                  <span className="label">Key Status</span>
                  <div>{profile?.public_keys.find((k) => k.is_active)?.key_status || "Pending"}</div>
                </div>
              </div>
            </section>

            <section className="card stack">
              <h3>My Key History ({keyHistory.length > 0 ? keyHistory.length : (profile?.public_keys.length ?? 0)})</h3>
              <p className="muted">
                Displays your registered key versions, verification status, lifecycle transitions,
                and associated documents. Private keys are never stored on or retrieved from the server.
              </p>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Key ID</th>
                      <th>Type &amp; Version</th>
                      <th>Public-Key Fingerprint</th>
                      <th>Lifecycle Timestamps</th>
                      <th>Verification</th>
                      <th>Key Status</th>
                      <th>Associated Documents</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(keyHistory.length > 0 ? keyHistory : []).map((k) => (
                      <tr key={k.id}>
                        <td className="mono">{k.key_code}</td>
                        <td>
                          <div>{k.key_type}</div>
                          <div className="muted small">v{k.key_version}</div>
                        </td>
                        <td className="mono small">{k.key_fingerprint.slice(0, 20)}...</td>
                        <td className="small">
                          <div>Reg: {new Date(k.created_at).toLocaleString()}</div>
                          {k.verified_at && <div>Verified: {new Date(k.verified_at).toLocaleString()}</div>}
                          {k.retired_at && <div>Retired: {new Date(k.retired_at).toLocaleString()}</div>}
                          {k.revoked_at && <div>Revoked: {new Date(k.revoked_at).toLocaleString()}</div>}
                          {k.compromised_at && (
                            <div className="text-danger">
                              Compromised: {new Date(k.compromised_at).toLocaleString()}
                            </div>
                          )}
                        </td>
                        <td>{k.verification_status}</td>
                        <td>
                          <span
                            className={`badge ${
                              k.assignment_status === "AVAILABLE" && k.key_status === "ACTIVE"
                                ? "active"
                                : k.assignment_status === "ASSIGNED" ||
                                    k.key_status === "PENDING_VERIFICATION" ||
                                    k.key_status === "RETIRED"
                                  ? "pending"
                                  : "revoked"
                            }`}
                          >
                            {k.assignment_status || k.key_status}
                          </span>
                          {(k.compromise_reason || k.revocation_reason || k.retirement_reason) && (
                            <div className="muted small">
                              {k.compromise_reason || k.revocation_reason || k.retirement_reason}
                            </div>
                          )}
                        </td>
                        <td className="small">
                          {k.associated_documents.length === 0 ? (
                            <span className="muted">None</span>
                          ) : (
                            <ul className="compact-list">
                              {k.associated_documents.map((doc) => (
                                <li key={`${k.id}-${doc.document_id}`}>
                                  <span className="mono">{doc.document_code}</span> — {doc.title}
                                </li>
                              ))}
                            </ul>
                          )}
                        </td>
                      </tr>
                    ))}
                    {keyHistory.length === 0 && (profile?.public_keys ?? []).map((k) => (
                      <tr key={k.id}>
                        <td className="mono">{k.key_code || k.id.slice(0, 8)}</td>
                        <td>
                          <div>{k.key_type || "X25519+Ed25519"}</div>
                          <div className="muted small">v{k.key_version ?? 1}</div>
                        </td>
                        <td className="mono small">{k.key_fingerprint}</td>
                        <td>{new Date(k.created_at).toLocaleString()}</td>
                        <td>{k.verification_status || (k.is_pop_verified ? "VERIFIED" : "PENDING")}</td>
                        <td>
                          <span
                            className={`badge ${k.key_status === "ACTIVE" || k.is_active ? "active" : "revoked"
                              }`}
                          >
                            {k.key_status || (k.is_active ? "ACTIVE" : "REVOKED")}
                          </span>
                        </td>
                        <td className="muted small">—</td>
                      </tr>
                    ))}
                    {keyHistory.length === 0 && (!profile || profile.public_keys.length === 0) && (
                      <tr>
                        <td colSpan={7} className="muted">
                          No public keys registered yet. Click &ldquo;Generate &amp; Submit Public
                          Key&rdquo; above.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {activeSection === "activity" && (
          <MobileSubsectionPager
            storageKey="pg_rec_sub_activity"
            items={[
              {
                id: "account_activity",
                label: "Account & Security Activity",
                render: () => (
                  <section className="card span-full">
                    <div className="section-head">
                      <div>
                        <h3>My Activity History ({serverActivity?.account_activity.length ?? 0})</h3>
                        <p className="muted">
                          Authenticated account, key lifecycle, synchronization, and security audit
                          history.
                        </p>
                      </div>
                      <button
                        type="button"
                        className="btn small secondary"
                        onClick={() => void loadOnlineData()}
                      >
                        Refresh
                      </button>
                    </div>
                    {!serverActivity || serverActivity.account_activity.length === 0 ? (
                      <p className="muted">No account or security activity recorded yet.</p>
                    ) : (
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Event</th>
                              <th>Description</th>
                              <th>Associated Document / Key</th>
                              <th>Status</th>
                              <th>Timestamp</th>
                            </tr>
                          </thead>
                          <tbody>
                            {serverActivity.account_activity.map((ev) => {
                              const info = describeActivityEvent(ev.action, ev.details_json || {});
                              return (
                                <tr key={ev.id}>
                                  <td>
                                    <div>
                                      <strong>{info.title}</strong>
                                    </div>
                                    <div className="mono small muted">{ev.action}</div>
                                  </td>
                                  <td className="small">{info.description}</td>
                                  <td className="mono small">
                                    {info.docRef && <div>Doc: {info.docRef}</div>}
                                    {info.keyRef && (
                                      <div>
                                        Key: {info.keyRef} {info.keyVer ? `(${info.keyVer})` : ""}
                                      </div>
                                    )}
                                    {!info.docRef && !info.keyRef && "—"}
                                  </td>
                                  <td>
                                    <span
                                      className={`badge ${info.statusVal === "ALERT" || info.statusVal === "FAILED"
                                          ? "revoked"
                                          : "active"
                                        }`}
                                    >
                                      {info.statusVal}
                                    </span>
                                  </td>
                                  <td>{new Date(ev.created_at).toLocaleString()}</td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>
                ),
              },
              {
                id: "receipt_queue",
                label: `Local Receipt Sync Queue (${receiptQueue.length})`,
                render: () => (
                  <section className="card span-full">
                    <div className="section-head">
                      <div>
                        <h3>Local Signed Receipt Sync Queue ({receiptQueue.length})</h3>
                        <p className="muted">
                          Pending/Retry: <strong>{queuedCount}</strong> • Synced:{" "}
                          <strong>{syncedCount}</strong> • Rejected:{" "}
                          <strong>{rejectedCount}</strong>
                        </p>
                      </div>
                      <button
                        type="button"
                        className="btn secondary"
                        onClick={() => void handleSyncReceipts(true)}
                        disabled={syncingReceipts || queuedCount === 0 || !isOnline}
                      >
                        {syncingReceipts ? "Syncing..." : `Sync / Retry Now (${queuedCount})`}
                      </button>
                    </div>
                    {syncSummaryMsg && <div className="alert success">{syncSummaryMsg}</div>}
                    {receiptQueue.length === 0 ? (
                      <p className="muted">No local receipts queued.</p>
                    ) : (
                      <ul className="activity-list">
                        {receiptQueue.map((item) => (
                          <li key={item.eventId}>
                            <div>
                              <strong>{item.documentCode}</strong> • Seq #
                              {item.receipt.device_sequence_no} •{" "}
                              {new Date(item.receipt.event_timestamp).toLocaleString()}
                              {item.conflictReason && (
                                <div className="muted">Conflict: {item.conflictReason}</div>
                              )}
                            </div>
                            <span
                              className={`status-tag ${item.syncStatus === "SYNCED_VERIFIED"
                                  ? "verified"
                                  : item.syncStatus === "REJECTED"
                                    ? "tampered"
                                    : "pending_enrollment"
                                }`}
                            >
                              {item.syncStatus}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>
                ),
              },
            ]}
          />
        )}

        {activeSection === "decryption" && (
          <div className="dashboard-grid">
            <section className="card span-full">
              <div className="section-head">
                <div>
                  <h3>
                    My Decryption History ({serverActivity?.decryption_history.length ?? 0})
                  </h3>
                  <p className="muted">
                    Genuine client-side decryption attempts, key versions used, ciphertext
                    integrity checks, and authentication verification outcomes.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn small secondary"
                  onClick={() => void loadOnlineData()}
                >
                  Refresh
                </button>
              </div>
              {!serverActivity || serverActivity.decryption_history.length === 0 ? (
                <p className="muted">No decryption attempts recorded yet.</p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Document</th>
                        <th>Recipient &amp; Distribution</th>
                        <th>Key Used</th>
                        <th>Result &amp; Failure Category</th>
                        <th>Integrity / Auth</th>
                        <th>Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {serverActivity.decryption_history.map((item) => (
                        <tr key={item.id}>
                          <td>
                            <div>{item.document_title || "Document"}</div>
                            <code className="small">{item.document_code || item.document_id}</code>
                          </td>
                          <td className="mono small">
                            <div>{item.recipient_id || recCode}</div>
                            {item.distribution_id && (
                              <div className="muted">Dist: {item.distribution_id.slice(0, 8)}</div>
                            )}
                          </td>
                          <td className="mono small">
                            {item.key_code
                              ? `${item.key_code} (v${item.key_version ?? 1})`
                              : item.key_version
                                ? `v${item.key_version}`
                                : "—"}
                          </td>
                          <td>
                            <span
                              className={`status-tag ${item.decryption_result === "SUCCESS" ? "verified" : "tampered"
                                }`}
                            >
                              {item.decryption_result}
                            </span>
                            {item.event_type && (
                              <div className="mono small muted">{item.event_type}</div>
                            )}
                            {item.failure_category && (
                              <div className="small text-danger">{item.failure_category}</div>
                            )}
                          </td>
                          <td className="small">
                            <div>
                              Ciphertext:{" "}
                              {item.ciphertext_integrity_verified ? "VERIFIED" : "FAILED / N/A"}
                            </div>
                            <div>
                              Auth Tag: {item.authentication_verified ? "VERIFIED" : "FAILED / N/A"}
                            </div>
                          </td>
                          <td>{new Date(item.event_timestamp).toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
