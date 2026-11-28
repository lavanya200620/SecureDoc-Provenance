import { useCallback, useEffect, useState } from "react";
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
  RecipientDocumentSummary,
  RecipientProfile,
} from "../../types/domain";

interface Props {
  user: AuthenticatedUser;
}

type RecipientSectionId = "documents" | "profile" | "offline" | "activity";

interface DecryptionFeedback {
  documentId: string;
  status: "SUCCESS" | "ERROR";
  message: string;
  derivativeSha256?: string;
  originalSha256?: string | null;
  watermarkStatus?: string;
  downloadUrl?: string;
  filename?: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function RecipientDashboardPage({ user }: Props) {
  const recCode = (user.recipient_code || user.id).toUpperCase();
  const deviceIdentifier = getOrCreateDeviceIdentifier();

  const [activeSection, setActiveSection] = useState<RecipientSectionId>("documents");
  const [isOnline, setIsOnline] = useState<boolean>(navigator.onLine);
  const [profile, setProfile] = useState<RecipientProfile | null>(null);
  const [documents, setDocuments] = useState<RecipientDocumentSummary[]>([]);
  const [serverActivity, setServerActivity] = useState<RecipientActivityResponse | null>(null);
  const [cachedPackages, setCachedPackages] = useState<CachedEncryptedPackageRecord[]>([]);
  const [receiptQueue, setReceiptQueue] = useState<DurableOfflineReceiptRecord[]>([]);
  const [hasLocalKeys, setHasLocalKeys] = useState<boolean>(false);
  const [lastSyncTime, setLastSyncTime] = useState<string | null>(null);

  const [keyInput, setKeyInput] = useState("");
  const [decryptFeedback, setDecryptFeedback] = useState<DecryptionFeedback | null>(null);
  const [busyDocId, setBusyDocId] = useState<string | null>(null);
  const [downloadingDocId, setDownloadingDocId] = useState<string | null>(null);
  const [registeringKey, setRegisteringKey] = useState(false);
  const [syncingReceipts, setSyncingReceipts] = useState(false);
  const [syncSummaryMsg, setSyncSummaryMsg] = useState<string | null>(null);
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [backupFeedback, setBackupFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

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
      const [prof, docs, act] = await Promise.all([
        recipientApi.getProfile(),
        recipientApi.listDocuments(),
        recipientApi.getActivity(),
      ]);
      setProfile(prof);
      setDocuments(docs);
      setServerActivity(act);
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
      await recipientApi.registerPublicKey(
        kp.signingPublicKey,
        kp.encryptionPublicKey,
        deviceIdentifier,
        popSig
      );
      await keyVault.savePrivateKeys(recCode, {
        x25519PrivateKey: kp.encryptionPrivateKey,
        ed25519PrivateKey: kp.signingPrivateKey,
      });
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

  async function decryptPackageCore(pkg: EncryptedDocumentPackage) {
    const bundle = await keyVault.loadPrivateKeys(recCode);
    if (!bundle?.x25519PrivateKey) {
      throw new Error(
        "Protected local private key not found on this device. Provision keys while online first."
      );
    }

    const result = await decryptDocumentPackageLocally(pkg, bundle.x25519PrivateKey);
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

    await loadLocalState();
    setDecryptFeedback({
      documentId: pkg.document_id,
      status: "SUCCESS",
      message: `Decrypted & verified locally.${receiptNote}`,
      derivativeSha256: result.actualSha256,
      originalSha256: pkg.original_sha256_hash ?? pkg.sha256_hash,
      watermarkStatus: pkg.watermark_status ?? "UNAVAILABLE",
      downloadUrl: url,
      filename: pkg.original_filename,
    });
  }

  async function handleDecryptCached(record: CachedEncryptedPackageRecord) {
    setBusyDocId(record.documentId);
    setDecryptFeedback(null);
    try {
      await decryptPackageCore(record.packageData);
    } catch (err) {
      setDecryptFeedback({
        documentId: record.documentId,
        status: "ERROR",
        message:
          err instanceof DecryptionFailure || err instanceof ApiError || err instanceof Error
            ? err.message
            : "Offline decryption failed.",
      });
    } finally {
      setBusyDocId(null);
    }
  }

  async function handleDecryptOnline(doc: RecipientDocumentSummary) {
    setBusyDocId(doc.id);
    setDecryptFeedback(null);
    try {
      const cached = await offlineStore.getCachedPackage(recCode, doc.id);
      const pkg = cached ? cached.packageData : await recipientApi.getDocumentPackage(doc.id);
      await decryptPackageCore(pkg);
    } catch (err) {
      setDecryptFeedback({
        documentId: doc.id,
        status: "ERROR",
        message:
          err instanceof DecryptionFailure || err instanceof ApiError || err instanceof Error
            ? err.message
            : "Decryption failed.",
      });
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

  return (
    <div className="dashboard-layout">
      <aside className="sidebar" aria-label="Recipient Navigation">
        <div className="sidebar-header">
          <div className="auth-badge recipient">Authorized Recipient</div>
          <div className="sidebar-user">{user.full_name}</div>
          <div className="muted">
            <code>{recCode}</code>
          </div>
        </div>
        <nav className="sidebar-nav">
          <button
            type="button"
            className={`nav-btn ${activeSection === "documents" ? "active" : ""}`}
            onClick={() => setActiveSection("documents")}
          >
            Assigned Documents &amp; Watermarks
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "profile" ? "active" : ""}`}
            onClick={() => setActiveSection("profile")}
          >
            Recipient Profile &amp; Account
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "offline" ? "active" : ""}`}
            onClick={() => setActiveSection("offline")}
          >
            Offline Vault &amp; Backups
          </button>
          <button
            type="button"
            className={`nav-btn ${activeSection === "activity" ? "active" : ""}`}
            onClick={() => setActiveSection("activity")}
          >
            Activity &amp; Decryption History
          </button>
        </nav>
        <div className="sidebar-footer">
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

        {decryptFeedback && (
          <section className="card" style={{ marginBottom: "1rem" }}>
            <div
              className={`alert ${decryptFeedback.status === "SUCCESS" ? "success" : "error"}`}
              style={{ marginBottom: 0 }}
            >
              <div>
                <strong>{decryptFeedback.message}</strong>
              </div>
              {decryptFeedback.derivativeSha256 && (
                <div className="mono-break">
                  Derivative SHA-256: <code>{decryptFeedback.derivativeSha256}</code>
                </div>
              )}
              {decryptFeedback.originalSha256 && (
                <div className="mono-break">
                  Original Document SHA-256: <code>{decryptFeedback.originalSha256}</code>{" "}
                  (Watermark: {decryptFeedback.watermarkStatus})
                </div>
              )}
              {decryptFeedback.downloadUrl && decryptFeedback.filename && (
                <div style={{ marginTop: "0.5rem" }}>
                  <a
                    className="btn small primary"
                    href={decryptFeedback.downloadUrl}
                    download={decryptFeedback.filename}
                  >
                    Open / Save Verified Document ({decryptFeedback.filename})
                  </a>
                </div>
              )}
            </div>
          </section>
        )}

        {activeSection === "documents" && (
          <div className="dashboard-grid">
            <section className="card span-full">
              <div className="kpi-row">
                <div className="kpi">
                  <span className="kpi-label">Assigned Encrypted Docs</span>
                  <strong className="kpi-value">{documents.length}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Cached Offline</span>
                  <strong className="kpi-value">{cachedPackages.length}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Protected Local Keys</span>
                  <strong className="kpi-value">
                    {hasLocalKeys ? "Ready" : "Not Provisioned"}
                  </strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Pending Offline Receipts</span>
                  <strong className="kpi-value">{queuedCount}</strong>
                </div>
              </div>
            </section>

            {isOnline && (
              <section className="card span-full">
                <h3>Assigned Maritime Documents &amp; Watermark Metadata ({documents.length})</h3>
                {documents.length === 0 ? (
                  <p className="muted">No encrypted documents assigned to you yet.</p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Document ID</th>
                          <th>Title &amp; File</th>
                          <th>Watermark Info</th>
                          <th>Offline Cache</th>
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
                              <span className="muted">{doc.original_filename}</span>
                            </td>
                            <td>
                              <span
                                className={`status-tag ${
                                  doc.watermark_status === "EMBEDDED" ? "verified" : "unverified"
                                }`}
                              >
                                {doc.watermark_status || "UNAVAILABLE"}
                              </span>
                              {doc.watermark_algorithm && doc.watermark_algorithm !== "NONE" && (
                                <div className="muted" style={{ fontSize: "0.78rem" }}>
                                  {doc.watermark_algorithm}
                                </div>
                              )}
                            </td>
                            <td>
                              <span
                                className={`status-tag ${
                                  cachedIds.has(doc.id) ? "verified" : "unverified"
                                }`}
                              >
                                {cachedIds.has(doc.id) ? "CACHED OFFLINE" : "ONLINE ONLY"}
                              </span>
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
                                  ? "Refresh Cache"
                                  : "Download Offline"}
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
                        ))}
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
          <div className="dashboard-grid">
            <section className="card">
              <h3>Recipient Profile</h3>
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
        )}

        {activeSection === "offline" && (
          <div className="dashboard-grid">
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
        )}

        {activeSection === "activity" && (
          <div className="dashboard-grid">
            <section className="card span-full">
              <div className="section-head">
                <div>
                  <h3>Local Signed Receipt Queue ({receiptQueue.length})</h3>
                  <p className="muted">
                    Pending/Retry: <strong>{queuedCount}</strong> • Synced:{" "}
                    <strong>{syncedCount}</strong> • Rejected: <strong>{rejectedCount}</strong>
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
                <p className="muted">No local receipts recorded yet.</p>
              ) : (
                <ul className="activity-list">
                  {receiptQueue.map((item) => (
                    <li key={item.eventId}>
                      <div>
                        <strong>{item.documentCode}</strong> • Seq #{item.receipt.device_sequence_no}{" "}
                        • {new Date(item.receipt.event_timestamp).toLocaleString()}
                        {item.conflictReason && (
                          <div className="muted">Conflict: {item.conflictReason}</div>
                        )}
                      </div>
                      <span
                        className={`status-tag ${
                          item.syncStatus === "SYNCED_VERIFIED"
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

            <section className="card span-full">
              <h3>
                Server-Verified Decryption History (
                {serverActivity?.decryption_history.length ?? 0})
              </h3>
              {!serverActivity || serverActivity.decryption_history.length === 0 ? (
                <p className="muted">No server-verified decryption receipts recorded yet.</p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Document</th>
                        <th>Device / Seq</th>
                        <th>Result</th>
                        <th>Signature</th>
                        <th>Client Time</th>
                        <th>Server Received</th>
                      </tr>
                    </thead>
                    <tbody>
                      {serverActivity.decryption_history.map((item) => (
                        <tr key={item.id}>
                          <td>
                            <div>{item.document_title}</div>
                            <code>{item.document_code}</code>
                          </td>
                          <td>
                            {item.device_name} (Seq #{item.device_sequence_no})
                          </td>
                          <td>{item.decryption_result}</td>
                          <td>
                            <span
                              className={`status-tag ${
                                item.signature_verified ? "verified" : "tampered"
                              }`}
                            >
                              {item.signature_verified ? "VALID" : "INVALID"}
                            </span>
                          </td>
                          <td>{new Date(item.event_timestamp).toLocaleString()}</td>
                          <td>{new Date(item.received_at).toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="card span-full">
              <h3>Account Security Activity ({serverActivity?.account_activity.length ?? 0})</h3>
              {!serverActivity || serverActivity.account_activity.length === 0 ? (
                <p className="muted">No account activity recorded.</p>
              ) : (
                <ul className="activity-list">
                  {serverActivity.account_activity.map((ev) => (
                    <li key={ev.id}>
                      <span className="badge">{ev.action}</span>
                      <span className="muted">{new Date(ev.created_at).toLocaleString()}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
