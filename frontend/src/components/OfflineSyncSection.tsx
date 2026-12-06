import { useEffect, useState } from "react";
import { offlineEngine, type OfflineEncryptedDocRecord } from "../services/offlineEngine";
import { offlineStore } from "../storage/offlineStore";

interface Props {
  role: "ADMIN" | "RECIPIENT";
  ownerCode: string;
}

export function OfflineSyncSection({ role, ownerCode }: Props) {
  const [isOnline, setIsOnline] = useState(navigator.onLine);
  const [offlineDocs, setOfflineDocs] = useState<OfflineEncryptedDocRecord[]>([]);
  const [pendingReceipts, setPendingReceipts] = useState(0);
  const [syncing, setSyncing] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busyUpload, setBusyUpload] = useState(false);

  async function refresh() {
    const docs = await offlineEngine.listOfflineEncryptedDocs();
    setOfflineDocs(docs);
    if (role === "RECIPIENT" && ownerCode) {
      const q = await offlineStore.listReceipts(ownerCode);
      setPendingReceipts(q.filter((r) => r.syncStatus !== "SYNCED_VERIFIED").length);
    }
  }

  useEffect(() => {
    void refresh();
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, [ownerCode, role]);

  async function handleOfflineEncrypt() {
    if (!file) return;
    setBusyUpload(true);
    setSyncNotice(null);
    try {
      const rec = await offlineEngine.encryptDocumentLocally({
        title: title.trim() || file.name,
        file,
      });
      setTitle("");
      setFile(null);
      await refresh();
      setSyncNotice(
        `Document encrypted on-device with AES-256-GCM (${rec.documentCode}). SHA-256: ${rec.encryptedSha256.slice(0, 16)}...`
      );
    } finally {
      setBusyUpload(false);
    }
  }

  async function handleSyncNow() {
    setSyncing(true);
    setSyncNotice(null);
    try {
      if (role === "RECIPIENT" && ownerCode) {
        const res = await offlineEngine.syncPendingReceipts(ownerCode);
        setSyncNotice(
          `Sync complete: ${res.synced} receipt(s) synced, ${res.pending} pending, ${res.failed} retry queued.`
        );
      } else {
        setSyncNotice(
          isOnline
            ? "Connection online. Local SQLite vault is consistent."
            : "Device is offline. Records remain safely queued in SQLite."
        );
      }
      await refresh();
    } finally {
      setSyncing(false);
    }
  }

  return (
    <div className="stack">
      <section className="card stack">
        <div className="section-header">
          <div>
            <h2>Offline Operations &amp; Synchronization</h2>
            <p className="muted">
              On-device SQLite vault ({offlineStore.getStorageEngineName()}) + AES-256-GCM offline
              processing. Works without laptop backend or internet.
            </p>
          </div>
          <button
            type="button"
            className="btn small primary"
            disabled={syncing || !isOnline}
            onClick={() => void handleSyncNow()}
          >
            {syncing ? "Syncing..." : "Sync Now"}
          </button>
        </div>

        <div className="info-grid">
          <div>
            <span className="label">Network Status</span>
            <div>
              <span className={`badge ${isOnline ? "active" : "pending"}`}>
                {isOnline ? "ONLINE" : "OFFLINE MODE"}
              </span>
            </div>
          </div>
          <div>
            <span className="label">On-Device Encrypted Docs</span>
            <div>{offlineDocs.length}</div>
          </div>
          <div>
            <span className="label">Queued Offline Receipts</span>
            <div>{pendingReceipts}</div>
          </div>
        </div>

        {syncNotice && <div className="alert success">{syncNotice}</div>}
      </section>

      {role === "ADMIN" && (
        <section className="card stack">
          <h3>Offline Document Upload &amp; AES-256-GCM Encryption</h3>
          <p className="muted small">
            Encrypts files locally on-device using WebCrypto AES-256-GCM without contacting any
            server.
          </p>
          <div className="grid-two">
            <label className="field">
              <span>Document Title</span>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Offline Inspection Report"
              />
            </label>
            <label className="field">
              <span>Select File</span>
              <input
                type="file"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </label>
          </div>
          <button
            type="button"
            className="btn primary"
            disabled={!file || busyUpload}
            onClick={() => void handleOfflineEncrypt()}
          >
            {busyUpload ? "Encrypting Locally..." : "Encrypt & Store Offline"}
          </button>
        </section>
      )}

      {offlineDocs.length > 0 && (
        <section className="card stack">
          <h3>On-Device Encrypted Vault ({offlineDocs.length})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Title &amp; File</th>
                  <th>Encrypted SHA-256</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {offlineDocs.map((d) => (
                  <tr key={d.id}>
                    <td className="mono">{d.documentCode}</td>
                    <td>
                      <div>{d.title}</div>
                      <div className="muted small">{d.originalFilename}</div>
                    </td>
                    <td className="mono small">{d.encryptedSha256.slice(0, 20)}...</td>
                    <td>
                      <span className="badge pending">{d.syncStatus}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
