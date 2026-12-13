import { useCallback, useEffect, useState } from "react";
import { downloadService, type DownloadRoleFolder } from "../services/downloadService";
import type { DownloadHistoryRecord } from "../storage/offlineStore";

interface Props {
  ownerKey: string;
  roleFolder: DownloadRoleFolder;
  title: string;
  subtitle: string;
  onDownloadAgain?: (record: DownloadHistoryRecord) => Promise<void>;
  onOpenEncrypted?: (record: DownloadHistoryRecord) => Promise<void> | void;
  allowReports?: boolean;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function DownloadsManagerSection({
  ownerKey,
  roleFolder,
  title,
  subtitle,
  onDownloadAgain,
  onOpenEncrypted,
  allowReports = true,
}: Props) {
  const [search, setSearch] = useState("");
  const [activeCategory, setActiveCategory] = useState<"Encrypted" | "Decrypted" | "Verification_Reports">("Encrypted");
  const [records, setRecords] = useState<DownloadHistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await downloadService.listAndReconcileHistory(ownerKey);
      setRecords(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load download history.");
    } finally {
      setLoading(false);
    }
  }, [ownerKey]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleOpen(rec: DownloadHistoryRecord) {
    setError(null);
    setNotice(null);
    setBusyId(rec.id);
    try {
      if (rec.categoryFolder === "Encrypted") {
        if (!onOpenEncrypted) {
          throw new Error(
            "Encrypted packages must be decrypted inside ProvenanceGuard before viewing."
          );
        }
        await onOpenEncrypted(rec);
        return;
      }
      await downloadService.openDownloadedFile(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open downloaded file.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(rec: DownloadHistoryRecord) {
    setError(null);
    setNotice(null);
    setBusyId(rec.id);
    try {
      await downloadService.deleteDownloadedFile(rec);
      setNotice(`Deleted ${rec.filename} from downloads.`);
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete file.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleRetry(rec: DownloadHistoryRecord) {
    if (!onDownloadAgain) return;
    setError(null);
    setNotice(null);
    setBusyId(rec.id);
    try {
      await onDownloadAgain(rec);
      setNotice(`File saved successfully. Location: Download/ProvenanceGuard/${roleFolder}/${rec.categoryFolder}/`);
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed.");
    } finally {
      setBusyId(null);
    }
  }

  const encryptedRecords = records.filter((r) => r.categoryFolder === "Encrypted");
  const decryptedRecords = records.filter((r) => r.categoryFolder === "Decrypted");
  const reportRecords = records.filter(
    (r) => r.categoryFolder === "Verification_Reports" || r.categoryFolder === "Leak_Evidence"
  );
  const categoryList =
    activeCategory === "Encrypted"
      ? encryptedRecords
      : activeCategory === "Decrypted"
        ? decryptedRecords
        : reportRecords;

  const filtered = categoryList.filter((r) => {
    if (!search.trim()) return true;
    const q = search.trim().toLowerCase();
    return (
      r.filename.toLowerCase().includes(q) ||
      r.documentTitle.toLowerCase().includes(q) ||
      r.documentCode.toLowerCase().includes(q)
    );
  });

  return (
    <section className="card span-full stack">
      <div className="section-header">
        <div>
          <h2>{title}</h2>
          <p className="muted">{subtitle}</p>
        </div>
        <button type="button" className="btn small secondary" onClick={() => void loadHistory()}>
          Refresh &amp; Reconcile
        </button>
      </div>

      <div className="inline-actions" style={{ flexWrap: "wrap", gap: "0.4rem" }}>
        <button
          type="button"
          className={`btn small ${activeCategory === "Encrypted" ? "primary" : "secondary"}`}
          onClick={() => setActiveCategory("Encrypted")}
        >
          Encrypted Downloads ({encryptedRecords.length})
        </button>
        <button
          type="button"
          className={`btn small ${activeCategory === "Decrypted" ? "primary" : "secondary"}`}
          onClick={() => setActiveCategory("Decrypted")}
        >
          Decrypted Downloads ({decryptedRecords.length})
        </button>
        {allowReports && reportRecords.length > 0 && (
          <button
            type="button"
            className={`btn small ${activeCategory === "Verification_Reports" ? "primary" : "secondary"}`}
            onClick={() => setActiveCategory("Verification_Reports")}
          >
            Reports ({reportRecords.length})
          </button>
        )}
      </div>

      <div className="inline-actions">
        <input
          type="search"
          className="search-input"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search by document name or filename..."
        />
      </div>

      <div className="alert info small">
        Storage Folder:{" "}
        <span className="mono">
          Download/ProvenanceGuard/{activeCategory}/
        </span>{" "}
        {activeCategory === "Decrypted"
          ? "• Contains verified decrypted originals."
          : "• Encrypted .enc packages open securely inside ProvenanceGuard."}
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}
      {loading && <div className="muted">Checking downloaded files on device...</div>}

      {!loading && filtered.length === 0 ? (
        <p className="muted">
          No {activeCategory.toLowerCase().replace("_", " ")} saved yet ({categoryList.length} total).
        </p>
      ) : (
        <>
          <div className="downloads-mobile-list">
            {filtered.map((rec) => (
              <article key={rec.id} className="download-mobile-card">
                <div className="download-mobile-head">
                  <div>
                    <strong>{rec.filename}</strong>
                    <div className="muted small">
                      {rec.documentTitle} (<span className="mono">{rec.documentCode}</span>)
                    </div>
                  </div>
                  <span
                    className={`status-tag ${rec.status === "SAVED" ? "verified" : "tampered"}`}
                  >
                    {rec.status}
                  </span>
                </div>
                <div className="download-mobile-meta">
                  <span>
                    <span className="badge pending">{rec.categoryFolder}</span> &bull;{" "}
                    {rec.fileExtension} &bull; {formatBytes(rec.byteSize)}
                  </span>
                  <span>{new Date(rec.downloadedAt).toLocaleString()}</span>
                </div>
                <div className="mono small muted">{rec.storageLocation}</div>
                <div className="inline-actions">
                  <button
                    type="button"
                    className="btn small primary"
                    disabled={busyId === rec.id || rec.status === "MISSING"}
                    onClick={() => void handleOpen(rec)}
                  >
                    {rec.categoryFolder === "Encrypted" ? "Open Securely" : "Open"}
                  </button>
                  {onDownloadAgain && (
                    <button
                      type="button"
                      className="btn small secondary"
                      disabled={busyId === rec.id}
                      onClick={() => void handleRetry(rec)}
                    >
                      Download Again
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn small danger"
                    disabled={busyId === rec.id}
                    onClick={() => void handleDelete(rec)}
                  >
                    Delete
                  </button>
                </div>
              </article>
            ))}
          </div>

          <div className="table-wrap downloads-desktop-table">
            <table>
              <thead>
                <tr>
                  <th>Filename &amp; Document</th>
                  <th>Type &amp; Size</th>
                  <th>Storage Location</th>
                  <th>Status</th>
                  <th>Downloaded At</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((rec) => (
                  <tr key={rec.id}>
                    <td>
                      <div>
                        <strong>{rec.filename}</strong>
                      </div>
                      <div className="muted small">
                        {rec.documentTitle} (<span className="mono">{rec.documentCode}</span>)
                      </div>
                    </td>
                    <td>
                      <div>
                        <span className="badge pending">{rec.categoryFolder}</span>{" "}
                        {rec.fileExtension}
                      </div>
                      <div className="muted small">{formatBytes(rec.byteSize)}</div>
                    </td>
                    <td className="mono small">{rec.storageLocation}</td>
                    <td>
                      <span
                        className={`status-tag ${
                          rec.status === "SAVED" ? "verified" : "tampered"
                        }`}
                      >
                        {rec.status}
                      </span>
                    </td>
                    <td className="small">{new Date(rec.downloadedAt).toLocaleString()}</td>
                    <td className="actions-cell">
                      <button
                        type="button"
                        className="btn small primary"
                        disabled={busyId === rec.id || rec.status === "MISSING"}
                        onClick={() => void handleOpen(rec)}
                      >
                        {rec.categoryFolder === "Encrypted" ? "Open Securely" : "Open"}
                      </button>
                      {onDownloadAgain && (
                        <button
                          type="button"
                          className="btn small secondary"
                          disabled={busyId === rec.id}
                          onClick={() => void handleRetry(rec)}
                        >
                          Download Again
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn small danger"
                        disabled={busyId === rec.id}
                        onClick={() => void handleDelete(rec)}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
