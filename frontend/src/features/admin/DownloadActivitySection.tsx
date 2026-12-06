import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type { DownloadActivityResponse } from "../../types/domain";
import { formatIst } from "../../utils/timeIst";

function formatBytes(bytes: number | null): string {
  if (!bytes || bytes <= 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function DownloadActivitySection() {
  const [data, setData] = useState<DownloadActivityResponse | null>(null);
  const [filterType, setFilterType] = useState<"ALL" | "ENCRYPTED" | "DECRYPTED">("ALL");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadActivity = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await adminApi.getDownloadActivity({
        download_type: filterType === "ALL" ? undefined : filterType,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        q: search.trim() || undefined,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load download activity.");
    } finally {
      setLoading(false);
    }
  }, [dateFrom, dateTo, filterType, search]);

  useEffect(() => {
    void loadActivity();
  }, [loadActivity]);

  return (
    <section className="card span-full stack">
      <div className="section-head">
        <div>
          <h3>Download Activity (Encrypted &amp; Decrypted)</h3>
          <p className="muted">
            Audit trail of every encrypted (.enc) and watermarked decrypted document downloaded by
            recipients in your organization.
          </p>
        </div>
        <button type="button" className="btn secondary" onClick={() => void loadActivity()}>
          Refresh
        </button>
      </div>

      {data && (
        <div className="kpi-grid">
          <div className="kpi">
            <span className="kpi-label">Total Downloads</span>
            <strong className="kpi-value">{data.total}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Encrypted (.enc)</span>
            <strong className="kpi-value">{data.encrypted_count}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Decrypted Originals</span>
            <strong className="kpi-value">{data.decrypted_count}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Successful</span>
            <strong className="kpi-value">{data.successful_count ?? data.total}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Failed</span>
            <strong className="kpi-value">{data.failed_count ?? 0}</strong>
          </div>
        </div>
      )}

      <div className="inline-actions" style={{ flexWrap: "wrap", gap: "0.4rem" }}>
        {(["ALL", "ENCRYPTED", "DECRYPTED"] as const).map((t) => (
          <button
            key={t}
            type="button"
            className={`btn small ${filterType === t ? "primary" : "secondary"}`}
            onClick={() => setFilterType(t)}
          >
            {t === "ALL" ? "All Downloads" : t === "ENCRYPTED" ? "Encrypted (.enc)" : "Decrypted"}
          </button>
        ))}
        <input
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
          aria-label="Date from"
        />
        <input
          type="date"
          value={dateTo}
          onChange={(e) => setDateTo(e.target.value)}
          aria-label="Date to"
        />
        <input
          type="search"
          className="search-input"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search recipient, document, filename, SHA-256..."
        />
      </div>

      {error && <div className="alert error">{error}</div>}
      {loading && <p className="muted">Loading download activity...</p>}

      {!loading && data && data.events.length === 0 ? (
        <p className="muted">No download activity recorded yet.</p>
      ) : (
        data && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time (IST)</th>
                  <th>Type &amp; Status</th>
                  <th>Recipient</th>
                  <th>Document</th>
                  <th>Filename &amp; Storage Path</th>
                  <th>Watermark / SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {data.events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="small">
                      {ev.timestamp_ist || formatIst(ev.created_at)}
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          ev.download_type === "DECRYPTED" ? "pending" : "active"
                        }`}
                      >
                        {ev.download_type}
                      </span>{" "}
                      <span
                        className={`status-tag ${
                          ev.save_status === "FAILED" ? "tampered" : "verified"
                        }`}
                      >
                        {ev.save_status || "SUCCESS"}
                      </span>
                    </td>
                    <td className="small">
                      <strong>{ev.recipient_name}</strong>
                      <div className="mono muted">{ev.recipient_code || ev.recipient_email}</div>
                    </td>
                    <td className="small">
                      <code>{ev.document_code}</code>
                      <div>{ev.document_title}</div>
                    </td>
                    <td className="small">
                      <div>
                        <strong>{ev.filename}</strong> ({formatBytes(ev.file_size_bytes)})
                      </div>
                      <div className="mono muted">{ev.storage_path || "—"}</div>
                    </td>
                    <td className="mono small">
                      {ev.watermark_id && <div>WM: {ev.watermark_id}</div>}
                      {ev.sha256_hash && <div>SHA: {ev.sha256_hash.slice(0, 16)}...</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}
    </section>
  );
}
