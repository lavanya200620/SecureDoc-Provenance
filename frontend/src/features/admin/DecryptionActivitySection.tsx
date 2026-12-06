import { useCallback, useEffect, useState } from "react";
import { ApiError, adminApi } from "../../services/api";

type ActivityResponse = Awaited<ReturnType<typeof adminApi.getDecryptionActivity>>;
type EventItem = ActivityResponse["events"][number];

export function DecryptionActivitySection() {
  const [data, setData] = useState<ActivityResponse | null>(null);
  const [q, setQ] = useState("");
  const [resultFilter, setResultFilter] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<EventItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await adminApi.getDecryptionActivity({
        q: q.trim() || undefined,
        result: resultFilter || undefined,
        suspicious_only: suspiciousOnly,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load decryption activity.");
    } finally {
      setLoading(false);
    }
  }, [dateFrom, dateTo, q, resultFilter, suspiciousOnly]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleExport(kind: "csv" | "pdf") {
    try {
      const blob =
        kind === "csv"
          ? await adminApi.exportDecryptionActivityCsv({
              q: q.trim() || undefined,
              result: resultFilter || undefined,
            })
          : await adminApi.exportDecryptionActivityPdf({
              q: q.trim() || undefined,
              result: resultFilter || undefined,
            });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `decryption-activity-report.${kind}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to export ${kind.toUpperCase()}.`);
    }
  }

  const summary = data?.summary;
  const events = data?.events ?? [];

  return (
    <div className="stack">
      <section className="card stack">
        <div className="section-header">
          <div>
            <h2>Decryption Activity &amp; Key Tracking</h2>
            <p className="muted">
              Organization-isolated audit of every online and offline decryption attempt, key
              version, signed receipt, and suspicious failure.
            </p>
          </div>
          <div className="inline-actions">
            <button type="button" className="btn small secondary" onClick={() => void handleExport("csv")}>
              Export CSV
            </button>
            <button type="button" className="btn small primary" onClick={() => void handleExport("pdf")}>
              Export PDF Evidence
            </button>
          </div>
        </div>

        {summary && (
          <div className="stats-grid">
            <div className="stat-box">
              <div className="stat-label">Total Decryptions</div>
              <div className="stat-value">{summary.total_decryptions}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Successful</div>
              <div className="stat-value">{summary.successful_decryptions}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Failed Attempts</div>
              <div className="stat-value">{summary.failed_attempts}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Unique Recipients</div>
              <div className="stat-value">{summary.unique_recipients}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Documents Accessed</div>
              <div className="stat-value">{summary.documents_accessed}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Suspicious Events</div>
              <div className="stat-value">{summary.suspicious_events}</div>
            </div>
          </div>
        )}

        <div className="grid-two">
          <input
            type="search"
            className="search-input"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search recipient, document, or Key ID..."
          />
          <select value={resultFilter} onChange={(e) => setResultFilter(e.target.value)}>
            <option value="">All Outcomes</option>
            <option value="SUCCESS">SUCCESS</option>
            <option value="FAILED">FAILED</option>
            <option value="INVALID_AUTH_TAG">INVALID_AUTH_TAG</option>
            <option value="EXPIRED">EXPIRED</option>
            <option value="REVOKED">REVOKED</option>
            <option value="ATTEMPT_LIMIT_EXCEEDED">ATTEMPT_LIMIT_EXCEEDED</option>
          </select>
        </div>

        <div className="grid-two">
          <label className="field">
            <span>From Date</span>
            <input type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} />
          </label>
          <label className="field">
            <span>To Date</span>
            <input type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)} />
          </label>
        </div>

        <label className="inline-actions" style={{ cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={suspiciousOnly}
            onChange={(e) => setSuspiciousOnly(e.target.checked)}
          />
          <span>Show suspicious events only</span>
        </label>

        {error && <div className="alert error">{error}</div>}
        {loading && <p className="muted">Loading decryption tracking records...</p>}

        {!loading && events.length === 0 ? (
          <p className="muted">No decryption activity events match the current filter.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event / Receipt ID</th>
                  <th>Recipient</th>
                  <th>Document</th>
                  <th>Key &amp; Version</th>
                  <th>Result</th>
                  <th>Timestamp (UTC / Local)</th>
                  <th>Mode</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    style={{ cursor: "pointer" }}
                  >
                    <td className="mono small">
                      <div>{ev.event_id}</div>
                      {ev.is_suspicious && <span className="badge revoked">SUSPICIOUS</span>}
                    </td>
                    <td>
                      <div>{ev.recipient_name || "Unknown"}</div>
                      <div className="mono small">{ev.recipient_code || ev.recipient_id}</div>
                    </td>
                    <td>
                      <div>{ev.document_name || "Unknown"}</div>
                      <div className="mono small">{ev.document_code || ev.document_id}</div>
                    </td>
                    <td className="mono small">
                      {ev.key_code || ev.key_id || "N/A"} (v{ev.key_version ?? "?"})
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          ev.decryption_result === "SUCCESS" ? "active" : "revoked"
                        }`}
                      >
                        {ev.decryption_result}
                      </span>
                    </td>
                    <td className="small">
                      <div>{ev.decrypted_at_utc}</div>
                      <div className="muted">
                        {new Date(ev.decrypted_at_utc).toLocaleString()}
                      </div>
                    </td>
                    <td className="small">{ev.is_offline ? "Offline (Synced)" : "Online"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedEvent && (
        <section className="card stack">
          <div className="section-header">
            <h3>Decryption Evidence Detail — {selectedEvent.event_id}</h3>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setSelectedEvent(null)}
            >
              Close Detail
            </button>
          </div>
          <div className="info-grid">
            <div>
              <span className="label">Receipt ID</span>
              <div className="mono">{selectedEvent.receipt_id || "N/A (Failed/Blocked)"}</div>
            </div>
            <div>
              <span className="label">Key Fingerprint</span>
              <div className="mono hash-break">{selectedEvent.key_fingerprint || "N/A"}</div>
            </div>
            <div>
              <span className="label">Device Reference</span>
              <div className="mono">{selectedEvent.device_reference || "N/A"}</div>
            </div>
            <div>
              <span className="label">Plaintext SHA-256 Verified</span>
              <div>{selectedEvent.plaintext_sha256_verified ? "YES" : "NO"}</div>
            </div>
            <div>
              <span className="label">Receipt Signature Verified</span>
              <div>{selectedEvent.receipt_signature_verified ? "YES (Ed25519)" : "NO"}</div>
            </div>
            <div>
              <span className="label">Provenance Ledger Reference</span>
              <div className="mono">{selectedEvent.ledger_reference || "N/A"}</div>
            </div>
            <div>
              <span className="label">Synced At (UTC)</span>
              <div>{selectedEvent.synced_at_utc || "Real-Time Online"}</div>
            </div>
            {selectedEvent.failure_reason && (
              <div>
                <span className="label">Failure Reason</span>
                <div className="field-error">{selectedEvent.failure_reason}</div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
