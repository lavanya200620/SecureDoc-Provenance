import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type { DocumentDistributionItem } from "../../types/domain";

export function DistributionHistorySection() {
  const [items, setItems] = useState<DocumentDistributionItem[]>([]);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const rows = await adminApi.listDistributions({
        q: query || undefined,
        distribution_status: statusFilter || undefined,
      });
      setItems(rows);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load distribution history.");
    } finally {
      setLoading(false);
    }
  }, [query, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const distributedCount = items.filter((i) => i.distribution_status === "DISTRIBUTED").length;
  const failedCount = items.filter((i) => i.distribution_status === "FAILED").length;
  const decryptedCount = items.filter((i) => i.decryption_status === "DECRYPTED").length;

  return (
    <div className="stack">
      <section className="card stack">
        <div className="section-header">
          <div>
            <h2>Document Distribution Tracking</h2>
            <p className="muted">
              Per-recipient distribution records with individual watermark IDs, derivative hashes,
              encrypted hashes, delivery status, and decryption status.
            </p>
          </div>
          <div className="inline-actions">
            <input
              type="search"
              className="search-input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by doc, recipient, watermark..."
            />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter distribution status"
            >
              <option value="">All Statuses</option>
              <option value="DISTRIBUTED">DISTRIBUTED</option>
              <option value="FAILED">FAILED</option>
            </select>
          </div>
        </div>

        <div className="stats-grid">
          <div className="stat-box">
            <div className="stat-label">Total Records</div>
            <div className="stat-value">{items.length}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Successfully Distributed</div>
            <div className="stat-value">{distributedCount}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Failed Distributions</div>
            <div className="stat-value">{failedCount}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Decrypted by Recipients</div>
            <div className="stat-value">{decryptedCount}</div>
          </div>
        </div>

        {error && <div className="alert error">{error}</div>}
        {loading && <div className="muted">Loading distribution history...</div>}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Document</th>
                <th>Recipient</th>
                <th>Watermark ID</th>
                <th>Derivative SHA-256</th>
                <th>Encrypted SHA-256</th>
                <th>Delivery Status</th>
                <th>Decryption</th>
                <th>Distributed At</th>
              </tr>
            </thead>
            <tbody>
              {items.map((d) => (
                <tr key={d.id}>
                  <td>
                    <div className="mono">{d.document_code}</div>
                    <div className="muted small">{d.document_title}</div>
                  </td>
                  <td>
                    <div>{d.recipient_name}</div>
                    <div className="mono small">{d.recipient_code}</div>
                  </td>
                  <td className="mono small">{d.watermark_id || "Not Assigned"}</td>
                  <td className="mono small">
                    {d.derivative_sha256 ? `${d.derivative_sha256.slice(0, 14)}...` : "N/A"}
                  </td>
                  <td className="mono small">
                    {d.encrypted_sha256 ? `${d.encrypted_sha256.slice(0, 14)}...` : "N/A"}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        d.distribution_status === "DISTRIBUTED" ? "active" : "revoked"
                      }`}
                    >
                      {d.distribution_status}
                    </span>
                    {d.failure_reason && <div className="muted small">{d.failure_reason}</div>}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        d.decryption_status === "DECRYPTED" ? "active" : "pending"
                      }`}
                    >
                      {d.decryption_status}
                    </span>
                  </td>
                  <td>{new Date(d.distributed_at).toLocaleString()}</td>
                </tr>
              ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted">
                    No document distributions recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
