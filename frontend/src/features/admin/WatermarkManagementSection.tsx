import { useCallback, useEffect, useState } from "react";
import { ApiError, adminApi } from "../../services/api";
import type { WatermarkAssignment } from "../../types/domain";

export function WatermarkManagementSection() {
  const [items, setItems] = useState<WatermarkAssignment[]>([]);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [sortField, setSortField] = useState<"created_at" | "watermark_id" | "recipient_code">(
    "created_at"
  );
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(1);
  const pageSize = 10;
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadWatermarks = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await adminApi.listWatermarks({
        q: query || undefined,
        watermark_status: statusFilter || undefined,
      });
      setItems(res);
      setPage(1);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load watermark assignment records."
      );
    } finally {
      setLoading(false);
    }
  }, [query, statusFilter]);

  useEffect(() => {
    void loadWatermarks();
  }, [loadWatermarks]);

  const sorted = [...items].sort((a, b) => {
    const valA = a[sortField] || "";
    const valB = b[sortField] || "";
    return sortDir === "asc" ? valA.localeCompare(valB) : valB.localeCompare(valA);
  });

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const paged = sorted.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="card stack">
      <div className="section-header">
        <div>
          <h2>Watermark Management &amp; Assignment History</h2>
          <p className="muted">
            Every distributed recipient copy receives a unique cryptographic watermark bound to the
            Document ID and Recipient ID.
          </p>
        </div>
        <div className="inline-actions">
          <input
            type="search"
            className="search-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search Watermark ID, Doc ID, Recipient..."
          />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by watermark status"
          >
            <option value="">All Statuses</option>
            <option value="EMBEDDED">EMBEDDED</option>
            <option value="UNAVAILABLE">UNAVAILABLE</option>
          </select>
          <select
            value={`${sortField}:${sortDir}`}
            onChange={(e) => {
              const [f, d] = e.target.value.split(":") as [
                "created_at" | "watermark_id" | "recipient_code",
                "asc" | "desc",
              ];
              setSortField(f);
              setSortDir(d);
            }}
            aria-label="Sort watermark assignments"
          >
            <option value="created_at:desc">Newest First</option>
            <option value="created_at:asc">Oldest First</option>
            <option value="recipient_code:asc">Recipient ID (A-Z)</option>
            <option value="watermark_id:asc">Watermark ID (A-Z)</option>
          </select>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}
      {loading && <div className="muted">Loading watermark assignments...</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Watermark ID</th>
              <th>Document ID &amp; Name</th>
              <th>Recipient ID &amp; Name</th>
              <th>Algorithm</th>
              <th>File Reference</th>
              <th>Assignment Date</th>
              <th>Status</th>
              <th>Verification</th>
            </tr>
          </thead>
          <tbody>
            {paged.map((w) => (
              <tr key={w.id}>
                <td className="mono">{w.watermark_id}</td>
                <td>
                  <div className="mono">{w.document_code}</div>
                  <div className="muted small">{w.document_title}</div>
                </td>
                <td>
                  <div className="mono">{w.recipient_code}</div>
                  <div className="muted small">{w.recipient_name}</div>
                </td>
                <td>{w.algorithm}</td>
                <td className="mono small">{w.file_reference}</td>
                <td>{new Date(w.created_at).toLocaleString()}</td>
                <td>
                  <span
                    className={`badge ${w.watermark_status === "EMBEDDED" ? "active" : "pending"}`}
                  >
                    {w.watermark_status}
                  </span>
                </td>
                <td>
                  <span
                    className={`badge ${
                      w.verification_status === "VERIFIED" ? "active" : "pending"
                    }`}
                  >
                    {w.verification_status}
                  </span>
                </td>
              </tr>
            ))}
            {!loading && paged.length === 0 && (
              <tr>
                <td colSpan={8} className="muted">
                  No watermark assignments recorded yet. Encrypt and distribute a document to
                  generate recipient-specific watermarks.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {sorted.length > pageSize && (
        <div className="pagination-bar">
          <button
            type="button"
            className="btn small secondary"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
          >
            Previous
          </button>
          <span className="muted small">
            Page {page} of {totalPages} ({sorted.length} records)
          </span>
          <button
            type="button"
            className="btn small secondary"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
          >
            Next
          </button>
        </div>
      )}
    </div>
  );
}
