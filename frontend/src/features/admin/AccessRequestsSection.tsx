import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type { DocumentAccessRequestItem } from "../../types/domain";
import { formatIst } from "../../utils/timeIst";

export function AccessRequestsSection() {
  const [items, setItems] = useState<DocumentAccessRequestItem[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [decisionReason, setDecisionReason] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadRequests = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await adminApi.listAccessRequests(statusFilter);
      setItems(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load access requests.");
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    void loadRequests();
  }, [loadRequests]);

  async function handleDecision(
    reqId: string,
    decision: "APPROVED" | "REJECTED" | "REVOKED"
  ) {
    setBusyId(reqId);
    setError(null);
    setNotice(null);
    try {
      await adminApi.decideAccessRequest(reqId, {
        decision,
        reason: decisionReason[reqId]?.trim() || undefined,
      });
      setNotice(`Access request ${decision.toLowerCase()} and recorded in the hash-chain ledger.`);
      await loadRequests();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to process decision.");
    } finally {
      setBusyId(null);
    }
  }

  const pendingCount = items.filter((i) => i.status === "PENDING").length;

  return (
    <section className="card span-full stack">
      <div className="section-header">
        <div>
          <h3>Document Access Permission Requests ({pendingCount} Pending)</h3>
          <p className="muted">
            Recipients must obtain document-specific and recipient-specific Admin approval before
            decrypting or viewing original plaintext documents.
          </p>
        </div>
        <button type="button" className="btn secondary" onClick={() => void loadRequests()}>
          Refresh
        </button>
      </div>

      <div className="inline-actions" style={{ flexWrap: "wrap", gap: "0.4rem" }}>
        {(["ALL", "PENDING", "APPROVED", "REJECTED", "REVOKED", "EXPIRED"] as const).map((st) => (
          <button
            key={st}
            type="button"
            className={`btn small ${statusFilter === st ? "primary" : "secondary"}`}
            onClick={() => setStatusFilter(st)}
          >
            {st}
          </button>
        ))}
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}
      {loading && <p className="muted">Loading permission requests...</p>}

      {!loading && items.length === 0 ? (
        <p className="muted">No document access permission requests found.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Requested (IST)</th>
                <th>Recipient</th>
                <th>Document</th>
                <th>Reason</th>
                <th>Status</th>
                <th>Decision / Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((req) => (
                <tr key={req.id}>
                  <td className="small">{req.requested_at_ist || formatIst(req.requested_at)}</td>
                  <td className="small">
                    <strong>{req.recipient_name}</strong>
                    <div className="mono muted">{req.recipient_code}</div>
                  </td>
                  <td className="small">
                    <code>{req.document_code}</code>
                    <div>{req.document_title}</div>
                  </td>
                  <td className="small">{req.reason || "—"}</td>
                  <td>
                    <span
                      className={`status-tag ${
                        req.status === "APPROVED"
                          ? "verified"
                          : req.status === "PENDING"
                            ? "unverified"
                            : "tampered"
                      }`}
                    >
                      {req.status}
                    </span>
                    {req.decided_at_ist && (
                      <div className="muted small" style={{ marginTop: "0.2rem" }}>
                        {req.decided_at_ist}
                      </div>
                    )}
                  </td>
                  <td>
                    {req.status === "PENDING" && (
                      <div className="stack" style={{ gap: "0.35rem" }}>
                        <input
                          type="text"
                          placeholder="Optional decision reason..."
                          value={decisionReason[req.id] || ""}
                          onChange={(e) =>
                            setDecisionReason((prev) => ({ ...prev, [req.id]: e.target.value }))
                          }
                        />
                        <div className="inline-actions" style={{ gap: "0.35rem" }}>
                          <button
                            type="button"
                            className="btn small primary"
                            disabled={busyId === req.id}
                            onClick={() => void handleDecision(req.id, "APPROVED")}
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            className="btn small danger"
                            disabled={busyId === req.id}
                            onClick={() => void handleDecision(req.id, "REJECTED")}
                          >
                            Reject
                          </button>
                        </div>
                      </div>
                    )}
                    {req.status === "APPROVED" && (
                      <button
                        type="button"
                        className="btn small danger"
                        disabled={busyId === req.id}
                        onClick={() => void handleDecision(req.id, "REVOKED")}
                      >
                        Revoke Approval
                      </button>
                    )}
                    {req.status !== "PENDING" && req.status !== "APPROVED" && (
                      <span className="muted small">
                        {req.decision_reason || req.decided_by_admin_name || "Completed"}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
