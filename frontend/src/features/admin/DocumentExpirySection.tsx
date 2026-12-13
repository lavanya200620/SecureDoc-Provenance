import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminApi, ApiError } from "../../services/api";
import { formatIstShort, istInputToUtcIso, utcIsoToIstInput } from "../../utils/timeIst";
import type {
  DocumentExpiryExtensionItem,
  DocumentExpiryOverviewItem,
} from "../../types/domain";

function formatRemaining(seconds: number | null, status: string): string {
  if (status === "REVOKED") return "Revoked";
  if (status === "NO_EXPIRY") return "No expiry set";
  if (status === "EXPIRED" || seconds === null || seconds <= 0) return "Expired";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h remaining`;
  if (hours > 0) return `${hours}h ${mins}m remaining`;
  return `${mins}m remaining`;
}

export function DocumentExpirySection() {
  const [items, setItems] = useState<DocumentExpiryOverviewItem[]>([]);
  const [selectedDoc, setSelectedDoc] = useState<DocumentExpiryOverviewItem | null>(null);
  const [history, setHistory] = useState<DocumentExpiryExtensionItem[]>([]);
  const [newExpiryLocal, setNewExpiryLocal] = useState("");
  const [reason, setReason] = useState("");
  const [revokeAccess, setRevokeAccess] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await adminApi.getExpiryOverview();
      setItems(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load expiry overview.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  async function selectDocument(doc: DocumentExpiryOverviewItem) {
    setSelectedDoc(doc);
    setRevokeAccess(doc.access_revoked);
    setReason("");
    setError(null);
    setNotice(null);
    if (doc.expires_at) {
      setNewExpiryLocal(utcIsoToIstInput(doc.expires_at));
    } else {
      const nextWeek = new Date(Date.now() + 7 * 86400 * 1000);
      setNewExpiryLocal(utcIsoToIstInput(nextWeek));
    }
    try {
      const hist = await adminApi.getDocumentExpiryHistory(doc.document_id);
      setHistory(hist);
    } catch {
      setHistory([]);
    }
  }

  async function handleUpdateExpiry(e: FormEvent) {
    e.preventDefault();
    if (!selectedDoc) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    const isoUtc = istInputToUtcIso(newExpiryLocal);
    if (!revokeAccess && (!isoUtc || Date.parse(isoUtc) <= Date.now())) {
      setError("Expiry date and time (IST) must be valid and in the future.");
      setSaving(false);
      return;
    }
    try {
      const res = await adminApi.updateDocumentExpiry(selectedDoc.document_id, {
        new_expires_at: isoUtc,
        reason: reason.trim() || "Admin expiry extension",
        revoke_access: revokeAccess,
      });
      setNotice(
        `Expiry policy updated for ${selectedDoc.document_code} (Signed Extension ID: ${res.extension_id.slice(0, 8)}).`
      );
      await loadOverview();
      const hist = await adminApi.getDocumentExpiryHistory(selectedDoc.document_id);
      setHistory(hist);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update expiry policy.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="card span-full stack">
      <div className="section-head">
        <div>
          <h3>Document Expiry Management (IST)</h3>
          <p className="muted">
            Assign, edit, and extend document access deadlines in Indian Standard Time (IST /
            Asia/Kolkata) with a cryptographically signed audit history. Expired documents are
            blocked on both backend and offline devices.
          </p>
        </div>
        <button type="button" className="btn secondary" onClick={() => void loadOverview()}>
          Refresh
        </button>
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}

      {loading ? (
        <p className="muted">Loading document expiry status...</p>
      ) : items.length === 0 ? (
        <p className="muted">No documents found in this organization.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Document</th>
                <th>Status</th>
                <th>Original Expiry (IST)</th>
                <th>Current Expiry (IST)</th>
                <th>Extensions</th>
                <th>Manage</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.document_id}>
                  <td>
                    <code>{item.document_code}</code>
                    <div className="small">{item.title}</div>
                  </td>
                  <td>
                    <span
                      className={`status-tag ${
                        item.status === "ACTIVE" || item.status === "NO_EXPIRY"
                          ? "verified"
                          : "tampered"
                      }`}
                    >
                      {item.status}
                    </span>
                    <div className="muted small">
                      {formatRemaining(item.remaining_seconds, item.status)}
                    </div>
                  </td>
                  <td className="small">
                    {item.original_expires_at ? formatIstShort(item.original_expires_at) : "—"}
                  </td>
                  <td className="small">
                    {item.expires_at ? formatIstShort(item.expires_at) : "Pending Admin Expiry"}
                  </td>
                  <td>{item.extension_count}</td>
                  <td>
                    <button
                      type="button"
                      className="btn small primary"
                      onClick={() => void selectDocument(item)}
                    >
                      {item.expires_at ? "Extend / Manage" : "Assign Expiry"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selectedDoc && (
        <div className="card stack" style={{ background: "#F8FBFF", border: "1px solid #C9E2F8" }}>
          <div className="section-head">
            <h4>
              Manage Expiry: {selectedDoc.title} (<code>{selectedDoc.document_code}</code>)
            </h4>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setSelectedDoc(null)}
            >
              Close
            </button>
          </div>
          <form onSubmit={handleUpdateExpiry} className="stack">
            <div className="grid-two">
              <label className="field">
                <span>New Expiry Date &amp; Time (IST &mdash; Asia/Kolkata)</span>
                <input
                  type="datetime-local"
                  required={!revokeAccess}
                  min={utcIsoToIstInput(new Date())}
                  value={newExpiryLocal}
                  onChange={(e) => setNewExpiryLocal(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Extension / Update Reason</span>
                <input
                  type="text"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="e.g. Voyage delayed by 72 hours"
                />
              </label>
            </div>
            <label className="inline-actions" style={{ alignItems: "center" }}>
              <input
                type="checkbox"
                checked={revokeAccess}
                onChange={(e) => setRevokeAccess(e.target.checked)}
              />
              <span>Revoke recipient access immediately</span>
            </label>
            <div className="inline-actions">
              <button type="submit" className="btn primary" disabled={saving}>
                {saving ? "Saving Signed Extension..." : "Save & Sign Expiry Policy"}
              </button>
            </div>
          </form>

          <h5>Signed Expiry Extension History ({history.length})</h5>
          {history.length === 0 ? (
            <p className="muted small">No expiry extensions recorded for this document yet.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Admin</th>
                    <th>Previous Expiry</th>
                    <th>New Expiry</th>
                    <th>Reason</th>
                    <th>HMAC Signature</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h) => (
                    <tr key={h.id}>
                      <td className="small">
                        {h.created_at ? formatIstShort(h.created_at) : "—"}
                      </td>
                      <td className="small">{h.extended_by_name}</td>
                      <td className="small">
                        {h.previous_expires_at ? formatIstShort(h.previous_expires_at) : "None"}
                      </td>
                      <td className="small">
                        {h.new_expires_at ? formatIstShort(h.new_expires_at) : "None"}
                      </td>
                      <td className="small">{h.reason || "—"}</td>
                      <td className="mono small">
                        {h.signature_hex ? `${h.signature_hex.slice(0, 16)}...` : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
