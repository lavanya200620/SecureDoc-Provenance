import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type {
  AdminKeyManagementItem,
  KeyDocumentMappingItem,
  KeySecurityIncidentItem,
} from "../../types/domain";

export function AdminKeyManagementSection() {
  const [keys, setKeys] = useState<AdminKeyManagementItem[]>([]);
  const [incidents, setIncidents] = useState<KeySecurityIncidentItem[]>([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedKey, setSelectedKey] = useState<AdminKeyManagementItem | null>(null);
  const [keyDocs, setKeyDocs] = useState<KeyDocumentMappingItem[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(false);

  const [compromiseTarget, setCompromiseTarget] = useState<AdminKeyManagementItem | null>(null);
  const [compromiseReason, setCompromiseReason] = useState("");
  const [confirmCompromise, setConfirmCompromise] = useState(false);

  const [retireTarget, setRetireTarget] = useState<AdminKeyManagementItem | null>(null);
  const [retireReason, setRetireReason] = useState("Planned key rotation / retirement");

  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [keyList, incList] = await Promise.all([
        adminApi.listRecipientKeys(),
        adminApi.listKeyIncidents(),
      ]);
      setKeys(keyList);
      setIncidents(incList);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load recipient public keys.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleInspectKey(key: AdminKeyManagementItem) {
    setSelectedKey(key);
    setLoadingDocs(true);
    setKeyDocs([]);
    try {
      const docs = await adminApi.listKeyDocuments(key.id);
      setKeyDocs(docs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load associated documents.");
    } finally {
      setLoadingDocs(false);
    }
  }

  async function handleVerify(keyId: string, decision: "VERIFIED" | "REJECTED") {
    setBusyId(keyId);
    setError(null);
    setNotice(null);
    try {
      const updated = await adminApi.verifyRecipientKey(keyId, decision);
      setNotice(`Key ${updated.key_code} marked as ${decision}.`);
      await loadData();
      if (selectedKey?.id === keyId) setSelectedKey(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Key verification action failed.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmRetire() {
    if (!retireTarget) return;
    setBusyId(retireTarget.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await adminApi.retireRecipientKey(
        retireTarget.id,
        retireReason.trim() || "Planned key rotation"
      );
      setNotice(`Key ${updated.key_code} (v${updated.key_version}) retired.`);
      setRetireTarget(null);
      await loadData();
      if (selectedKey?.id === updated.id) setSelectedKey(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to retire key.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleRevoke(keyId: string) {
    setBusyId(keyId);
    setError(null);
    setNotice(null);
    try {
      const updated = await adminApi.revokeRecipientKey(keyId, "Revoked by Organization Admin");
      setNotice(`Key ${updated.key_code} has been revoked.`);
      await loadData();
      if (selectedKey?.id === keyId) setSelectedKey(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke key.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleSubmitCompromise() {
    if (!compromiseTarget) return;
    if (!confirmCompromise || compromiseReason.trim().length < 5) {
      setError("Provide a compromise reason (at least 5 characters) and check confirmation.");
      return;
    }
    setBusyId(compromiseTarget.id);
    setError(null);
    setNotice(null);
    try {
      const incident = await adminApi.reportCompromisedKey(
        compromiseTarget.id,
        compromiseReason.trim()
      );
      setNotice(
        `Incident ${incident.incident_code} logged for ${incident.key_code}. Affected documents: ${incident.affected_document_count}.`
      );
      setCompromiseTarget(null);
      setCompromiseReason("");
      setConfirmCompromise(false);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to report compromised key.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleRedistributeIncident(incidentId: string) {
    setBusyId(incidentId);
    setError(null);
    setNotice(null);
    try {
      const res = await adminApi.redistributeKeyIncident(incidentId);
      setNotice(
        `Incident ${res.incident_code}: status ${res.redistribution_status} (redistributed: ${res.redistributed_document_ids.length}, skipped/requires re-upload: ${res.skipped_document_ids.length}).`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Redistribution failed.");
    } finally {
      setBusyId(null);
    }
  }

  const filtered = keys.filter((k) => {
    if (statusFilter && k.key_status !== statusFilter) return false;
    if (!search.trim()) return true;
    const q = search.trim().toLowerCase();
    return (
      k.recipient_name.toLowerCase().includes(q) ||
      k.recipient_code.toLowerCase().includes(q) ||
      k.key_code.toLowerCase().includes(q) ||
      k.key_fingerprint.toLowerCase().includes(q)
    );
  });

  return (
    <div className="stack">
      <section className="card stack">
        <div className="section-header">
          <div>
            <h2>Recipient Public Key Management</h2>
            <p className="muted">
              Verify, retire, revoke, or report compromised recipient public keys (X25519 + Ed25519).
              Private keys remain strictly on recipient devices and are never transmitted here.
            </p>
          </div>
          <div className="inline-actions">
            <input
              type="search"
              className="search-input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search Recipient, Key ID, Fingerprint..."
            />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter key status"
            >
              <option value="">All Key Statuses</option>
              <option value="ACTIVE">ACTIVE</option>
              <option value="PENDING_VERIFICATION">PENDING_VERIFICATION</option>
              <option value="RETIRED">RETIRED</option>
              <option value="REVOKED">REVOKED</option>
              <option value="COMPROMISED">COMPROMISED</option>
            </select>
          </div>
        </div>

        {error && <div className="alert error">{error}</div>}
        {notice && <div className="alert success">{notice}</div>}
        {loading && <div className="muted">Loading recipient public keys...</div>}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Recipient Name &amp; ID</th>
                <th>Key ID &amp; Version</th>
                <th>Public-Key Fingerprint</th>
                <th>Registered</th>
                <th>Distributions</th>
                <th>Verification</th>
                <th>Key Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((k) => (
                <tr key={k.id}>
                  <td>
                    <div>{k.recipient_name}</div>
                    <div className="mono small">{k.recipient_code}</div>
                  </td>
                  <td>
                    <div className="mono">{k.key_code}</div>
                    <div className="muted small">
                      v{k.key_version} · {k.key_type}
                    </div>
                  </td>
                  <td className="mono small">{k.key_fingerprint.slice(0, 16)}...</td>
                  <td>{new Date(k.created_at).toLocaleString()}</td>
                  <td>
                    <div>{k.distribution_count ?? 0} doc(s)</div>
                    {k.assigned_document_id && (
                      <div className="muted small">
                        Assigned: <span className="mono">{k.assigned_document_code || k.assigned_document_id}</span>
                        {k.assigned_at ? ` (${new Date(k.assigned_at).toLocaleDateString()})` : ""}
                      </div>
                    )}
                    {!k.assigned_document_id && k.last_distributed_at && (
                      <div className="muted small">
                        Last: {new Date(k.last_distributed_at).toLocaleDateString()}
                      </div>
                    )}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        k.verification_status === "VERIFIED"
                          ? "active"
                          : k.verification_status === "REJECTED"
                          ? "revoked"
                          : "pending"
                      }`}
                    >
                      {k.verification_status}
                    </span>
                  </td>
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
                  </td>
                  <td>
                    <div className="inline-actions">
                      <button
                        type="button"
                        className="btn small secondary"
                        onClick={() => void handleInspectKey(k)}
                      >
                        Details &amp; Docs
                      </button>
                      {k.key_status === "PENDING_VERIFICATION" && (
                        <>
                          <button
                            type="button"
                            className="btn small primary"
                            disabled={busyId === k.id}
                            onClick={() => void handleVerify(k.id, "VERIFIED")}
                          >
                            Verify
                          </button>
                          <button
                            type="button"
                            className="btn small danger"
                            disabled={busyId === k.id}
                            onClick={() => void handleVerify(k.id, "REJECTED")}
                          >
                            Reject
                          </button>
                        </>
                      )}
                      {k.key_status === "ACTIVE" && (
                        <button
                          type="button"
                          className="btn small secondary"
                          disabled={busyId === k.id}
                          onClick={() => {
                            setRetireTarget(k);
                            setRetireReason("Planned key rotation / retirement");
                          }}
                        >
                          Retire
                        </button>
                      )}
                      {k.key_status !== "REVOKED" && k.key_status !== "COMPROMISED" && (
                        <button
                          type="button"
                          className="btn small danger"
                          disabled={busyId === k.id}
                          onClick={() => void handleRevoke(k.id)}
                        >
                          Revoke
                        </button>
                      )}
                      {k.key_status !== "COMPROMISED" && (
                        <button
                          type="button"
                          className="btn small danger"
                          disabled={busyId === k.id}
                          onClick={() => {
                            setCompromiseTarget(k);
                            setCompromiseReason("");
                            setConfirmCompromise(false);
                          }}
                        >
                          Report Compromised
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted">
                    No public keys registered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {retireTarget && (
        <section className="card stack">
          <div className="section-header">
            <h3>
              Retire Key — <span className="mono">{retireTarget.key_code}</span> (v
              {retireTarget.key_version})
            </h3>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setRetireTarget(null)}
            >
              Cancel
            </button>
          </div>
          <p className="muted">
            Retiring marks this key inactive for future distributions while preserving all historical
            document mappings and audit records.
          </p>
          <label className="stack">
            <span className="label">Retirement Reason</span>
            <input
              type="text"
              value={retireReason}
              onChange={(e) => setRetireReason(e.target.value)}
            />
          </label>
          <div className="inline-actions">
            <button
              type="button"
              className="btn primary"
              disabled={busyId === retireTarget.id}
              onClick={() => void handleConfirmRetire()}
            >
              Confirm Retire Key
            </button>
          </div>
        </section>
      )}

      {compromiseTarget && (
        <section className="card stack">
          <div className="section-header">
            <h3>
              Report Compromised Key — <span className="mono">{compromiseTarget.key_code}</span> (v
              {compromiseTarget.key_version})
            </h3>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setCompromiseTarget(null)}
            >
              Cancel
            </button>
          </div>
          <div className="alert error">
            <strong>Security Limitation Notice:</strong> Previously decrypted files already held
            outside the system cannot be remotely un-decrypted after a private key is compromised.
            Marking this key COMPROMISED will immediately block future distributions, deactivate its
            envelopes, log an immutable security incident, and identify all affected documents for
            redistribution under a newly verified replacement key.
          </div>
          <label className="stack">
            <span className="label">Compromise Incident Reason</span>
            <input
              type="text"
              value={compromiseReason}
              onChange={(e) => setCompromiseReason(e.target.value)}
              placeholder="e.g., Recipient device stolen / suspected private key exposure"
            />
          </label>
          <label className="inline-actions">
            <input
              type="checkbox"
              checked={confirmCompromise}
              onChange={(e) => setConfirmCompromise(e.target.checked)}
            />
            <span>I confirm this key is compromised and should be permanently disabled.</span>
          </label>
          <div className="inline-actions">
            <button
              type="button"
              className="btn danger"
              disabled={busyId === compromiseTarget.id}
              onClick={() => void handleSubmitCompromise()}
            >
              Mark Key Compromised &amp; Log Incident
            </button>
          </div>
        </section>
      )}

      {selectedKey && (
        <section className="card stack">
          <div className="section-header">
            <h3>
              Public Key Details — <span className="mono">{selectedKey.key_code}</span> (v
              {selectedKey.key_version})
            </h3>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setSelectedKey(null)}
            >
              Close
            </button>
          </div>
          <div className="info-grid">
            <div>
              <span className="label">Recipient</span>
              <div>
                {selectedKey.recipient_name} ({selectedKey.recipient_code})
              </div>
            </div>
            <div>
              <span className="label">Status</span>
              <div>
                {selectedKey.key_status} · {selectedKey.verification_status}
              </div>
            </div>
            <div>
              <span className="label">Proof-of-Possession</span>
              <div>{selectedKey.is_pop_verified ? "YES (Ed25519 PoP)" : "NO"}</div>
            </div>
            <div>
              <span className="label">Full SHA-256 Fingerprint</span>
              <div className="mono hash-break">{selectedKey.key_fingerprint}</div>
            </div>
            <div>
              <span className="label">X25519 Encryption Public Key</span>
              <div className="mono hash-break">{selectedKey.encryption_public_key}</div>
            </div>
            <div>
              <span className="label">Ed25519 Signing Public Key</span>
              <div className="mono hash-break">{selectedKey.signing_public_key}</div>
            </div>
            {selectedKey.retirement_reason && (
              <div>
                <span className="label">Retirement Reason</span>
                <div>{selectedKey.retirement_reason}</div>
              </div>
            )}
            {selectedKey.revocation_reason && (
              <div>
                <span className="label">Revocation Reason</span>
                <div>{selectedKey.revocation_reason}</div>
              </div>
            )}
            {selectedKey.compromise_reason && (
              <div>
                <span className="label">Compromise Reason</span>
                <div>{selectedKey.compromise_reason}</div>
              </div>
            )}
          </div>

          <h4>Documents Encrypted With This Key ({keyDocs.length})</h4>
          {loadingDocs ? (
            <div className="muted">Loading associated documents...</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Document Code</th>
                    <th>Title</th>
                    <th>Key Version</th>
                    <th>Distribution Status</th>
                    <th>Distributed At</th>
                  </tr>
                </thead>
                <tbody>
                  {keyDocs.map((d) => (
                    <tr key={d.distribution_id}>
                      <td className="mono">{d.document_code}</td>
                      <td>{d.document_title}</td>
                      <td>v{d.key_version}</td>
                      <td>{d.distribution_status}</td>
                      <td>{new Date(d.distributed_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {keyDocs.length === 0 && (
                    <tr>
                      <td colSpan={5} className="muted">
                        No documents have been distributed using this key.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section className="card stack">
        <div className="section-header">
          <div>
            <h3>Key Compromise Security Incidents</h3>
            <p className="muted">
              Tracks compromised keys, affected documents, cryptographic limitation notices, and
              redistribution using newly verified replacement keys.
            </p>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Incident Code</th>
                <th>Key &amp; Recipient</th>
                <th>Affected Docs</th>
                <th>Reason &amp; Notice</th>
                <th>Redistribution Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr key={inc.id}>
                  <td>
                    <div className="mono">{inc.incident_code}</div>
                    <span className="badge revoked">{inc.severity}</span>
                  </td>
                  <td>
                    <div className="mono">
                      {inc.key_code} (v{inc.key_version})
                    </div>
                    <div className="small">
                      {inc.recipient_name} ({inc.recipient_code})
                    </div>
                  </td>
                  <td>{inc.affected_document_count}</td>
                  <td>
                    <div>{inc.reason}</div>
                    <div className="muted small">{inc.limitation_notice}</div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        inc.redistribution_status === "COMPLETED" ? "active" : "pending"
                      }`}
                    >
                      {inc.redistribution_status}
                    </span>
                    {inc.replacement_key_code && (
                      <div className="mono small">New: {inc.replacement_key_code}</div>
                    )}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn small primary"
                      disabled={busyId === inc.id || inc.redistribution_status === "COMPLETED"}
                      onClick={() => void handleRedistributeIncident(inc.id)}
                    >
                      {inc.redistribution_status === "COMPLETED"
                        ? "Resolved"
                        : "Redistribute w/ New Key"}
                    </button>
                  </td>
                </tr>
              ))}
              {incidents.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted">
                    No key compromise incidents recorded.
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
