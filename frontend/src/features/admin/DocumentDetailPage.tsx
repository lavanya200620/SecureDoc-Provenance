import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import {
  formatIstShort,
  formatRemainingValidity,
  istInputToUtcIso,
  utcIsoToIstInput,
} from "../../utils/timeIst";
import type {
  AdminKeyManagementItem,
  DocumentDetail,
  DocumentVerificationResult,
  ManifestVerifyResult,
  RecipientSummary,
} from "../../types/domain";

interface Props {
  documentId: string;
  onBack: () => void;
}

export function DocumentDetailPage({ documentId, onBack }: Props) {
  const [detail, setDetail] = useState<DocumentDetail | null>(null);
  const [recipients, setRecipients] = useState<RecipientSummary[]>([]);
  const [allKeysByRecipient, setAllKeysByRecipient] = useState<
    Record<string, AdminKeyManagementItem[]>
  >({});
  const [selectedRecipientIds, setSelectedRecipientIds] = useState<string[]>([]);
  const [selectedKeyIds, setSelectedKeyIds] = useState<Record<string, string>>({});
  const [confirmingDistribute, setConfirmingDistribute] = useState(false);
  const [verifyResult, setVerifyResult] = useState<DocumentVerificationResult | null>(null);
  const [manifestVerifyResult, setManifestVerifyResult] = useState<ManifestVerifyResult | null>(
    null
  );
  const [verifying, setVerifying] = useState(false);
  const [verifyingManifest, setVerifyingManifest] = useState(false);
  const [encrypting, setEncrypting] = useState(false);
  const [expiresAtInput, setExpiresAtInput] = useState("");
  const [error, setError] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    setError(null);
    try {
      const [docDetail, recs, keys] = await Promise.all([
        adminApi.getDocumentDetail(documentId),
        adminApi.listRecipients(),
        adminApi.listRecipientKeys(),
      ]);
      setDetail(docDetail);
      setRecipients(recs);
      const groupedKeys: Record<string, AdminKeyManagementItem[]> = {};
      for (const k of keys) {
        if (!groupedKeys[k.recipient_id]) groupedKeys[k.recipient_id] = [];
        groupedKeys[k.recipient_id].push(k);
      }
      for (const rid of Object.keys(groupedKeys)) {
        groupedKeys[rid].sort((a, b) => b.key_version - a.key_version);
      }
      setAllKeysByRecipient(groupedKeys);

      if (
        docDetail.document.assigned_recipient_id &&
        selectedRecipientIds.length === 0 &&
        (groupedKeys[docDetail.document.assigned_recipient_id] || []).some(
          (k) => k.is_active && k.key_status === "ACTIVE" && k.verification_status === "VERIFIED"
        )
      ) {
        setSelectedRecipientIds([docDetail.document.assigned_recipient_id]);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load document details.");
    }
  }, [documentId, selectedRecipientIds.length]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  async function handleVerifyIntegrity() {
    setVerifying(true);
    setError(null);
    try {
      const result = await adminApi.verifyDocument(documentId);
      setVerifyResult(result);
      await loadDetail();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Integrity verification failed.");
    } finally {
      setVerifying(false);
    }
  }

  function toggleRecipient(id: string) {
    setSelectedRecipientIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  }

  async function handleVerifyManifest() {
    setVerifyingManifest(true);
    setError(null);
    try {
      const res = await adminApi.verifyManifest(documentId);
      setManifestVerifyResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Manifest verification failed.");
    } finally {
      setVerifyingManifest(false);
    }
  }

  async function handleEncryptAndDistribute() {
    if (selectedRecipientIds.length === 0) {
      setError("Select at least one active recipient for key protection.");
      return;
    }
    const missingKeys = selectedRecipientIds.filter((rid) => !selectedKeyIds[rid]);
    if (missingKeys.length > 0) {
      setError("Select an explicit ACTIVE & VERIFIED key version for every selected recipient.");
      return;
    }
    const keySelections: Record<
      string,
      { key_id: string; key_version?: number; key_fingerprint?: string }
    > = {};
    for (const rid of selectedRecipientIds) {
      const kid = selectedKeyIds[rid];
      const kObj = (allKeysByRecipient[rid] || []).find((item) => item.id === kid);
      keySelections[rid] = {
        key_id: kid,
        key_version: kObj?.key_version,
        key_fingerprint: kObj?.key_fingerprint,
      };
    }

    const expiresAtIso = istInputToUtcIso(expiresAtInput);
    if (!expiresAtIso || Date.parse(expiresAtIso) <= Date.now()) {
      setError("Please select a valid future Document Expiry Date and Time (IST).");
      return;
    }

    setEncrypting(true);
    setError(null);
    try {
      const updated = await adminApi.encryptAndDistribute(
        documentId,
        selectedRecipientIds,
        selectedKeyIds,
        keySelections,
        expiresAtIso
      );
      setDetail(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Encryption & distribution failed.");
    } finally {
      setEncrypting(false);
    }
  }

  if (!detail) {
    return (
      <section className="card">
        <button type="button" className="btn secondary" onClick={onBack}>
          &larr; Back to Dashboard
        </button>
        {error ? <div className="alert error">{error}</div> : <p className="muted">Loading...</p>}
      </section>
    );
  }

  const doc = detail.document;
  const activeRecipients = recipients.filter((r) => r.status === "ACTIVE");
  const isEligibleKey = (k: AdminKeyManagementItem) =>
    k.is_active &&
    k.key_status === "ACTIVE" &&
    k.verification_status === "VERIFIED" &&
    (!k.assigned_document_id || k.assigned_document_id === documentId);
  const eligibleRecipients = activeRecipients.filter((r) =>
    (allKeysByRecipient[r.id] || []).some(isEligibleKey)
  );

  return (
    <div className="dashboard-grid">
      <section className="card span-full">
        <div className="section-head">
          <div>
            <button type="button" className="btn link" onClick={onBack}>
              &larr; Back to Main Officer Dashboard
            </button>
            <h2>{doc.title}</h2>
            <p className="muted">
              Document ID: <code>{doc.document_code}</code> • Encryption:{" "}
              <strong>{doc.is_encrypted ? doc.encryption_algorithm : "Not Encrypted Yet"}</strong>
            </p>
          </div>
          <button
            type="button"
            className="btn primary"
            onClick={() => void handleVerifyIntegrity()}
            disabled={verifying}
          >
            {verifying ? "Verifying SHA-256..." : "Verify Integrity"}
          </button>
        </div>

        {error && <div className="alert error">{error}</div>}

        {verifyResult && (
          <div className={`alert ${verifyResult.match ? "success" : "error"}`}>
            <strong>
              {verifyResult.match
                ? "INTEGRITY VERIFIED: Stored payload matches registered SHA-256."
                : `INTEGRITY ALERT (${verifyResult.status}): Hash mismatch or missing file.`}
            </strong>
            <div className="mono-break">
              Expected: <code>{verifyResult.expected_sha256}</code>
            </div>
            <div className="mono-break">
              Actual: <code>{verifyResult.actual_sha256 ?? "FILE_MISSING"}</code>
            </div>
          </div>
        )}

        <div className="kpi-row">
          <div className="kpi">
            <span className="kpi-label">Integrity Status</span>
            <strong className="kpi-value">{doc.last_verification_status}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Encryption State</span>
            <strong className="kpi-value">
              {doc.is_encrypted ? "AES-256-GCM" : "Unencrypted"}
            </strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Key Envelopes</span>
            <strong className="kpi-value">{detail.envelopes.length}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Upload Date (IST)</span>
            <strong className="kpi-value">{formatIstShort(doc.created_at)}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Access Expiry (IST)</span>
            <strong className="kpi-value">
              {doc.expires_at ? formatIstShort(doc.expires_at) : "Pending Admin Expiry"}
            </strong>
            {doc.expires_at && (
              <span className="muted small">{formatRemainingValidity(doc.expires_at)}</span>
            )}
          </div>
        </div>
      </section>

      <section className="card">
        <h3>Cryptographic & Metadata Record</h3>
        <div className="stack">
          <div>
            <span className="muted">Original Filename & Size:</span>
            <div>
              {doc.original_filename} (.{(doc.file_extension || "FILE").toUpperCase()} • {doc.file_size_bytes} B)
            </div>
          </div>
          <div>
            <span className="muted">Original Plaintext SHA-256:</span>
            <div className="mono-break">
              <code>{doc.sha256_hash}</code>
            </div>
          </div>
          {doc.is_encrypted && (
            <>
              <div>
                <span className="muted">AES-256-GCM Nonce (Base64):</span>
                <div className="mono-break">
                  <code>{doc.encryption_nonce}</code>
                </div>
              </div>
              <div>
                <span className="muted">Encrypted Ciphertext SHA-256:</span>
                <div className="mono-break">
                  <code>{doc.encrypted_sha256_hash}</code>
                </div>
              </div>
            </>
          )}
          <div>
            <span className="muted">Uploader:</span>
            <div>{doc.uploader_full_name}</div>
          </div>
        </div>
      </section>

      <section className="card">
        <h3>Encrypt & Distribute (X25519 Key Envelopes)</h3>
        {doc.is_encrypted ? (
          <div className="stack">
            <p className="muted">
              Encrypted on {doc.encrypted_at ? new Date(doc.encrypted_at).toLocaleString() : "—"}.
              Plaintext has been removed from server storage.
            </p>
            <h4>Authorized Recipient Envelopes ({detail.envelopes.length})</h4>
            <ul className="activity-list">
              {detail.envelopes.map((env) => (
                <li key={env.id}>
                  <span>
                    <strong>{env.recipient_name}</strong> ({env.recipient_code})
                  </span>
                  <span className="muted">{env.key_wrap_algorithm}</span>
                </li>
              ))}
            </ul>
            <h4>Forensic Watermark Derivatives ({detail.watermarks.length})</h4>
            <ul className="activity-list">
              {detail.watermarks.map((wm) => (
                <li key={wm.id}>
                  <span>
                    <strong>{wm.recipient_name}</strong> ({wm.recipient_code}) —{" "}
                    <span
                      className={`status-tag ${
                        wm.watermark_status === "EMBEDDED" ? "verified" : "unverified"
                      }`}
                    >
                      {wm.watermark_status}
                    </span>
                  </span>
                  <span className="muted">
                    {wm.algorithm} • Deriv SHA-256: <code>{wm.derivative_sha256.slice(0, 12)}...</code>
                  </span>
                </li>
              ))}
            </ul>
            {(detail.distributions ?? []).length > 0 && (
              <div className="stack" style={{ marginTop: "1rem" }}>
                <h4>Per-Recipient Distribution Summary</h4>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Recipient</th>
                        <th>Key Version</th>
                        <th>Watermark ID</th>
                        <th>Derivative SHA-256</th>
                        <th>Encrypted SHA-256</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(detail.distributions ?? []).map((dist) => (
                        <tr key={dist.id}>
                          <td>
                            <div>{dist.recipient_name}</div>
                            <div className="mono small">{dist.recipient_code}</div>
                          </td>
                          <td>v{dist.key_version}</td>
                          <td className="mono small">{dist.watermark_id || "N/A"}</td>
                          <td className="mono small">
                            {dist.derivative_sha256 ? `${dist.derivative_sha256.slice(0, 14)}...` : "N/A"}
                          </td>
                          <td className="mono small">
                            {dist.encrypted_sha256 ? `${dist.encrypted_sha256.slice(0, 14)}...` : "N/A"}
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                dist.distribution_status === "DISTRIBUTED" ? "active" : "revoked"
                              }`}
                            >
                              {dist.distribution_status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="stack">
            <div className="section-header">
              <p className="muted">
                Select one or more recipients with ACTIVE &amp; VERIFIED public keys. Each recipient
                receives a unique forensic watermark, derivative copy, and independent AES-256-GCM
                + X25519 key envelope.
              </p>
              <div className="inline-actions">
                <button
                  type="button"
                  className="btn small secondary"
                  disabled={eligibleRecipients.length === 0}
                  onClick={() => setSelectedRecipientIds(eligibleRecipients.map((r) => r.id))}
                >
                  Select All Eligible ({eligibleRecipients.length})
                </button>
                <button
                  type="button"
                  className="btn small secondary"
                  disabled={selectedRecipientIds.length === 0}
                  onClick={() => setSelectedRecipientIds([])}
                >
                  Clear
                </button>
              </div>
            </div>

            {activeRecipients.length === 0 ? (
              <p className="muted">No active recipients available in this organization.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Select</th>
                      <th>Recipient &amp; Organization</th>
                      <th>Independent Key Version Selection</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeRecipients.map((r) => {
                      const recKeys = allKeysByRecipient[r.id] || [];
                      const eligibleRecKeys = recKeys.filter(isEligibleKey);
                      const chosenKeyId = selectedKeyIds[r.id] || "";
                      const chosenKey = recKeys.find((k) => k.id === chosenKeyId) || null;
                      return (
                        <tr key={r.id}>
                          <td>
                            <input
                              type="checkbox"
                              checked={selectedRecipientIds.includes(r.id)}
                              disabled={eligibleRecKeys.length === 0}
                              onChange={() => toggleRecipient(r.id)}
                              aria-label={`Select ${r.full_name}`}
                            />
                          </td>
                          <td>
                            <div>
                              <strong>{r.full_name}</strong>
                            </div>
                            <div className="mono small">{r.recipient_code}</div>
                            <div className="muted small">
                              {r.department || r.vessel_or_unit || "Organization Member"}
                            </div>
                          </td>
                          <td>
                            {eligibleRecKeys.length === 0 ? (
                              <div className="alert error small">
                                No available (unassigned) ACTIVE &amp; VERIFIED key for this recipient.
                                Each document requires a dedicated available key.
                              </div>
                            ) : (
                              <div className="stack">
                                <select
                                  value={chosenKeyId}
                                  onChange={(e) =>
                                    setSelectedKeyIds((prev) => ({
                                      ...prev,
                                      [r.id]: e.target.value,
                                    }))
                                  }
                                  aria-label={`Select key version for ${r.full_name}`}
                                >
                                  <option value="">-- Select Available Key Version --</option>
                                  {recKeys.map((k) => {
                                    const ok = isEligibleKey(k);
                                    const assignedElsewhere =
                                      Boolean(k.assigned_document_id) &&
                                      k.assigned_document_id !== documentId;
                                    const reason = assignedElsewhere
                                      ? `ASSIGNED to ${k.assigned_document_code || k.assigned_document_id}${k.assigned_at ? ` (${new Date(k.assigned_at).toLocaleDateString()})` : ""} — cannot reuse`
                                      : `${k.key_status} / ${k.verification_status} — ineligible`;
                                    return (
                                      <option key={k.id} value={k.id} disabled={!ok}>
                                        {k.key_code} — v{k.key_version} —{" "}
                                        {k.key_fingerprint.slice(0, 12)}... (
                                        {ok ? "AVAILABLE / VERIFIED" : reason})
                                      </option>
                                    );
                                  })}
                                </select>
                                {chosenKey && (
                                  <div className="muted small">
                                    <strong>{chosenKey.key_code}</strong> (v{chosenKey.key_version})
                                    · Org: {chosenKey.organization_name} · Status:{" "}
                                    {chosenKey.assignment_status || chosenKey.key_status}/
                                    {chosenKey.verification_status} · Registered:{" "}
                                    {new Date(chosenKey.created_at).toLocaleDateString()}
                                    <div className="mono">FP: {chosenKey.key_fingerprint}</div>
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {!confirmingDistribute ? (
              <button
                type="button"
                className="btn primary"
                onClick={() => {
                  const missing = selectedRecipientIds.filter((rid) => !selectedKeyIds[rid]);
                  if (missing.length > 0) {
                    setError(
                      "Select an explicit ACTIVE & VERIFIED key version for every checked recipient."
                    );
                    return;
                  }
                  setError(null);
                  setConfirmingDistribute(true);
                }}
                disabled={encrypting || selectedRecipientIds.length === 0}
              >
                Review &amp; Confirm Distribution ({selectedRecipientIds.length} selected)
              </button>
            ) : (
              <div className="alert info stack">
                <strong>Confirm Multi-Recipient Encryption &amp; Distribution</strong>
                <p className="small">
                  The system will generate unique watermarks and independently encrypt{" "}
                  <strong>{selectedRecipientIds.length}</strong> recipient copy(ies) using the exact
                  selected keys:
                </p>
                <ul>
                  {selectedRecipientIds.map((rid) => {
                    const r = activeRecipients.find((item) => item.id === rid);
                    const k = (allKeysByRecipient[rid] || []).find(
                      (item) => item.id === selectedKeyIds[rid]
                    );
                    return (
                      <li key={rid}>
                        <strong>{r?.full_name}</strong> ({r?.recipient_code}) — Key{" "}
                        <span className="mono">{k?.key_code}</span> (v{k?.key_version}) — FP:{" "}
                        <span className="mono small">{k?.key_fingerprint}</span>
                      </li>
                    );
                  })}
                </ul>
                <label className="field" style={{ maxWidth: "340px" }}>
                  <span>Document Expiry Date &amp; Time (IST &mdash; Required)</span>
                  <input
                    type="datetime-local"
                    required
                    min={utcIsoToIstInput(new Date())}
                    value={expiresAtInput}
                    onChange={(e) => setExpiresAtInput(e.target.value)}
                  />
                </label>
                <div className="inline-actions">
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => {
                      setConfirmingDistribute(false);
                      void handleEncryptAndDistribute();
                    }}
                    disabled={encrypting}
                  >
                    {encrypting
                      ? "Watermarking & Encrypting..."
                      : "Confirm & Encrypt & Distribute"}
                  </button>
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => setConfirmingDistribute(false)}
                    disabled={encrypting}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="card span-full">
        <div className="section-head">
          <h3>Officer Ed25519 Distribution Manifest</h3>
          {detail.distribution_manifest && (
            <button
              type="button"
              className="btn primary"
              onClick={() => void handleVerifyManifest()}
              disabled={verifyingManifest}
            >
              {verifyingManifest ? "Verifying Signature..." : "Verify Manifest Signature"}
            </button>
          )}
        </div>
        {manifestVerifyResult && (
          <div className={`alert ${manifestVerifyResult.signature_valid ? "success" : "error"}`}>
            <strong>
              {manifestVerifyResult.signature_valid
                ? "OFFICER SIGNATURE VALID: Manifest is authentic and unmodified."
                : "SIGNATURE INVALID: Distribution manifest has been tampered with or key mismatch."}
            </strong>
          </div>
        )}
        {detail.distribution_manifest ? (
          <div className="stack">
            <div>
              <span className="muted">Signing Officer:</span>{" "}
              <strong>{detail.distribution_manifest.officer_name}</strong> (
              <code className="mono-break">
                {detail.distribution_manifest.officer_key_fingerprint}
              </code>
              )
            </div>
            <div>
              <span className="muted">Manifest SHA-256:</span>
              <div className="mono-break">
                <code>{detail.distribution_manifest.manifest_sha256}</code>
              </div>
            </div>
            <div>
              <span className="muted">Ed25519 Signature (Base64):</span>
              <div className="mono-break">
                <code>{detail.distribution_manifest.officer_signature}</code>
              </div>
            </div>
          </div>
        ) : (
          <p className="muted">
            No distribution manifest yet. Encrypt & distribute this document to generate a signed
            manifest.
          </p>
        )}
      </section>

      <section className="card span-full">
        <h3>Document Audit Trail</h3>
        {detail.audit_trail.length === 0 ? (
          <p className="muted">No audit events recorded for this document.</p>
        ) : (
          <ul className="activity-list">
            {detail.audit_trail.map((entry) => (
              <li key={entry.id}>
                <span className="badge">{entry.action}</span>
                <span className="muted">{new Date(entry.created_at).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
