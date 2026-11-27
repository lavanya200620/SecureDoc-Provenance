import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type {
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
  const [selectedRecipientIds, setSelectedRecipientIds] = useState<string[]>([]);
  const [verifyResult, setVerifyResult] = useState<DocumentVerificationResult | null>(null);
  const [manifestVerifyResult, setManifestVerifyResult] = useState<ManifestVerifyResult | null>(
    null
  );
  const [verifying, setVerifying] = useState(false);
  const [verifyingManifest, setVerifyingManifest] = useState(false);
  const [encrypting, setEncrypting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    setError(null);
    try {
      const [docDetail, recs] = await Promise.all([
        adminApi.getDocumentDetail(documentId),
        adminApi.listRecipients(),
      ]);
      setDetail(docDetail);
      setRecipients(recs);
      if (docDetail.document.assigned_recipient_id && selectedRecipientIds.length === 0) {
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
    setEncrypting(true);
    setError(null);
    try {
      const updated = await adminApi.encryptAndDistribute(documentId, selectedRecipientIds);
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
            <span className="kpi-label">Upload Date</span>
            <strong className="kpi-value">{new Date(doc.created_at).toLocaleString()}</strong>
          </div>
        </div>
      </section>

      <section className="card">
        <h3>Cryptographic & Metadata Record</h3>
        <div className="stack">
          <div>
            <span className="muted">Original Filename & Size:</span>
            <div>
              {doc.original_filename} (.{doc.file_extension.toUpperCase()} • {doc.file_size_bytes} B)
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
          </div>
        ) : (
          <div className="stack">
            <p className="muted">
              Select active recipients. Each recipient receives an X25519 + HKDF-SHA256 +
              AES-256-GCM wrapped DEK envelope, and server plaintext is securely removed.
            </p>
            {activeRecipients.length === 0 ? (
              <p className="muted">No active enrolled recipients available.</p>
            ) : (
              <div className="stack">
                {activeRecipients.map((r) => (
                  <label key={r.id} className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={selectedRecipientIds.includes(r.id)}
                      onChange={() => toggleRecipient(r.id)}
                    />
                    <span>
                      {r.full_name} ({r.recipient_code})
                    </span>
                  </label>
                ))}
              </div>
            )}
            <button
              type="button"
              className="btn primary"
              onClick={() => void handleEncryptAndDistribute()}
              disabled={encrypting || activeRecipients.length === 0}
            >
              {encrypting ? "Encrypting & Wrapping DEKs..." : "Encrypt & Distribute Document"}
            </button>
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
