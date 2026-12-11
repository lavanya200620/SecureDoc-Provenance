import { useEffect, useState } from "react";
import { ApiError, adminApi } from "../../services/api";
import { downloadService } from "../../services/downloadService";
import { getStoredUser } from "../../services/authStorage";
import type { DocumentItem, EncryptedDataViewer } from "../../types/domain";

interface Props {
  documents: DocumentItem[];
}

export function EncryptedDataViewerSection({ documents }: Props) {
  const [selectedId, setSelectedId] = useState<string>(documents[0]?.id || "");
  const [selectedRecipientId, setSelectedRecipientId] = useState<string>("");
  const [viewer, setViewer] = useState<EncryptedDataViewer | null>(null);
  const [loading, setLoading] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [downloadNotice, setDownloadNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  useEffect(() => {
    if (!selectedId && documents.length > 0) {
      setSelectedId(documents[0].id);
    }
  }, [documents, selectedId]);

  useEffect(() => {
    if (!selectedId) {
      setViewer(null);
      return;
    }
    setLoading(true);
    setError(null);
    adminApi
      .getEncryptedDataViewer(selectedId, selectedRecipientId || undefined)
      .then(setViewer)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load encrypted data."))
      .finally(() => setLoading(false));
  }, [selectedId, selectedRecipientId]);

  async function handleDownloadEncrypted() {
    if (!viewer) return;
    setDownloading(true);
    setError(null);
    setDownloadNotice(null);
    try {
      const blob = await adminApi.downloadEncryptedData(
        viewer.document_id,
        selectedRecipientId || undefined
      );
      const filename = viewer.selected_recipient_code
        ? `${viewer.document_code}-${viewer.selected_recipient_code}.enc`
        : `${viewer.document_code}.enc`;
      const adminUser = getStoredUser();
      const saved = await downloadService.saveBlobDownload({
        ownerKey: adminUser?.id || "ADMIN",
        roleFolder: "Officer_Admin",
        categoryFolder: "Encrypted",
        documentId: viewer.document_id,
        documentCode: viewer.document_code,
        documentTitle: viewer.title,
        filename,
        mimeType: "application/octet-stream",
        blob,
      });
      setDownloadNotice(
        `File saved successfully (${saved.filename}). Location: ${saved.storageLocation}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download encrypted package.");
    } finally {
      setDownloading(false);
    }
  }

  async function handleDownloadReportPdf() {
    if (!viewer) return;
    setDownloading(true);
    setError(null);
    setDownloadNotice(null);
    try {
      const blob = await adminApi.downloadEncryptedReportPdf(
        viewer.document_id,
        selectedRecipientId || undefined
      );
      const filename = viewer.selected_recipient_code
        ? `${viewer.document_code}-${viewer.selected_recipient_code}-encrypted-report.pdf`
        : `${viewer.document_code}-encrypted-report.pdf`;
      const adminUser = getStoredUser();
      const saved = await downloadService.saveBlobDownload({
        ownerKey: adminUser?.id || "ADMIN",
        roleFolder: "Officer_Admin",
        categoryFolder: "Decrypted",
        documentId: viewer.document_id,
        documentCode: viewer.document_code,
        documentTitle: `${viewer.title} (Encrypted Data Report)`,
        filename,
        mimeType: "application/pdf",
        blob,
      });
      setDownloadNotice(
        `Encrypted Data Report PDF saved (${saved.filename}). Location: ${saved.storageLocation}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download encrypted data report PDF.");
    } finally {
      setDownloading(false);
    }
  }

  const filteredDocs = documents.filter((d) => {
    if (!search.trim()) return true;
    const q = search.trim().toLowerCase();
    return (
      d.document_code.toLowerCase().includes(q) ||
      d.title.toLowerCase().includes(q) ||
      (d.key_reference_id || "").toLowerCase().includes(q)
    );
  });

  return (
    <div className="stack">
      <div className="card">
        <div className="section-header">
          <div>
            <h2>Encryption Management &amp; Encrypted Document Viewer</h2>
            <p className="muted">
              Inspect actual AES-256-GCM ciphertext artifacts, GCM authentication tags, SHA-256
              digests, and recipient key envelopes. Raw private keys and unwrapped DEKs are never
              exposed.
            </p>
          </div>
          <input
            type="search"
            className="search-input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by Document ID, title, Key Ref..."
          />
        </div>

        {downloadNotice && <div className="alert success">{downloadNotice}</div>}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Document ID</th>
                <th>Document Name</th>
                <th>Category</th>
                <th>Encryption Status</th>
                <th>Algorithm</th>
                <th>Key Reference ID</th>
                <th>Encrypted At</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredDocs.map((d) => (
                <tr key={d.id} className={selectedId === d.id ? "row-selected" : ""}>
                  <td className="mono">{d.document_code}</td>
                  <td>{d.title}</td>
                  <td>{d.category || d.document_type}</td>
                  <td>
                    <span className={`badge ${d.is_encrypted ? "active" : "pending"}`}>
                      {d.is_encrypted ? "ENCRYPTED" : "UNENCRYPTED"}
                    </span>
                  </td>
                  <td>{d.encryption_algorithm || "Not Available"}</td>
                  <td className="mono">{d.key_reference_id || "Not Assigned"}</td>
                  <td>{d.encrypted_at ? new Date(d.encrypted_at).toLocaleString() : "Pending"}</td>
                  <td>
                    <button
                      type="button"
                      className="btn small secondary"
                      onClick={() => {
                        setSelectedId(d.id);
                        setSelectedRecipientId("");
                      }}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
              {filteredDocs.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted">
                    No matching documents found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}
      {loading && <div className="card muted">Loading encrypted data inspection...</div>}

      {viewer && !loading && (
        <div className="card stack">
          <div className="section-header">
            <div>
              <h3>
                Encrypted Artifact Inspector — <span className="mono">{viewer.document_code}</span>
                {viewer.selected_recipient_code && (
                  <>
                    {" "}
                    &rarr; <span className="mono">{viewer.selected_recipient_code}</span>
                  </>
                )}
              </h3>
              <p className="muted">{viewer.title}</p>
            </div>
            <div className="inline-actions">
              {(viewer.envelopes ?? []).length > 0 && (
                <select
                  value={selectedRecipientId}
                  onChange={(e) => setSelectedRecipientId(e.target.value)}
                  aria-label="Select recipient encrypted copy"
                >
                  <option value="">Base Document Artifact</option>
                  {(viewer.envelopes ?? []).map((env) => (
                    <option key={env.recipient_id} value={env.recipient_id}>
                      {env.recipient_name} ({env.recipient_code}) Copy
                    </option>
                  ))}
                </select>
              )}
              {viewer.encryption_status === "ENCRYPTED" && (
                <>
                  <button
                    type="button"
                    className="btn primary"
                    disabled={downloading}
                    onClick={() => void handleDownloadEncrypted()}
                  >
                    {downloading ? "Downloading..." : "Download Encrypted (.enc)"}
                  </button>
                  <button
                    type="button"
                    className="btn secondary"
                    disabled={downloading}
                    onClick={() => void handleDownloadReportPdf()}
                  >
                    Download Encrypted Data Report (.pdf)
                  </button>
                </>
              )}
            </div>
          </div>

          <div className="info-grid">
            <div>
              <span className="label">Document ID</span>
              <div className="mono">{viewer.document_code}</div>
            </div>
            <div>
              <span className="label">Encryption Status</span>
              <div>{viewer.encryption_status}</div>
            </div>
            <div>
              <span className="label">Ciphertext Integrity</span>
              <div>
                <span className={`badge ${viewer.integrity_verified ? "active" : "pending"}`}>
                  {viewer.integrity_verified ? "SHA-256 VERIFIED" : "UNVERIFIED"}
                </span>
              </div>
            </div>
            <div>
              <span className="label">Encryption Algorithm</span>
              <div>{viewer.encryption_algorithm || "AES-256-GCM"}</div>
            </div>
            <div>
              <span className="label">Key Agreement &amp; KDF</span>
              <div>X25519 + HKDF-SHA256</div>
            </div>
            <div>
              <span className="label">Key Protection</span>
              <div>Recipient-specific authenticated key wrapping</div>
            </div>
            <div>
              <span className="label">Key Reference ID</span>
              <div className="mono">{viewer.key_reference_id || "Not Assigned"}</div>
            </div>
            <div>
              <span className="label">Encryption Nonce (Base64)</span>
              <div className="mono hash-break">{viewer.encryption_nonce || "Not Available"}</div>
            </div>
            <div>
              <span className="label">GCM Auth Tag (Hex)</span>
              <div className="mono hash-break">{viewer.gcm_auth_tag_hex || "Not Available"}</div>
            </div>
            <div>
              <span className="label">Original SHA-256 Hash</span>
              <div className="mono hash-break">{viewer.sha256_hash}</div>
            </div>
            {viewer.derivative_sha256 && (
              <div>
                <span className="label">Recipient Derivative SHA-256</span>
                <div className="mono hash-break">{viewer.derivative_sha256}</div>
              </div>
            )}
            <div>
              <span className="label">Encrypted Artifact SHA-256</span>
              <div className="mono hash-break">
                {viewer.encrypted_sha256_hash || "Not Available"}
              </div>
            </div>
            <div>
              <span className="label">Encrypted Size</span>
              <div>
                {viewer.encrypted_size_bytes != null
                  ? `${viewer.encrypted_size_bytes.toLocaleString()} bytes`
                  : "Not Available"}
              </div>
            </div>
          </div>

          {viewer.encryption_status === "ENCRYPTED" ? (
            <div className="stack">
              <label className="field">
                <span>Authenticated Additional Data (AAD)</span>
                <textarea readOnly rows={2} className="mono" value={viewer.document_aad || ""} />
              </label>
              <label className="field">
                <span>Actual Encrypted Ciphertext Preview (Base64 — first 1,024 bytes)</span>
                <textarea
                  readOnly
                  rows={4}
                  className="mono"
                  value={viewer.ciphertext_preview_b64 || ""}
                />
              </label>
              <label className="field">
                <span>Actual Encrypted Ciphertext Preview (Hex — first 128 bytes)</span>
                <textarea
                  readOnly
                  rows={3}
                  className="mono"
                  value={viewer.ciphertext_preview_hex || ""}
                />
              </label>
            </div>
          ) : (
            <div className="alert info">
              This document has not been encrypted yet. Encrypt and distribute it from Document
              Management to inspect ciphertext.
            </div>
          )}

          {(viewer.envelopes ?? []).length > 0 && (
            <div className="stack">
              <h4>Recipient-Specific Wrapped Key Envelopes (Public Metadata Only)</h4>
              {downloadNotice && <div className="alert success">{downloadNotice}</div>}

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recipient</th>
                      <th>Key ID / Ver</th>
                      <th>Wrap Algorithm</th>
                      <th>Ephemeral X25519 PubKey</th>
                      <th>Encrypted Copy SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(viewer.envelopes ?? []).map((env) => (
                      <tr key={env.recipient_id}>
                        <td>
                          <div>{env.recipient_name}</div>
                          <div className="mono small">{env.recipient_code}</div>
                        </td>
                        <td className="mono small">
                          {env.key_id ? env.key_id.slice(0, 8) : "N/A"} (v{env.key_version})
                        </td>
                        <td className="small">{env.key_wrap_algorithm}</td>
                        <td className="mono small">{env.ephemeral_public_key.slice(0, 18)}...</td>
                        <td className="mono small">
                          {env.file_sha256 ? `${env.file_sha256.slice(0, 16)}...` : "N/A"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
