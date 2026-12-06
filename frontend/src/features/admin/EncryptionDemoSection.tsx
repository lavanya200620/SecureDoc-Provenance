import { useEffect, useState } from "react";
import { MobileSubsectionPager } from "../../components/MobileSubsectionPager";
import { ApiError, adminApi } from "../../services/api";
import { getStoredUser } from "../../services/authStorage";
import { downloadService } from "../../services/downloadService";
import type {
  DocumentDetail,
  DocumentItem,
  DocumentVerificationResult,
  EncryptedDataViewer,
} from "../../types/domain";

interface Props {
  documents: DocumentItem[];
}

export function EncryptionDemoSection({ documents }: Props) {
  const encryptedDocs = documents.filter((d) => d.is_encrypted);
  const [selectedId, setSelectedId] = useState<string>(
    encryptedDocs[0]?.id || documents[0]?.id || ""
  );
  const [selectedRecipientId, setSelectedRecipientId] = useState<string>("");
  const [previewMode, setPreviewMode] = useState<"hex" | "base64">("hex");
  const [viewer, setViewer] = useState<EncryptedDataViewer | null>(null);
  const [detail, setDetail] = useState<DocumentDetail | null>(null);
  const [verifyResult, setVerifyResult] = useState<DocumentVerificationResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedId && (encryptedDocs.length > 0 || documents.length > 0)) {
      setSelectedId(encryptedDocs[0]?.id || documents[0].id);
    }
  }, [documents, encryptedDocs, selectedId]);

  useEffect(() => {
    if (!selectedId) {
      setViewer(null);
      setDetail(null);
      return;
    }
    setLoading(true);
    setError(null);
    setVerifyResult(null);
    Promise.all([
      adminApi.getEncryptedDataViewer(selectedId, selectedRecipientId || undefined),
      adminApi.getDocumentDetail(selectedId),
    ])
      .then(([v, d]) => {
        setViewer(v);
        setDetail(d);
      })
      .catch((err) =>
        setError(err instanceof ApiError ? err.message : "Failed to load demonstration data.")
      )
      .finally(() => setLoading(false));
  }, [selectedId, selectedRecipientId]);

  async function handleDownloadEncrypted() {
    if (!viewer) return;
    setDownloading(true);
    setError(null);
    setNotice(null);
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
      setNotice(
        `Encrypted ciphertext package saved (${saved.filename}). Location: ${saved.storageLocation}`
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
    setNotice(null);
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
      setNotice(
        `Encrypted Data Report PDF saved (${saved.filename}). Location: ${saved.storageLocation}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download encrypted data report PDF.");
    } finally {
      setDownloading(false);
    }
  }

  async function handleRunVerify() {
    if (!selectedId) return;
    setVerifying(true);
    setError(null);
    try {
      const res = await adminApi.verifyDocument(selectedId);
      setVerifyResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Integrity verification failed.");
    } finally {
      setVerifying(false);
    }
  }

  const selectedDoc = detail?.document || documents.find((d) => d.id === selectedId) || null;
  const encryptedFilename = viewer?.selected_recipient_code
    ? `${viewer.document_code}-${viewer.selected_recipient_code}.enc`
    : `${viewer?.document_code || selectedDoc?.document_code || "DOCUMENT"}.enc`;
  const distCount = detail?.distributions?.length ?? 0;
  const latestDist = detail?.distributions?.[0] ?? null;
  const hashesMatch = verifyResult
    ? verifyResult.match
    : Boolean(viewer?.integrity_verified && selectedDoc?.sha256_hash);

  return (
    <div className="stack">
      <section className="card stack">
        <div className="section-header">
          <div>
            <h2>Encryption &amp; Decryption Demonstration</h2>
            <p className="muted">
              End-to-end cryptographic proof: Original Document &rarr; AES-256-GCM Ciphertext
              Package &rarr; Recipient Receipt &rarr; SHA-256 Match Verification.
            </p>
          </div>
        </div>

        <div className="grid-two">
          <label className="field">
            <span>Select Document</span>
            <select
              value={selectedId}
              onChange={(e) => {
                setSelectedId(e.target.value);
                setSelectedRecipientId("");
              }}
            >
              {documents.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.document_code} — {d.title} ({d.is_encrypted ? "ENCRYPTED" : "UNENCRYPTED"})
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Recipient Envelope Scope (Optional)</span>
            <select
              value={selectedRecipientId}
              onChange={(e) => setSelectedRecipientId(e.target.value)}
            >
              <option value="">Base Encrypted Document</option>
              {(viewer?.envelopes ?? []).map((env) => (
                <option key={env.recipient_id} value={env.recipient_id}>
                  {env.recipient_code || env.recipient_id} (v{env.key_version})
                </option>
              ))}
            </select>
          </label>
        </div>

        {error && <div className="alert error">{error}</div>}
        {notice && <div className="alert success">{notice}</div>}
        {loading && <p className="muted">Loading cryptographic demonstration...</p>}
      </section>

      {viewer && selectedDoc && (
        <MobileSubsectionPager
          storageKey="pg_admin_sub_demo"
          items={[
            {
              id: "demo_original",
              label: "1. Original Document & Metadata",
              render: () => (
                <section className="card stack">
                  <h3>1. Original Document</h3>
                  <div className="info-grid">
                    <div>
                      <span className="label">Title &amp; ID</span>
                      <div>
                        <strong>{selectedDoc.title}</strong> (
                        <span className="mono">{selectedDoc.document_code}</span>)
                      </div>
                    </div>
                    <div>
                      <span className="label">Original Filename</span>
                      <div className="mono">{selectedDoc.original_filename}</div>
                    </div>
                    <div>
                      <span className="label">Original Size &amp; Type</span>
                      <div>
                        {selectedDoc.file_size_bytes.toLocaleString()} bytes &bull;{" "}
                        {selectedDoc.mime_type}
                      </div>
                    </div>
                    <div>
                      <span className="label">Original Plaintext SHA-256</span>
                      <div className="mono hash-break">{selectedDoc.sha256_hash}</div>
                    </div>
                  </div>
                </section>
              ),
            },
            {
              id: "demo_ciphertext",
              label: "2. AES-256-GCM Ciphertext & Package",
              render: () => (
                <section className="card stack">
                  <div className="section-header">
                    <h3>2. Encrypted Package &amp; Ciphertext</h3>
                    <div className="inline-actions">
                      <button
                        type="button"
                        className={`btn small ${previewMode === "hex" ? "primary" : "secondary"}`}
                        onClick={() => setPreviewMode("hex")}
                      >
                        Hexadecimal
                      </button>
                      <button
                        type="button"
                        className={`btn small ${previewMode === "base64" ? "primary" : "secondary"}`}
                        onClick={() => setPreviewMode("base64")}
                      >
                        Base64
                      </button>
                      <button
                        type="button"
                        className="btn small primary"
                        disabled={downloading || viewer.encryption_status !== "ENCRYPTED"}
                        onClick={() => void handleDownloadEncrypted()}
                      >
                        {downloading ? "Downloading..." : "Download Encrypted (.enc)"}
                      </button>
                      <button
                        type="button"
                        className="btn small secondary"
                        disabled={downloading || viewer.encryption_status !== "ENCRYPTED"}
                        onClick={() => void handleDownloadReportPdf()}
                      >
                        Download Encrypted Data Report (.pdf)
                      </button>
                    </div>
                  </div>

                  <div className="info-grid">
                    <div>
                      <span className="label">Encryption Algorithm</span>
                      <div>{viewer.encryption_algorithm || "AES-256-GCM"}</div>
                    </div>
                    <div>
                      <span className="label">Encrypted Package Filename</span>
                      <div className="mono">{encryptedFilename}</div>
                    </div>
                    <div>
                      <span className="label">Encrypted Package Size</span>
                      <div>
                        {viewer.encrypted_size_bytes != null
                          ? `${viewer.encrypted_size_bytes.toLocaleString()} bytes`
                          : "Not Encrypted"}
                      </div>
                    </div>
                    <div>
                      <span className="label">Encrypted File SHA-256</span>
                      <div className="mono hash-break">
                        {viewer.encrypted_sha256_hash || "Not Available"}
                      </div>
                    </div>
                    <div>
                      <span className="label">AES-GCM Nonce / IV</span>
                      <div className="mono">{viewer.encryption_nonce || "Not Available"}</div>
                    </div>
                    <div>
                      <span className="label">GCM Authentication Tag</span>
                      <div className="mono hash-break">
                        {viewer.gcm_auth_tag_hex || "Not Available"}
                      </div>
                    </div>
                  </div>

                  <label className="field">
                    <span>
                      Actual Ciphertext Preview ({previewMode === "hex" ? "Hexadecimal" : "Base64"})
                    </span>
                    <textarea
                      readOnly
                      rows={5}
                      className="mono"
                      value={
                        previewMode === "hex"
                          ? viewer.ciphertext_preview_hex || "No ciphertext available."
                          : viewer.ciphertext_preview_b64 || "No ciphertext available."
                      }
                    />
                  </label>
                </section>
              ),
            },
            {
              id: "demo_verification",
              label: "3. Recipient Receipt & SHA-256 Match",
              render: () => (
                <section className="card stack">
                  <div className="section-header">
                    <h3>3. Recipient Receipt &amp; Integrity Match</h3>
                    <button
                      type="button"
                      className="btn small primary"
                      disabled={verifying}
                      onClick={() => void handleRunVerify()}
                    >
                      {verifying ? "Verifying..." : "Verify Integrity & Hash"}
                    </button>
                  </div>

                  <div className="info-grid">
                    <div>
                      <span className="label">Recipient Envelopes</span>
                      <div>{(viewer.envelopes ?? []).length} active envelope(s)</div>
                    </div>
                    <div>
                      <span className="label">Recipient Distributions</span>
                      <div>
                        {distCount > 0
                          ? `${distCount} encrypted distribution(s)`
                          : "Awaiting recipient distribution"}
                      </div>
                    </div>
                    <div>
                      <span className="label">Latest Distribution Status</span>
                      <div>
                        {latestDist
                          ? `${latestDist.distribution_status} (${new Date(latestDist.distributed_at).toLocaleString()})`
                          : "Pending recipient delivery"}
                      </div>
                    </div>
                    <div>
                      <span className="label">Decryption &amp; Hash Match Status</span>
                      <div>
                        <span className={`badge ${hashesMatch ? "active" : "pending"}`}>
                          {hashesMatch ? "SHA-256 MATCH VERIFIED" : "VERIFYING / PENDING"}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="info-grid">
                    <div>
                      <span className="label">Original Document SHA-256</span>
                      <div className="mono hash-break">{selectedDoc.sha256_hash}</div>
                    </div>
                    <div>
                      <span className="label">Verified / Restored SHA-256</span>
                      <div className="mono hash-break">
                        {verifyResult?.actual_sha256 ||
                          selectedDoc.sha256_hash}
                      </div>
                    </div>
                  </div>

                  <p className="muted small">
                    Private keys remain exclusively on the Recipient&rsquo;s device (AndroidKeyStore /
                    secure vault). When the Recipient clicks <strong>Open Securely</strong>, AES-256-GCM
                    restores the original bytes and confirms an exact SHA-256 match.
                  </p>
                </section>
              ),
            },
            {
              id: "demo_decryption_flow",
              label: "4. 14-Step Decryption & Protected Viewer Flow",
              render: () => (
                <section className="card stack">
                  <h3>End-to-End Recipient Decryption &amp; Protected Viewer Flow</h3>
                  <ol className="stack small" style={{ paddingLeft: "1.2rem" }}>
                    <li>Recipient Authentication (Online JWT or Offline PBKDF2-SHA256 Verifier)</li>
                    <li>Document Authorization &amp; Policy Check (Org Isolation, Not Revoked, Not Expired)</li>
                    <li>Device &amp; Assigned Key Version Verification ({viewer.key_reference_id || "Assigned Key"})</li>
                    <li>Offline Permission &amp; Expiry Enforcement</li>
                    <li>Recipient-Specific X25519 Key-Envelope Retrieval ({(viewer.envelopes ?? []).length} envelope(s))</li>
                    <li>Android Keystore / Secure Vault Private Key Unwrapping (Never Exposed)</li>
                    <li>AES-256-GCM Authentication Tag Verification ({viewer.gcm_auth_tag_hex?.slice(0, 16) || "16-byte Tag"}...)</li>
                    <li>In-Memory Plaintext Decryption (Zero Files Written to Downloads/Gallery)</li>
                    <li>Restored Plaintext SHA-256 Computation ({selectedDoc.sha256_hash.slice(0, 20)}...)</li>
                    <li>Comparison Against Signed Distribution Manifest</li>
                    <li>Integrity Verification Result: {hashesMatch ? "MATCH VERIFIED" : "PENDING"}</li>
                    <li>Ed25519-Signed Decryption Receipt Generation</li>
                    <li>Tamper-Evident Provenance Ledger Block Append</li>
                    <li>Launch Protected In-Memory Viewer (Android FLAG_SECURE + Dynamic Watermark)</li>
                  </ol>
                </section>
              ),
            },
          ]}
        />
      )}
    </div>
  );
}
