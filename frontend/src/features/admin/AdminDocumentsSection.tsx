import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminApi, ApiError } from "../../services/api";
import type { DocumentItem, RecipientSummary } from "../../types/domain";
import { formatIstShort } from "../../utils/timeIst";

interface Props {
  recipients: RecipientSummary[];
  categories?: string[];
  onOpenDocument: (documentId: string) => void;
  onDocumentsChanged?: () => void;
}

const ACCEPTED_EXTENSIONS =
  ".pdf,.doc,.docx,.txt,.jpg,.jpeg,.png,.xls,.xlsx,.ppt,.pptx,.zip";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function AdminDocumentsSection({
  recipients,
  categories = ["Confidential Document", "Policy", "Contract", "Audit Report", "Other"],
  onOpenDocument,
  onDocumentsChanged,
}: Props) {
  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [docType, setDocType] = useState(categories[0] || "OTHER");
  const [vesselImo, setVesselImo] = useState("");
  const [voyageRef, setVoyageRef] = useState("");
  const [assignedRecipientId, setAssignedRecipientId] = useState("");

  const loadDocuments = useCallback(async (query?: string) => {
    setError(null);
    try {
      const rows = await adminApi.listDocuments(query);
      setDocuments(rows);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load documents.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDocuments();
  }, [loadDocuments]);

  async function handleUpload(e: FormEvent) {
    e.preventDefault();
    if (!file) {
      setError("Please select a file to upload.");
      return;
    }
    setUploading(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append("file", file);
      formData.append("title", title);
      formData.append("document_type", docType.toUpperCase().replace(/[^A-Z0-9]+/g, "_"));
      formData.append("category", docType);
      if (vesselImo.trim()) formData.append("vessel_imo", vesselImo.trim());
      if (voyageRef.trim()) formData.append("voyage_ref", voyageRef.trim());
      if (assignedRecipientId) formData.append("assigned_recipient_id", assignedRecipientId);

      await adminApi.uploadDocument(formData);
      setFile(null);
      setTitle("");
      setVesselImo("");
      setVoyageRef("");
      setAssignedRecipientId("");
      await loadDocuments(search);
      onDocumentsChanged?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Document upload failed.");
    } finally {
      setUploading(false);
    }
  }

  return (
    <>
      <section className="card span-full">
        <h3>Upload Protected Document</h3>
        <p className="muted">
          Computes SHA-256 of original binary contents and stores securely on the server.
          Supported: PDF, DOC, DOCX, TXT, JPG, JPEG, PNG, XLS, XLSX, PPT, PPTX, ZIP.
        </p>

        {error && <div className="alert error">{error}</div>}

        <form onSubmit={handleUpload} className="stack">
          <div className="grid-two">
            <label className="field">
              <span>Document Title *</span>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Q4 Compliance Audit Report"
                required
              />
            </label>

            <label className="field">
              <span>Industry Category</span>
              <select value={docType} onChange={(e) => setDocType(e.target.value)}>
                {categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="grid-two">
            <label className="field">
              <span>Department / Unit Reference (optional)</span>
              <input
                type="text"
                value={vesselImo}
                onChange={(e) => setVesselImo(e.target.value)}
                placeholder="e.g., DEPT-FIN-01"
              />
            </label>

            <label className="field">
              <span>Tracking Reference (optional)</span>
              <input
                type="text"
                value={voyageRef}
                onChange={(e) => setVoyageRef(e.target.value)}
                placeholder="e.g., REF-2026-11"
              />
            </label>
          </div>

          <div className="grid-two">
            <label className="field">
              <span>Assign Recipient (optional)</span>
              <select
                value={assignedRecipientId}
                onChange={(e) => setAssignedRecipientId(e.target.value)}
              >
                <option value="">Unassigned</option>
                {recipients
                  .filter((r) => r.status !== "REVOKED")
                  .map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.full_name} ({r.recipient_code})
                    </option>
                  ))}
              </select>
            </label>

            <label className="field">
              <span>Select File *</span>
              <input
                type="file"
                accept={ACCEPTED_EXTENSIONS}
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                required
              />
            </label>
          </div>

          <button type="submit" className="btn primary" disabled={uploading}>
            {uploading ? "Hashing & Storing..." : "Upload & Register Document"}
          </button>
        </form>
      </section>

      <section className="card span-full">
        <div className="section-head">
          <h3>Official Document Registry ({documents.length})</h3>
          <div className="header-actions">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search ID, title, filename, IMO..."
              className="search-input"
            />
            <button
              type="button"
              className="btn secondary"
              onClick={() => void loadDocuments(search)}
            >
              Search
            </button>
          </div>
        </div>

        {loading ? (
          <p className="muted">Loading documents...</p>
        ) : documents.length === 0 ? (
          <p className="muted">No documents registered yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Document ID</th>
                  <th>Title</th>
                  <th>Type / Size</th>
                  <th>SHA-256</th>
                  <th>Uploaded</th>
                  <th>Assigned Recipient</th>
                  <th>Integrity</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {documents.map((doc) => (
                  <tr key={doc.id}>
                    <td>
                      <code>{doc.document_code}</code>
                    </td>
                    <td>
                      <div>{doc.title}</div>
                      <span className="muted">{doc.original_filename}</span>
                    </td>
                    <td>
                      .{(doc.file_extension || "FILE").toUpperCase()} • {formatBytes(doc.file_size_bytes)}
                    </td>
                    <td>
                      <code>{doc.sha256_hash.slice(0, 14)}...</code>
                    </td>
                    <td>
                      <div>{new Date(doc.created_at).toLocaleDateString()}</div>
                      <span className="muted">{doc.uploader_full_name}</span>
                    </td>
                    <td>
                      <div>
                        {doc.assigned_recipient_code
                          ? `${doc.assigned_recipient_name} (${doc.assigned_recipient_code})`
                          : "Unassigned"}
                      </div>
                      <span className="muted small">
                        Expiry:{" "}
                        {doc.expires_at ? formatIstShort(doc.expires_at) : "Pending Admin Expiry"}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`status-tag ${doc.last_verification_status.toLowerCase()}`}
                      >
                        {doc.last_verification_status}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn small primary"
                        onClick={() => onOpenDocument(doc.id)}
                      >
                        View Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
