import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminApi, ApiError } from "../../services/api";
import { downloadService } from "../../services/downloadService";
import type { LeakInvestigation } from "../../types/domain";

export function LeakInvestigationSection() {
  const [investigations, setInvestigations] = useState<LeakInvestigation[]>([]);
  const [latestResult, setLatestResult] = useState<LeakInvestigation | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [downloadingPdfId, setDownloadingPdfId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    setError(null);
    try {
      const rows = await adminApi.listInvestigations(50);
      setInvestigations(rows);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load investigations.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleAnalyze(e: FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError("Select a suspected leaked document to analyze.");
      return;
    }
    setAnalyzing(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append("file", selectedFile);
      const res = await adminApi.startInvestigation(formData);
      setLatestResult(res);
      setSelectedFile(null);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Leak investigation failed.");
    } finally {
      setAnalyzing(false);
    }
  }

  async function handleExport(investigationId: string, code: string) {
    setError(null);
    try {
      const report = await adminApi.exportInvestigationReport(investigationId);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `leak-investigation-${code}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to export investigation report.");
    }
  }

  async function handleDownloadEvidencePdf(investigationId: string, code: string) {
    setError(null);
    setNotice(null);
    setDownloadingPdfId(investigationId);
    try {
      const blob = await adminApi.downloadInvestigationReportPdf(investigationId);
      const saved = await downloadService.saveBlobDownload({
        ownerKey: "admin",
        roleFolder: "ProvenanceGuard",
        categoryFolder: "Verification_Reports",
        documentId: investigationId,
        documentCode: code,
        documentTitle: `Leak Evidence Report ${code}`,
        filename: `leak-evidence-${code}.pdf`,
        mimeType: "application/pdf",
        blob,
      });
      setNotice(`Evidence Report PDF saved: ${saved.storageLocation}${saved.filename}`);
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to download PDF evidence report."
      );
    } finally {
      setDownloadingPdfId(null);
    }
  }

  return (
    <section className="card span-full">
      <div className="section-head">
        <div>
          <h3>Photographic Leak Verification &amp; Forensic Investigation</h3>
          <p className="muted">
            Upload a suspected leaked photo, screenshot, or document (PDF, PNG, JPG, JPEG) to
            verify embedded HMAC forensic watermarks, visible diagonal watermark labels/OCR, and
            correlate with distribution &amp; decryption records.
          </p>
        </div>
        <button type="button" className="btn secondary" onClick={() => void loadHistory()}>
          Refresh
        </button>
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}

      <form onSubmit={handleAnalyze} className="stack" style={{ marginBottom: "1rem" }}>
        <div className="grid-two">
          <label className="field">
            <span>Suspected Leaked Photo / Screenshot / Document *</span>
            <input
              type="file"
              accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              required
            />
          </label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button type="submit" className="btn primary" disabled={analyzing}>
              {analyzing ? "Analyzing Watermark & OCR..." : "Verify Leaked File"}
            </button>
          </div>
        </div>
      </form>

      {latestResult && (
        <div
          className={`alert ${
            latestResult.outcome === "MATCH_FOUND" || latestResult.outcome === "POSSIBLE_MATCH"
              ? "success"
              : "error"
          }`}
          style={{ marginBottom: "1rem" }}
        >
          <div className="section-head">
            <div>
              <strong>
                Investigation {latestResult.investigation_code}: {latestResult.outcome}
              </strong>
              {typeof latestResult.evidence?.match_tier === "string" && (
                <span className="badge active" style={{ marginLeft: "0.5rem" }}>
                  {latestResult.evidence.match_tier} (
                  {Math.round(
                    Number(
                      latestResult.evidence.matching_confidence ??
                        latestResult.evidence.confidence ??
                        0
                    ) * 100
                  )}
                  %)
                </span>
              )}
            </div>
            <div className="inline-actions">
              <button
                type="button"
                className="btn small primary"
                disabled={downloadingPdfId === latestResult.id}
                onClick={() =>
                  void handleDownloadEvidencePdf(latestResult.id, latestResult.investigation_code)
                }
              >
                {downloadingPdfId === latestResult.id
                  ? "Generating PDF..."
                  : "Download Evidence Report (.pdf)"}
              </button>
              <button
                type="button"
                className="btn small secondary"
                onClick={() => void handleExport(latestResult.id, latestResult.investigation_code)}
              >
                Export JSON
              </button>
            </div>
          </div>
          <div className="mono-break">
            Suspected SHA-256: <code>{latestResult.suspected_sha256}</code>
          </div>
          {(latestResult.outcome === "MATCH_FOUND" || latestResult.outcome === "POSSIBLE_MATCH") && (
            <div style={{ marginTop: "0.4rem" }}>
              <div>
                <strong>Matched Document:</strong> {latestResult.matched_document_title} (
                <code>{latestResult.matched_document_code}</code>)
              </div>
              <div>
                <strong>Associated Recipient Copy:</strong> {latestResult.matched_recipient_name} (
                <code>{latestResult.matched_recipient_code}</code>)
              </div>
              {latestResult.extracted_watermark_id && (
                <div>
                  <strong>Watermark ID:</strong> <code>{latestResult.extracted_watermark_id}</code>
                </div>
              )}
              <div className="mono-break">
                <strong>Manifest ID:</strong> <code>{latestResult.matched_manifest_id}</code>
              </div>
              {typeof latestResult.evidence?.matched_key_id === "string" && (
                <div className="mono-break">
                  <strong>Key Used:</strong> <code>{latestResult.evidence.matched_key_id}</code> (v
                  {String(latestResult.evidence.matched_key_version ?? "?")})
                </div>
              )}
              {typeof latestResult.evidence?.matched_receipt_id === "string" && (
                <div className="mono-break">
                  <strong>Decryption Receipt:</strong>{" "}
                  <code>{latestResult.evidence.matched_receipt_id}</code>
                </div>
              )}
            </div>
          )}
          <p className="muted" style={{ marginTop: "0.5rem", marginBottom: 0 }}>
            {latestResult.attribution_note}
          </p>
        </div>
      )}

      <h4>Investigation History ({investigations.length})</h4>
      {loading ? (
        <p className="muted">Loading investigations...</p>
      ) : investigations.length === 0 ? (
        <p className="muted">No leak investigations conducted yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Investigation ID</th>
                <th>Suspected File</th>
                <th>Outcome</th>
                <th>Matched Copy</th>
                <th>Date</th>
                <th>Export</th>
              </tr>
            </thead>
            <tbody>
              {investigations.map((inv) => (
                <tr key={inv.id}>
                  <td>
                    <code>{inv.investigation_code}</code>
                  </td>
                  <td>
                    <div>{inv.suspected_filename}</div>
                    <code>{inv.suspected_sha256.slice(0, 12)}...</code>
                  </td>
                  <td>
                    <span
                      className={`status-tag ${
                        inv.outcome === "MATCH_FOUND" ? "verified" : "unverified"
                      }`}
                    >
                      {inv.outcome}
                    </span>
                  </td>
                  <td>
                    {inv.matched_recipient_code
                      ? `${inv.matched_recipient_name} (${inv.matched_recipient_code})`
                      : "—"}
                  </td>
                  <td>{new Date(inv.created_at).toLocaleString()}</td>
                  <td>
                    <div className="inline-actions" style={{ gap: "0.35rem" }}>
                      <button
                        type="button"
                        className="btn small primary"
                        disabled={downloadingPdfId === inv.id}
                        onClick={() =>
                          void handleDownloadEvidencePdf(inv.id, inv.investigation_code)
                        }
                      >
                        PDF
                      </button>
                      <button
                        type="button"
                        className="btn small secondary"
                        onClick={() => void handleExport(inv.id, inv.investigation_code)}
                      >
                        JSON
                      </button>
                    </div>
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
