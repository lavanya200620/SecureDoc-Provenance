import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminApi, ApiError } from "../../services/api";
import { downloadService } from "../../services/downloadService";
import type { LeakInvestigation } from "../../types/domain";
import { formatIstShort } from "../../utils/timeIst";

function isPositiveAttribution(outcome: string): boolean {
  return (
    outcome === "VERIFIED_RECIPIENT_MATCH" ||
    outcome === "MATCH_FOUND" ||
    outcome === "POSSIBLE_MATCH"
  );
}

function safeRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function safeArray(v: unknown): Array<Record<string, unknown>> {
  return Array.isArray(v) ? v.filter((x) => x && typeof x === "object") as Array<Record<string, unknown>> : [];
}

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
      setError("Select a suspected leaked photo, screenshot, or document to analyze.");
      return;
    }
    setAnalyzing(true);
    setError(null);
    setNotice(null);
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

  const ev = safeRecord(latestResult?.evidence);
  const rh = safeRecord(ev.recipient_history);
  const recDet = safeRecord(rh.recipient_details);
  const docDist = safeRecord(rh.document_and_distribution);
  const permHist = safeArray(rh.permission_history);
  const decDl = safeRecord(rh.decryption_and_download_history);
  const decEvts = safeArray(decDl.decryption_events);
  const dlEvts = safeArray(decDl.downloads);
  const secAudit = safeRecord(rh.security_and_audit_history);
  const devices = safeArray(secAudit.devices);
  const anomalies = safeArray(secAudit.security_anomalies);
  const revocations = safeArray(secAudit.revocations);
  const ledgerEvts = safeArray(secAudit.ledger_events);
  const priorInvs = safeArray(secAudit.previous_investigations);
  const xforms = Array.isArray(ev.transformations_detected)
    ? (ev.transformations_detected as string[])
    : [];
  const matchedLines = Array.isArray(ev.matched_line_indices)
    ? (ev.matched_line_indices as number[])
    : [];
  const missingLines = Array.isArray(ev.missing_or_invalid_lines)
    ? (ev.missing_or_invalid_lines as number[])
    : [];
  const authLines = safeArray(ev.authenticated_lines);
  const tamperReasons = Array.isArray(ev.tampering_reasons)
    ? (ev.tampering_reasons as string[])
    : [];
  const totalRegLines =
    typeof ev.total_registered_lines === "number" ? ev.total_registered_lines : null;

  return (
    <section className="card span-full stack">
      <div className="section-head">
        <div>
          <h3>Photographic Leak Verification &amp; Forensic Investigation</h3>
          <p className="muted">
            Upload a suspected leaked image, screenshot (including single-line excerpts),
            mobile-camera photograph, or document (PNG, JPG, JPEG, PDF, DOCX, TXT, XLSX, PPTX) to
            extract invisible recipient-specific line-level forensic watermarks and review recorded
            recipient attribution history.
          </p>
        </div>
        <button type="button" className="btn secondary" onClick={() => void loadHistory()}>
          Refresh
        </button>
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}

      <form onSubmit={handleAnalyze} className="stack">
        <div className="grid-two">
          <label className="field">
            <span>Suspected Leaked Photo / Screenshot / Document *</span>
            <input
              type="file"
              accept=".png,.jpg,.jpeg,.pdf,.docx,.txt,.xlsx,.pptx,image/png,image/jpeg,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,application/vnd.openxmlformats-officedocument.presentationml.presentation,text/plain"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              required
            />
          </label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button type="submit" className="btn primary" disabled={analyzing}>
              {analyzing ? "Running Multi-Recipient Forensics..." : "Verify Leaked File"}
            </button>
          </div>
        </div>
      </form>

      {latestResult && (
        <div
          className={`card stack ${
            isPositiveAttribution(latestResult.outcome) ? "alert success" : "alert error"
          }`}
        >
          <div className="section-head">
            <div>
              <strong>
                Investigation {latestResult.investigation_code}: {latestResult.outcome}
              </strong>
              <span className="badge active" style={{ marginLeft: "0.5rem" }}>
                Confidence:{" "}
                {Math.round(Number(ev.matching_confidence ?? ev.confidence ?? 0) * 100)}%
              </span>
              {typeof ev.token_auth_status === "string" && (
                <span className="badge" style={{ marginLeft: "0.4rem" }}>
                  Auth: {ev.token_auth_status}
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

          <div className="info-grid">
            <div>
              <span className="label">Suspected File</span>
              <div>
                {latestResult.suspected_filename} ({latestResult.file_extension.toUpperCase()} &bull;{" "}
                {latestResult.file_size_bytes.toLocaleString()} B)
              </div>
              <div className="mono small hash-break">{latestResult.suspected_sha256}</div>
            </div>
            <div>
              <span className="label">Original Document</span>
              <div>
                {latestResult.matched_document_title || "Not Identified"}{" "}
                {latestResult.matched_document_code && (
                  <code>({latestResult.matched_document_code})</code>
                )}
              </div>
            </div>
            <div>
              <span className="label">Watermark Status &amp; Version</span>
              <div>
                {String(ev.token_auth_status || latestResult.outcome)} &bull; v
                {String(ev.watermark_version || "4.0")}
              </div>
              {latestResult.extracted_watermark_id && (
                <div className="mono small">Token Ref: {latestResult.extracted_watermark_id}</div>
              )}
            </div>
            <div>
              <span className="label">Detected Transformations</span>
              <div className="small">{xforms.length > 0 ? xforms.join(", ") : "None detected"}</div>
            </div>
            {(matchedLines.length > 0 || missingLines.length > 0 || totalRegLines !== null) && (
              <div>
                <span className="label">Line-Level Watermark Verification</span>
                <div className="small">
                  Authenticated lines: {authLines.length || matchedLines.length}
                  {totalRegLines !== null ? ` / ${totalRegLines}` : ""}
                  {matchedLines.length > 0 ? ` (Lines: ${matchedLines.join(", ")})` : ""}
                </div>
                {missingLines.length > 0 && (
                  <div className="small muted">
                    Missing or invalid lines: {missingLines.join(", ")}
                  </div>
                )}
              </div>
            )}
          </div>

          {latestResult.outcome === "TAMPERING_DETECTED" && (
            <div className="alert error" style={{ marginTop: "0.25rem" }}>
              <strong>Tampering Detected:</strong>{" "}
              {tamperReasons.length > 0
                ? tamperReasons.join(", ")
                : "Conflicting or altered line-level forensic signals detected."}
            </div>
          )}

          {latestResult.outcome === "INSUFFICIENT_EVIDENCE" && (
            <div className="alert" style={{ background: "#FFF8E6", color: "#5C3D00", border: "1px solid #F2D388" }}>
              <strong>Insufficient Evidence:</strong> Surviving line or pixel evidence was below
              cryptographic authentication thresholds; refusing unverified attribution.
            </div>
          )}

          {typeof ev.reason === "string" && !isPositiveAttribution(latestResult.outcome) && (
            <div className="small">{ev.reason}</div>
          )}

          {isPositiveAttribution(latestResult.outcome) && (
            <div
              className="card stack"
              style={{ background: "#FFFFFF", border: "1px solid #C9E2F8", color: "#0C2340" }}
            >
              <h4>Verified Attribution &amp; Recorded Recipient History</h4>

              <div className="info-grid">
                <div>
                  <span className="label">Recipient Details</span>
                  <div>
                    <strong>
                      {String(recDet.recipient_name || latestResult.matched_recipient_name || "Unavailable")}
                    </strong>{" "}
                    (<code>{String(recDet.recipient_code || latestResult.matched_recipient_code || "Unavailable")}</code>)
                  </div>
                  <div className="small">
                    Org: {String(recDet.organization_name || "Unavailable")} &bull; Status:{" "}
                    {String(recDet.account_status || "Unavailable")}
                  </div>
                </div>

                <div>
                  <span className="label">Distribution &amp; Assignment</span>
                  <div className="mono small">
                    Distribution ID: {String(docDist.distribution_id || ev.distribution_id || "Unavailable")}
                  </div>
                  <div className="small">
                    Assigned: {String(docDist.assigned_at_ist || "Unavailable")}
                  </div>
                  <div className="small">
                    Expiry: {String(docDist.expires_at_ist || "Unavailable")}
                  </div>
                </div>

                <div>
                  <span className="label">Permission History ({permHist.length})</span>
                  {permHist.length === 0 ? (
                    <div className="muted small">Unavailable / none recorded</div>
                  ) : (
                    permHist.slice(0, 3).map((p, idx) => (
                      <div key={idx} className="small">
                        {String(p.status)} &bull; Req: {String(p.requested_at_ist)} &bull; By:{" "}
                        {String(p.decided_by_name)}
                      </div>
                    ))
                  )}
                </div>

                <div>
                  <span className="label">
                    Decryption ({decEvts.length}) &amp; Downloads ({dlEvts.length})
                  </span>
                  {decEvts.slice(0, 2).map((d, idx) => (
                    <div key={idx} className="small">
                      Decrypt {String(d.result)}: {String(d.timestamp_ist)} ({String(d.device_reference)})
                    </div>
                  ))}
                  {dlEvts.slice(0, 2).map((dl, idx) => (
                    <div key={idx} className="small">
                      Download {String(dl.download_type)} ({String(dl.save_status)}):{" "}
                      {String(dl.timestamp_ist)}
                    </div>
                  ))}
                  {decEvts.length === 0 && dlEvts.length === 0 && (
                    <div className="muted small">No decryption or download events recorded</div>
                  )}
                </div>

                <div>
                  <span className="label">Devices &amp; Security</span>
                  <div className="small">
                    Recorded IP: {String(secAudit.recorded_ip_address || "Unavailable")}
                  </div>
                  {devices.slice(0, 2).map((dv, idx) => (
                    <div key={idx} className="mono small">
                      {String(dv.device_name)} ({String(dv.platform)}) &bull; FP:{" "}
                      {String(dv.device_fingerprint)}
                    </div>
                  ))}
                  <div className="small">
                    Anomalies: {anomalies.length} &bull; Revocations: {revocations.length}
                  </div>
                </div>

                <div>
                  <span className="label">
                    Ledger Events ({ledgerEvts.length}) &amp; Prior Investigations ({priorInvs.length})
                  </span>
                  {ledgerEvts.slice(0, 3).map((lb, idx) => (
                    <div key={idx} className="mono small">
                      #{String(lb.sequence_no)} {String(lb.event_type)} ({String(lb.timestamp_ist)})
                    </div>
                  ))}
                  {priorInvs.slice(0, 2).map((pi, idx) => (
                    <div key={idx} className="small">
                      Prior: {String(pi.investigation_code)} ({String(pi.outcome)})
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          <p className="muted small" style={{ margin: 0 }}>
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
                <th>Date (IST)</th>
                <th>Inspect / Export</th>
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
                        isPositiveAttribution(inv.outcome) ? "verified" : "unverified"
                      }`}
                    >
                      {inv.outcome}
                    </span>
                  </td>
                  <td>
                    {inv.matched_recipient_code
                      ? `${inv.matched_recipient_name} (${inv.matched_recipient_code})`
                      : "Unavailable"}
                  </td>
                  <td className="small">{formatIstShort(inv.created_at)}</td>
                  <td>
                    <div className="inline-actions" style={{ gap: "0.35rem" }}>
                      <button
                        type="button"
                        className="btn small secondary"
                        onClick={() => setLatestResult(inv)}
                      >
                        Details
                      </button>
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
