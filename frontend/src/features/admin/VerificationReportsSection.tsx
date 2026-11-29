import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type {
  DocumentItem,
  ReportableEventItem,
  VerificationReport,
  VerificationReportSummary,
} from "../../types/domain";

export function VerificationReportsSection() {
  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [search, setSearch] = useState("");
  const [selectedDocId, setSelectedDocId] = useState("");
  const [reports, setReports] = useState<VerificationReportSummary[]>([]);
  const [events, setEvents] = useState<ReportableEventItem[]>([]);
  const [eventQuery, setEventQuery] = useState("");
  const [activeReport, setActiveReport] = useState<VerificationReport | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async (q?: string) => {
    setError(null);
    try {
      const [docs, reps, evs] = await Promise.all([
        adminApi.listDocuments(q),
        adminApi.listReports(),
        adminApi.listReportableEvents({ q: eventQuery || undefined }),
      ]);
      setDocuments(docs);
      setReports(reps);
      setEvents(evs);
      if (docs.length > 0 && !selectedDocId) {
        setSelectedDocId(docs[0].id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load verification reports.");
    }
  }, [selectedDocId, eventQuery]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleGenerateReport() {
    if (!selectedDocId) {
      setError("Select a document to verify.");
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const rep = await adminApi.verifyAndGenerateReport(selectedDocId);
      setActiveReport(rep);
      await loadData(search);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Verification report failed.");
    } finally {
      setRunning(false);
    }
  }

  async function handleOpenReport(reportId: string) {
    setError(null);
    try {
      const rep = await adminApi.getReport(reportId);
      setActiveReport(rep);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load report.");
    }
  }

  async function handleDownload(reportId: string, reportCode: string, format: "json" | "csv" | "pdf") {
    setError(null);
    try {
      const blob = await adminApi.downloadReportExport(reportId, format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${reportCode}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Download failed.");
    }
  }

  async function handleDownloadBlob(promise: Promise<Blob>, filename: string) {
    setError(null);
    try {
      const blob = await promise;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Report export failed.");
    }
  }

  return (
    <section className="card span-full">
      <div className="section-head">
        <div>
          <h3>Document Verification & Evidence Reports</h3>
          <p className="muted">
            Run comprehensive cryptographic, manifest, watermark, receipt, ledger, and checkpoint
            verification and export signed evidence reports.
          </p>
        </div>
        <div className="header-actions">
          <input
            type="search"
            className="search-input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter documents..."
          />
          <button
            type="button"
            className="btn secondary"
            onClick={() => void loadData(search)}
          >
            Search
          </button>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}

      <div className="grid-two" style={{ marginBottom: "1rem" }}>
        <label className="field">
          <span>Select Document to Verify</span>
          <select value={selectedDocId} onChange={(e) => setSelectedDocId(e.target.value)}>
            {documents.length === 0 && <option value="">No documents available</option>}
            {documents.map((d) => (
              <option key={d.id} value={d.id}>
                {d.document_code} — {d.title}
              </option>
            ))}
          </select>
        </label>
        <div style={{ display: "flex", alignItems: "flex-end" }}>
          <button
            type="button"
            className="btn primary"
            onClick={() => void handleGenerateReport()}
            disabled={running || !selectedDocId}
          >
            {running ? "Running Full Verification..." : "Verify & Generate Report"}
          </button>
        </div>
      </div>

      {activeReport && (
        <div className="cred-box" style={{ marginBottom: "1rem" }}>
          <div className="section-head">
            <div>
              <strong>
                Report {activeReport.report_code} — Overall Status:{" "}
                <span
                  className={`status-tag ${
                    activeReport.overall_status === "VERIFIED"
                      ? "verified"
                      : activeReport.overall_status === "FAILED"
                      ? "tampered"
                      : "pending_enrollment"
                  }`}
                >
                  {activeReport.overall_status}
                </span>
              </strong>
              <div className="mono-break" style={{ marginTop: "0.25rem" }}>
                Evidence SHA-256: <code>{activeReport.evidence_sha256}</code>
              </div>
            </div>
            <div className="actions-cell">
              <button
                type="button"
                className="btn small secondary"
                onClick={() =>
                  void handleDownload(activeReport.id, activeReport.report_code, "json")
                }
              >
                JSON
              </button>
              <button
                type="button"
                className="btn small secondary"
                onClick={() =>
                  void handleDownload(activeReport.id, activeReport.report_code, "csv")
                }
              >
                CSV
              </button>
              <button
                type="button"
                className="btn small primary"
                onClick={() =>
                  void handleDownload(activeReport.id, activeReport.report_code, "pdf")
                }
              >
                PDF
              </button>
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Check</th>
                  <th>Status</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {activeReport.evidence.checks.map((chk) => (
                  <tr key={chk.check_name}>
                    <td>
                      <code>{chk.check_name}</code>
                    </td>
                    <td>
                      <span
                        className={`status-tag ${
                          chk.status === "VERIFIED"
                            ? "verified"
                            : chk.status === "FAILED"
                            ? "tampered"
                            : chk.status === "WARNING"
                            ? "pending_enrollment"
                            : "unverified"
                        }`}
                      >
                        {chk.status}
                      </span>
                    </td>
                    <td>{chk.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <h4>Previous Verification Reports ({reports.length})</h4>
      {reports.length === 0 ? (
        <p className="muted">No verification reports generated yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Report Code</th>
                <th>Document</th>
                <th>Status</th>
                <th>Generated</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((rep) => (
                <tr key={rep.id}>
                  <td>
                    <code>{rep.report_code}</code>
                  </td>
                  <td>
                    <div>{rep.document_title}</div>
                    <code>{rep.document_code}</code>
                  </td>
                  <td>
                    <span
                      className={`status-tag ${
                        rep.overall_status === "VERIFIED"
                          ? "verified"
                          : rep.overall_status === "FAILED"
                          ? "tampered"
                          : "pending_enrollment"
                      }`}
                    >
                      {rep.overall_status}
                    </span>
                  </td>
                  <td>{new Date(rep.created_at).toLocaleString()}</td>
                  <td className="actions-cell">
                    <button
                      type="button"
                      className="btn small secondary"
                      onClick={() => void handleOpenReport(rep.id)}
                    >
                      View
                    </button>
                    <button
                      type="button"
                      className="btn small primary"
                      onClick={() => void handleDownload(rep.id, rep.report_code, "pdf")}
                    >
                      PDF
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="stack" style={{ marginTop: "1.5rem" }}>
        <div className="section-header">
          <div>
            <h4>Organization Distribution &amp; Audit History Exports</h4>
            <p className="muted small">
              Download genuine database-backed reports in PDF, CSV, or JSON format.
            </p>
          </div>
          <div className="inline-actions">
            <button
              type="button"
              className="btn small primary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadDistributionsReport("pdf", selectedDocId || undefined),
                  "distribution-report.pdf"
                )
              }
            >
              Distribution PDF
            </button>
            <button
              type="button"
              className="btn small secondary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadDistributionsReport("csv", selectedDocId || undefined),
                  "distribution-report.csv"
                )
              }
            >
              Distribution CSV
            </button>
            <button
              type="button"
              className="btn small primary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadAuditHistoryReport("pdf"),
                  "audit-history.pdf"
                )
              }
            >
              Audit History PDF
            </button>
            <button
              type="button"
              className="btn small secondary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadAuditHistoryReport("csv"),
                  "audit-history.csv"
                )
              }
            >
              Audit History CSV
            </button>
            <button
              type="button"
              className="btn small primary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadKeyLifecycleReport("pdf"),
                  "key-lifecycle-report.pdf"
                )
              }
            >
              Key Lifecycle PDF
            </button>
            <button
              type="button"
              className="btn small secondary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadKeyLifecycleReport("csv"),
                  "key-lifecycle-report.csv"
                )
              }
            >
              Key Lifecycle CSV
            </button>
            <button
              type="button"
              className="btn small danger"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadKeyIncidentsReport("pdf"),
                  "key-incidents-report.pdf"
                )
              }
            >
              Key Incidents PDF
            </button>
            <button
              type="button"
              className="btn small secondary"
              onClick={() =>
                void handleDownloadBlob(
                  adminApi.downloadKeyIncidentsReport("csv"),
                  "key-incidents-report.csv"
                )
              }
            >
              Key Incidents CSV
            </button>
          </div>
        </div>

        <div className="section-header">
          <h4>Individual Event Reports ({events.length})</h4>
          <input
            type="search"
            className="search-input"
            value={eventQuery}
            onChange={(e) => setEventQuery(e.target.value)}
            placeholder="Filter events by action, doc, recipient..."
          />
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Event Type</th>
                <th>Actor</th>
                <th>Document / Recipient</th>
                <th>Timestamp</th>
                <th>Download Report</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.event_id}>
                  <td className="mono">{ev.action}</td>
                  <td>{ev.actor_name}</td>
                  <td>
                    <div>{ev.document_code || "N/A"}</div>
                    <div className="muted small">{ev.target_code || ev.target_name || ""}</div>
                  </td>
                  <td>{new Date(ev.created_at).toLocaleString()}</td>
                  <td className="actions-cell">
                    <button
                      type="button"
                      className="btn small primary"
                      onClick={() =>
                        void handleDownloadBlob(
                          adminApi.downloadEventReport(ev.event_id, "pdf"),
                          `event-${ev.event_id.slice(0, 8)}.pdf`
                        )
                      }
                    >
                      PDF
                    </button>
                    <button
                      type="button"
                      className="btn small secondary"
                      onClick={() =>
                        void handleDownloadBlob(
                          adminApi.downloadEventReport(ev.event_id, "csv"),
                          `event-${ev.event_id.slice(0, 8)}.csv`
                        )
                      }
                    >
                      CSV
                    </button>
                    <button
                      type="button"
                      className="btn small secondary"
                      onClick={() =>
                        void handleDownloadBlob(
                          adminApi.downloadEventReport(ev.event_id, "json"),
                          `event-${ev.event_id.slice(0, 8)}.json`
                        )
                      }
                    >
                      JSON
                    </button>
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={5} className="muted">
                    No audited events recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
