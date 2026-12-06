import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import { downloadService } from "../../services/downloadService";
import type {
  LedgerBlock,
  LedgerOverview,
  LedgerVerificationResult,
} from "../../types/domain";
import { formatIst } from "../../utils/timeIst";

export function LedgerSection() {
  const [overview, setOverview] = useState<LedgerOverview | null>(null);
  const [verification, setVerification] = useState<LedgerVerificationResult | null>(null);
  const [selectedBlock, setSelectedBlock] = useState<LedgerBlock | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadLedger = useCallback(async () => {
    setError(null);
    try {
      const data = await adminApi.getLedgerOverview(100);
      setOverview(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load provenance ledger.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadLedger();
  }, [loadLedger]);

  async function handleVerifyLedger() {
    setVerifying(true);
    setError(null);
    try {
      const result = await adminApi.verifyLedger();
      setVerification(result);
      await loadLedger();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Ledger verification failed.");
    } finally {
      setVerifying(false);
    }
  }

  async function handleExportReport() {
    setError(null);
    try {
      const report = await adminApi.exportProvenanceReport();
      setVerification(report.verification);
      const blob = new Blob([JSON.stringify(report, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `provenance-report-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to export provenance report.");
    }
  }

  return (
    <section className="card span-full">
      <div className="section-head">
        <div>
          <h3>Immutable Provenance Ledger</h3>
          <p className="muted">
            SHA-256 hash-chained event history anchored to an external HMAC-SHA256 checkpoint.
          </p>
        </div>
        <div className="header-actions">
          <button
            type="button"
            className="btn primary"
            onClick={() => void handleVerifyLedger()}
            disabled={verifying}
          >
            {verifying ? "Verifying Chain..." : "Verify Ledger Integrity"}
          </button>
          <button
            type="button"
            className="btn secondary"
            onClick={() => void handleExportReport()}
          >
            Export JSON
          </button>
          <button
            type="button"
            className="btn secondary"
            onClick={async () => {
              try {
                const blob = await adminApi.downloadLedgerExport("csv");
                await downloadService.saveBlobDownload({
                  ownerKey: "admin",
                  roleFolder: "ProvenanceGuard",
                  categoryFolder: "HashChain",
                  documentId: "ledger",
                  documentCode: "HASHCHAIN",
                  documentTitle: "Activity Ledger CSV",
                  filename: "Activity_Ledger.csv",
                  mimeType: "text/csv",
                  blob,
                });
              } catch (err) {
                setError(err instanceof Error ? err.message : "CSV export failed.");
              }
            }}
          >
            Export CSV
          </button>
          <button
            type="button"
            className="btn secondary"
            onClick={async () => {
              try {
                const blob = await adminApi.downloadLedgerExport("pdf");
                await downloadService.saveBlobDownload({
                  ownerKey: "admin",
                  roleFolder: "ProvenanceGuard",
                  categoryFolder: "HashChain",
                  documentId: "ledger",
                  documentCode: "HASHCHAIN",
                  documentTitle: "Activity Ledger PDF",
                  filename: "Activity_Ledger.pdf",
                  mimeType: "application/pdf",
                  blob,
                });
              } catch (err) {
                setError(err instanceof Error ? err.message : "PDF export failed.");
              }
            }}
          >
            Export PDF
          </button>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}

      {verification && (
        <div className={`alert ${verification.valid ? "success" : "error"}`}>
          <strong>
            {verification.valid
              ? `LEDGER INTEGRITY VERIFIED: ${verification.verified_blocks}/${verification.total_blocks} blocks valid and checkpoint matches.`
              : `TAMPERING ALERT (Earliest failure at Seq #${
                  verification.earliest_failure_sequence_no ?? "Checkpoint"
                }): ${verification.earliest_failure_reason}`}
          </strong>
          {!verification.valid && verification.issues.length > 1 && (
            <ul>
              {verification.issues.map((issue, idx) => (
                <li key={idx}>{issue}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {overview && (
        <div className="kpi-row" style={{ marginBottom: "1rem" }}>
          <div className="kpi">
            <span className="kpi-label">Total Ledger Blocks</span>
            <strong className="kpi-value">{overview.total_blocks}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Latest Sequence #</span>
            <strong className="kpi-value">
              {overview.latest_block ? overview.latest_block.sequence_no : "0"}
            </strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Trusted Checkpoint</span>
            <strong className="kpi-value">
              {overview.checkpoint.exists
                ? overview.checkpoint.matches_ledger
                  ? "HMAC Valid"
                  : "MISMATCH"
                : "Not Created"}
            </strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Latest Block Hash</span>
            <strong className="kpi-value" style={{ fontSize: "0.95rem" }}>
              <code>
                {overview.latest_block
                  ? `${overview.latest_block.block_hash.slice(0, 14)}...`
                  : "—"}
              </code>
            </strong>
          </div>
        </div>
      )}

      {loading ? (
        <p className="muted">Loading provenance ledger...</p>
      ) : !overview || overview.blocks.length === 0 ? (
        <p className="muted">No provenance ledger blocks recorded yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Seq #</th>
                <th>Event Type</th>
                <th>Timestamp</th>
                <th>Block Hash</th>
                <th>Prev Hash</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {overview.blocks.map((blk) => (
                <tr key={blk.id}>
                  <td>
                    <strong>#{blk.sequence_no}</strong>
                  </td>
                  <td>
                    <span className="badge">{blk.event_type}</span>
                  </td>
                  <td>{formatIst(blk.event_timestamp)}</td>
                  <td>
                    <code>{blk.block_hash.slice(0, 14)}...</code>
                  </td>
                  <td>
                    <code>{blk.previous_hash.slice(0, 14)}...</code>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn small secondary"
                      onClick={() => setSelectedBlock(blk)}
                    >
                      Block Details
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selectedBlock && (
        <div className="cred-box" style={{ marginTop: "1rem" }}>
          <div className="section-head">
            <h4>
              Block #{selectedBlock.sequence_no} — {selectedBlock.event_type}
            </h4>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setSelectedBlock(null)}
            >
              Close
            </button>
          </div>
          <div className="mono-break">
            <strong>Block ID:</strong> <code>{selectedBlock.id}</code>
          </div>
          <div className="mono-break">
            <strong>Event Ref:</strong> <code>{selectedBlock.event_ref}</code>
          </div>
          <div className="mono-break">
            <strong>Previous Hash:</strong> <code>{selectedBlock.previous_hash}</code>
          </div>
          <div className="mono-break">
            <strong>Block Hash:</strong> <code>{selectedBlock.block_hash}</code>
          </div>
          <div className="mono-break">
            <strong>Payload:</strong> <code>{JSON.stringify(selectedBlock.payload_json)}</code>
          </div>
        </div>
      )}
    </section>
  );
}
