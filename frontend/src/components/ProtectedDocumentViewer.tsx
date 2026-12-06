import { useEffect, useState } from "react";
import { screenSecurity } from "../services/screenSecurity";

export interface ProtectedViewerPayload {
  documentId: string;
  documentCode?: string;
  documentTitle?: string;
  filename?: string;
  mimeType?: string;
  verifiedSha256?: string;
  downloadUrl?: string;
  textPreview?: string;
  plaintextBytes?: Uint8Array;
  recipientCode: string;
  recipientName: string;
  watermarkId?: string | null;
  expiresAt?: string | null;
  message: string;
}

interface Props {
  payload: ProtectedViewerPayload;
  onDownloadDecrypted?: () => Promise<void> | void;
  onClose: () => void;
}

export function ProtectedDocumentViewer({ payload, onDownloadDecrypted, onClose }: Props) {
  const [secureActive, setSecureActive] = useState(false);
  const [captureWarning, setCaptureWarning] = useState<string | null>(null);
  const [downloadingDecrypted, setDownloadingDecrypted] = useState(false);
  const [downloadFeedback, setDownloadFeedback] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const isNative = screenSecurity.isNativeAndroid();

  useEffect(() => {
    let active = true;
    let removeListener: (() => void) | null = null;

    void screenSecurity.enable().then((res) => {
      if (active) setSecureActive(res.enabled);
    });
    void screenSecurity
      .onScreenCaptureDetected((evt) => {
        if (active) {
          setCaptureWarning(
            evt.message ||
              "Screen capture attempt detected! Protected document viewing is restricted."
          );
        }
      })
      .then((unsub) => {
        removeListener = unsub;
      });

    const onKeyDown = (e: KeyboardEvent) => {
      const key = e.key.toLowerCase();
      if ((e.ctrlKey || e.metaKey) && (key === "s" || key === "p" || key === "c")) {
        e.preventDefault();
      }
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      active = false;
      window.removeEventListener("keydown", onKeyDown);
      if (removeListener) removeListener();
      void screenSecurity.disable();
      // Zero out temporary plaintext buffer on close/unmount
      if (payload.plaintextBytes) {
        payload.plaintextBytes.fill(0);
      }
      if (payload.downloadUrl) {
        try {
          URL.revokeObjectURL(payload.downloadUrl);
        } catch {
          // Ignore
        }
      }
    };
  }, [payload]);

  const mime = (payload.mimeType || "").toLowerCase();
  const isPdf = mime === "application/pdf" || (payload.filename || "").toLowerCase().endsWith(".pdf");
  const isImage = mime.startsWith("image/");
  const isText = payload.textPreview !== undefined || mime.startsWith("text/");
  const watermarkText = `${payload.recipientCode} • ${payload.recipientName} • ${
    payload.documentCode || payload.documentId
  } • PROTECTED VIEW`;

  return (
    <section
      className="card span-full protected-viewer-surface"
      onContextMenu={(e) => e.preventDefault()}
      style={{ userSelect: "none", WebkitUserSelect: "none" }}
    >
      <div className="section-header" style={{ marginBottom: "0.5rem" }}>
        <div>
          <div className="inline-actions">
            <span className="status-tag verified">Protected In-Memory Viewer</span>
            <span className={`badge ${secureActive ? "active" : "pending"}`}>
              {isNative
                ? secureActive
                  ? "FLAG_SECURE ACTIVE"
                  : "SECURE SCREEN REQUESTED"
                : "WEB PREVIEW (NO OS FLAG_SECURE)"}
            </span>
          </div>
          <h3 style={{ marginTop: "0.35rem" }}>
            {payload.documentTitle || payload.filename || "Protected Document"}
          </h3>
          <p className="muted small">
            {payload.message}
            {payload.watermarkId ? ` • Watermark: ${payload.watermarkId}` : ""}
            {payload.expiresAt ? ` • Expires: ${new Date(payload.expiresAt).toLocaleString()}` : ""}
          </p>
        </div>
        <div className="inline-actions" style={{ flexWrap: "wrap", gap: "0.4rem" }}>
          {onDownloadDecrypted && (
            <button
              type="button"
              className="btn small primary"
              disabled={downloadingDecrypted}
              onClick={async () => {
                setDownloadingDecrypted(true);
                setDownloadFeedback(null);
                setDownloadError(null);
                try {
                  await onDownloadDecrypted();
                  setDownloadFeedback(
                    `Saved watermarked decrypted file to Download/ProvenanceGuard/Decrypted/ (${payload.filename || "document"})`
                  );
                } catch (err) {
                  setDownloadError(
                    err instanceof Error ? err.message : "Failed to save decrypted file."
                  );
                } finally {
                  setDownloadingDecrypted(false);
                }
              }}
            >
              {downloadingDecrypted
                ? "Saving..."
                : `Download Decrypted Original (${payload.filename || "file"})`}
            </button>
          )}
          <button type="button" className="btn small secondary" onClick={onClose}>
            Close Protected Viewer
          </button>
        </div>
      </div>

      {downloadFeedback && <div className="alert success">{downloadFeedback}</div>}
      {downloadError && <div className="alert error">{downloadError}</div>}
      {onDownloadDecrypted && (
        <div className="alert warn small" style={{ marginBottom: "0.6rem" }}>
          Plaintext Sharing Warning: Decrypted downloads contain your recipient-specific forensic
          watermark and are logged to Admin Download Activity. Do not share decrypted files externally.
        </div>
      )}

      {captureWarning && <div className="alert error">{captureWarning}</div>}

      {payload.verifiedSha256 && (
        <div className="alert success" style={{ marginBottom: "0.75rem" }}>
          <div className="inline-actions">
            <span className="badge active">SHA-256 MATCH VERIFIED</span>
            <span className="small">AES-256-GCM Authenticated &bull; In-Memory Only</span>
          </div>
          <div className="mono-break small" style={{ marginTop: "0.25rem" }}>
            Restored SHA-256: <code>{payload.verifiedSha256}</code>
          </div>
        </div>
      )}

      <div className="protected-viewer-stage" style={{ position: "relative" }}>
        <div className="protected-watermark-banner" aria-hidden="true">
          {watermarkText}
        </div>

        {isPdf && payload.downloadUrl ? (
          <iframe
            title={payload.filename || "Protected PDF Viewer"}
            src={`${payload.downloadUrl}#toolbar=0&navpanes=0&scrollbar=1`}
            style={{
              width: "100%",
              height: "480px",
              border: "1px solid #C9E2F8",
              borderRadius: "8px",
              background: "#FFFFFF",
            }}
          />
        ) : isImage && payload.downloadUrl ? (
          <div style={{ textAlign: "center", padding: "0.5rem", background: "#F8FBFF", borderRadius: "8px" }}>
            <img
              src={payload.downloadUrl}
              alt={payload.filename || "Protected image"}
              draggable={false}
              style={{ maxWidth: "100%", maxHeight: "460px", borderRadius: "6px", pointerEvents: "none" }}
            />
          </div>
        ) : isText && payload.textPreview !== undefined ? (
          <pre
            style={{
              margin: 0,
              padding: "0.85rem",
              background: "#FFFFFF",
              border: "1px solid #C9E2F8",
              borderRadius: "8px",
              maxHeight: "380px",
              overflow: "auto",
              whiteSpace: "pre-wrap",
              userSelect: "none",
            }}
          >
            {payload.textPreview}
          </pre>
        ) : (
          <div className="alert info">
            <strong>Format Not Directly Renderable In-App ({payload.mimeType || "Binary"}):</strong>{" "}
            To protect plaintext confidentiality, ProvenanceGuard does not export or save decrypted
            copies of this format to external applications.
          </div>
        )}
      </div>

      <p className="muted small" style={{ marginTop: "0.6rem" }}>
        Security notice: On Android, <code>FLAG_SECURE</code> blocks screenshots, screen recording,
        and recent-apps previews; however, no software can prevent an external camera from
        photographing the display or a rooted OS from bypassing protections.
      </p>
    </section>
  );
}
