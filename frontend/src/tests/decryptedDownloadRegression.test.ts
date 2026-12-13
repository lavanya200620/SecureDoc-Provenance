/// <reference types="vite/client" />
import "fake-indexeddb/auto";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ProtectedDocumentViewer } from "../components/ProtectedDocumentViewer";
import protectedViewerSource from "../components/ProtectedDocumentViewer.tsx?raw";
import { verifyPlaintextBeforeDownload } from "../features/recipient/RecipientDashboardPage";
import { downloadService } from "../services/downloadService";

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const buf = new Uint8Array(bytes.byteLength);
  buf.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("Decrypted Document Download Regression", () => {
  it("never zeroes payload.plaintextBytes inside ProtectedDocumentViewer useEffect cleanup", () => {
    expect(protectedViewerSource).not.toContain("payload.plaintextBytes.fill(0)");
  });

  it("displays original TXT content in viewer and preserves exact non-zero bytes for download", async () => {
    const originalText = "Demo4Text!";
    const originalBytes = new TextEncoder().encode(originalText);
    expect(originalBytes.byteLength).toBe(10);
    const expectedSha = await sha256Hex(originalBytes);

    const html = renderToString(
      createElement(ProtectedDocumentViewer, {
        payload: {
          documentId: "doc-demo4",
          documentCode: "DOC-DEMO4",
          documentTitle: "demo4.txt",
          filename: "demo4.txt",
          mimeType: "text/plain",
          verifiedSha256: expectedSha,
          textPreview: originalText,
          plaintextBytes: originalBytes,
          recipientCode: "REC-01",
          recipientName: "Recipient One",
          message: "Decryption successful.",
        },
        onDownloadDecrypted: async () => {},
        onClose: () => {},
      })
    );
    expect(html).toContain(originalText);
    expect(html).toContain("Download Decrypted");

    // Plaintext buffer must remain intact (not zero-filled)
    expect(Array.from(originalBytes)).not.toEqual(new Array(10).fill(0));

    const verified = await verifyPlaintextBeforeDownload(originalBytes, expectedSha);
    expect(verified).toEqual(originalBytes);
    expect(new TextDecoder().decode(verified)).toBe(originalText);

    // Verify Blob created by browser fallback has exact original bytes
    const capturedBlobs: Blob[] = [];
    const clickSpy = vi.fn();

    vi.stubGlobal("URL", {
      createObjectURL: vi.fn((blob: Blob) => {
        capturedBlobs.push(blob);
        return "blob:mock-demo4";
      }),
      revokeObjectURL: vi.fn(),
    });
    vi.stubGlobal("document", {
      createElement: () => ({
        href: "",
        download: "",
        click: clickSpy,
        remove: vi.fn(),
      }),
      body: { appendChild: (n: unknown) => n },
    });

    try {
      const saved = await downloadService.saveDownloadedFile({
        ownerKey: "REC-01",
        roleFolder: "ProvenanceGuard",
        recipientFolder: "REC-01_Recipient_One",
        categoryFolder: "Decrypted",
        documentId: "doc-demo4",
        documentCode: "DOC-DEMO4",
        documentTitle: "demo4.txt",
        filename: "demo4.txt",
        mimeType: "text/plain",
        bytes: verified,
      });

      expect(saved.filename).toBe("demo4.txt");
      expect(saved.mimeType).toBe("text/plain");
      expect(saved.byteSize).toBe(10);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(capturedBlobs).toHaveLength(1);

      const downloadedBytes = new Uint8Array(await capturedBlobs[0].arrayBuffer());
      expect(downloadedBytes).toEqual(originalBytes);
      expect(new TextDecoder().decode(downloadedBytes)).toBe(originalText);
    } finally {
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
    }
  });

  it("preserves exact bytes and MIME types for PDF and PNG formats", async () => {
    const pdfBytes = new TextEncoder().encode("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");
    const pdfSha = await sha256Hex(pdfBytes);
    const verifiedPdf = await verifyPlaintextBeforeDownload(pdfBytes, pdfSha);
    expect(verifiedPdf).toEqual(pdfBytes);

    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    const pngSha = await sha256Hex(pngBytes);
    const verifiedPng = await verifyPlaintextBeforeDownload(pngBytes, pngSha);
    expect(verifiedPng).toEqual(pngBytes);
  });

  it("rejects empty or zero-filled buffers so failed decryption never creates a fake download", async () => {
    await expect(verifyPlaintextBeforeDownload(undefined)).rejects.toThrow(/empty/i);
    await expect(verifyPlaintextBeforeDownload(new Uint8Array(0))).rejects.toThrow(/empty/i);

    const realBytes = new TextEncoder().encode("Demo4Text!");
    const realSha = await sha256Hex(realBytes);
    const zeroedBytes = new Uint8Array(10); // 10 zero bytes
    await expect(verifyPlaintextBeforeDownload(zeroedBytes, realSha)).rejects.toThrow(
      /integrity check failed/i
    );
  });
});
