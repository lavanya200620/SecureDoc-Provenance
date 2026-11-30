import { describe, expect, it, vi } from "vitest";
import { downloadService } from "../services/downloadService";
import { offlineStore } from "../storage/offlineStore";
import {
  clearScopedPreviews,
  getScopedPreview,
  setScopedPreview,
  type ScopedPreviewEntry,
} from "../utils/sectionPreview";

describe("Encrypted Downloads, Separate Decrypted Saves & Section Preview Isolation", () => {
  it("refuses to save plaintext PDF/DOCX/PNG/JPEG bytes under Encrypted Downloads", async () => {
    const pdfPlaintext = new TextEncoder().encode("%PDF-1.7\nPlaintext document");
    await expect(
      downloadService.saveDownloadedFile({
        ownerKey: "REC001",
        roleFolder: "Recipient",
        categoryFolder: "Encrypted",
        documentId: "doc-1",
        documentCode: "DOC-001",
        documentTitle: "Charter",
        filename: "DOC-001-REC001.enc",
        mimeType: "application/octet-stream",
        bytes: pdfPlaintext,
      })
    ).rejects.toThrow(/Refused to save plaintext document bytes/);
  });

  it("saves genuine encrypted ciphertext as .enc separately from decrypted plaintext without decrypting", async () => {
    const saveSpy = vi.spyOn(offlineStore, "saveDownloadRecord").mockResolvedValue(undefined);
    const createObjSpy = vi.fn(() => "blob:mock-url");
    const revokeSpy = vi.fn();
    vi.stubGlobal("URL", { createObjectURL: createObjSpy, revokeObjectURL: revokeSpy });
    vi.stubGlobal("document", {
      createElement: () => ({
        href: "",
        download: "",
        click: vi.fn(),
        remove: vi.fn(),
      }),
      body: { appendChild: vi.fn() },
    });

    const ciphertext = new Uint8Array([0x9a, 0x3f, 0x11, 0x84, 0x22, 0x7e, 0x05, 0xbc]);
    const encRecord = await downloadService.saveDownloadedFile({
      ownerKey: "REC001",
      roleFolder: "Recipient",
      categoryFolder: "Encrypted",
      documentId: "doc-1",
      documentCode: "DOC-001",
      documentTitle: "Charter",
      filename: "DOC-001-REC001.pdf", // should normalize to .enc
      mimeType: "application/pdf", // should normalize to application/octet-stream
      bytes: ciphertext,
    });

    expect(encRecord.categoryFolder).toBe("Encrypted");
    expect(encRecord.filename).toBe("DOC-001-REC001.enc");
    expect(encRecord.mimeType).toBe("application/octet-stream");

    const plaintextPdf = new TextEncoder().encode("%PDF-1.4\nDecrypted bytes");
    const decRecord = await downloadService.saveDownloadedFile({
      ownerKey: "REC001",
      roleFolder: "Recipient",
      categoryFolder: "Decrypted",
      documentId: "doc-1",
      documentCode: "DOC-001",
      documentTitle: "Charter",
      filename: "charter.pdf",
      mimeType: "application/octet-stream", // should infer application/pdf
      bytes: plaintextPdf,
    });

    expect(decRecord.categoryFolder).toBe("Decrypted");
    expect(decRecord.filename).toBe("charter.pdf");
    expect(decRecord.mimeType).toBe("application/pdf");
    expect(saveSpy).toHaveBeenCalledTimes(2);
    saveSpy.mockRestore();
  });

  it("isolates decrypted previews by role, userId, module, and subsection and clears on Sign Out", () => {
    interface Preview extends ScopedPreviewEntry {
      title: string;
    }
    let store: Record<string, Preview> = {};

    const docsScope = { role: "RECIPIENT", userId: "rec-1", module: "documents" };
    const overviewScope = { role: "RECIPIENT", userId: "rec-1", module: "overview" };
    const myDownloadsScope = { role: "RECIPIENT", userId: "rec-1", module: "my_downloads" };
    const adminScope = { role: "ADMIN", userId: "admin-1", module: "documents" };

    store = setScopedPreview(store, docsScope, {
      documentId: "doc-1",
      title: "Charter.pdf",
    });

    // Visible only in originating section
    expect(getScopedPreview(store, docsScope)?.documentId).toBe("doc-1");
    expect(getScopedPreview(store, overviewScope)).toBeNull();
    expect(getScopedPreview(store, myDownloadsScope)).toBeNull();
    expect(getScopedPreview(store, adminScope)).toBeNull();

    // Independent preview in my_downloads does not overwrite documents
    store = setScopedPreview(store, myDownloadsScope, {
      documentId: "doc-2",
      title: "Manifest.pdf",
    });
    expect(getScopedPreview(store, docsScope)?.documentId).toBe("doc-1");
    expect(getScopedPreview(store, myDownloadsScope)?.documentId).toBe("doc-2");

    // Sign Out clears all temporary decrypted previews
    store = clearScopedPreviews(store);
    expect(getScopedPreview(store, docsScope)).toBeNull();
    expect(getScopedPreview(store, myDownloadsScope)).toBeNull();
  });
});
