import "fake-indexeddb/auto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { downloadService, sanitizeDownloadFilename } from "../services/downloadService";
import { offlineStore } from "../storage/offlineStore";

describe("Download Management & Storage Integration", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    if (typeof document !== "undefined") {
      vi.spyOn(document, "createElement").mockImplementation(() => {
        return {
          href: "",
          download: "",
          click: vi.fn(),
          remove: vi.fn(),
        } as unknown as HTMLElement;
      });
      vi.spyOn(document.body, "appendChild").mockImplementation((node) => node);
    } else {
      vi.stubGlobal("document", {
        createElement: () => ({
          href: "",
          download: "",
          click: vi.fn(),
          remove: vi.fn(),
        }),
        body: { appendChild: (n: unknown) => n },
      });
    }
    vi.stubGlobal("URL", {
      createObjectURL: () => "blob:mock-url",
      revokeObjectURL: () => undefined,
    });
  });

  it("sanitizes filenames and prevents directory traversal", () => {
    expect(sanitizeDownloadFilename("../../etc/passwd")).toBe("____etc_passwd");
    expect(sanitizeDownloadFilename("board\\pack/q4.pdf")).toBe("board_pack_q4.pdf");
    expect(sanitizeDownloadFilename("DOC-01.enc")).toBe("DOC-01.enc");
  });

  it("rejects empty, HTML error, and JSON error payloads", async () => {
    await expect(
      downloadService.saveDownloadedFile({
        ownerKey: "ADMIN-1",
        roleFolder: "Officer_Admin",
        categoryFolder: "Encrypted",
        documentId: "d1",
        documentCode: "DOC-1",
        documentTitle: "Test",
        filename: "DOC-1.enc",
        mimeType: "application/octet-stream",
        bytes: new Uint8Array(0),
      })
    ).rejects.toThrow("empty");

    await expect(
      downloadService.saveDownloadedFile({
        ownerKey: "ADMIN-1",
        roleFolder: "Officer_Admin",
        categoryFolder: "Encrypted",
        documentId: "d1",
        documentCode: "DOC-1",
        documentTitle: "Test",
        filename: "DOC-1.enc",
        mimeType: "application/octet-stream",
        bytes: new TextEncoder().encode("<!doctype html><html><body>404</body></html>"),
      })
    ).rejects.toThrow("HTML error page");

    await expect(
      downloadService.saveDownloadedFile({
        ownerKey: "RCP-1",
        roleFolder: "Recipient",
        categoryFolder: "Encrypted",
        documentId: "d1",
        documentCode: "DOC-1",
        documentTitle: "Test",
        filename: "DOC-1.enc",
        mimeType: "application/octet-stream",
        bytes: new TextEncoder().encode('{"detail":"Forbidden"}'),
      })
    ).rejects.toThrow("JSON error response");
  });

  it("records role-scoped encrypted and decrypted download history in IndexedDB", async () => {
    const encBytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const decBytes = new TextEncoder().encode("Verified decrypted PDF content");

    const officerRec = await downloadService.saveDownloadedFile({
      ownerKey: "ADMIN-DOWNLOAD-TEST",
      roleFolder: "Officer_Admin",
      categoryFolder: "Encrypted",
      documentId: "doc-a",
      documentCode: "DOC-A",
      documentTitle: "Policy A",
      filename: "DOC-A.enc",
      mimeType: "application/octet-stream",
      bytes: encBytes,
    });
    expect(officerRec.storageLocation).toBe("Download/ProvenanceGuard/Officer_Admin/Encrypted/");

    const recipRec = await downloadService.saveDownloadedFile({
      ownerKey: "RCP-DOWNLOAD-TEST",
      roleFolder: "Recipient",
      categoryFolder: "Decrypted",
      documentId: "doc-b",
      documentCode: "DOC-B",
      documentTitle: "Report B",
      filename: "report-b.pdf",
      mimeType: "application/pdf",
      bytes: decBytes,
    });
    expect(recipRec.storageLocation).toBe("Download/ProvenanceGuard/Recipient/Decrypted/");

    const adminList = await offlineStore.listDownloadRecords("ADMIN-DOWNLOAD-TEST");
    const recList = await offlineStore.listDownloadRecords("RCP-DOWNLOAD-TEST");
    expect(adminList).toHaveLength(1);
    expect(adminList[0].filename).toBe("DOC-A.enc");
    expect(recList).toHaveLength(1);
    expect(recList[0].filename).toBe("report-b.pdf");
  });
});
