import { describe, expect, it } from "vitest";
import { downloadService, inferMimeTypeFromFilename } from "../services/downloadService";

describe("File Opening & MIME Type Resolution", () => {
  it("infers exact MIME types for supported decrypted document formats", () => {
    expect(inferMimeTypeFromFilename("report.pdf")).toBe("application/pdf");
    expect(inferMimeTypeFromFilename("brief.docx")).toBe(
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );
    expect(inferMimeTypeFromFilename("sheet.xlsx")).toBe(
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    expect(inferMimeTypeFromFilename("slides.pptx")).toBe(
      "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    );
    expect(inferMimeTypeFromFilename("notes.txt")).toBe("text/plain");
    expect(inferMimeTypeFromFilename("photo.jpg")).toBe("image/jpeg");
    expect(inferMimeTypeFromFilename("diagram.png")).toBe("image/png");
    expect(inferMimeTypeFromFilename("doc.pdf", "application/octet-stream")).toBe("application/pdf");
  });

  it("blocks external opening for encrypted packages", async () => {
    await expect(
      downloadService.openDownloadedFile({
        id: "dl-enc-1",
        ownerKey: "REC001",
        roleFolder: "Recipient",
        categoryFolder: "Encrypted",
        documentId: "doc-1",
        documentCode: "DOC-1",
        documentTitle: "Secret",
        filename: "DOC-1-REC001.enc",
        fileExtension: "ENC",
        mimeType: "application/octet-stream",
        byteSize: 1024,
        storageLocation: "Download/ProvenanceGuard/Recipient/Encrypted/",
        relativePath: "Download/ProvenanceGuard/Recipient/Encrypted/DOC-1-REC001.enc",
        nativeUri: "content://media/external/downloads/1",
        status: "SAVED",
        downloadedAt: new Date().toISOString(),
      })
    ).rejects.toThrow(/Encrypted packages cannot be opened directly/);
  });
});
