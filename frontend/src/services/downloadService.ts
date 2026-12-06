import { Capacitor, registerPlugin } from "@capacitor/core";
import { offlineStore, type DownloadHistoryRecord } from "../storage/offlineStore";

export type DownloadRoleFolder = "Officer_Admin" | "Recipient" | "ProvenanceGuard";
export type DownloadCategoryFolder =
  | "Encrypted"
  | "Decrypted"
  | "Reports"
  | "Verification"
  | "HashChain"
  | "Leak_Evidence"
  | "Verification_Reports";

export function buildRecipientFolderName(recipientCode?: string | null, recipientName?: string | null): string {
  const code = sanitizeDownloadFilename(recipientCode || "RECIPIENT").replace(/\s+/g, "_");
  const name = sanitizeDownloadFilename(recipientName || "User").replace(/\s+/g, "_");
  return `${code}_${name}`.slice(0, 80);
}

interface DocumentStoragePlugin {
  saveToDownloads(options: {
    roleFolder: DownloadRoleFolder;
    recipientFolder?: string;
    categoryFolder: DownloadCategoryFolder;
    filename: string;
    mimeType: string;
    dataBase64: string;
  }): Promise<{
    uri: string;
    relativePath: string;
    folderPath: string;
    filename: string;
    byteSize: number;
    verified: boolean;
  }>;
  checkFileExists(options: { uri?: string }): Promise<{ exists: boolean; byteSize?: number }>;
  openFile(options: { uri: string; mimeType: string }): Promise<void>;
  deleteFile(options: { uri: string }): Promise<{ deleted: boolean }>;
}

const DocumentStorage = registerPlugin<DocumentStoragePlugin>("DocumentStorage");

const EXTENSION_MIME_MAP: Record<string, string> = {
  pdf: "application/pdf",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  doc: "application/msword",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  xls: "application/vnd.ms-excel",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  ppt: "application/vnd.ms-powerpoint",
  txt: "text/plain",
  csv: "text/csv",
  json: "application/json",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  webp: "image/webp",
  zip: "application/zip",
};

export function inferMimeTypeFromFilename(filename: string, providedMime?: string): string {
  const cleanProvided = (providedMime || "").trim();
  if (
    cleanProvided &&
    cleanProvided !== "application/octet-stream" &&
    cleanProvided !== "*/*"
  ) {
    return cleanProvided;
  }
  const ext = filename.includes(".") ? filename.split(".").pop()?.toLowerCase() || "" : "";
  return EXTENSION_MIME_MAP[ext] || cleanProvided || "application/octet-stream";
}

export function sanitizeDownloadFilename(raw: string): string {
  const cleaned = (raw || "document.bin")
    .replace(/\\/g, "_")
    .replace(/\//g, "_")
    .replace(/\.\./g, "_")
    .replace(/[\x00-\x1f:*?"<>|]/g, "_")
    .trim();
  return cleaned && cleaned !== "." && cleaned !== ".." ? cleaned : "document.bin";
}

function uint8ToBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    let str = "";
    for (let j = 0; j < slice.length; j++) {
      str += String.fromCharCode(slice[j]);
    }
    parts.push(str);
  }
  return btoa(parts.join(""));
}

function assertValidDocumentBytes(
  bytes: Uint8Array,
  mimeType: string,
  categoryFolder: DownloadCategoryFolder
): void {
  if (!bytes || bytes.byteLength === 0) {
    throw new Error("Downloaded file payload is empty (0 bytes).");
  }
  const head = new TextDecoder().decode(bytes.subarray(0, Math.min(128, bytes.length))).trimStart();
  const lowerMime = (mimeType || "").toLowerCase();
  if (
    !lowerMime.includes("html") &&
    (head.startsWith("<!doctype html") || head.startsWith("<html"))
  ) {
    throw new Error("Server returned an HTML error page instead of document bytes.");
  }
  if (!lowerMime.includes("json") && head.startsWith('{"detail":')) {
    throw new Error("Server returned a JSON error response instead of document bytes.");
  }
  if (categoryFolder === "Encrypted") {
    const isPlainPdf = bytes.length >= 5 && head.startsWith("%PDF-");
    const isPlainZipOrOffice =
      bytes.length >= 4 &&
      bytes[0] === 0x50 &&
      bytes[1] === 0x4b &&
      bytes[2] === 0x03 &&
      bytes[3] === 0x04;
    const isPlainPng =
      bytes.length >= 4 &&
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47;
    const isPlainJpeg =
      bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    if (isPlainPdf || isPlainZipOrOffice || isPlainPng || isPlainJpeg) {
      throw new Error(
        "Refused to save plaintext document bytes under Encrypted Downloads. Expected encrypted ciphertext."
      );
    }
  }
}

export interface SaveDownloadedFileParams {
  ownerKey: string;
  roleFolder: DownloadRoleFolder;
  recipientFolder?: string;
  categoryFolder: DownloadCategoryFolder;
  documentId: string;
  documentCode: string;
  documentTitle: string;
  filename: string;
  mimeType: string;
  bytes: Uint8Array;
}

export const downloadService = {
  async saveDownloadedFile(params: SaveDownloadedFileParams): Promise<DownloadHistoryRecord> {
    assertValidDocumentBytes(params.bytes, params.mimeType, params.categoryFolder);

    let safeFilename = sanitizeDownloadFilename(params.filename);
    if (params.categoryFolder === "Encrypted" && !safeFilename.toLowerCase().endsWith(".enc")) {
      const stem = safeFilename.includes(".")
        ? safeFilename.slice(0, safeFilename.lastIndexOf("."))
        : safeFilename;
      safeFilename = `${stem || "document"}.enc`;
    }
    const resolvedMime =
      params.categoryFolder === "Encrypted"
        ? "application/octet-stream"
        : inferMimeTypeFromFilename(safeFilename, params.mimeType);
    const ext = safeFilename.includes(".")
      ? safeFilename.split(".").pop()?.toUpperCase() || "FILE"
      : "FILE";
    const expectedFolder =
      params.categoryFolder === "HashChain"
        ? "Download/ProvenanceGuard/HashChain/"
        : params.recipientFolder
          ? `Download/ProvenanceGuard/${sanitizeDownloadFilename(params.recipientFolder)}/${params.categoryFolder}/`
          : params.roleFolder === "ProvenanceGuard"
            ? `Download/ProvenanceGuard/${params.categoryFolder}/`
            : `Download/ProvenanceGuard/${params.roleFolder}/${params.categoryFolder}/`;

    if (Capacitor.isNativePlatform()) {
      const saved = await DocumentStorage.saveToDownloads({
        roleFolder: params.roleFolder,
        recipientFolder: params.recipientFolder,
        categoryFolder: params.categoryFolder,
        filename: safeFilename,
        mimeType: resolvedMime,
        dataBase64: uint8ToBase64(params.bytes),
      });
      if (!saved.verified || saved.byteSize !== params.bytes.byteLength) {
        throw new Error("Android storage write verification failed.");
      }
      const record: DownloadHistoryRecord = {
        id: crypto.randomUUID(),
        ownerKey: params.ownerKey,
        roleFolder: params.roleFolder,
        categoryFolder: params.categoryFolder,
        documentId: params.documentId,
        documentCode: params.documentCode,
        documentTitle: params.documentTitle,
        filename: saved.filename,
        fileExtension: ext,
        mimeType: resolvedMime,
        byteSize: saved.byteSize,
        storageLocation: saved.folderPath || expectedFolder,
        relativePath: saved.relativePath,
        nativeUri: saved.uri,
        status: "SAVED",
        downloadedAt: new Date().toISOString(),
      };
      await offlineStore.saveDownloadRecord(record);
      return record;
    }

    // Browser download fallback
    const copy = new Uint8Array(params.bytes.byteLength);
    copy.set(params.bytes);
    const blob = new Blob([copy.buffer], {
      type: resolvedMime,
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = safeFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);

    const record: DownloadHistoryRecord = {
      id: crypto.randomUUID(),
      ownerKey: params.ownerKey,
      roleFolder: params.roleFolder,
      categoryFolder: params.categoryFolder,
      documentId: params.documentId,
      documentCode: params.documentCode,
      documentTitle: params.documentTitle,
      filename: safeFilename,
      fileExtension: ext,
      mimeType: resolvedMime,
      byteSize: params.bytes.byteLength,
      storageLocation: expectedFolder,
      relativePath: `${expectedFolder}${safeFilename}`,
      status: "SAVED",
      downloadedAt: new Date().toISOString(),
    };
    await offlineStore.saveDownloadRecord(record);
    return record;
  },

  async saveBlobDownload(
    params: Omit<SaveDownloadedFileParams, "bytes"> & { blob: Blob }
  ): Promise<DownloadHistoryRecord> {
    const buf = await params.blob.arrayBuffer();
    return this.saveDownloadedFile({
      ...params,
      bytes: new Uint8Array(buf),
    });
  },

  async listAndReconcileHistory(ownerKey: string): Promise<DownloadHistoryRecord[]> {
    const records = await offlineStore.listDownloadRecords(ownerKey);
    if (!Capacitor.isNativePlatform()) {
      return records;
    }
    const reconciled: DownloadHistoryRecord[] = [];
    for (const rec of records) {
      if (rec.nativeUri) {
        try {
          const check = await DocumentStorage.checkFileExists({ uri: rec.nativeUri });
          const nextStatus: "SAVED" | "MISSING" = check.exists ? "SAVED" : "MISSING";
          if (nextStatus !== rec.status) {
            const updated = { ...rec, status: nextStatus };
            await offlineStore.saveDownloadRecord(updated);
            reconciled.push(updated);
            continue;
          }
        } catch {
          // Keep existing status if check fails transiently
        }
      }
      reconciled.push(rec);
    }
    return reconciled;
  },

  async openDownloadedFile(record: DownloadHistoryRecord): Promise<void> {
    if (record.categoryFolder === "Encrypted") {
      throw new Error(
        "Encrypted packages cannot be opened directly in an external viewer. Use Open Securely inside ProvenanceGuard."
      );
    }
    if (!Capacitor.isNativePlatform()) {
      throw new Error("Direct file opening is supported on Android devices; check your browser Downloads folder.");
    }
    if (!record.nativeUri || record.status === "MISSING") {
      throw new Error("This file is missing from phone storage. Use Download Again to re-save it.");
    }
    await DocumentStorage.openFile({
      uri: record.nativeUri,
      mimeType: inferMimeTypeFromFilename(record.filename, record.mimeType),
    });
  },

  async deleteDownloadedFile(record: DownloadHistoryRecord): Promise<void> {
    if (Capacitor.isNativePlatform() && record.nativeUri) {
      await DocumentStorage.deleteFile({ uri: record.nativeUri }).catch(() => undefined);
    }
    await offlineStore.deleteDownloadRecord(record.id);
  },
};
