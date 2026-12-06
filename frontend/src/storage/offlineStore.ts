import { Capacitor } from "@capacitor/core";
import {
  CapacitorSQLite,
  SQLiteConnection,
  type SQLiteDBConnection,
} from "@capacitor-community/sqlite";
import type { DecryptionReceiptCreate, EncryptedDocumentPackage } from "../types/domain";

export interface CachedEncryptedPackageRecord {
  cacheKey: string; // `${recipientCode}::${documentId}`
  recipientCode: string;
  documentId: string;
  documentCode: string;
  title: string;
  originalFilename: string;
  fileSizeBytes: number;
  cachedByteSize: number;
  cachedAt: string;
  packageData: EncryptedDocumentPackage;
}

export type ReceiptSyncStatus =
  | "QUEUED_OFFLINE"
  | "SYNCING"
  | "SYNCED_VERIFIED"
  | "REJECTED"
  | "RETRY_PENDING";

export interface DurableOfflineReceiptRecord {
  eventId: string;
  recipientCode: string;
  documentCode: string;
  syncStatus: ReceiptSyncStatus;
  retryCount?: number;
  nextRetryAt?: string | null;
  lastAttemptAt?: string | null;
  conflictReason?: string | null;
  errorMessage?: string;
  receipt: DecryptionReceiptCreate;
}

export interface OfflineSessionRecord {
  recipientCode: string;
  userId: string;
  fullName: string;
  deviceIdentifier: string;
  expiresAt: string;
  lastOnlineVerifiedAt: string;
  locked: boolean;
}

export class InsufficientStorageError extends Error {
  constructor(message = "Insufficient local storage space to cache encrypted document package.") {
    super(message);
    this.name = "InsufficientStorageError";
  }
}

export class CorruptedDownloadError extends Error {
  constructor(message = "Downloaded package failed encrypted SHA-256 integrity check.") {
    super(message);
    this.name = "CorruptedDownloadError";
  }
}

export interface DownloadHistoryRecord {
  id: string;
  ownerKey: string;
  roleFolder: "Officer_Admin" | "Recipient" | "ProvenanceGuard";
  categoryFolder:
    | "Encrypted"
    | "Decrypted"
    | "Reports"
    | "Verification"
    | "HashChain"
    | "Leak_Evidence"
    | "Verification_Reports";
  documentId: string;
  documentCode: string;
  documentTitle: string;
  filename: string;
  fileExtension: string;
  mimeType: string;
  byteSize: number;
  storageLocation: string;
  relativePath: string;
  nativeUri?: string;
  status: "SAVED" | "MISSING";
  downloadedAt: string;
}

const DB_NAME = "provenance_guard_offline";
const DB_VERSION = 2;
const STORES = [
  "cached_packages",
  "offline_receipts",
  "offline_sessions",
  "device_sequences",
  "key_vault",
  "sync_meta",
  "download_history",
] as const;

type StoreName = (typeof STORES)[number];

function openIdb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("cached_packages")) {
        db.createObjectStore("cached_packages", { keyPath: "cacheKey" });
      }
      if (!db.objectStoreNames.contains("offline_receipts")) {
        db.createObjectStore("offline_receipts", { keyPath: "eventId" });
      }
      if (!db.objectStoreNames.contains("offline_sessions")) {
        db.createObjectStore("offline_sessions", { keyPath: "recipientCode" });
      }
      if (!db.objectStoreNames.contains("device_sequences")) {
        db.createObjectStore("device_sequences", { keyPath: "deviceIdentifier" });
      }
      if (!db.objectStoreNames.contains("key_vault")) {
        db.createObjectStore("key_vault", { keyPath: "vaultKey" });
      }
      if (!db.objectStoreNames.contains("sync_meta")) {
        db.createObjectStore("sync_meta", { keyPath: "metaKey" });
      }
      if (!db.objectStoreNames.contains("download_history")) {
        db.createObjectStore("download_history", { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB"));
  });
}

async function idbPut<T>(store: StoreName, value: T): Promise<void> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readwrite");
    tx.objectStore(store).put(value);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      const err = tx.error;
      if (err && err.name === "QuotaExceededError") {
        reject(new InsufficientStorageError());
      } else {
        reject(err ?? new Error(`IndexedDB write failed in ${store}`));
      }
    };
  });
}

async function idbGet<T>(store: StoreName, key: string): Promise<T | undefined> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readonly");
    const req = tx.objectStore(store).get(key);
    req.onsuccess = () => {
      db.close();
      resolve(req.result as T | undefined);
    };
    req.onerror = () => {
      db.close();
      reject(req.error ?? new Error(`IndexedDB read failed in ${store}`));
    };
  });
}

async function idbGetAll<T>(store: StoreName): Promise<T[]> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readonly");
    const req = tx.objectStore(store).getAll();
    req.onsuccess = () => {
      db.close();
      resolve((req.result as T[]) ?? []);
    };
    req.onerror = () => {
      db.close();
      reject(req.error ?? new Error(`IndexedDB getAll failed in ${store}`));
    };
  });
}

async function idbDelete(store: StoreName, key: string): Promise<void> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readwrite");
    tx.objectStore(store).delete(key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error(`IndexedDB delete failed in ${store}`));
    };
  });
}

let sharedSqliteWrapper: SQLiteConnection | null = null;
let sharedConn: SQLiteDBConnection | null = null;
let sharedInitPromise: Promise<SQLiteDBConnection> | null = null;
let sqliteSchemaReady = false;
let sqliteOpChain: Promise<unknown> = Promise.resolve();

function getSqliteWrapper(): SQLiteConnection {
  if (!sharedSqliteWrapper) {
    sharedSqliteWrapper = new SQLiteConnection(CapacitorSQLite);
  }
  return sharedSqliteWrapper;
}

export function resetSqliteConnectionStateForTests(): void {
  sharedSqliteWrapper = null;
  sharedConn = null;
  sharedInitPromise = null;
  sqliteSchemaReady = false;
  sqliteOpChain = Promise.resolve();
}

export async function getSharedSqliteKvConnection(): Promise<SQLiteDBConnection> {
  if (sharedConn) {
    try {
      const openState = await sharedConn.isDBOpen();
      if (openState?.result) {
        return sharedConn;
      }
      await sharedConn.open();
      if (!sqliteSchemaReady) {
        await sharedConn.execute(
          "CREATE TABLE IF NOT EXISTS kv_store (store TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (store, k));"
        );
        sqliteSchemaReady = true;
      }
      return sharedConn;
    } catch {
      // Connection became stale after WebView reload or Android resume; re-acquire cleanly
      sharedConn = null;
      sqliteSchemaReady = false;
    }
  }

  if (sharedInitPromise) {
    return sharedInitPromise;
  }

  sharedInitPromise = (async () => {
    const sqlite = getSqliteWrapper();
    try {
      await sqlite.checkConnectionsConsistency();
    } catch {
      // Some platforms/versions return false or throw when no connections exist yet
    }

    const existsRes = await sqlite.isConnection(DB_NAME, false);
    const conn = existsRes?.result
      ? await sqlite.retrieveConnection(DB_NAME, false)
      : await sqlite.createConnection(DB_NAME, false, "no-encryption", 1, false);

    const isOpen = await conn.isDBOpen();
    if (!isOpen?.result) {
      await conn.open();
    }

    if (!sqliteSchemaReady) {
      await conn.execute(
        "CREATE TABLE IF NOT EXISTS kv_store (store TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (store, k));"
      );
      sqliteSchemaReady = true;
    }

    sharedConn = conn;
    return conn;
  })().finally(() => {
    sharedInitPromise = null;
  });

  return sharedInitPromise;
}

function isRecoverableSqliteStateError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return (
    msg.includes("not opened") ||
    msg.includes("no such connection") ||
    msg.includes("does not exist") ||
    msg.includes("closed")
  );
}

async function runWithSharedSqlite<T>(fn: (conn: SQLiteDBConnection) => Promise<T>): Promise<T> {
  const task = sqliteOpChain.then(async () => {
    try {
      const conn = await getSharedSqliteKvConnection();
      return await fn(conn);
    } catch (err) {
      if (isRecoverableSqliteStateError(err)) {
        sharedConn = null;
        sqliteSchemaReady = false;
        const conn = await getSharedSqliteKvConnection();
        return await fn(conn);
      }
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`Offline SQLite error (${DB_NAME}): ${message}`);
    }
  });
  sqliteOpChain = task.catch(() => undefined);
  return task;
}

function isNativeSqliteAvailable(): boolean {
  return Capacitor.isNativePlatform() && Capacitor.isPluginAvailable("CapacitorSQLite");
}

async function storePut<T>(store: StoreName, key: string, value: T): Promise<void> {
  if (isNativeSqliteAvailable()) {
    await runWithSharedSqlite(async (conn) => {
      await conn.run("INSERT OR REPLACE INTO kv_store (store, k, v) VALUES (?, ?, ?)", [
        store,
        key,
        JSON.stringify(value),
      ]);
    });
    return;
  }
  await idbPut(store, value);
}

async function storeGet<T>(store: StoreName, key: string): Promise<T | undefined> {
  if (isNativeSqliteAvailable()) {
    return runWithSharedSqlite(async (conn) => {
      const res = await conn.query("SELECT v FROM kv_store WHERE store = ? AND k = ?", [
        store,
        key,
      ]);
      const row = res.values?.[0] as { v: string } | undefined;
      return row ? (JSON.parse(row.v) as T) : undefined;
    });
  }
  return idbGet<T>(store, key);
}

async function storeGetAll<T>(store: StoreName): Promise<T[]> {
  if (isNativeSqliteAvailable()) {
    return runWithSharedSqlite(async (conn) => {
      const res = await conn.query("SELECT v FROM kv_store WHERE store = ?", [store]);
      return (res.values ?? []).map((r) => JSON.parse((r as { v: string }).v) as T);
    });
  }
  return idbGetAll<T>(store);
}

async function storeDelete(store: StoreName, key: string): Promise<void> {
  if (isNativeSqliteAvailable()) {
    await runWithSharedSqlite(async (conn) => {
      await conn.run("DELETE FROM kv_store WHERE store = ? AND k = ?", [store, key]);
    });
    return;
  }
  await idbDelete(store, key);
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export const offlineStore = {
  getStorageEngineName(): "CAPACITOR_SQLITE" | "INDEXEDDB" {
    return isNativeSqliteAvailable() ? "CAPACITOR_SQLITE" : "INDEXEDDB";
  },

  async cacheEncryptedPackage(
    recipientCode: string,
    pkg: EncryptedDocumentPackage
  ): Promise<CachedEncryptedPackageRecord> {
    if (!pkg.ciphertext_b64 || !pkg.encrypted_sha256_hash) {
      throw new CorruptedDownloadError("Incomplete encrypted document package.");
    }
    const cipherBytes = decodeBase64Bytes(pkg.ciphertext_b64);
    const actualEncHash = await sha256Hex(cipherBytes);
    if (actualEncHash !== pkg.encrypted_sha256_hash) {
      throw new CorruptedDownloadError(
        `Encrypted payload SHA-256 mismatch (expected ${pkg.encrypted_sha256_hash}, got ${actualEncHash}).`
      );
    }

    const cacheKey = `${recipientCode}::${pkg.document_id}`;
    const record: CachedEncryptedPackageRecord = {
      cacheKey,
      recipientCode,
      documentId: pkg.document_id,
      documentCode: pkg.document_code,
      title: pkg.title,
      originalFilename: pkg.original_filename,
      fileSizeBytes: pkg.file_size_bytes,
      cachedByteSize: JSON.stringify(pkg).length,
      cachedAt: new Date().toISOString(),
      packageData: pkg,
    };
    await storePut("cached_packages", cacheKey, record);
    return record;
  },

  async listCachedPackages(recipientCode: string): Promise<CachedEncryptedPackageRecord[]> {
    const all = await storeGetAll<CachedEncryptedPackageRecord>("cached_packages");
    return all
      .filter((r) => r.recipientCode === recipientCode)
      .sort((a, b) => b.cachedAt.localeCompare(a.cachedAt));
  },

  async getCachedPackage(
    recipientCode: string,
    documentId: string
  ): Promise<CachedEncryptedPackageRecord | undefined> {
    return storeGet<CachedEncryptedPackageRecord>(
      "cached_packages",
      `${recipientCode}::${documentId}`
    );
  },

  async removeCachedPackage(recipientCode: string, documentId: string): Promise<void> {
    await storeDelete("cached_packages", `${recipientCode}::${documentId}`);
  },

  async clearCachedPackagesForRecipient(recipientCode: string): Promise<void> {
    const list = await this.listCachedPackages(recipientCode);
    for (const item of list) {
      await storeDelete("cached_packages", item.cacheKey);
    }
  },

  async allocateNextDeviceSequence(deviceIdentifier: string): Promise<number> {
    const current = await storeGet<{ deviceIdentifier: string; seq: number }>(
      "device_sequences",
      deviceIdentifier
    );
    const next = (current?.seq ?? 0) + 1;
    await storePut("device_sequences", deviceIdentifier, { deviceIdentifier, seq: next });
    return next;
  },

  async getDeviceSequence(deviceIdentifier: string): Promise<number> {
    const current = await storeGet<{ deviceIdentifier: string; seq: number }>(
      "device_sequences",
      deviceIdentifier
    );
    return current?.seq ?? 0;
  },

  async ensureMinimumDeviceSequence(deviceIdentifier: string, minSeq: number): Promise<number> {
    const current = await this.getDeviceSequence(deviceIdentifier);
    const safeSeq = Math.max(current, minSeq);
    if (safeSeq > current) {
      await storePut("device_sequences", deviceIdentifier, { deviceIdentifier, seq: safeSeq });
    }
    return safeSeq;
  },

  async listAllSyncMeta(recipientCode: string): Promise<Array<{ metaKey: string; value: string }>> {
    const all = await storeGetAll<{ metaKey: string; value: string }>("sync_meta");
    return all.filter((m) => m.metaKey.endsWith(`::${recipientCode}`));
  },

  async saveReceipt(record: DurableOfflineReceiptRecord): Promise<void> {
    await storePut("offline_receipts", record.eventId, record);
  },

  async listReceipts(recipientCode: string): Promise<DurableOfflineReceiptRecord[]> {
    const all = await storeGetAll<DurableOfflineReceiptRecord>("offline_receipts");
    return all
      .filter((r) => r.recipientCode === recipientCode)
      .sort((a, b) => b.receipt.event_timestamp.localeCompare(a.receipt.event_timestamp));
  },

  async saveOfflineSession(session: OfflineSessionRecord): Promise<void> {
    await storePut("offline_sessions", session.recipientCode, session);
  },

  async getOfflineSession(recipientCode: string): Promise<OfflineSessionRecord | undefined> {
    return storeGet<OfflineSessionRecord>("offline_sessions", recipientCode);
  },

  async lockOfflineSession(recipientCode: string): Promise<void> {
    const existing = await this.getOfflineSession(recipientCode);
    if (existing) {
      await storePut("offline_sessions", recipientCode, { ...existing, locked: true });
    }
  },

  async clearOfflineSession(recipientCode: string): Promise<void> {
    await storeDelete("offline_sessions", recipientCode);
  },

  async setLastSyncTime(recipientCode: string, isoTime: string): Promise<void> {
    await storePut("sync_meta", `last_sync::${recipientCode}`, {
      metaKey: `last_sync::${recipientCode}`,
      value: isoTime,
    });
  },

  async getLastSyncTime(recipientCode: string): Promise<string | null> {
    const rec = await storeGet<{ metaKey: string; value: string }>(
      "sync_meta",
      `last_sync::${recipientCode}`
    );
    return rec?.value ?? null;
  },

  async saveSyncMeta(metaKey: string, value: string): Promise<void> {
    await storePut("sync_meta", metaKey, { metaKey, value });
  },

  async getSyncMeta(metaKey: string): Promise<string | undefined> {
    const rec = await storeGet<{ metaKey: string; value: string }>("sync_meta", metaKey);
    return rec?.value;
  },

  async putKeyVaultEntry<T>(vaultKey: string, value: T): Promise<void> {
    await storePut("key_vault", vaultKey, value);
  },

  async getKeyVaultEntry<T>(vaultKey: string): Promise<T | undefined> {
    return storeGet<T>("key_vault", vaultKey);
  },

  async deleteKeyVaultEntry(vaultKey: string): Promise<void> {
    await storeDelete("key_vault", vaultKey);
  },

  async saveDownloadRecord(record: DownloadHistoryRecord): Promise<void> {
    await storePut("download_history", record.id, record);
  },

  async listDownloadRecords(ownerKey: string): Promise<DownloadHistoryRecord[]> {
    const all = await storeGetAll<DownloadHistoryRecord>("download_history");
    const norm = ownerKey.trim().toUpperCase();
    return all
      .filter((r) => r.ownerKey.trim().toUpperCase() === norm)
      .sort((a, b) => b.downloadedAt.localeCompare(a.downloadedAt));
  },

  async deleteDownloadRecord(id: string): Promise<void> {
    await storeDelete("download_history", id);
  },
};
