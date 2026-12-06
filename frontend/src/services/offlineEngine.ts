import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { offlineStore } from "../storage/offlineStore";
import { recipientApi } from "./api";
import type { AuthenticatedUser } from "../types/domain";

export interface OfflineAccountRecord {
  accountKey: string; // `${role}::${usernameOrCode}`
  user: AuthenticatedUser;
  saltB64: string;
  verifierB64: string;
  updatedAt: string;
}

export interface OfflineEncryptedDocRecord {
  id: string;
  organizationId: string | null;
  documentCode: string;
  title: string;
  originalFilename: string;
  mimeType: string;
  fileSizeBytes: number;
  originalSha256: string;
  encryptedSha256: string;
  nonceB64: string;
  documentAad: string;
  ciphertextB64: string;
  wrappedDekB64?: string;
  wrapNonceB64?: string;
  ephemeralPublicKeyB64?: string;
  recipientCode?: string;
  expiresAt?: string | null;
  createdAt: string;
  syncStatus: "PENDING_SYNC" | "SYNCED";
}

function toB64(bytes: Uint8Array): string {
  let str = "";
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str);
}

function fromB64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function derivePbkdf2Verifier(password: string, salt: Uint8Array): Promise<string> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const saltCopy = new Uint8Array(salt.byteLength);
  saltCopy.set(salt);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltCopy.buffer, iterations: 100000, hash: "SHA-256" },
    baseKey,
    256
  );
  return toB64(new Uint8Array(bits));
}

export const offlineEngine = {
  async cacheAccountCredentials(user: AuthenticatedUser, password: string): Promise<void> {
    if (!password) return;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const verifierB64 = await derivePbkdf2Verifier(password, salt);
    const identifier = (user.recipient_code || user.username || "").trim().toLowerCase();
    const record: OfflineAccountRecord = {
      accountKey: `${user.role}::${identifier}`,
      user,
      saltB64: toB64(salt),
      verifierB64,
      updatedAt: new Date().toISOString(),
    };
    await offlineStore.saveSyncMeta(`offline_acct_${record.accountKey}`, JSON.stringify(record));
  },

  async authenticateOffline(
    role: "ADMIN" | "RECIPIENT",
    identifier: string,
    password: string
  ): Promise<{ ok: boolean; user?: AuthenticatedUser; reason?: string }> {
    const clean = identifier.trim().toLowerCase();
    const raw = await offlineStore.getSyncMeta(`offline_acct_${role}::${clean}`);
    if (!raw) {
      return {
        ok: false,
        reason: "No cached offline credentials for this account. Sign in online once first.",
      };
    }
    const record = JSON.parse(raw) as OfflineAccountRecord;
    const candidate = await derivePbkdf2Verifier(password, fromB64(record.saltB64));
    if (candidate !== record.verifierB64) {
      return { ok: false, reason: "Invalid offline password." };
    }
    return { ok: true, user: record.user };
  },

  async encryptDocumentLocally(params: {
    title: string;
    file: File;
    recipientCode?: string;
    recipientX25519PubB64?: string;
    expiresAt?: string | null;
  }): Promise<OfflineEncryptedDocRecord> {
    const plainBuf = await params.file.arrayBuffer();
    const plainBytes = new Uint8Array(plainBuf);
    const origSha = toHex(sha256(plainBytes));
    const docId = crypto.randomUUID();
    const docCode = `OFF-${docId.slice(0, 8).toUpperCase()}`;
    const ext = params.file.name.includes(".")
      ? params.file.name.split(".").pop()?.toLowerCase() || "bin"
      : "bin";

    const dek = crypto.getRandomValues(new Uint8Array(32));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const documentAad = JSON.stringify({
      v: 1,
      document_id: docId,
      document_code: docCode,
      sha256_hash: origSha,
      original_filename: params.file.name,
      file_extension: ext,
    });

    const aesKey = await crypto.subtle.importKey(
      "raw",
      dek,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    const aadBytes = new TextEncoder().encode(documentAad);
    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aadBytes },
      aesKey,
      plainBytes
    );
    const ctBytes = new Uint8Array(ctBuf);
    const encSha = toHex(sha256(ctBytes));

    let wrappedDekB64: string | undefined;
    let wrapNonceB64: string | undefined;
    let ephemeralPublicKeyB64: string | undefined;

    if (params.recipientX25519PubB64) {
      const ephPriv = x25519.utils.randomSecretKey();
      const ephPub = x25519.getPublicKey(ephPriv);
      const shared = x25519.getSharedSecret(ephPriv, fromB64(params.recipientX25519PubB64));
      const kek = hkdf(
        sha256,
        shared,
        ephPub,
        new TextEncoder().encode(`maritime-provenance-guard:dek-wrap:v1:${docId}:${params.recipientCode || "OFFLINE"}`),
        32
      );
      const wrapNonce = crypto.getRandomValues(new Uint8Array(12));
      const kekKey = await crypto.subtle.importKey("raw", kek, { name: "AES-GCM" }, false, ["encrypt"]);
      const wrappedBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: wrapNonce },
        kekKey,
        dek
      );
      wrappedDekB64 = toB64(new Uint8Array(wrappedBuf));
      wrapNonceB64 = toB64(wrapNonce);
      ephemeralPublicKeyB64 = toB64(ephPub);
    }

    dek.fill(0);
    plainBytes.fill(0);

    const record: OfflineEncryptedDocRecord = {
      id: docId,
      organizationId: null,
      documentCode: docCode,
      title: params.title || params.file.name,
      originalFilename: params.file.name,
      mimeType: params.file.type || "application/octet-stream",
      fileSizeBytes: params.file.size,
      originalSha256: origSha,
      encryptedSha256: encSha,
      nonceB64: toB64(nonce),
      documentAad,
      ciphertextB64: toB64(ctBytes),
      wrappedDekB64,
      wrapNonceB64,
      ephemeralPublicKeyB64,
      recipientCode: params.recipientCode,
      expiresAt: params.expiresAt ?? null,
      createdAt: new Date().toISOString(),
      syncStatus: "PENDING_SYNC",
    };

    const existingRaw = await offlineStore.getSyncMeta("offline_encrypted_docs");
    const list: OfflineEncryptedDocRecord[] = existingRaw ? JSON.parse(existingRaw) : [];
    list.unshift(record);
    await offlineStore.saveSyncMeta("offline_encrypted_docs", JSON.stringify(list));
    return record;
  },

  async listOfflineEncryptedDocs(): Promise<OfflineEncryptedDocRecord[]> {
    const raw = await offlineStore.getSyncMeta("offline_encrypted_docs");
    return raw ? (JSON.parse(raw) as OfflineEncryptedDocRecord[]) : [];
  },

  async syncPendingReceipts(recipientCode: string): Promise<{
    synced: number;
    failed: number;
    pending: number;
  }> {
    const queue = await offlineStore.listReceipts(recipientCode);
    let synced = 0;
    let failed = 0;
    for (const item of queue) {
      if (item.syncStatus === "SYNCED_VERIFIED") continue;
      try {
        await recipientApi.submitReceipt(item.receipt);
        await offlineStore.saveReceipt({ ...item, syncStatus: "SYNCED_VERIFIED" });
        synced += 1;
      } catch {
        await offlineStore.saveReceipt({ ...item, syncStatus: "RETRY_PENDING" });
        failed += 1;
      }
    }
    const updated = await offlineStore.listReceipts(recipientCode);
    const pending = updated.filter((r) => r.syncStatus !== "SYNCED_VERIFIED").length;
    return { synced, failed, pending };
  },
};
