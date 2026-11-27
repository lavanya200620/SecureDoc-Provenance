import {
  offlineStore,
  type CachedEncryptedPackageRecord,
  type DurableOfflineReceiptRecord,
} from "./offlineStore";

const BACKUP_AAD = "MPG-OFFLINE-BACKUP-V1";
const PBKDF2_ITERATIONS = 100_000;

export class BackupIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BackupIntegrityError";
  }
}

interface BackupPlaintextPayload {
  v: 1;
  recipientCode: string;
  deviceIdentifier: string;
  createdAt: string;
  deviceSequenceNo: number;
  lastSyncTime: string | null;
  cachedPackages: CachedEncryptedPackageRecord[];
  receipts: DurableOfflineReceiptRecord[];
}

interface EncryptedBackupEnvelope {
  format: "MPG_ENCRYPTED_BACKUP";
  v: 1;
  kdf: "PBKDF2-HMAC-SHA256";
  iterations: number;
  saltB64: string;
  ivB64: string;
  aad: string;
  payloadSha256: string;
  ciphertextB64: string;
}

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveBackupAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(new TextEncoder().encode(passphrase)),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export const backupService = {
  /**
   * Create an authenticated AES-256-GCM encrypted backup of offline packages,
   * signed receipts, and sequence state. Never exports private keys.
   */
  async createEncryptedBackup(
    recipientCode: string,
    deviceIdentifier: string,
    passphrase: string
  ): Promise<string> {
    if (passphrase.length < 8) {
      throw new BackupIntegrityError("Backup passphrase must be at least 8 characters.");
    }

    const [cachedPackages, receipts, deviceSequenceNo, lastSyncTime] = await Promise.all([
      offlineStore.listCachedPackages(recipientCode),
      offlineStore.listReceipts(recipientCode),
      offlineStore.getDeviceSequence(deviceIdentifier),
      offlineStore.getLastSyncTime(recipientCode),
    ]);

    const payload: BackupPlaintextPayload = {
      v: 1,
      recipientCode,
      deviceIdentifier,
      createdAt: new Date().toISOString(),
      deviceSequenceNo,
      lastSyncTime,
      cachedPackages,
      receipts,
    };

    const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload));
    const digestBuf = await globalThis.crypto.subtle.digest(
      "SHA-256",
      toArrayBuffer(plaintextBytes)
    );
    const payloadSha256 = toHex(new Uint8Array(digestBuf));

    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const aesKey = await deriveBackupAesKey(passphrase, salt, PBKDF2_ITERATIONS);

    const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(new TextEncoder().encode(BACKUP_AAD)),
      },
      aesKey,
      toArrayBuffer(plaintextBytes)
    );

    const envelope: EncryptedBackupEnvelope = {
      format: "MPG_ENCRYPTED_BACKUP",
      v: 1,
      kdf: "PBKDF2-HMAC-SHA256",
      iterations: PBKDF2_ITERATIONS,
      saltB64: toBase64(salt),
      ivB64: toBase64(iv),
      aad: BACKUP_AAD,
      payloadSha256,
      ciphertextB64: toBase64(new Uint8Array(ciphertextBuf)),
    };

    return JSON.stringify(envelope, null, 2);
  },

  /**
   * Verify, decrypt, and safely restore an encrypted offline backup.
   * Never downgrades sequence counters or duplicates existing receipts.
   */
  async restoreEncryptedBackup(
    recipientCode: string,
    deviceIdentifier: string,
    passphrase: string,
    backupJson: string
  ): Promise<{ restoredPackages: number; restoredReceipts: number; safeSequenceNo: number }> {
    let envelope: EncryptedBackupEnvelope;
    try {
      envelope = JSON.parse(backupJson) as EncryptedBackupEnvelope;
    } catch {
      throw new BackupIntegrityError("Backup file is not valid JSON.");
    }

    if (
      envelope.format !== "MPG_ENCRYPTED_BACKUP" ||
      envelope.v !== 1 ||
      envelope.aad !== BACKUP_AAD
    ) {
      throw new BackupIntegrityError("Unsupported or malformed backup format.");
    }

    let plaintextBuf: ArrayBuffer;
    try {
      const aesKey = await deriveBackupAesKey(
        passphrase,
        fromBase64(envelope.saltB64),
        envelope.iterations
      );
      plaintextBuf = await globalThis.crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(fromBase64(envelope.ivB64)),
          additionalData: toArrayBuffer(new TextEncoder().encode(envelope.aad)),
        },
        aesKey,
        toArrayBuffer(fromBase64(envelope.ciphertextB64))
      );
    } catch {
      throw new BackupIntegrityError(
        "Backup decryption failed: wrong passphrase or corrupted/tampered backup."
      );
    }

    const digestBuf = await globalThis.crypto.subtle.digest("SHA-256", plaintextBuf);
    const actualSha = toHex(new Uint8Array(digestBuf));
    if (actualSha !== envelope.payloadSha256) {
      throw new BackupIntegrityError("Backup payload SHA-256 verification failed.");
    }

    const payload = JSON.parse(new TextDecoder().decode(plaintextBuf)) as BackupPlaintextPayload;
    if (payload.recipientCode !== recipientCode) {
      throw new BackupIntegrityError(
        `Backup belongs to recipient '${payload.recipientCode}', not '${recipientCode}'.`
      );
    }

    // Restore encrypted packages (validate via cacheEncryptedPackage)
    let restoredPackages = 0;
    for (const pkgRec of payload.cachedPackages ?? []) {
      const existing = await offlineStore.getCachedPackage(recipientCode, pkgRec.documentId);
      if (!existing) {
        await offlineStore.cacheEncryptedPackage(recipientCode, pkgRec.packageData);
        restoredPackages++;
      }
    }

    // Restore receipts without duplicating or downgrading SYNCED_VERIFIED
    const existingReceipts = await offlineStore.listReceipts(recipientCode);
    const existingById = new Map(existingReceipts.map((r) => [r.eventId, r]));
    let restoredReceipts = 0;
    let maxSeqInBackup = payload.deviceSequenceNo ?? 0;

    for (const rec of payload.receipts ?? []) {
      if (rec.receipt.device_sequence_no > maxSeqInBackup) {
        maxSeqInBackup = rec.receipt.device_sequence_no;
      }
      const existing = existingById.get(rec.eventId);
      if (!existing) {
        await offlineStore.saveReceipt(rec);
        restoredReceipts++;
      }
    }

    // Never roll back device sequence counter below current local or backup max
    const safeSequenceNo = await offlineStore.ensureMinimumDeviceSequence(
      deviceIdentifier,
      maxSeqInBackup
    );

    if (payload.lastSyncTime) {
      const currentSync = await offlineStore.getLastSyncTime(recipientCode);
      if (!currentSync || payload.lastSyncTime > currentSync) {
        await offlineStore.setLastSyncTime(recipientCode, payload.lastSyncTime);
      }
    }

    return { restoredPackages, restoredReceipts, safeSequenceNo };
  },
};
