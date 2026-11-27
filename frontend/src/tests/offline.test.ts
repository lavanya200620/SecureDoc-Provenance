import "fake-indexeddb/auto";
import { beforeAll, describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import {
  DecryptionFailure,
  decryptDocumentPackageLocally,
  generateClientKeypairs,
  signDecryptionReceipt,
} from "../crypto/decryptPackage";
import { keyVault } from "../crypto/keyVault";
import { offlineAuth } from "../services/offlineAuth";
import { CorruptedDownloadError, offlineStore } from "../storage/offlineStore";
import type { EncryptedDocumentPackage } from "../types/domain";

beforeAll(() => {
  if (typeof globalThis.window === "undefined") {
    Object.defineProperty(globalThis, "window", { value: globalThis });
  }
});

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

async function createTestEncryptedPackage(
  recipientId: string,
  recipientX25519PubB64: string,
  plaintextBytes: Uint8Array
): Promise<EncryptedDocumentPackage> {
  const documentId = "doc-uuid-001";
  const documentCode = "DOC-OFFLINE01";
  const shaHex = toHex(sha256(plaintextBytes));

  const dek = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const encNonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const documentAad = JSON.stringify({ document_id: documentId, document_code: documentCode });

  const dekKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(dek),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(encNonce),
      additionalData: toArrayBuffer(new TextEncoder().encode(documentAad)),
    },
    dekKey,
    toArrayBuffer(plaintextBytes)
  );
  const ciphertextBytes = new Uint8Array(ciphertextBuf);
  const encryptedShaHex = toHex(sha256(ciphertextBytes));

  const ephPriv = x25519.utils.randomSecretKey();
  const ephPub = x25519.getPublicKey(ephPriv);
  const shared = x25519.getSharedSecret(ephPriv, fromBase64(recipientX25519PubB64));
  const info = new TextEncoder().encode(
    `maritime-provenance-guard:dek-wrap:v1:${documentId}:${recipientId}`
  );
  const kek = hkdf(sha256, shared, ephPub, info, 32);
  const wrapNonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const envelopeAad = JSON.stringify({ document_id: documentId, recipient_id: recipientId });

  const kekKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(kek),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const wrappedDekBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(wrapNonce),
      additionalData: toArrayBuffer(new TextEncoder().encode(envelopeAad)),
    },
    kekKey,
    toArrayBuffer(dek)
  );

  return {
    package_version: 1,
    document_id: documentId,
    document_code: documentCode,
    title: "Offline Voyage Orders",
    document_type: "PORT_CLEARANCE",
    original_filename: "orders.pdf",
    file_extension: "pdf",
    mime_type: "application/pdf",
    file_size_bytes: plaintextBytes.byteLength,
    sha256_hash: shaHex,
    original_sha256_hash: shaHex,
    watermark_status: "EMBEDDED",
    encrypted_sha256_hash: encryptedShaHex,
    encryption_algorithm: "AES-256-GCM",
    encryption_nonce: toBase64(encNonce),
    document_aad: documentAad,
    ciphertext_b64: toBase64(ciphertextBytes),
    envelope: {
      id: "env-001",
      document_id: documentId,
      recipient_id: recipientId,
      recipient_key_fingerprint: "fp-001",
      key_wrap_algorithm: "X25519-HKDF-SHA256-AES-256-GCM",
      ephemeral_public_key: toBase64(ephPub),
      wrap_nonce: toBase64(wrapNonce),
      wrapped_dek: toBase64(new Uint8Array(wrappedDekBuf)),
      envelope_aad: envelopeAad,
    },
  };
}

describe("Phase 8 Offline-First Recipient Capabilities", () => {
  it("caches encrypted packages, protects keys, decrypts offline, and queues receipts across restart", async () => {
    const recCode = "RCP-OFFLINE-01";
    const userId = "user-uuid-01";
    const deviceId = "android-device-01";
    const kp = generateClientKeypairs();

    // 1. Protect private keys in KeyVault (non-extractable WebCrypto wrap in IndexedDB)
    await keyVault.savePrivateKeys(recCode, {
      x25519PrivateKey: kp.encryptionPrivateKey,
      ed25519PrivateKey: kp.signingPrivateKey,
    });
    const loadedKeys = await keyVault.loadPrivateKeys(recCode);
    expect(loadedKeys?.x25519PrivateKey).toBe(kp.encryptionPrivateKey);

    // 2. Bind provisioned offline session (never allowed for ADMIN)
    await offlineAuth.bindProvisionedRecipientSession(
      {
        id: userId,
        username: "rcp_offline",
        full_name: "Capt. Offline",
        email: null,
        role: "RECIPIENT",
        status: "ACTIVE",
        recipient_code: recCode,
        vessel_or_unit: "MV Horizon",
        last_login_at: null,
      },
      deviceId,
      new Date(Date.now() + 3600_000).toISOString()
    );

    const authCheck = await offlineAuth.verifyOfflineAccess(recCode, deviceId);
    expect(authCheck.allowed).toBe(true);

    // Device mismatch rejected
    const badDevice = await offlineAuth.verifyOfflineAccess(recCode, "rogue-device");
    expect(badDevice.allowed).toBe(false);

    // 3. Cache encrypted package (rejects corrupted download first)
    const plaintext = new TextEncoder().encode("%PDF-1.7\nOffline Maritime Clearance\n");
    const pkg = await createTestEncryptedPackage(userId, kp.encryptionPublicKey, plaintext);

    await expect(
      offlineStore.cacheEncryptedPackage(recCode, {
        ...pkg,
        encrypted_sha256_hash: "0".repeat(64),
      })
    ).rejects.toThrow(CorruptedDownloadError);

    await offlineStore.cacheEncryptedPackage(recCode, pkg);
    const cached = await offlineStore.getCachedPackage(recCode, pkg.document_id);
    expect(cached).toBeDefined();
    expect(cached?.packageData.ciphertext_b64).toBe(pkg.ciphertext_b64);

    // 4. Offline decryption & SHA-256 verification
    const dec = await decryptDocumentPackageLocally(
      cached!.packageData,
      loadedKeys!.x25519PrivateKey
    );
    expect(new TextDecoder().decode(dec.plaintext)).toBe(new TextDecoder().decode(plaintext));
    expect(dec.actualSha256).toBe(pkg.sha256_hash);

    // 5. Tampered ciphertext rejected
    const tamperedBytes = fromBase64(pkg.ciphertext_b64);
    tamperedBytes[0] ^= 0xff;
    await expect(
      decryptDocumentPackageLocally(
        { ...pkg, ciphertext_b64: toBase64(tamperedBytes) },
        loadedKeys!.x25519PrivateKey
      )
    ).rejects.toThrow(DecryptionFailure);

    // 6. Offline signed receipt creation & persistence across simulated restart
    const seq1 = await offlineStore.allocateNextDeviceSequence(deviceId);
    const seq2 = await offlineStore.allocateNextDeviceSequence(deviceId);
    expect(seq2).toBe(seq1 + 1);

    const eventId = "evt-offline-001";
    const eventTs = new Date().toISOString();
    const sig = signDecryptionReceipt(loadedKeys!.ed25519PrivateKey, {
      event_id: eventId,
      document_id: pkg.document_id,
      recipient_id: userId,
      device_identifier: deviceId,
      device_sequence_no: seq1,
      document_sha256: pkg.sha256_hash,
      encrypted_sha256: pkg.encrypted_sha256_hash,
      decryption_result: "SUCCESS",
      event_timestamp: eventTs,
    });
    await offlineStore.saveReceipt({
      eventId,
      recipientCode: recCode,
      documentCode: pkg.document_code,
      syncStatus: "QUEUED_OFFLINE",
      receipt: {
        event_id: eventId,
        document_id: pkg.document_id,
        device_identifier: deviceId,
        device_sequence_no: seq1,
        document_sha256: pkg.sha256_hash,
        encrypted_sha256: pkg.encrypted_sha256_hash,
        decryption_result: "SUCCESS",
        event_timestamp: eventTs,
        recipient_signature: sig,
      },
    });

    const persistedReceipts = await offlineStore.listReceipts(recCode);
    expect(persistedReceipts.length).toBe(1);
    expect(persistedReceipts[0].syncStatus).toBe("QUEUED_OFFLINE");

    // 7. Logout locks offline access and can purge cached packages
    await offlineAuth.lockOnLogout(recCode, true);
    const afterLogout = await offlineAuth.verifyOfflineAccess(recCode, deviceId);
    expect(afterLogout.allowed).toBe(false);
    expect(await offlineStore.listCachedPackages(recCode)).toHaveLength(0);
  });
});
