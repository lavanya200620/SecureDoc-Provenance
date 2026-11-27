import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { EncryptedDocumentPackage } from "../types/domain";

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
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

export interface ClientKeypairs {
  signingPublicKey: string;
  signingPrivateKey: string;
  encryptionPublicKey: string;
  encryptionPrivateKey: string;
}

export function generateClientKeypairs(): ClientKeypairs {
  const sigPriv = ed25519.utils.randomSecretKey();
  const sigPub = ed25519.getPublicKey(sigPriv);
  const encPriv = x25519.utils.randomSecretKey();
  const encPub = x25519.getPublicKey(encPriv);

  return {
    signingPublicKey: toBase64(sigPub),
    signingPrivateKey: toBase64(sigPriv),
    encryptionPublicKey: toBase64(encPub),
    encryptionPrivateKey: toBase64(encPriv),
  };
}

export function signKeyRegistrationPop(
  signingPrivateKeyB64: string,
  recipientId: string,
  deviceIdentifier: string,
  signingPublicKeyB64: string,
  encryptionPublicKeyB64: string
): string {
  const msg = new TextEncoder().encode(
    `KEY_REGISTER:${recipientId}:${deviceIdentifier}:${signingPublicKeyB64}:${encryptionPublicKeyB64}`
  );
  const sig = ed25519.sign(msg, fromBase64(signingPrivateKeyB64));
  return toBase64(sig);
}

export function signDecryptionReceipt(
  signingPrivateKeyB64: string,
  params: {
    event_id: string;
    document_id: string;
    recipient_id: string;
    device_identifier: string;
    device_sequence_no: number;
    document_sha256: string;
    encrypted_sha256: string;
    decryption_result: "SUCCESS" | "AUTH_FAILED" | "HASH_MISMATCH";
    event_timestamp: string;
  }
): string {
  // Deterministic sorted-keys JSON matching backend build_canonical_receipt_json
  const canonical = JSON.stringify({
    decryption_result: params.decryption_result,
    device_identifier: params.device_identifier,
    device_sequence_no: params.device_sequence_no,
    document_id: params.document_id,
    document_sha256: params.document_sha256,
    encrypted_sha256: params.encrypted_sha256,
    event_id: params.event_id,
    event_timestamp: params.event_timestamp,
    recipient_id: params.recipient_id,
    v: 1,
  });
  const sig = ed25519.sign(
    new TextEncoder().encode(canonical),
    fromBase64(signingPrivateKeyB64)
  );
  return toBase64(sig);
}

export class DecryptionFailure extends Error {
  code: "ENVELOPE_AUTH_FAILED" | "CIPHERTEXT_AUTH_FAILED" | "HASH_MISMATCH";
  constructor(
    code: "ENVELOPE_AUTH_FAILED" | "CIPHERTEXT_AUTH_FAILED" | "HASH_MISMATCH",
    message: string
  ) {
    super(message);
    this.code = code;
  }
}

export interface DecryptionSuccess {
  plaintext: Uint8Array;
  actualSha256: string;
}

export async function decryptDocumentPackageLocally(
  pkg: EncryptedDocumentPackage,
  recipientX25519PrivateKeyB64: string
): Promise<DecryptionSuccess> {
  const privBytes = fromBase64(recipientX25519PrivateKeyB64.trim());
  const ephPubBytes = fromBase64(pkg.envelope.ephemeral_public_key);
  const sharedSecret = x25519.getSharedSecret(privBytes, ephPubBytes);

  const info = new TextEncoder().encode(
    `maritime-provenance-guard:dek-wrap:v1:${pkg.document_id}:${pkg.envelope.recipient_id}`
  );
  const kekBytes = hkdf(sha256, sharedSecret, ephPubBytes, info, 32);

  let dekBytes: ArrayBuffer;
  try {
    const kekKey = await window.crypto.subtle.importKey(
      "raw",
      toArrayBuffer(kekBytes),
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    dekBytes = await window.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(fromBase64(pkg.envelope.wrap_nonce)),
        additionalData: toArrayBuffer(new TextEncoder().encode(pkg.envelope.envelope_aad)),
      },
      kekKey,
      toArrayBuffer(fromBase64(pkg.envelope.wrapped_dek))
    );
  } catch {
    throw new DecryptionFailure(
      "ENVELOPE_AUTH_FAILED",
      "Key envelope authentication failed (invalid private key or altered envelope)."
    );
  }

  let plaintextBuf: ArrayBuffer;
  try {
    const dekKey = await window.crypto.subtle.importKey(
      "raw",
      dekBytes,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    plaintextBuf = await window.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(fromBase64(pkg.encryption_nonce)),
        additionalData: toArrayBuffer(new TextEncoder().encode(pkg.document_aad)),
      },
      dekKey,
      toArrayBuffer(fromBase64(pkg.ciphertext_b64))
    );
  } catch {
    throw new DecryptionFailure(
      "CIPHERTEXT_AUTH_FAILED",
      "Document ciphertext AES-GCM authentication failed (tampered payload or AAD)."
    );
  }

  const digestBuf = await window.crypto.subtle.digest("SHA-256", plaintextBuf);
  const actualSha256 = toHex(new Uint8Array(digestBuf));
  if (actualSha256 !== pkg.sha256_hash) {
    throw new DecryptionFailure(
      "HASH_MISMATCH",
      `Decrypted SHA-256 (${actualSha256}) does not match registered hash (${pkg.sha256_hash}).`
    );
  }

  return {
    plaintext: new Uint8Array(plaintextBuf),
    actualSha256,
  };
}
