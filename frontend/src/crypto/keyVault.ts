import { Capacitor, registerPlugin } from "@capacitor/core";
import { offlineStore } from "../storage/offlineStore";

interface KeystoreBridgePlugin {
  protectPrivateKeys(options: { alias: string; plaintextBase64: string }): Promise<void>;
  unprotectPrivateKeys(options: { alias: string }): Promise<{ plaintextBase64: string }>;
  deleteKeys(options: { alias: string }): Promise<void>;
  hasKeys(options: { alias: string }): Promise<{ exists: boolean }>;
}

const KeystoreBridge = registerPlugin<KeystoreBridgePlugin>("KeystoreBridge");

export interface ProtectedKeyBundle {
  x25519PrivateKey: string;
  ed25519PrivateKey: string;
}

interface WebWrappedVaultEntry {
  vaultKey: string;
  wrappingKey: CryptoKey; // Non-extractable WebCrypto AES-256-GCM key
  ivBase64: string;
  ciphertextBase64: string;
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

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function aliasForRecipient(recipientCode: string): string {
  return `mpg_identity_${recipientCode}`;
}

function aliasForRecipientKey(recipientCode: string, keyRef: string): string {
  return `mpg_identity_${recipientCode}_k_${keyRef}`;
}

async function saveUnderAlias(alias: string, bundle: ProtectedKeyBundle): Promise<void> {
  const jsonBytes = new TextEncoder().encode(JSON.stringify(bundle));

  if (Capacitor.isNativePlatform()) {
    await KeystoreBridge.protectPrivateKeys({
      alias,
      plaintextBase64: toBase64(jsonBytes),
    });
    return;
  }

  const wrappingKey = await globalThis.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    wrappingKey,
    toArrayBuffer(jsonBytes)
  );

  const entry: WebWrappedVaultEntry = {
    vaultKey: alias,
    wrappingKey,
    ivBase64: toBase64(iv),
    ciphertextBase64: toBase64(new Uint8Array(ciphertext)),
  };
  await offlineStore.putKeyVaultEntry(alias, entry);
}

async function loadFromAlias(alias: string): Promise<ProtectedKeyBundle | null> {
  if (Capacitor.isNativePlatform()) {
    const check = await KeystoreBridge.hasKeys({ alias });
    if (!check.exists) return null;
    const res = await KeystoreBridge.unprotectPrivateKeys({ alias });
    const raw = new TextDecoder().decode(fromBase64(res.plaintextBase64));
    return JSON.parse(raw) as ProtectedKeyBundle;
  }

  const entry = await offlineStore.getKeyVaultEntry<WebWrappedVaultEntry>(alias);
  if (!entry) return null;
  const plaintext = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(fromBase64(entry.ivBase64)) },
    entry.wrappingKey,
    toArrayBuffer(fromBase64(entry.ciphertextBase64))
  );
  return JSON.parse(new TextDecoder().decode(plaintext)) as ProtectedKeyBundle;
}

export const keyVault = {
  getStorageBackend(): "ANDROID_KEYSTORE" | "WEB_CRYPTO_INDEXEDDB" {
    return Capacitor.isNativePlatform() ? "ANDROID_KEYSTORE" : "WEB_CRYPTO_INDEXEDDB";
  },

  async savePrivateKeys(
    recipientCode: string,
    bundle: ProtectedKeyBundle,
    keyRefs?: string[]
  ): Promise<void> {
    await saveUnderAlias(aliasForRecipient(recipientCode), bundle);
    if (keyRefs) {
      for (const ref of keyRefs) {
        if (ref && ref.trim()) {
          await saveUnderAlias(aliasForRecipientKey(recipientCode, ref.trim()), bundle);
        }
      }
    }
  },

  async loadPrivateKeys(recipientCode: string): Promise<ProtectedKeyBundle | null> {
    return loadFromAlias(aliasForRecipient(recipientCode));
  },

  async loadPrivateKeysForExactKey(
    recipientCode: string,
    keyRefs: Array<string | null | undefined>
  ): Promise<ProtectedKeyBundle | null> {
    const cleanRefs = keyRefs.map((r) => (r || "").trim()).filter(Boolean);
    for (const ref of cleanRefs) {
      const found = await loadFromAlias(aliasForRecipientKey(recipientCode, ref));
      if (found) return found;
    }
    if (cleanRefs.length === 0) {
      return loadFromAlias(aliasForRecipient(recipientCode));
    }
    return null;
  },

  async hasPrivateKeys(recipientCode: string): Promise<boolean> {
    const alias = aliasForRecipient(recipientCode);
    if (Capacitor.isNativePlatform()) {
      const res = await KeystoreBridge.hasKeys({ alias });
      return res.exists;
    }
    const entry = await offlineStore.getKeyVaultEntry<WebWrappedVaultEntry>(alias);
    return Boolean(entry);
  },

  async deletePrivateKeys(recipientCode: string): Promise<void> {
    const alias = aliasForRecipient(recipientCode);
    if (Capacitor.isNativePlatform()) {
      await KeystoreBridge.deleteKeys({ alias });
      return;
    }
    await offlineStore.deleteKeyVaultEntry(alias);
  },
};
