import "fake-indexeddb/auto";
import { beforeEach, describe, expect, it } from "vitest";
import { keyVault } from "../crypto/keyVault";

describe("Versioned KeyVault Storage", () => {
  beforeEach(async () => {
    await keyVault.deletePrivateKeys("RCP-VAULT-TEST");
  });

  it("preserves multiple historical key versions and rejects missing key versions without fallback", async () => {
    await keyVault.savePrivateKeys(
      "RCP-VAULT-TEST",
      { x25519PrivateKey: "priv-v1", ed25519PrivateKey: "sig-v1" },
      ["key-id-1", "fp-1"]
    );
    await keyVault.savePrivateKeys(
      "RCP-VAULT-TEST",
      { x25519PrivateKey: "priv-v2", ed25519PrivateKey: "sig-v2" },
      ["key-id-2", "fp-2"]
    );

    const loadedV1 = await keyVault.loadPrivateKeysForExactKey("RCP-VAULT-TEST", [
      "key-id-1",
      "fp-1",
    ]);
    const loadedV2 = await keyVault.loadPrivateKeysForExactKey("RCP-VAULT-TEST", [
      "key-id-2",
      "fp-2",
    ]);
    const loadedMissing = await keyVault.loadPrivateKeysForExactKey("RCP-VAULT-TEST", [
      "key-id-999",
      "fp-999",
    ]);

    expect(loadedV1?.x25519PrivateKey).toBe("priv-v1");
    expect(loadedV2?.x25519PrivateKey).toBe("priv-v2");
    expect(loadedMissing).toBeNull();
  });
});
