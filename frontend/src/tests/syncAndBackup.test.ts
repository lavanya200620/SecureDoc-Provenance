import "fake-indexeddb/auto";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { generateClientKeypairs, signDecryptionReceipt } from "../crypto/decryptPackage";
import { keyVault } from "../crypto/keyVault";
import { recipientApi } from "../services/api";
import { offlineAuth } from "../services/offlineAuth";
import { computeBackoffMs, syncService } from "../services/syncService";
import { BackupIntegrityError, backupService } from "../storage/backupService";
import { offlineStore } from "../storage/offlineStore";

beforeAll(() => {
  if (typeof globalThis.window === "undefined") {
    Object.defineProperty(globalThis, "window", { value: globalThis });
  }
});

describe("Phase 9 Synchronization, Retry, Revocation & Backup", () => {
  it("handles restart recovery, network interruption backoff, sync confirmation, and backup/restore safety", async () => {
    const recCode = "RCP-PHASE9-01";
    const userId = "user-p9-01";
    const deviceId = "android-p9-01";
    const kp = generateClientKeypairs();

    await keyVault.savePrivateKeys(recCode, {
      x25519PrivateKey: kp.encryptionPrivateKey,
      ed25519PrivateKey: kp.signingPrivateKey,
    });
    await offlineAuth.bindProvisionedRecipientSession(
      {
        id: userId,
        username: "rcp_p9",
        full_name: "Capt. Sync",
        email: null,
        role: "RECIPIENT",
        status: "ACTIVE",
        recipient_code: recCode,
        vessel_or_unit: null,
        last_login_at: null,
      },
      deviceId,
      new Date(Date.now() + 3600_000).toISOString()
    );

    const seq1 = await offlineStore.allocateNextDeviceSequence(deviceId);
    const ts = new Date().toISOString();
    const sig = signDecryptionReceipt(kp.signingPrivateKey, {
      event_id: "evt-p9-001",
      document_id: "doc-p9-001",
      recipient_id: userId,
      device_identifier: deviceId,
      device_sequence_no: seq1,
      document_sha256: "a".repeat(64),
      encrypted_sha256: "b".repeat(64),
      decryption_result: "SUCCESS",
      event_timestamp: ts,
    });

    // Simulate a receipt left in SYNCING due to an app crash
    await offlineStore.saveReceipt({
      eventId: "evt-p9-001",
      recipientCode: recCode,
      documentCode: "DOC-P9",
      syncStatus: "SYNCING",
      receipt: {
        event_id: "evt-p9-001",
        document_id: "doc-p9-001",
        device_identifier: deviceId,
        device_sequence_no: seq1,
        document_sha256: "a".repeat(64),
        encrypted_sha256: "b".repeat(64),
        decryption_result: "SUCCESS",
        event_timestamp: ts,
        recipient_signature: sig,
      },
    });

    // 1. Crash recovery resets SYNCING -> RETRY_PENDING
    await syncService.recoverInterruptedSyncs(recCode);
    let recs = await offlineStore.listReceipts(recCode);
    expect(recs[0].syncStatus).toBe("RETRY_PENDING");

    // 2. Network interruption schedules exponential backoff
    expect(computeBackoffMs(1)).toBe(1000);
    expect(computeBackoffMs(3)).toBe(4000);

    vi.spyOn(recipientApi, "getSyncStatus").mockResolvedValue({
      recipient_id: userId,
      recipient_code: recCode,
      recipient_status: "ACTIVE",
      device_identifier: deviceId,
      device_active: true,
      max_device_sequence_no: 0,
      server_time: ts,
    });
    vi.spyOn(recipientApi, "syncReceiptsBatch").mockRejectedValueOnce(new Error("Network down"));

    const failedSync = await syncService.syncPendingReceipts(recCode, deviceId, true);
    expect(failedSync.retryPendingCount).toBe(1);
    recs = await offlineStore.listReceipts(recCode);
    expect(recs[0].syncStatus).toBe("RETRY_PENDING");
    expect(recs[0].retryCount).toBe(1);

    // 3. Successful retry transitions to SYNCED_VERIFIED
    vi.spyOn(recipientApi, "syncReceiptsBatch").mockResolvedValueOnce({
      synced_count: 1,
      already_synced_count: 0,
      rejected_count: 0,
      server_time: ts,
      results: [
        {
          event_id: "evt-p9-001",
          device_sequence_no: seq1,
          status: "SYNCED_VERIFIED",
          verification_status: "VERIFIED",
          conflict_reason: null,
          server_received_at: ts,
        },
      ],
    });
    const okSync = await syncService.syncPendingReceipts(recCode, deviceId, true);
    expect(okSync.syncedCount).toBe(1);
    recs = await offlineStore.listReceipts(recCode);
    expect(recs[0].syncStatus).toBe("SYNCED_VERIFIED");

    // 4. Create encrypted backup (must NOT contain private keys)
    const backupJson = await backupService.createEncryptedBackup(
      recCode,
      deviceId,
      "StrongBackupPass!2026"
    );
    expect(backupJson).not.toContain(kp.encryptionPrivateKey);
    expect(backupJson).not.toContain(kp.signingPrivateKey);

    // 5. Wrong passphrase / corrupted backup rejected
    await expect(
      backupService.restoreEncryptedBackup(recCode, deviceId, "WrongPassphrase", backupJson)
    ).rejects.toThrow(BackupIntegrityError);

    // 6. Advance local sequence counter, then restore older backup -> sequence must NOT roll back
    const seq2 = await offlineStore.allocateNextDeviceSequence(deviceId);
    expect(seq2).toBe(seq1 + 1);

    const restoreRes = await backupService.restoreEncryptedBackup(
      recCode,
      deviceId,
      "StrongBackupPass!2026",
      backupJson
    );
    expect(restoreRes.safeSequenceNo).toBe(seq2);
    expect(restoreRes.restoredReceipts).toBe(0); // Duplicate receipt prevented

    // 7. Revoked device detected on reconnect -> locks offline access
    vi.spyOn(recipientApi, "getSyncStatus").mockResolvedValueOnce({
      recipient_id: userId,
      recipient_code: recCode,
      recipient_status: "ACTIVE",
      device_identifier: deviceId,
      device_active: false,
      max_device_sequence_no: seq1,
      server_time: ts,
    });
    const revSync = await syncService.syncPendingReceipts(recCode, deviceId, true);
    expect(revSync.revokedOrUnauthorized).toBe(true);
    const offlineCheck = await offlineAuth.verifyOfflineAccess(recCode, deviceId);
    expect(offlineCheck.allowed).toBe(false);
  });
});
