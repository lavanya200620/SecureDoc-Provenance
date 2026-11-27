import { offlineStore, type DurableOfflineReceiptRecord } from "../storage/offlineStore";
import { ApiError, recipientApi } from "./api";
import { offlineAuth } from "./offlineAuth";

let isSyncInProgress = false;

export function computeBackoffMs(retryCount: number): number {
  const exp = Math.min(300_000, 1000 * Math.pow(2, Math.max(0, retryCount - 1)));
  return exp;
}

export interface SyncRunSummary {
  skippedConcurrent: boolean;
  revokedOrUnauthorized: boolean;
  syncedCount: number;
  rejectedCount: number;
  retryPendingCount: number;
  errorMessage?: string;
}

export const syncService = {
  /** Reset any receipts left in SYNCING state due to an app crash or restart. */
  async recoverInterruptedSyncs(recipientCode: string): Promise<void> {
    const all = await offlineStore.listReceipts(recipientCode);
    for (const item of all) {
      if (item.syncStatus === "SYNCING") {
        await offlineStore.saveReceipt({
          ...item,
          syncStatus: "RETRY_PENDING",
        });
      }
    }
  },

  async syncPendingReceipts(
    recipientCode: string,
    deviceIdentifier: string,
    forceRetry = false
  ): Promise<SyncRunSummary> {
    if (isSyncInProgress) {
      return {
        skippedConcurrent: true,
        revokedOrUnauthorized: false,
        syncedCount: 0,
        rejectedCount: 0,
        retryPendingCount: 0,
      };
    }

    isSyncInProgress = true;
    try {
      await this.recoverInterruptedSyncs(recipientCode);

      // 1. Refresh server authorization & device status on reconnect
      try {
        const statusRes = await recipientApi.getSyncStatus(deviceIdentifier);
        if (statusRes.recipient_status !== "ACTIVE" || !statusRes.device_active) {
          await offlineAuth.lockOnLogout(recipientCode, false);
          return {
            skippedConcurrent: false,
            revokedOrUnauthorized: true,
            syncedCount: 0,
            rejectedCount: 0,
            retryPendingCount: 0,
            errorMessage: "Recipient account or device has been revoked on the server.",
          };
        }
        await offlineStore.ensureMinimumDeviceSequence(
          deviceIdentifier,
          statusRes.max_device_sequence_no
        );
      } catch (err) {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          await offlineAuth.lockOnLogout(recipientCode, false);
          return {
            skippedConcurrent: false,
            revokedOrUnauthorized: true,
            syncedCount: 0,
            rejectedCount: 0,
            retryPendingCount: 0,
            errorMessage: err.message,
          };
        }
        throw err;
      }

      const now = Date.now();
      const all = await offlineStore.listReceipts(recipientCode);
      const pending = all.filter((r) => {
        if (r.syncStatus === "QUEUED_OFFLINE") return true;
        if (r.syncStatus === "RETRY_PENDING") {
          if (forceRetry || !r.nextRetryAt) return true;
          return now >= new Date(r.nextRetryAt).getTime();
        }
        return false;
      });

      if (pending.length === 0) {
        return {
          skippedConcurrent: false,
          revokedOrUnauthorized: false,
          syncedCount: 0,
          rejectedCount: 0,
          retryPendingCount: all.filter((r) => r.syncStatus === "RETRY_PENDING").length,
        };
      }

      // Mark as SYNCING before network call
      const attemptTs = new Date().toISOString();
      for (const item of pending) {
        await offlineStore.saveReceipt({
          ...item,
          syncStatus: "SYNCING",
          lastAttemptAt: attemptTs,
        });
      }

      try {
        const batchRes = await recipientApi.syncReceiptsBatch(pending.map((p) => p.receipt));
        const byEventId = new Map(batchRes.results.map((res) => [res.event_id, res]));

        let syncedCount = 0;
        let rejectedCount = 0;

        for (const item of pending) {
          const res = byEventId.get(item.eventId);
          if (!res) continue;

          if (res.status === "SYNCED_VERIFIED" || res.status === "ALREADY_SYNCED") {
            syncedCount++;
            await offlineStore.saveReceipt({
              ...item,
              syncStatus: "SYNCED_VERIFIED",
              conflictReason: res.conflict_reason,
              errorMessage: undefined,
            });
          } else {
            rejectedCount++;
            await offlineStore.saveReceipt({
              ...item,
              syncStatus: "REJECTED",
              conflictReason: res.conflict_reason ?? "Rejected by server",
              errorMessage: res.conflict_reason ?? "Rejected by server",
            });
          }
        }

        if (syncedCount > 0) {
          await offlineStore.setLastSyncTime(recipientCode, batchRes.server_time);
        }

        return {
          skippedConcurrent: false,
          revokedOrUnauthorized: false,
          syncedCount,
          rejectedCount,
          retryPendingCount: 0,
        };
      } catch (err) {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          await offlineAuth.lockOnLogout(recipientCode, false);
          for (const item of pending) {
            await offlineStore.saveReceipt({
              ...item,
              syncStatus: "RETRY_PENDING",
              errorMessage: err.message,
            });
          }
          return {
            skippedConcurrent: false,
            revokedOrUnauthorized: true,
            syncedCount: 0,
            rejectedCount: 0,
            retryPendingCount: pending.length,
            errorMessage: err.message,
          };
        }

        // Network failure or 5xx: schedule exponential backoff retry
        for (const item of pending) {
          const nextRetryCount = (item.retryCount ?? 0) + 1;
          const backoffMs = computeBackoffMs(nextRetryCount);
          const updated: DurableOfflineReceiptRecord = {
            ...item,
            syncStatus: "RETRY_PENDING",
            retryCount: nextRetryCount,
            nextRetryAt: new Date(Date.now() + backoffMs).toISOString(),
            errorMessage: err instanceof Error ? err.message : "Network interruption",
          };
          await offlineStore.saveReceipt(updated);
        }

        return {
          skippedConcurrent: false,
          revokedOrUnauthorized: false,
          syncedCount: 0,
          rejectedCount: 0,
          retryPendingCount: pending.length,
          errorMessage: err instanceof Error ? err.message : "Network interruption during sync",
        };
      }
    } finally {
      isSyncInProgress = false;
    }
  },
};
