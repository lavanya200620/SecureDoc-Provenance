import { offlineStore, type OfflineSessionRecord } from "../storage/offlineStore";
import type { AuthenticatedUser } from "../types/domain";

export interface OfflineUnlockResult {
  allowed: boolean;
  reason?: string;
  session?: OfflineSessionRecord;
}

export const offlineAuth = {
  /**
   * Persist an offline session binding ONLY for an already-authenticated RECIPIENT.
   * Never creates offline sessions for ADMIN (Main Officer) accounts.
   */
  async bindProvisionedRecipientSession(
    user: AuthenticatedUser,
    deviceIdentifier: string,
    expiresAtIso: string
  ): Promise<void> {
    if (user.role !== "RECIPIENT" || !user.recipient_code) {
      return;
    }
    const record: OfflineSessionRecord = {
      recipientCode: (user.recipient_code || "").trim().toUpperCase(),
      userId: user.id,
      fullName: user.full_name || "Recipient",
      deviceIdentifier,
      expiresAt: expiresAtIso,
      lastOnlineVerifiedAt: new Date().toISOString(),
      locked: false,
    };
    await offlineStore.saveOfflineSession(record);
  },

  /**
   * Verify whether an already-provisioned recipient on this device may access
   * locally cached encrypted packages while offline.
   */
  async verifyOfflineAccess(
    recipientCode: string,
    deviceIdentifier: string
  ): Promise<OfflineUnlockResult> {
    const normalized = (recipientCode || "").trim().toUpperCase();
    if (!normalized) {
      return { allowed: false, reason: "Recipient ID is required." };
    }
    const record = await offlineStore.getOfflineSession(normalized);
    if (!record) {
      return {
        allowed: false,
        reason: "This device has not been provisioned for offline access. Sign in online first.",
      };
    }
    if (record.locked) {
      return {
        allowed: false,
        reason: "Offline session is locked after logout. Online sign-in is required.",
      };
    }
    if (record.deviceIdentifier !== deviceIdentifier) {
      return {
        allowed: false,
        reason: "Device identity mismatch. Offline access is bound to the provisioned device.",
      };
    }
    if (Date.now() > new Date(record.expiresAt).getTime()) {
      return {
        allowed: false,
        reason: "Provisioned offline session has expired. Reconnect and sign in online.",
      };
    }
    return { allowed: true, session: record };
  },

  async lockOnLogout(recipientCode: string | null | undefined, clearCache = false): Promise<void> {
    if (!recipientCode) return;
    const normalized = recipientCode.trim().toUpperCase();
    await offlineStore.lockOfflineSession(normalized);
    if (clearCache) {
      await offlineStore.clearCachedPackagesForRecipient(normalized);
    }
  },
};
