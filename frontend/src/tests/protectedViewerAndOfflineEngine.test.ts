/// <reference types="vite/client" />
import { describe, expect, it, vi } from "vitest";
import protectedViewerSource from "../components/ProtectedDocumentViewer.tsx?raw";
import downloadsManagerSource from "../components/DownloadsManagerSection.tsx?raw";
import recipientDashSource from "../features/recipient/RecipientDashboardPage.tsx?raw";
import { offlineEngine } from "../services/offlineEngine";
import { offlineStore } from "../storage/offlineStore";

describe("Protected Viewer, Download Separation & Offline Engine", () => {
  it("enforces protected viewing with watermarked decrypted download & dual download tabs", () => {
    expect(protectedViewerSource).toContain("screenSecurity.enable()");
    expect(protectedViewerSource).toContain("screenSecurity.disable()");
    expect(protectedViewerSource).toContain("FLAG_SECURE");
    expect(protectedViewerSource).toContain("plaintextBytes.fill(0)");
    expect(protectedViewerSource).toContain("Download Decrypted Original");
    expect(protectedViewerSource).toContain("Plaintext Sharing Warning");

    // DownloadsManagerSection exposes both Encrypted & Decrypted Downloads tabs
    expect(downloadsManagerSource).toContain("Encrypted Downloads (");
    expect(downloadsManagerSource).toContain("Decrypted Downloads (");
    // RecipientDashboardPage enforces monotonic offline expiry and logs download activity
    expect(recipientDashSource).toContain("last_seen_server_utc");
    expect(recipientDashSource).toContain("recordDownloadActivity");
  });

  it("supports PBKDF2-SHA256 offline authentication and local AES-256-GCM encryption", async () => {
    const store = new Map<string, string>();
    vi.spyOn(offlineStore, "saveSyncMeta").mockImplementation(async (k, v) => {
      store.set(k, v);
    });
    vi.spyOn(offlineStore, "getSyncMeta").mockImplementation(async (k) => store.get(k));

    await offlineEngine.cacheAccountCredentials(
      {
        id: "adm-1",
        username: "officer_offline",
        full_name: "Offline Officer",
        email: null,
        role: "ADMIN",
        status: "ACTIVE",
        recipient_code: null,
        vessel_or_unit: null,
        last_login_at: null,
      },
      "OfflineStrongPassword!1"
    );

    const okRes = await offlineEngine.authenticateOffline(
      "ADMIN",
      "officer_offline",
      "OfflineStrongPassword!1"
    );
    expect(okRes.ok).toBe(true);
    expect(okRes.user?.username).toBe("officer_offline");

    const badRes = await offlineEngine.authenticateOffline(
      "ADMIN",
      "officer_offline",
      "WrongPassword"
    );
    expect(badRes.ok).toBe(false);

    const file = new File(["Confidential Offline Cargo Data"], "cargo.txt", {
      type: "text/plain",
    });
    const encryptedDoc = await offlineEngine.encryptDocumentLocally({
      title: "Offline Cargo",
      file,
    });
    expect(encryptedDoc.ciphertextB64).toBeTruthy();
    expect(encryptedDoc.ciphertextB64).not.toContain("Confidential Offline Cargo Data");
    expect(encryptedDoc.originalSha256).toHaveLength(64);
    expect(encryptedDoc.encryptedSha256).toHaveLength(64);
    expect(encryptedDoc.syncStatus).toBe("PENDING_SYNC");

    vi.restoreAllMocks();
  });
});
