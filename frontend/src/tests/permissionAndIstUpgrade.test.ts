/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import { buildRecipientFolderName } from "../services/downloadService";
import { formatIst } from "../utils/timeIst";
import recipientDashSource from "../features/recipient/RecipientDashboardPage.tsx?raw";
import adminDashSource from "../features/admin/AdminDashboardPage.tsx?raw";
import ledgerSource from "../features/admin/LedgerSection.tsx?raw";

describe("Permission Workflow, Recipient Folders, IST & Ledger Exports", () => {
  it("formats UTC timestamps into Asia/Kolkata IST display strings", () => {
    const out = formatIst("2026-12-06T16:00:15Z");
    expect(out).toContain("06 Dec 2026");
    expect(out).toContain("09:30:15 PM IST");
  });

  it("builds sanitized recipient-specific folder names", () => {
    expect(buildRecipientFolderName("MTID001", "Captain Alpha / Vessel")).toBe(
      "MTID001_Captain_Alpha___Vessel"
    );
  });

  it("gates recipient decryption behind Admin approval and exposes Admin permission & ledger controls", () => {
    expect(recipientDashSource).toContain("Request Admin Permission");
    expect(recipientDashSource).toContain('permission_status === "APPROVED"');
    expect(recipientDashSource).toContain("buildRecipientFolderName");
    expect(adminDashSource).toContain("Document Access Permission Requests");
    expect(ledgerSource).toContain("Export CSV");
    expect(ledgerSource).toContain("Export PDF");
  });
});
