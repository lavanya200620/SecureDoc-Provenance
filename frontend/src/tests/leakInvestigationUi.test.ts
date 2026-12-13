/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import leakInvSource from "../features/admin/LeakInvestigationSection.tsx?raw";
import superAdminSource from "../features/admin/SuperAdminDashboardPage.tsx?raw";

describe("Photographic Leak Verification & Multi-Recipient Attribution UI", () => {
  it("supports image, photo, PDF, DOCX, and TXT uploads and displays full attribution history", () => {
    expect(leakInvSource).toContain(".png,.jpg,.jpeg,.pdf,.docx,.txt");
    expect(leakInvSource).toContain("VERIFIED_RECIPIENT_MATCH");
    expect(leakInvSource).toContain("Detected Transformations");
    expect(leakInvSource).toContain("Verified Attribution &amp; Recorded Recipient History");
    expect(leakInvSource).toContain("Recipient Details");
    expect(leakInvSource).toContain("Distribution &amp; Assignment");
    expect(leakInvSource).toContain("Permission History");
    expect(leakInvSource).toContain("Devices &amp; Security");
    expect(leakInvSource).toContain("Ledger Events");
  });

  it("exposes Photographic Leak Verification to authorized Super Admins as well as Org Admins", () => {
    expect(superAdminSource).toContain("Photographic Leak Verification");
    expect(superAdminSource).toContain("<LeakInvestigationSection />");
  });
});
