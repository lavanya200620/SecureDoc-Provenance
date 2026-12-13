/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import documentDetailSource from "../features/admin/DocumentDetailPage.tsx?raw";
import documentExpirySource from "../features/admin/DocumentExpirySection.tsx?raw";
import recipientDashboardSource from "../features/recipient/RecipientDashboardPage.tsx?raw";
import {
  formatIstShort,
  formatRemainingValidity,
  istInputToUtcIso,
  parseUtcDate,
  utcIsoToIstInput,
} from "../utils/timeIst";

describe("Admin-Controlled Document Expiry & IST Formatting", () => {
  it("converts IST datetime-local inputs to UTC ISO strings and back accurately", () => {
    // 20 Dec 2026, 06:00 PM IST == 20 Dec 2026, 12:30 UTC
    const utcIso = istInputToUtcIso("2026-12-20T18:00");
    expect(utcIso).toBe("2026-12-20T12:30:00.000Z");

    const roundTrip = utcIsoToIstInput("2026-12-20T12:30:00.000Z");
    expect(roundTrip).toBe("2026-12-20T18:00");

    // Midnight crossover: 02:15 AM IST == previous day 20:45 UTC
    expect(istInputToUtcIso("2026-12-21T02:15")).toBe("2026-12-20T20:45:00.000Z");
    expect(utcIsoToIstInput("2026-12-20T20:45:00Z")).toBe("2026-12-21T02:15");
  });

  it("treats timezone-naive backend ISO timestamps as UTC and formats IST display cleanly", () => {
    const parsedNaive = parseUtcDate("2026-12-20T12:30:00");
    expect(parsedNaive?.toISOString()).toBe("2026-12-20T12:30:00.000Z");

    const formatted = formatIstShort("2026-12-20T12:30:00Z");
    expect(formatted).toContain("20 Dec 2026");
    expect(formatted).toContain("06:00");
    expect(formatted).toContain("PM IST");
  });

  it("computes remaining validity and expired labels accurately", () => {
    const now = Date.parse("2026-12-13T10:00:00.000Z");
    expect(formatRemainingValidity("2026-12-13T09:59:00.000Z", now)).toBe("Expired");
    expect(formatRemainingValidity("2026-12-15T14:00:00.000Z", now)).toBe("2d 4h remaining");
    expect(formatRemainingValidity("2026-12-13T13:30:00.000Z", now)).toBe("3h 30m remaining");
    expect(formatRemainingValidity(null, now)).toBe("Pending Admin Expiry");
  });

  it("enforces mandatory IST expiry in Admin UI and replaces No expiry on Recipient Dashboard", () => {
    expect(documentDetailSource).toContain("Document Expiry Date &amp; Time (IST");
    expect(documentDetailSource).toContain("istInputToUtcIso(expiresAtInput)");
    expect(documentDetailSource).toContain("required");

    expect(documentExpirySource).toContain("istInputToUtcIso(newExpiryLocal)");
    expect(documentExpirySource).toContain("Pending Admin Expiry");

    expect(recipientDashboardSource).not.toContain(">No expiry<");
    expect(recipientDashboardSource).toContain("formatIstShort(doc.expires_at)");
    expect(recipientDashboardSource).toContain("formatRemainingValidity(doc.expires_at)");
    expect(recipientDashboardSource).toContain("effectiveNow > expMs");
  });
});
