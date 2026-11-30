/// <reference types="vite/client" />
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { MobileSubsectionPager } from "../components/MobileSubsectionPager";
import { AdminDashboardPage } from "../features/admin/AdminDashboardPage";
import { RecipientDashboardPage } from "../features/recipient/RecipientDashboardPage";
import { App } from "../App";
import type { AuthenticatedUser } from "../types/domain";
import appSource from "../App.tsx?raw";
import adminDashboardSource from "../features/admin/AdminDashboardPage.tsx?raw";
import recipientDashboardSource from "../features/recipient/RecipientDashboardPage.tsx?raw";
import pagerSource from "../components/MobileSubsectionPager.tsx?raw";
import downloadsSource from "../components/DownloadsManagerSection.tsx?raw";
import adminDocsSource from "../features/admin/AdminDocumentsSection.tsx?raw";

function findHooksAfterComponentEarlyReturn(source: string): string[] {
  const lines = source.split(/\r?\n/);
  const violations: string[] = [];
  let inComponent = false;
  let componentName = "";
  let braceDepth = 0;
  let earlyReturnLine: number | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const compMatch = line.match(/^(?:export\s+)?function\s+([A-Z][A-Za-z0-9_]*)\s*\(/);
    if (compMatch && !inComponent) {
      inComponent = true;
      componentName = compMatch[1];
      braceDepth = 0;
      earlyReturnLine = null;
    }

    if (!inComponent) continue;

    for (const ch of line) {
      if (ch === "{") braceDepth += 1;
      else if (ch === "}") braceDepth -= 1;
    }

    // Component-level early return: returning JSX (`<`, `(\n`) or `null` at braceDepth >= 2,
    // excluding arrow cleanup functions `return () => ...` inside useEffect.
    if (
      earlyReturnLine === null &&
      braceDepth >= 2 &&
      /^\s*return\s*(?:<|null\b|\(\s*$)/.test(line)
    ) {
      earlyReturnLine = i + 1;
    }

    const hookMatch = line.match(/\b(useState|useEffect|useMemo|useCallback|useRef|useContext)\s*(?:<[^>]*>)?\s*\(/);
    if (hookMatch && earlyReturnLine !== null && braceDepth >= 1) {
      violations.push(
        `${componentName}: ${hookMatch[1]} at line ${i + 1} appears after early return at line ${earlyReturnLine}`
      );
    }

    if (braceDepth <= 0 && line.includes("}")) {
      inComponent = false;
      componentName = "";
      earlyReturnLine = null;
    }
  }

  return violations;
}

describe("React Hook-Order & Admin/Recipient Render Regression", () => {
  beforeEach(() => {
    const local = new Map<string, string>();
    const session = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => local.get(k) ?? null,
      setItem: (k: string, v: string) => local.set(k, v),
      removeItem: (k: string) => local.delete(k),
    });
    vi.stubGlobal("sessionStorage", {
      getItem: (k: string) => session.get(k) ?? null,
      setItem: (k: string, v: string) => session.set(k, v),
      removeItem: (k: string) => session.delete(k),
    });
    vi.stubGlobal("navigator", { onLine: true });
    vi.stubGlobal("window", {
      location: { pathname: "/" },
      innerWidth: 400,
      history: {
        pushState: vi.fn(),
        replaceState: vi.fn(),
        back: vi.fn(),
      },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(() => true),
      matchMedia: () => ({
        matches: true,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      }),
    });
  });

  it("never calls React hooks after an early return in audited components", () => {
    const audited: Array<[string, string]> = [
      ["App.tsx", appSource],
      ["AdminDashboardPage.tsx", adminDashboardSource],
      ["RecipientDashboardPage.tsx", recipientDashboardSource],
      ["MobileSubsectionPager.tsx", pagerSource],
      ["DownloadsManagerSection.tsx", downloadsSource],
      ["AdminDocumentsSection.tsx", adminDocsSource],
    ];

    const allViolations: string[] = [];
    for (const [name, content] of audited) {
      for (const v of findHooksAfterComponentEarlyReturn(content)) {
        allViolations.push(`${name}: ${v}`);
      }
    }

    expect(allViolations).toEqual([]);
  });

  it("renders App, AdminDashboardPage, RecipientDashboardPage, and MobileSubsectionPager cleanly across auth & section states", () => {
    const adminUser: AuthenticatedUser = {
      id: "admin-1",
      username: "admin",
      full_name: "System Admin",
      email: "admin@example.org",
      role: "ADMIN",
      status: "ACTIVE",
      recipient_code: null,
      vessel_or_unit: null,
      last_login_at: null,
    };

    const recipientUser: AuthenticatedUser = {
      id: "rec-1",
      username: "REC001",
      full_name: "Alice Verma",
      email: "alice@example.org",
      role: "RECIPIENT",
      status: "ACTIVE",
      recipient_code: "REC001",
      vessel_or_unit: "Legal",
      last_login_at: null,
    };

    const welcomeHtml = renderToString(createElement(App));
    expect(welcomeHtml).toContain("ProvenanceGuard");

    const adminDashboardHtml = renderToString(
      createElement(AdminDashboardPage, {
        user: adminUser,
        initialSection: "dashboard",
        onUserUpdated: vi.fn(),
        onOpenDocument: vi.fn(),
        onSignOut: vi.fn(),
      })
    );
    expect(adminDashboardHtml).toContain("Loading ProvenanceGuard Admin Workspace");

    const adminRecipientsHtml = renderToString(
      createElement(AdminDashboardPage, {
        user: adminUser,
        initialSection: "recipients",
        onUserUpdated: vi.fn(),
        onOpenDocument: vi.fn(),
        onSignOut: vi.fn(),
      })
    );
    expect(adminRecipientsHtml).toContain("Loading ProvenanceGuard Admin Workspace");

    const recipientHtml = renderToString(
      createElement(RecipientDashboardPage, {
        user: recipientUser,
        onUserUpdated: vi.fn(),
        onSignOut: vi.fn(),
      })
    );
    expect(recipientHtml).toContain("Overview");

    const pagerHtml = renderToString(
      createElement(MobileSubsectionPager, {
        storageKey: "test_pager",
        forcedActiveId: "b",
        items: [
          { id: "a", label: "First", render: () => createElement("div", null, "First Pane") },
          { id: "b", label: "Second", render: () => createElement("div", null, "Second Pane") },
        ],
      })
    );
    expect(pagerHtml).toContain("Second Pane");
  });
});
