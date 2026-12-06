/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import appSource from "../App.tsx?raw";
import webLandingSource from "../features/marketing/WebLandingPage.tsx?raw";
import loginPortalSource from "../features/auth/LoginPortalPage.tsx?raw";
import welcomeSource from "../features/auth/WelcomePage.tsx?raw";

describe("ProvenanceGuard Web Landing Page, Three-Role Portal & Android Separation", () => {
  it("renders WebLandingPage at / for all browser visitors and keeps explicit login routes accessible when signed in", () => {
    expect(appSource).toContain("!Capacitor.isNativePlatform()");
    expect(appSource).toContain("WebLandingPage");
    expect(appSource).toContain("authenticatedUser={user}");
    expect(appSource).toContain('path === "/login/super-admin"');
    expect(appSource.indexOf('if (path === "/login/officer")')).toBeLessThan(
      appSource.indexOf("if (user) {")
    );
    expect(appSource).toContain("WelcomePage");
    expect(welcomeSource).toContain("Officer / Admin Login");
    expect(welcomeSource).toContain("Recipient Login");
    expect(welcomeSource).not.toContain("Complete Enrollment");
  });

  it("includes all required SaaS landing sections, 3 role login cards, and no public recipient enrollment", () => {
    expect(webLandingSource).toContain("Secure Your Documents. Prove Every Action.");
    expect(webLandingSource).toContain("What Is ProvenanceGuard?");
    expect(webLandingSource).toContain("Why Do We Need ProvenanceGuard?");
    expect(webLandingSource).toContain("How It Works");
    expect(webLandingSource).toContain("Main Features");
    expect(webLandingSource).toContain("Security, Transparency and Accountability");
    expect(webLandingSource).toContain("Get Started with ProvenanceGuard");
    expect(webLandingSource).toContain("Super Admin Login");
    expect(webLandingSource).toContain("Organization Admin Login");
    expect(webLandingSource).toContain("Recipient Login");
    expect(webLandingSource).not.toContain("Recipient Enrollment");
    expect(loginPortalSource).toContain("Super Admin Login");
    expect(loginPortalSource).toContain("Organization Admin Login");
    expect(loginPortalSource).toContain("Recipient Login");
    expect(loginPortalSource).not.toContain("Complete Enrollment");
  });
});
