/// <reference types="vite/client" />
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  SecurityAnomaliesSection,
  classifyAnomalySeverity,
  formatAnomalyTypeLabel,
  isAuthorizedAnomalyRole,
} from "../features/admin/SecurityAnomaliesSection";
import { AdminDashboardPage } from "../features/admin/AdminDashboardPage";
import { SuperAdminDashboardPage } from "../features/admin/SuperAdminDashboardPage";
import adminDashboardSource from "../features/admin/AdminDashboardPage.tsx?raw";
import superAdminDashboardSource from "../features/admin/SuperAdminDashboardPage.tsx?raw";
import type { AuthenticatedUser } from "../types/domain";

describe("SecurityAnomaliesSection", () => {
  it("restricts access to ADMIN and SUPER_ADMIN roles", () => {
    expect(isAuthorizedAnomalyRole("ADMIN")).toBe(true);
    expect(isAuthorizedAnomalyRole("SUPER_ADMIN")).toBe(true);
    expect(isAuthorizedAnomalyRole("RECIPIENT")).toBe(false);
    expect(isAuthorizedAnomalyRole(undefined)).toBe(false);

    const recipientHtml = renderToString(
      createElement(SecurityAnomaliesSection, { userRole: "RECIPIENT" })
    );
    expect(recipientHtml).toContain("Access restricted");
    expect(recipientHtml).not.toContain("Refresh Alerts");
  });

  it("classifies anomaly severities and formats anomaly labels", () => {
    expect(
      classifyAnomalySeverity({
        anomaly_type: "REVOKED_ACCESS_ATTEMPT",
        decryption_result: "REVOKED",
      })
    ).toBe("CRITICAL");
    expect(
      classifyAnomalySeverity({
        anomaly_type: "REPEATED_DECRYPTION_FAILURE",
        decryption_result: "INVALID_AUTH_TAG",
      })
    ).toBe("CRITICAL");
    expect(
      classifyAnomalySeverity({
        anomaly_type: "REPEATED_DECRYPTION_FAILURE",
        decryption_result: "FAILED",
      })
    ).toBe("HIGH");
    expect(
      classifyAnomalySeverity({
        anomaly_type: "PERMISSION_DENIED_ATTEMPT",
        decryption_result: "PERMISSION_DENIED",
      })
    ).toBe("HIGH");
    expect(
      classifyAnomalySeverity({
        anomaly_type: "UNUSUAL_WINDOW",
        decryption_result: "BLOCKED",
      })
    ).toBe("MEDIUM");

    expect(formatAnomalyTypeLabel("REPEATED_DECRYPTION_FAILURE")).toBe("Repeated Failed Decryption");
    expect(formatAnomalyTypeLabel("PERMISSION_DENIED_ATTEMPT")).toBe("Permission Denied Event");
    expect(formatAnomalyTypeLabel("REVOKED_ACCESS_ATTEMPT")).toBe("Revoked Access Attempt");
  });

  it("renders loading, empty, and error states", () => {
    const loadingHtml = renderToString(
      createElement(SecurityAnomaliesSection, {
        userRole: "ADMIN",
        initialState: { loading: true, error: null, data: null },
      })
    );
    expect(loadingHtml).toContain("Loading security anomaly alerts...");

    const emptyHtml = renderToString(
      createElement(SecurityAnomaliesSection, {
        userRole: "ADMIN",
        initialState: {
          loading: false,
          error: null,
          data: { total_anomalies: 0, alerts: [] },
        },
      })
    );
    expect(emptyHtml).toContain("No security anomalies detected.");

    const errorHtml = renderToString(
      createElement(SecurityAnomaliesSection, {
        userRole: "ADMIN",
        initialState: {
          loading: false,
          error: "Network error loading anomalies",
          data: null,
        },
      })
    );
    expect(errorHtml).toContain("Network error loading anomalies");
    expect(errorHtml).toContain("Retry");
  });

  it("renders suspicious recipient activity, failures, permission-denied events, device info, and severity indicators", () => {
    const populatedHtml = renderToString(
      createElement(SecurityAnomaliesSection, {
        userRole: "SUPER_ADMIN",
        initialState: {
          loading: false,
          error: null,
          data: {
            total_anomalies: 2,
            alerts: [
              {
                event_id: "EVT-ANOM-001",
                anomaly_type: "REPEATED_DECRYPTION_FAILURE",
                recipient_code: "REC-101",
                recipient_name: "Alice Rao",
                document_code: "DOC-2026-01",
                document_name: "Voyage Plan.pdf",
                decryption_result: "FAILED",
                failure_reason: "3 failed decryption attempts within 15 minutes",
                device_reference: "dev-fp-9a8b7c",
                timestamp_ist: "2026-12-11 22:15:00 IST",
              },
              {
                event_id: "EVT-ANOM-002",
                anomaly_type: "PERMISSION_DENIED_ATTEMPT",
                recipient_code: "REC-202",
                recipient_name: "Bob Nair",
                document_code: "DOC-2026-02",
                document_name: "Crew Manifest.pdf",
                decryption_result: "PERMISSION_DENIED",
                failure_reason: "Admin approval required before decryption",
                device_reference: null,
                timestamp_ist: "2026-12-11 22:20:00 IST",
              },
            ],
          },
        },
      })
    );

    expect(populatedHtml).toContain("Repeated Failed Decryption");
    expect(populatedHtml).toContain("Permission Denied Event");
    expect(populatedHtml).toContain("HIGH");
    expect(populatedHtml).toContain("REC-101");
    expect(populatedHtml).toContain("DOC-2026-01");
    expect(populatedHtml).toContain("Voyage Plan.pdf");
    expect(populatedHtml).toContain("dev-fp-9a8b7c");
    expect(populatedHtml).toContain("Not recorded");
    expect(populatedHtml).toContain("2026-12-11 22:15:00 IST");
  });

  it("wires Security Anomalies navigation into AdminDashboardPage and SuperAdminDashboardPage", () => {
    const adminUser: AuthenticatedUser = {
      id: "admin-1",
      username: "admin",
      full_name: "Org Admin",
      email: "admin@maritime.test",
      role: "ADMIN",
      status: "ACTIVE",
      organization_id: "org-1",
      organization: "Maritime Ops",
      recipient_code: null,
      vessel_or_unit: null,
      last_login_at: null,
    };
    const superAdminUser: AuthenticatedUser = {
      ...adminUser,
      id: "super-1",
      username: "superadmin",
      role: "SUPER_ADMIN",
      organization_id: null,
    };

    const adminHtml = renderToString(
      createElement(AdminDashboardPage, {
        user: adminUser,
        initialSection: "security_anomalies",
        onUserUpdated: () => {},
        onOpenDocument: () => {},
      })
    );
    expect(adminHtml).toContain("Loading ProvenanceGuard Admin Workspace...");
    expect(adminDashboardSource).toContain('{ id: "security_anomalies", label: "Security Anomalies" }');
    expect(adminDashboardSource).toContain("<SecurityAnomaliesSection userRole={user.role} />");

    const superHtml = renderToString(
      createElement(SuperAdminDashboardPage, { user: superAdminUser })
    );
    expect(superHtml).toContain("Security Anomalies");
    expect(superAdminDashboardSource).toContain("<SecurityAnomaliesSection userRole={user.role} />");
  });
});
