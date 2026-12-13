/// <reference types="vite/client" />
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DownloadsManagerSection } from "../components/DownloadsManagerSection";
import recipientDashboardSource from "../features/recipient/RecipientDashboardPage.tsx?raw";
import apiSource from "../services/api.ts?raw";

describe("Recipient Dashboard Privacy and Information Hiding", () => {
  it("removes Encrypted Data Report PDF download buttons and handlers from RecipientDashboardPage", () => {
    expect(recipientDashboardSource).not.toContain("Download Encrypted Data Report (.pdf)");
    expect(recipientDashboardSource).not.toContain("handleDownloadEncryptedReportPdf");
    expect(recipientDashboardSource).not.toContain("recipientApi.downloadEncryptedReportPdf");
  });

  it("removes recipientApi.downloadEncryptedReportPdf while preserving adminApi.downloadEncryptedReportPdf", () => {
    expect(apiSource).not.toContain("/recipient/documents/${encodeURIComponent(documentId)}/encrypted-report-pdf");
    expect(apiSource).toContain("/admin/documents/${encodeURIComponent(documentId)}/encrypted-report-pdf");
  });

  it("hides internal cryptographic and forensic fields from RecipientDashboardPage UI", () => {
    expect(recipientDashboardSource).not.toContain("encryptedViewer.encryption_nonce");
    expect(recipientDashboardSource).not.toContain("encryptedViewer.gcm_auth_tag_hex");
    expect(recipientDashboardSource).not.toContain("encryptedViewer.key_wrap_algorithm");
    expect(recipientDashboardSource).not.toContain("encryptedViewer.envelope_aad");
    expect(recipientDashboardSource).not.toContain("encryptedViewer.recipient_key_fingerprint");
    expect(recipientDashboardSource).not.toContain("encryptedViewer.encrypted_sha256");
    expect(recipientDashboardSource).not.toContain("doc.watermark_id");
    expect(recipientDashboardSource).not.toContain("doc.sha256_hash");
    expect(recipientDashboardSource).not.toContain("item.ciphertext_integrity_verified");
    expect(recipientDashboardSource).not.toContain("item.authentication_verified");
  });

  it("disables Reports tab in DownloadsManagerSection when allowReports is false", () => {
    const html = renderToString(
      createElement(DownloadsManagerSection, {
        ownerKey: "REC-01",
        roleFolder: "Recipient",
        allowReports: false,
        title: "My Downloads",
        subtitle: "Authorized files",
      })
    );
    expect(html).toContain("Encrypted Downloads");
    expect(html).toContain("Decrypted Downloads");
    expect(html).not.toContain("Reports (");
    expect(html).not.toContain("recipient-watermarked");
  });
});
