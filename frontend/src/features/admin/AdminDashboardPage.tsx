import { useCallback, useEffect, useState, type FormEvent } from "react";
import { DownloadsManagerSection } from "../../components/DownloadsManagerSection";
import { MobileSubsectionPager } from "../../components/MobileSubsectionPager";
import { PhoneInput } from "../../components/PhoneInput";
import { ProfileSettingsSection } from "../../components/ProfileSettingsSection";
import { adminApi, ApiError } from "../../services/api";
import { downloadService } from "../../services/downloadService";
import { validateIndianPhone } from "../../utils/phoneValidation";
import type {
  ActivityLogEntry,
  AdminDashboardStats,
  AuthenticatedUser,
  DocumentItem,
  OrganizationSetting,
  RecipientCreateResponse,
  RecipientDetail,
  RecipientSummary,
} from "../../types/domain";
import { AdminDocumentsSection } from "./AdminDocumentsSection";
import { AdminKeyManagementSection } from "./AdminKeyManagementSection";
import { CryptographicActivitySection } from "./CryptographicActivitySection";
import { DecryptionActivitySection } from "./DecryptionActivitySection";
import { SecurityAnomaliesSection } from "./SecurityAnomaliesSection";
import { DistributionHistorySection } from "./DistributionHistorySection";
import { EncryptedDataViewerSection } from "./EncryptedDataViewerSection";
import { EncryptionDemoSection } from "./EncryptionDemoSection";
import { OfflineSyncSection } from "../../components/OfflineSyncSection";
import { IndustrySetupPage } from "./IndustrySetupPage";
import { AccessRequestsSection } from "./AccessRequestsSection";
import { DocumentExpirySection } from "./DocumentExpirySection";
import { DownloadActivitySection } from "./DownloadActivitySection";
import { LeakInvestigationSection } from "./LeakInvestigationSection";
import { LedgerSection } from "./LedgerSection";
import { VerificationReportsSection } from "./VerificationReportsSection";
import { WatermarkManagementSection } from "./WatermarkManagementSection";

interface Props {
  user: AuthenticatedUser;
  initialSection?: AdminSectionId;
  onUserUpdated: (updated: AuthenticatedUser) => void;
  onOpenDocument: (documentId: string) => void;
  onSignOut?: () => void;
}

type AdminSectionId =
  | "dashboard"
  | "documents"
  | "distributions"
  | "encryption"
  | "crypto_demo"
  | "hash_ledger"
  | "recipients"
  | "keys"
  | "watermarks"
  | "verification"
  | "access_requests"
  | "decryption_tracking"
  | "security_anomalies"
  | "download_activity"
  | "expiry"
  | "investigations"
  | "reports"
  | "downloads"
  | "offline_sync"
  | "activity"
  | "industry"
  | "profile";

const MAIN_NAV_ITEMS: Array<{ id: AdminSectionId; label: string }> = [
  { id: "dashboard", label: "Dashboard" },
  { id: "documents", label: "Documents & Upload" },
  { id: "distributions", label: "Distribution History" },
  { id: "encryption", label: "Encrypted Data Viewer" },
  { id: "crypto_demo", label: "Encryption & Decryption Demo" },
  { id: "hash_ledger", label: "Hash Board & Ledger" },
  { id: "recipients", label: "Recipient Management" },
  { id: "keys", label: "Recipient Public Keys" },
  { id: "watermarks", label: "Watermark Management" },
  { id: "verification", label: "Document Verification" },
  { id: "access_requests", label: "Document Access Permission Requests" },
  { id: "decryption_tracking", label: "Decryption Activity & Key Tracking" },
  { id: "security_anomalies", label: "Security Anomalies" },
  { id: "download_activity", label: "Download Activity" },
  { id: "expiry", label: "Document Expiry Management" },
  { id: "investigations", label: "Photographic Leak Verification" },
  { id: "reports", label: "Evidence & Reports" },
  { id: "downloads", label: "Encrypted Downloads" },
  { id: "offline_sync", label: "Offline Synchronization" },
  { id: "activity", label: "Activity History" },
  { id: "industry", label: "Industry & Organization" },
];

function BarMetric({
  label,
  value,
  total,
  tone,
}: {
  label: string;
  value: number;
  total: number;
  tone: "blue" | "green" | "amber" | "red";
}) {
  const pct = total > 0 ? Math.round((value / total) * 100) : 0;
  return (
    <div className="bar-row">
      <div className="bar-meta">
        <span>{label}</span>
        <strong>
          {value} ({pct}%)
        </strong>
      </div>
      <div className="bar-track">
        <div className={`bar-fill ${tone}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function AdminDashboardPage({
  user,
  initialSection = "dashboard",
  onUserUpdated,
  onOpenDocument,
  onSignOut,
}: Props) {
  const [activeSection, setActiveSection] = useState<AdminSectionId>(() => {
    try {
      const saved = sessionStorage.getItem("pg_admin_section") as AdminSectionId | null;
      return saved || initialSection;
    } catch {
      return initialSection;
    }
  });
  const [sectionHistory, setSectionHistory] = useState<AdminSectionId[]>([]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [orgSettings, setOrgSettings] = useState<OrganizationSetting | null>(null);
  const [showInitialSetup, setShowInitialSetup] = useState(false);

  const [stats, setStats] = useState<AdminDashboardStats | null>(null);
  const [recipients, setRecipients] = useState<RecipientSummary[]>([]);
  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [activity, setActivity] = useState<ActivityLogEntry[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<RecipientDetail | null>(null);
  const [createdBanner, setCreatedBanner] = useState<RecipientCreateResponse | null>(null);

  // Create recipient form
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [customId, setCustomId] = useState("");
  const [phone, setPhone] = useState("");
  const [department, setDepartment] = useState("");
  const [designation, setDesignation] = useState("");
  const [initialPassword, setInitialPassword] = useState("");
  const [initialStatus, setInitialStatus] = useState<"ACTIVE" | "INACTIVE" | "PENDING_ENROLLMENT">(
    "ACTIVE"
  );

  // Edit / Reset password modal state
  const [editingRecipient, setEditingRecipient] = useState<RecipientSummary | null>(null);
  const [editName, setEditName] = useState("");
  const [editEmail, setEditEmail] = useState("");
  const [editPhone, setEditPhone] = useState("");
  const [editDept, setEditDept] = useState("");
  const [editDesig, setEditDesig] = useState("");
  const [resetPwTarget, setResetPwTarget] = useState<RecipientSummary | null>(null);
  const [resetPwValue, setResetPwValue] = useState("");

  // Search/filter for recipients & activity
  const [recipientQuery, setRecipientQuery] = useState("");
  const [recipientStatusFilter, setRecipientStatusFilter] = useState("");
  const [activityQuery, setActivityQuery] = useState("");

  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setError(null);
    const results = await Promise.allSettled([
      adminApi.getOrganization(),
      adminApi.getDashboardStats(),
      adminApi.listRecipients(),
      adminApi.listDocuments(),
      adminApi.listActivity(50),
    ]);
    const errors: string[] = [];

    if (results[0].status === "fulfilled") {
      setOrgSettings(results[0].value);
      if (!results[0].value.setup_completed) {
        setShowInitialSetup(true);
      }
    } else {
      errors.push(
        results[0].reason instanceof ApiError
          ? `Organization: ${results[0].reason.message}`
          : "Organization settings could not be loaded."
      );
    }

    if (results[1].status === "fulfilled") {
      setStats(results[1].value);
    } else {
      errors.push(
        results[1].reason instanceof ApiError
          ? `Dashboard Stats: ${results[1].reason.message}`
          : "Dashboard statistics could not be loaded."
      );
    }

    if (results[2].status === "fulfilled") setRecipients(results[2].value);
    if (results[3].status === "fulfilled") setDocuments(results[3].value);
    if (results[4].status === "fulfilled") setActivity(results[4].value);

    if (errors.length > 0) {
      setError(errors.join(" | "));
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    const onCloseOverlay = (e: Event) => {
      if (mobileNavOpen) {
        setMobileNavOpen(false);
        e.preventDefault();
        return;
      }
      if (sectionHistory.length > 0) {
        const prev = sectionHistory[sectionHistory.length - 1];
        setSectionHistory((h) => h.slice(0, -1));
        setActiveSection(prev);
        try {
          sessionStorage.setItem("pg_admin_section", prev);
        } catch {
          // Ignore
        }
        e.preventDefault();
        return;
      }
      if (activeSection !== "dashboard") {
        setActiveSection("dashboard");
        try {
          sessionStorage.setItem("pg_admin_section", "dashboard");
        } catch {
          // Ignore
        }
        e.preventDefault();
      }
    };
    window.addEventListener("pg-close-overlay", onCloseOverlay);
    return () => window.removeEventListener("pg-close-overlay", onCloseOverlay);
  }, [activeSection, mobileNavOpen, sectionHistory]);

  async function handleCreateRecipient(e: FormEvent) {
    e.preventDefault();
    const phoneErr = validateIndianPhone(phone, false);
    if (phoneErr) {
      setError(phoneErr);
      return;
    }
    setSubmitting(true);
    setError(null);
    setNotice(null);
    setCreatedBanner(null);
    try {
      const created = await adminApi.createRecipient({
        full_name: fullName,
        email: email.trim() || undefined,
        recipient_id: customId.trim() || undefined,
        phone: phone.trim() || undefined,
        department: department.trim() || undefined,
        designation: designation.trim() || undefined,
        initial_password: initialPassword.trim() || undefined,
        status: initialPassword.trim() ? initialStatus : "PENDING_ENROLLMENT",
      });
      setCreatedBanner(created);
      setFullName("");
      setEmail("");
      setCustomId("");
      setPhone("");
      setDepartment("");
      setDesignation("");
      setInitialPassword("");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create recipient.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleStatusChange(recipientId: string, status: "ACTIVE" | "INACTIVE" | "REVOKED") {
    setError(null);
    setNotice(null);
    try {
      await adminApi.updateRecipientStatus(recipientId, status);
      await loadDashboard();
      if (selectedDetail?.recipient.id === recipientId) {
        const detail = await adminApi.getRecipientDetail(recipientId);
        setSelectedDetail(detail);
      }
      setNotice(`Recipient status updated to ${status}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Status update failed.");
    }
  }

  async function handleInspectRecipient(recipientId: string) {
    setError(null);
    try {
      const detail = await adminApi.getRecipientDetail(recipientId);
      setSelectedDetail(detail);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load recipient details.");
    }
  }

  function startEditRecipient(r: RecipientSummary) {
    setEditingRecipient(r);
    setEditName(r.full_name);
    setEditEmail(r.email || "");
    setEditPhone(r.phone || "");
    setEditDept(r.department || r.vessel_or_unit || "");
    setEditDesig(r.designation || "");
  }

  async function handleSaveEditRecipient(e: FormEvent) {
    e.preventDefault();
    if (!editingRecipient) return;
    const phoneErr = validateIndianPhone(editPhone, false);
    if (phoneErr) {
      setError(phoneErr);
      return;
    }
    setError(null);
    setNotice(null);
    try {
      await adminApi.updateRecipient(editingRecipient.id, {
        full_name: editName,
        email: editEmail.trim() || null,
        phone: editPhone.trim() || null,
        department: editDept.trim() || null,
        designation: editDesig.trim() || null,
      });
      setEditingRecipient(null);
      setNotice("Recipient details updated.");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update recipient.");
    }
  }

  async function handleResetRecipientPassword(e: FormEvent) {
    e.preventDefault();
    if (!resetPwTarget) return;
    setError(null);
    setNotice(null);
    try {
      await adminApi.resetRecipientPassword(resetPwTarget.id, resetPwValue);
      setNotice(`Password reset for ${resetPwTarget.recipient_code}.`);
      setResetPwTarget(null);
      setResetPwValue("");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to reset password.");
    }
  }

  async function handleQuickVerify(docId: string) {
    setError(null);
    setNotice(null);
    try {
      const res = await adminApi.verifyDocument(docId);
      setNotice(
        `Document ${res.document_code} verification: ${res.status} (Match: ${res.match ? "YES" : "NO"}).`
      );
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Verification failed.");
    }
  }

  if (loading && !orgSettings) {
    return <div className="card">Loading ProvenanceGuard Admin Workspace...</div>;
  }

  if (showInitialSetup && orgSettings) {
    return (
      <IndustrySetupPage
        org={orgSettings}
        onSaved={(updated) => {
          setOrgSettings(updated);
          setShowInitialSetup(false);
          void loadDashboard();
        }}
        onSkipOrBack={() => setShowInitialSetup(false)}
      />
    );
  }

  const filteredRecipients = recipients.filter((r) => {
    if (recipientStatusFilter && r.status !== recipientStatusFilter) return false;
    if (!recipientQuery.trim()) return true;
    const q = recipientQuery.trim().toLowerCase();
    return (
      r.recipient_code.toLowerCase().includes(q) ||
      r.full_name.toLowerCase().includes(q) ||
      (r.email || "").toLowerCase().includes(q) ||
      (r.department || "").toLowerCase().includes(q)
    );
  });

  const filteredActivity = activity.filter((a) => {
    if (!activityQuery.trim()) return true;
    const q = activityQuery.trim().toLowerCase();
    return (
      a.action.toLowerCase().includes(q) ||
      JSON.stringify(a.details_json).toLowerCase().includes(q)
    );
  });

  const activeIndustryLabel =
    orgSettings?.industry_type === "Custom"
      ? orgSettings.custom_industry_name || "Custom"
      : orgSettings?.industry_type || "Corporate";

  const activeNavLabel =
    MAIN_NAV_ITEMS.find((item) => item.id === activeSection)?.label ||
    (activeSection === "profile" ? "Profile & Settings" : "Dashboard");

  function selectAdminSection(id: AdminSectionId) {
    if (id !== activeSection) {
      setSectionHistory((prev) => [...prev, activeSection]);
    }
    setActiveSection(id);
    try {
      sessionStorage.setItem("pg_admin_section", id);
    } catch {
      // Ignore
    }
    setMobileNavOpen(false);
  }

  return (
    <div className="admin-layout">
      <div className="mobile-dash-bar">
        <button
          type="button"
          className="hamburger-btn"
          aria-label="Open navigation menu"
          aria-expanded={mobileNavOpen}
          onClick={() => setMobileNavOpen(true)}
        >
          <span />
          <span />
          <span />
        </button>
        <div className="mobile-dash-title">{activeNavLabel}</div>
        <button
          type="button"
          className="btn small secondary"
          onClick={() => selectAdminSection("profile")}
        >
          Profile
        </button>
      </div>

      {mobileNavOpen && (
        <div
          className="mobile-drawer-backdrop"
          aria-hidden="true"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      <aside className={`admin-sidebar card ${mobileNavOpen ? "drawer-open" : ""}`}>
        <div className="sidebar-header">
          <div className="sidebar-top-row">
            <div className="sidebar-org">{orgSettings?.organization_name || "ProvenanceGuard"}</div>
            <button
              type="button"
              className="mobile-drawer-close"
              aria-label="Close navigation menu"
              onClick={() => setMobileNavOpen(false)}
            >
              &times;
            </button>
          </div>
          <div className="sidebar-industry">{activeIndustryLabel} Workspace</div>
          <div className="muted small">
            {user.full_name} ({user.username})
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Admin Navigation">
          {MAIN_NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`sidebar-link ${activeSection === item.id ? "active" : ""}`}
              onClick={() => selectAdminSection(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <button
            type="button"
            className={`sidebar-link ${activeSection === "profile" ? "active" : ""}`}
            onClick={() => selectAdminSection("profile")}
          >
            Profile &amp; Settings
          </button>
          {onSignOut && (
            <button
              type="button"
              className="sidebar-link danger-link"
              onClick={() => {
                setMobileNavOpen(false);
                onSignOut();
              }}
            >
              Sign Out
            </button>
          )}
        </div>
      </aside>

      <div className="admin-content stack">
        {error && (
          <div className="alert error">
            <span>{error}</span>{" "}
            <button
              type="button"
              className="btn small secondary"
              onClick={() => void loadDashboard()}
            >
              Retry
            </button>
          </div>
        )}
        {notice && <div className="alert success">{notice}</div>}

        {activeSection === "dashboard" && stats && (
          <MobileSubsectionPager
            storageKey="pg_admin_sub_dashboard"
            items={[
              {
                id: "overview_kpis",
                label: "Overview & KPIs",
                render: () => (
                  <section className="card">
                    <div className="section-header">
                      <div>
                        <h2>{orgSettings?.organization_name || "ProvenanceGuard"} — Admin Overview</h2>
                        <p className="muted">
                          Industry: <strong>{activeIndustryLabel}</strong> &bull; Real-time security,
                          encryption, watermarking, and provenance metrics.
                        </p>
                      </div>
                      <button
                        type="button"
                        className="btn secondary"
                        onClick={() => selectAdminSection("industry")}
                      >
                        Configure Industry
                      </button>
                    </div>

                    <div className="stats-grid">
                      <div className="stat-box">
                        <div className="stat-label">Total Documents</div>
                        <div className="stat-value">{stats.total_documents}</div>
                      </div>
                      <div className="stat-box">
                        <div className="stat-label">Encrypted Files</div>
                        <div className="stat-value">{stats.encrypted_documents}</div>
                      </div>
                      <div className="stat-box">
                        <div className="stat-label">Active Recipients</div>
                        <div className="stat-value">
                          {stats.active_recipients} / {stats.total_recipients}
                        </div>
                      </div>
                      <div className="stat-box">
                        <div className="stat-label">Unique Watermarks</div>
                        <div className="stat-value">{stats.total_watermarks}</div>
                      </div>
                      <div className="stat-box">
                        <div className="stat-label">Signed Receipts</div>
                        <div className="stat-value">{stats.total_receipts}</div>
                      </div>
                      <div className="stat-box">
                        <div className="stat-label">Ledger Blocks</div>
                        <div className="stat-value">{stats.total_ledger_blocks}</div>
                      </div>
                    </div>
                  </section>
                ),
              },
              {
                id: "security_coverage",
                label: "Security & Encryption Coverage",
                render: () => (
                  <section className="card stack">
                    <h3>Security &amp; Encryption Coverage</h3>
                    <BarMetric
                      label="Encrypted Documents (AES-256-GCM)"
                      value={stats.encrypted_documents}
                      total={stats.total_documents}
                      tone="blue"
                    />
                    <BarMetric
                      label="Integrity Verified"
                      value={stats.verified_documents}
                      total={stats.total_documents}
                      tone="green"
                    />
                    <BarMetric
                      label="Embedded Watermarks"
                      value={stats.embedded_watermarks}
                      total={stats.total_watermarks}
                      tone="blue"
                    />
                    <BarMetric
                      label="Tampered / Missing Alerts"
                      value={stats.tampered_documents}
                      total={stats.total_documents}
                      tone="red"
                    />
                  </section>
                ),
              },
              {
                id: "category_breakdown",
                label: `Documents by ${activeIndustryLabel} Category`,
                render: () => (
                  <section className="card stack">
                    <h3>Documents by {activeIndustryLabel} Category</h3>
                    {stats.documents_by_category.length === 0 ? (
                      <p className="muted">
                        No documents uploaded yet. Upload documents to view category distribution.
                      </p>
                    ) : (
                      stats.documents_by_category.map((c) => (
                        <BarMetric
                          key={c.category}
                          label={c.category}
                          value={c.count}
                          total={stats.total_documents}
                          tone="blue"
                        />
                      ))
                    )}
                  </section>
                ),
              },
            ]}
          />
        )}

        {activeSection === "documents" && (
          <AdminDocumentsSection
            recipients={recipients}
            categories={orgSettings?.categories}
            onOpenDocument={onOpenDocument}
            onDocumentsChanged={() => void loadDashboard()}
          />
        )}

        {activeSection === "distributions" && <DistributionHistorySection />}

        {activeSection === "encryption" && (
          <EncryptedDataViewerSection documents={documents} />
        )}

        {activeSection === "crypto_demo" && (
          <EncryptionDemoSection documents={documents} />
        )}

        {activeSection === "downloads" && (
          <DownloadsManagerSection
            ownerKey={user.id}
            roleFolder="Officer_Admin"
            title="Officer / Admin Downloads"
            subtitle="Encrypted and decrypted files saved under Download/ProvenanceGuard/Officer_Admin/."
            onOpenEncrypted={(rec) => onOpenDocument(rec.documentId)}
            onDownloadAgain={async (rec) => {
              if (rec.categoryFolder === "Encrypted") {
                const blob = await adminApi.downloadEncryptedData(rec.documentId);
                await downloadService.saveBlobDownload({
                  ownerKey: user.id,
                  roleFolder: "Officer_Admin",
                  categoryFolder: "Encrypted",
                  documentId: rec.documentId,
                  documentCode: rec.documentCode,
                  documentTitle: rec.documentTitle,
                  filename: rec.filename,
                  mimeType: rec.mimeType,
                  blob,
                });
              } else {
                throw new Error(
                  "Decrypted files must be re-exported explicitly from the document workflow."
                );
              }
            }}
          />
        )}

        {activeSection === "hash_ledger" && (
          <MobileSubsectionPager
            storageKey="pg_admin_sub_hash"
            items={[
              {
                id: "hash_board",
                label: "Document SHA-256 Hash Board",
                render: () => (
                  <section className="card stack">
                    <h3>Document SHA-256 Hash Board</h3>
                    <p className="muted">
                      Compare stored SHA-256 digests and encrypted file hashes for every protected
                      document.
                    </p>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Document ID</th>
                            <th>Title</th>
                            <th>Category</th>
                            <th>Original SHA-256</th>
                            <th>Encrypted SHA-256</th>
                            <th>Status</th>
                            <th>Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {documents.map((d) => (
                            <tr key={d.id}>
                              <td className="mono">{d.document_code}</td>
                              <td>{d.title}</td>
                              <td>{d.category || d.document_type}</td>
                              <td className="mono small">{d.sha256_hash.slice(0, 18)}...</td>
                              <td className="mono small">
                                {d.encrypted_sha256_hash
                                  ? `${d.encrypted_sha256_hash.slice(0, 18)}...`
                                  : "Not Encrypted"}
                              </td>
                              <td>
                                <span
                                  className={`badge ${
                                    d.last_verification_status === "VERIFIED" ? "active" : "pending"
                                  }`}
                                >
                                  {d.last_verification_status}
                                </span>
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="btn small secondary"
                                  onClick={() => void handleQuickVerify(d.id)}
                                >
                                  Verify Hash
                                </button>
                              </td>
                            </tr>
                          ))}
                          {documents.length === 0 && (
                            <tr>
                              <td colSpan={7} className="muted">
                                No documents registered yet.
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </section>
                ),
              },
              {
                id: "ledger_blocks",
                label: "Immutable Hash-Chain Ledger",
                render: () => <LedgerSection />,
              },
            ]}
          />
        )}

        {activeSection === "recipients" && (
          <MobileSubsectionPager
            storageKey="pg_admin_sub_recipients"
            items={[
              {
                id: "create_recipient",
                label: "Create Recipient Account",
                render: () => (
                  <section className="card">
              <h3>Create Recipient Account</h3>
              <p className="muted">
                Only Admin can create recipient accounts. Assign a unique Recipient ID and initial
                password so the recipient can log in directly, or leave initial password blank to
                generate a one-time enrollment token.
              </p>

              {createdBanner && (
                <div className="alert success">
                  <div>
                    <strong>Recipient Created:</strong>{" "}
                    <span className="mono">{createdBanner.recipient.recipient_code}</span> (Status:{" "}
                    {createdBanner.recipient.status})
                  </div>
                  {createdBanner.recipient.status === "PENDING_ENROLLMENT" && (
                    <div>
                      <strong>Temporary Enrollment Credential:</strong>{" "}
                      <span className="mono">{createdBanner.temporary_credential}</span>
                    </div>
                  )}
                </div>
              )}

              <form onSubmit={handleCreateRecipient} className="stack">
                <div className="grid-two">
                  <label className="field">
                    <span>Unique Recipient ID (e.g., REC001)</span>
                    <input
                      type="text"
                      value={customId}
                      onChange={(e) => setCustomId(e.target.value)}
                      placeholder="Auto-generated if blank"
                    />
                  </label>
                  <label className="field">
                    <span>Full Name *</span>
                    <input
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      required
                    />
                  </label>
                </div>

                <div className="grid-two">
                  <label className="field">
                    <span>Email</span>
                    <input
                      type="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="recipient@organization.org"
                    />
                  </label>
                  <PhoneInput label="Phone" value={phone} onChange={setPhone} />
                </div>

                <div className="grid-two">
                  <label className="field">
                    <span>Department</span>
                    <input
                      type="text"
                      value={department}
                      onChange={(e) => setDepartment(e.target.value)}
                      placeholder="Legal / Compliance / Finance"
                    />
                  </label>
                  <label className="field">
                    <span>Designation</span>
                    <input
                      type="text"
                      value={designation}
                      onChange={(e) => setDesignation(e.target.value)}
                      placeholder="Senior Analyst"
                    />
                  </label>
                </div>

                <div className="grid-two">
                  <label className="field">
                    <span>Initial Password (min 8 chars, optional)</span>
                    <input
                      type="password"
                      value={initialPassword}
                      onChange={(e) => setInitialPassword(e.target.value)}
                      minLength={8}
                      placeholder="Assign password for direct login"
                    />
                  </label>
                  <label className="field">
                    <span>Account Status</span>
                    <select
                      value={initialStatus}
                      onChange={(e) =>
                        setInitialStatus(
                          e.target.value as "ACTIVE" | "INACTIVE" | "PENDING_ENROLLMENT"
                        )
                      }
                    >
                      <option value="ACTIVE">ACTIVE</option>
                      <option value="INACTIVE">INACTIVE</option>
                      <option value="PENDING_ENROLLMENT">PENDING_ENROLLMENT</option>
                    </select>
                  </label>
                </div>

                <button type="submit" className="btn primary" disabled={submitting}>
                  {submitting ? "Creating..." : "Create Recipient Account"}
                </button>
              </form>
            </section>
                ),
              },
              {
                id: "recipient_directory",
                label: `Recipient Directory (${filteredRecipients.length})`,
                render: () => (
                  <div className="stack">
            <section className="card stack">
              <div className="section-header">
                <h3>Recipient Directory ({filteredRecipients.length})</h3>
                <div className="inline-actions">
                  <input
                    type="search"
                    className="search-input"
                    value={recipientQuery}
                    onChange={(e) => setRecipientQuery(e.target.value)}
                    placeholder="Search ID, name, email, department..."
                  />
                  <select
                    value={recipientStatusFilter}
                    onChange={(e) => setRecipientStatusFilter(e.target.value)}
                    aria-label="Filter recipient status"
                  >
                    <option value="">All Statuses</option>
                    <option value="ACTIVE">ACTIVE</option>
                    <option value="INACTIVE">INACTIVE</option>
                    <option value="PENDING_ENROLLMENT">PENDING_ENROLLMENT</option>
                    <option value="REVOKED">REVOKED</option>
                  </select>
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recipient ID</th>
                      <th>Name &amp; Designation</th>
                      <th>Email &amp; Phone</th>
                      <th>Department</th>
                      <th>Status</th>
                      <th>Devices / Keys</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRecipients.map((r) => (
                      <tr key={r.id}>
                        <td className="mono">{r.recipient_code}</td>
                        <td>
                          <div>{r.full_name}</div>
                          <div className="muted small">{r.designation || "Not Assigned"}</div>
                        </td>
                        <td>
                          <div>{r.email || "Not Available"}</div>
                          <div className="muted small">{r.phone || "Not Available"}</div>
                        </td>
                        <td>{r.department || r.vessel_or_unit || "Not Assigned"}</td>
                        <td>
                          <span className={`badge ${r.status.toLowerCase()}`}>{r.status}</span>
                        </td>
                        <td>
                          <div>{r.device_count} device(s)</div>
                          <div className="mono small">
                            {r.key_fingerprint ? `${r.key_fingerprint.slice(0, 12)}...` : "Pending"}
                          </div>
                        </td>
                        <td>
                          <div className="inline-actions">
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() => void handleInspectRecipient(r.id)}
                            >
                              Inspect
                            </button>
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() => startEditRecipient(r)}
                            >
                              Edit
                            </button>
                            {r.status !== "REVOKED" && (
                              <button
                                type="button"
                                className="btn small secondary"
                                onClick={() => setResetPwTarget(r)}
                              >
                                Reset PW
                              </button>
                            )}
                            {r.status === "ACTIVE" && (
                              <button
                                type="button"
                                className="btn small secondary"
                                onClick={() => void handleStatusChange(r.id, "INACTIVE")}
                              >
                                Deactivate
                              </button>
                            )}
                            {r.status === "INACTIVE" && (
                              <button
                                type="button"
                                className="btn small primary"
                                onClick={() => void handleStatusChange(r.id, "ACTIVE")}
                              >
                                Activate
                              </button>
                            )}
                            {r.status !== "REVOKED" && (
                              <button
                                type="button"
                                className="btn small danger"
                                onClick={() => void handleStatusChange(r.id, "REVOKED")}
                              >
                                Revoke
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                    {filteredRecipients.length === 0 && (
                      <tr>
                        <td colSpan={7} className="muted">
                          No matching recipient accounts found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            {editingRecipient && (
              <section className="card stack">
                <div className="section-header">
                  <h3>Edit Recipient — {editingRecipient.recipient_code}</h3>
                  <button
                    type="button"
                    className="btn small secondary"
                    onClick={() => setEditingRecipient(null)}
                  >
                    Cancel
                  </button>
                </div>
                <form onSubmit={handleSaveEditRecipient} className="grid-two">
                  <label className="field">
                    <span>Full Name</span>
                    <input
                      type="text"
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                      required
                    />
                  </label>
                  <label className="field">
                    <span>Email</span>
                    <input
                      type="email"
                      value={editEmail}
                      onChange={(e) => setEditEmail(e.target.value)}
                    />
                  </label>
                  <PhoneInput label="Phone" value={editPhone} onChange={setEditPhone} />
                  <label className="field">
                    <span>Department</span>
                    <input
                      type="text"
                      value={editDept}
                      onChange={(e) => setEditDept(e.target.value)}
                    />
                  </label>
                  <label className="field">
                    <span>Designation</span>
                    <input
                      type="text"
                      value={editDesig}
                      onChange={(e) => setEditDesig(e.target.value)}
                    />
                  </label>
                  <div className="field" style={{ justifyContent: "flex-end" }}>
                    <button type="submit" className="btn primary">
                      Save Recipient Changes
                    </button>
                  </div>
                </form>
              </section>
            )}

            {resetPwTarget && (
              <section className="card stack">
                <div className="section-header">
                  <h3>Reset Password — {resetPwTarget.recipient_code}</h3>
                  <button
                    type="button"
                    className="btn small secondary"
                    onClick={() => setResetPwTarget(null)}
                  >
                    Cancel
                  </button>
                </div>
                <form onSubmit={handleResetRecipientPassword} className="inline-actions">
                  <input
                    type="password"
                    value={resetPwValue}
                    onChange={(e) => setResetPwValue(e.target.value)}
                    placeholder="New password (min 8 chars)"
                    minLength={8}
                    required
                  />
                  <button type="submit" className="btn primary">
                    Confirm Password Reset
                  </button>
                </form>
              </section>
            )}

            {selectedDetail && (
              <section className="card stack">
                <div className="section-header">
                  <h3>
                    Recipient Detail: {selectedDetail.recipient.full_name} (
                    {selectedDetail.recipient.recipient_code})
                  </h3>
                  <button
                    type="button"
                    className="btn small secondary"
                    onClick={() => setSelectedDetail(null)}
                  >
                    Close
                  </button>
                </div>
                <div className="info-grid">
                  <div>
                    <span className="label">Registered Devices</span>
                    <div>{selectedDetail.devices.length}</div>
                  </div>
                  <div>
                    <span className="label">Active Public Keys</span>
                    <div>{selectedDetail.public_keys.filter((k) => k.is_active).length}</div>
                  </div>
                </div>
              </section>
            )}
                  </div>
                ),
              },
            ]}
          />
        )}

        {activeSection === "keys" && <AdminKeyManagementSection />}

        {activeSection === "watermarks" && <WatermarkManagementSection />}

        {activeSection === "verification" && (
          <div className="stack">
            <section className="card stack">
              <h3>Document Integrity Verification</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Document ID</th>
                      <th>Title</th>
                      <th>Original SHA-256</th>
                      <th>Last Verified</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {documents.map((d) => (
                      <tr key={d.id}>
                        <td className="mono">{d.document_code}</td>
                        <td>{d.title}</td>
                        <td className="mono small">{d.sha256_hash.slice(0, 20)}...</td>
                        <td>
                          {d.last_verified_at
                            ? new Date(d.last_verified_at).toLocaleString()
                            : "Pending"}
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              d.last_verification_status === "VERIFIED" ? "active" : "pending"
                            }`}
                          >
                            {d.last_verification_status}
                          </span>
                        </td>
                        <td>
                          <div className="inline-actions">
                            <button
                              type="button"
                              className="btn small primary"
                              onClick={() => void handleQuickVerify(d.id)}
                            >
                              Verify Now
                            </button>
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() => onOpenDocument(d.id)}
                            >
                              Details
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {documents.length === 0 && (
                      <tr>
                        <td colSpan={6} className="muted">
                          No documents available for verification.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
            <VerificationReportsSection />
          </div>
        )}

        {activeSection === "access_requests" && <AccessRequestsSection />}

        {activeSection === "decryption_tracking" && <DecryptionActivitySection />}

        {activeSection === "security_anomalies" && (
          <SecurityAnomaliesSection userRole={user.role} />
        )}

        {activeSection === "download_activity" && <DownloadActivitySection />}

        {activeSection === "expiry" && <DocumentExpirySection />}

        {activeSection === "offline_sync" && (
          <OfflineSyncSection role="ADMIN" ownerCode={user.username} />
        )}

        {activeSection === "investigations" && <LeakInvestigationSection />}

        {activeSection === "reports" && <VerificationReportsSection />}

        {activeSection === "activity" && (
          <div className="stack">
            <CryptographicActivitySection />
            <section className="card stack">
              <div className="section-header">
                <h3>System Activity History</h3>
                <input
                  type="search"
                  className="search-input"
                  value={activityQuery}
                  onChange={(e) => setActivityQuery(e.target.value)}
                  placeholder="Filter activity logs..."
                />
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Action</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredActivity.map((a) => (
                      <tr key={a.id}>
                        <td>{new Date(a.created_at).toLocaleString()}</td>
                        <td className="mono">{a.action}</td>
                        <td className="mono small">{JSON.stringify(a.details_json)}</td>
                      </tr>
                    ))}
                    {filteredActivity.length === 0 && (
                      <tr>
                        <td colSpan={3} className="muted">
                          No activity records found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {activeSection === "industry" && (
          <div className="stack">
            {orgSettings ? (
              <>
                <section className="card">
                  <h3>Saved Organization &amp; Industry Profile</h3>
                  <div className="info-grid">
                    <div>
                      <span className="label">Organization Name</span>
                      <div>
                        <strong>{orgSettings.organization_name}</strong>
                      </div>
                    </div>
                    <div>
                      <span className="label">Selected Industry</span>
                      <div>
                        {orgSettings.industry_type === "Custom" && orgSettings.custom_industry_name
                          ? `${orgSettings.custom_industry_name} (Custom)`
                          : orgSettings.industry_type}
                      </div>
                    </div>
                    <div>
                      <span className="label">Organization Type</span>
                      <div>{orgSettings.organization_type || "Not Assigned"}</div>
                    </div>
                    <div>
                      <span className="label">Primary Department</span>
                      <div>{orgSettings.department || "Not Assigned"}</div>
                    </div>
                  </div>
                </section>
                <IndustrySetupPage
                  org={orgSettings}
                  onSaved={(updated) => {
                    setOrgSettings(updated);
                    setNotice("Organization and industry settings updated.");
                    void loadDashboard();
                  }}
                  onSkipOrBack={() => setActiveSection("dashboard")}
                />
              </>
            ) : (
              <div className="card stack">
                <p className="muted">Organization settings are unavailable right now.</p>
                <button type="button" className="btn secondary" onClick={() => void loadDashboard()}>
                  Retry Loading Organization
                </button>
              </div>
            )}
          </div>
        )}

        {activeSection === "profile" && (
          <ProfileSettingsSection user={user} onUserUpdated={onUserUpdated} />
        )}
      </div>
    </div>
  );
}
