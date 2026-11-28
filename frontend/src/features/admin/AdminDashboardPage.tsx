import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminApi, ApiError } from "../../services/api";
import type {
  ActivityLogEntry,
  AuthenticatedUser,
  CryptographicActivityItem,
  DocumentItem,
  LedgerOverview,
  RecipientCreateResponse,
  RecipientDetail,
  RecipientSummary,
  VerificationReportSummary,
} from "../../types/domain";
import { AdminDocumentsSection } from "./AdminDocumentsSection";
import { CryptographicActivitySection } from "./CryptographicActivitySection";
import { LeakInvestigationSection } from "./LeakInvestigationSection";
import { LedgerSection } from "./LedgerSection";
import { VerificationReportsSection } from "./VerificationReportsSection";

interface Props {
  user: AuthenticatedUser;
  onOpenDocument: (documentId: string) => void;
}

type AdminSectionId =
  | "overview"
  | "profile"
  | "recipients"
  | "documents"
  | "crypto"
  | "investigations"
  | "reports"
  | "ledger";

const NAV_ITEMS: Array<{ id: AdminSectionId; label: string }> = [
  { id: "overview", label: "Overview & Analytics" },
  { id: "profile", label: "Officer Profile & Account" },
  { id: "recipients", label: "Recipient Management" },
  { id: "documents", label: "Documents & Encryption" },
  { id: "crypto", label: "Cryptographic Activity" },
  { id: "investigations", label: "Leak Investigation" },
  { id: "reports", label: "Verification & Reports" },
  { id: "ledger", label: "Provenance Ledger" },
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

export function AdminDashboardPage({ user, onOpenDocument }: Props) {
  const [activeSection, setActiveSection] = useState<AdminSectionId>("overview");
  const [recipients, setRecipients] = useState<RecipientSummary[]>([]);
  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [cryptoActivity, setCryptoActivity] = useState<CryptographicActivityItem[]>([]);
  const [reports, setReports] = useState<VerificationReportSummary[]>([]);
  const [ledgerOverview, setLedgerOverview] = useState<LedgerOverview | null>(null);
  const [activity, setActivity] = useState<ActivityLogEntry[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<RecipientDetail | null>(null);
  const [createdBanner, setCreatedBanner] = useState<RecipientCreateResponse | null>(null);

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [customId, setCustomId] = useState("");
  const [vesselOrUnit, setVesselOrUnit] = useState("");

  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setError(null);
    try {
      const [recs, docs, logs, cryptoLogs, repList, ledger] = await Promise.all([
        adminApi.listRecipients(),
        adminApi.listDocuments(),
        adminApi.listActivity(20),
        adminApi.listCryptographicActivity(50),
        adminApi.listReports(),
        adminApi.getLedgerOverview(20),
      ]);
      setRecipients(recs);
      setDocuments(docs);
      setActivity(logs);
      setCryptoActivity(cryptoLogs);
      setReports(repList);
      setLedgerOverview(ledger);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load dashboard data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  async function handleCreateRecipient(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await adminApi.createRecipient({
        full_name: fullName,
        email: email.trim() || undefined,
        recipient_id: customId.trim() || undefined,
        vessel_or_unit: vesselOrUnit.trim() || undefined,
      });
      setCreatedBanner(res);
      setFullName("");
      setEmail("");
      setCustomId("");
      setVesselOrUnit("");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to create recipient.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleStatusChange(
    recipientId: string,
    status: "ACTIVE" | "INACTIVE" | "REVOKED"
  ) {
    setError(null);
    try {
      await adminApi.updateRecipientStatus(recipientId, status);
      await loadDashboard();
      if (selectedDetail?.recipient.id === recipientId) {
        const detail = await adminApi.getRecipientDetail(recipientId);
        setSelectedDetail(detail);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update recipient status.");
    }
  }

  async function handleInspect(recipientId: string) {
    setError(null);
    try {
      const detail = await adminApi.getRecipientDetail(recipientId);
      setSelectedDetail(detail);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load recipient details.");
    }
  }

  const activeCount = recipients.filter((r) => r.status === "ACTIVE").length;
  const pendingCount = recipients.filter((r) => r.status === "PENDING_ENROLLMENT").length;
  const inactiveCount = recipients.filter((r) => r.status === "INACTIVE").length;
  const revokedCount = recipients.filter((r) => r.status === "REVOKED").length;

  const encryptedDocsCount = documents.filter((d) => d.is_encrypted).length;
  const unencryptedDocsCount = documents.length - encryptedDocsCount;
  const verifiedDocsCount = documents.filter((d) => d.last_verification_status === "VERIFIED").length;
  const tamperedDocsCount = documents.filter(
    (d) => d.last_verification_status === "TAMPERED" || d.last_verification_status === "MISSING"
  ).length;

  const validReceiptsCount = cryptoActivity.filter((c) => c.signature_verified).length;
  const verifiedReportsCount = reports.filter((r) => r.overall_status === "VERIFIED").length;

  return (
    <div className="dashboard-layout">
      <aside className="sidebar" aria-label="Officer Navigation">
        <div className="sidebar-header">
          <div className="auth-badge">Main Officer</div>
          <div className="sidebar-user">{user.full_name}</div>
          <div className="muted mono-break">{user.username}</div>
        </div>
        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeSection === item.id ? "active" : ""}`}
              onClick={() => setActiveSection(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <button type="button" className="btn secondary" onClick={() => void loadDashboard()}>
            Refresh All Data
          </button>
        </div>
      </aside>

      <div className="dashboard-content">
        {error && <div className="alert error">{error}</div>}

        {activeSection === "overview" && (
          <div className="dashboard-grid">
            <section className="card span-full">
              <div className="section-head">
                <div>
                  <h2>Main Officer Command Center</h2>
                  <p className="muted">
                    Live operational metrics from SQLite/PostgreSQL backend services.
                  </p>
                </div>
              </div>
              <div className="kpi-row">
                <div className="kpi">
                  <span className="kpi-label">Total Recipients</span>
                  <strong className="kpi-value">{recipients.length}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Official Documents</span>
                  <strong className="kpi-value">{documents.length}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Verified Receipts</span>
                  <strong className="kpi-value">{validReceiptsCount}</strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Ledger Blocks</span>
                  <strong className="kpi-value">{ledgerOverview?.total_blocks ?? 0}</strong>
                </div>
              </div>
            </section>

            <section className="card">
              <h3>Recipient Lifecycle Breakdown</h3>
              <p className="muted">Distribution across {recipients.length} provisioned account(s)</p>
              <div className="stack">
                <BarMetric label="Active" value={activeCount} total={recipients.length} tone="green" />
                <BarMetric
                  label="Pending Enrollment"
                  value={pendingCount}
                  total={recipients.length}
                  tone="amber"
                />
                <BarMetric label="Inactive" value={inactiveCount} total={recipients.length} tone="blue" />
                <BarMetric label="Revoked" value={revokedCount} total={recipients.length} tone="red" />
              </div>
            </section>

            <section className="card">
              <h3>Document Encryption &amp; Integrity</h3>
              <p className="muted">Status across {documents.length} registered document(s)</p>
              <div className="stack">
                <BarMetric
                  label="AES-256-GCM Encrypted"
                  value={encryptedDocsCount}
                  total={documents.length}
                  tone="green"
                />
                <BarMetric
                  label="Unencrypted Original"
                  value={unencryptedDocsCount}
                  total={documents.length}
                  tone="amber"
                />
                <BarMetric
                  label="Integrity Verified"
                  value={verifiedDocsCount}
                  total={documents.length}
                  tone="blue"
                />
                <BarMetric
                  label="Tampered / Missing"
                  value={tamperedDocsCount}
                  total={documents.length}
                  tone="red"
                />
              </div>
            </section>

            <section className="card span-full">
              <h3>Provenance, Verification &amp; Audit Summary</h3>
              <div className="kpi-row">
                <div className="kpi">
                  <span className="kpi-label">Trusted Checkpoint</span>
                  <strong className="kpi-value">
                    {ledgerOverview?.checkpoint.exists
                      ? ledgerOverview.checkpoint.matches_ledger
                        ? "HMAC Valid"
                        : "MISMATCH"
                      : "None"}
                  </strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Verification Reports</span>
                  <strong className="kpi-value">
                    {verifiedReportsCount} / {reports.length} Verified
                  </strong>
                </div>
                <div className="kpi">
                  <span className="kpi-label">Recent Audit Events</span>
                  <strong className="kpi-value">{activity.length}</strong>
                </div>
              </div>
            </section>
          </div>
        )}

        {activeSection === "profile" && (
          <div className="dashboard-grid">
            <section className="card">
              <h3>Officer Profile</h3>
              <div className="detail-grid">
                <div>
                  <span className="muted">Officer Name</span>
                  <div>
                    <strong>{user.full_name}</strong>
                  </div>
                </div>
                <div>
                  <span className="muted">Officer ID (UUID)</span>
                  <div className="mono-break">
                    <code>{user.id}</code>
                  </div>
                </div>
                <div>
                  <span className="muted">Designation</span>
                  <div>Main Officer (ADMIN)</div>
                </div>
                <div>
                  <span className="muted">Command / Unit</span>
                  <div>{user.vessel_or_unit || "Maritime Provenance Command"}</div>
                </div>
                <div>
                  <span className="muted">Contact Email</span>
                  <div>{user.email || "Not configured"}</div>
                </div>
              </div>
            </section>

            <section className="card">
              <h3>Account &amp; Security Settings</h3>
              <div className="detail-grid">
                <div>
                  <span className="muted">Login Username</span>
                  <div>
                    <code>{user.username}</code>
                  </div>
                </div>
                <div>
                  <span className="muted">Account Status</span>
                  <div>
                    <span className={`status-tag ${user.status.toLowerCase()}`}>{user.status}</span>
                  </div>
                </div>
                <div>
                  <span className="muted">Last Login</span>
                  <div>
                    {user.last_login_at
                      ? new Date(user.last_login_at).toLocaleString()
                      : "Current Session"}
                  </div>
                </div>
                <div>
                  <span className="muted">Password &amp; Key Protection</span>
                  <div>Argon2id Password Hash • Ed25519 Manifest Signing Active</div>
                </div>
                <div>
                  <span className="muted">Session &amp; Brute-Force Controls</span>
                  <div>Tracked JWT Session • Sliding-Window Rate Limiting Enabled</div>
                </div>
              </div>
            </section>
          </div>
        )}

        {activeSection === "recipients" && (
          <div className="dashboard-grid">
            {createdBanner && (
              <section className="card span-full highlight">
                <div className="section-head">
                  <h3>Recipient Created — One-Time Enrollment Credential</h3>
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => setCreatedBanner(null)}
                  >
                    Dismiss
                  </button>
                </div>
                <p className="muted">
                  Provide these credentials securely out-of-band. The temporary credential will
                  not be shown again.
                </p>
                <div className="cred-box">
                  <div>
                    <strong>Recipient ID:</strong>{" "}
                    <code>{createdBanner.recipient.recipient_code}</code>
                  </div>
                  <div>
                    <strong>Temporary Credential:</strong>{" "}
                    <code>{createdBanner.temporary_credential}</code>
                  </div>
                  <div>
                    <strong>Key Fingerprint:</strong>{" "}
                    <code className="mono-break">{createdBanner.public_key_fingerprint}</code>
                  </div>
                </div>
              </section>
            )}

            <section className="card">
              <h3>Provision Authorized Recipient</h3>
              <form onSubmit={handleCreateRecipient} className="stack">
                <label className="field">
                  <span>Full Name *</span>
                  <input
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Capt. Elena Vance"
                    required
                  />
                </label>
                <label className="field">
                  <span>Email (optional)</span>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="elena.vance@fleet.maritime"
                  />
                </label>
                <label className="field">
                  <span>Custom Recipient ID (optional)</span>
                  <input
                    type="text"
                    value={customId}
                    onChange={(e) => setCustomId(e.target.value)}
                    placeholder="RCP-PACIFIC-01"
                  />
                </label>
                <label className="field">
                  <span>Vessel / Port Unit</span>
                  <input
                    type="text"
                    value={vesselOrUnit}
                    onChange={(e) => setVesselOrUnit(e.target.value)}
                    placeholder="MV Pacific Star"
                  />
                </label>
                <button type="submit" className="btn primary" disabled={submitting}>
                  {submitting ? "Generating Keys & Account..." : "Create Recipient"}
                </button>
              </form>
            </section>

            <section className="card">
              <h3>Recent Operational Activity</h3>
              {activity.length === 0 ? (
                <p className="muted">No activity recorded yet.</p>
              ) : (
                <ul className="activity-list">
                  {activity.map((item) => (
                    <li key={item.id}>
                      <span className="badge">{item.action}</span>
                      <span className="muted">{new Date(item.created_at).toLocaleString()}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="card span-full">
              <h3>Authorized Recipients ({recipients.length})</h3>
              {loading ? (
                <p className="muted">Loading recipients...</p>
              ) : recipients.length === 0 ? (
                <p className="muted">No recipients provisioned yet.</p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Recipient</th>
                        <th>Recipient ID</th>
                        <th>Login ID</th>
                        <th>Verification</th>
                        <th>Account Status</th>
                        <th>Devices</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {recipients.map((rec) => (
                        <tr key={rec.id}>
                          <td>
                            <div>{rec.full_name}</div>
                            <span className="muted">{rec.vessel_or_unit || "Unassigned Unit"}</span>
                          </td>
                          <td>
                            <code>{rec.recipient_code}</code>
                          </td>
                          <td>
                            <code>{rec.username}</code>
                          </td>
                          <td>
                            <span
                              className={`status-tag ${
                                rec.key_fingerprint ? "verified" : "unverified"
                              }`}
                            >
                              {rec.key_fingerprint ? "KEY REGISTERED" : "NO KEY"}
                            </span>
                          </td>
                          <td>
                            <span className={`status-tag ${rec.status.toLowerCase()}`}>
                              {rec.status}
                            </span>
                          </td>
                          <td>{rec.device_count}</td>
                          <td className="actions-cell">
                            <button
                              type="button"
                              className="btn small secondary"
                              onClick={() => void handleInspect(rec.id)}
                            >
                              Inspect
                            </button>
                            {rec.status === "INACTIVE" && (
                              <button
                                type="button"
                                className="btn small primary"
                                onClick={() => void handleStatusChange(rec.id, "ACTIVE")}
                              >
                                Activate
                              </button>
                            )}
                            {rec.status === "ACTIVE" && (
                              <button
                                type="button"
                                className="btn small secondary"
                                onClick={() => void handleStatusChange(rec.id, "INACTIVE")}
                              >
                                Deactivate
                              </button>
                            )}
                            {rec.status !== "REVOKED" && (
                              <button
                                type="button"
                                className="btn small danger"
                                onClick={() => void handleStatusChange(rec.id, "REVOKED")}
                              >
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {selectedDetail && (
              <section className="card span-full">
                <div className="section-head">
                  <h3>
                    Recipient Details: {selectedDetail.recipient.full_name} (
                    {selectedDetail.recipient.recipient_code})
                  </h3>
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => setSelectedDetail(null)}
                  >
                    Close
                  </button>
                </div>
                <p className="muted">
                  Key Fingerprint:{" "}
                  <code className="mono-break">
                    {selectedDetail.recipient.key_fingerprint || "None"}
                  </code>
                </p>
                <h4>Registered Devices ({selectedDetail.devices.length})</h4>
                {selectedDetail.devices.length === 0 ? (
                  <p className="muted">No devices registered yet.</p>
                ) : (
                  <ul className="activity-list">
                    {selectedDetail.devices.map((dev) => (
                      <li key={dev.id}>
                        <span>
                          <strong>{dev.device_name}</strong> ({dev.platform})
                        </span>
                        <span className="muted">
                          {dev.is_active ? "Active" : "Revoked"} • Last seen{" "}
                          {new Date(dev.last_seen_at).toLocaleString()}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            )}
          </div>
        )}

        {activeSection === "documents" && (
          <div className="dashboard-grid">
            <AdminDocumentsSection recipients={recipients} onOpenDocument={onOpenDocument} />
          </div>
        )}
        {activeSection === "crypto" && (
          <div className="dashboard-grid">
            <CryptographicActivitySection />
          </div>
        )}
        {activeSection === "investigations" && (
          <div className="dashboard-grid">
            <LeakInvestigationSection />
          </div>
        )}
        {activeSection === "reports" && (
          <div className="dashboard-grid">
            <VerificationReportsSection />
          </div>
        )}
        {activeSection === "ledger" && (
          <div className="dashboard-grid">
            <LedgerSection />
          </div>
        )}
      </div>
    </div>
  );
}
