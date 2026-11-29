import { useCallback, useEffect, useState } from "react";
import { ApiError, superAdminApi } from "../../services/api";
import type {
  AdminLoginHistoryEntry,
  AuthenticatedUser,
  SuperAdminOrganization,
  SuperAdminOverview,
} from "../../types/domain";

interface Props {
  user: AuthenticatedUser;
}

type SuperAdminSection = "overview" | "organizations" | "login_history" | "workflow";

export function SuperAdminDashboardPage({ user }: Props) {
  const [activeSection, setActiveSection] = useState<SuperAdminSection>("overview");
  const [overview, setOverview] = useState<SuperAdminOverview | null>(null);
  const [organizations, setOrganizations] = useState<SuperAdminOrganization[]>([]);
  const [loginHistory, setLoginHistory] = useState<AdminLoginHistoryEntry[]>([]);
  const [orgSearch, setOrgSearch] = useState("");
  const [historySearch, setHistorySearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, orgs, hist] = await Promise.all([
        superAdminApi.getOverview(),
        superAdminApi.listOrganizations(),
        superAdminApi.listLoginHistory(200),
      ]);
      setOverview(ov);
      setOrganizations(orgs);
      setLoginHistory(hist);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load Super Admin platform data."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const filteredOrgs = organizations.filter((o) => {
    if (!orgSearch.trim()) return true;
    const q = orgSearch.trim().toLowerCase();
    return (
      o.organization_name.toLowerCase().includes(q) ||
      o.industry_type.toLowerCase().includes(q) ||
      o.admin_name.toLowerCase().includes(q) ||
      o.admin_username.toLowerCase().includes(q)
    );
  });

  const filteredHistory = loginHistory.filter((h) => {
    if (!historySearch.trim()) return true;
    const q = historySearch.trim().toLowerCase();
    return (
      h.login_id.toLowerCase().includes(q) ||
      h.admin_name.toLowerCase().includes(q) ||
      h.username.toLowerCase().includes(q) ||
      (h.organization_name || "").toLowerCase().includes(q) ||
      (h.industry_type || "").toLowerCase().includes(q)
    );
  });

  return (
    <div className="admin-layout">
      <aside className="admin-sidebar card">
        <div className="sidebar-header">
          <div className="sidebar-org">ProvenanceGuard</div>
          <div className="sidebar-industry">Platform Super Admin</div>
          <div className="muted small">
            {user.full_name} ({user.username})
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Super Admin Navigation">
          <button
            type="button"
            className={`sidebar-link ${activeSection === "overview" ? "active" : ""}`}
            onClick={() => setActiveSection("overview")}
          >
            Platform Overview
          </button>
          <button
            type="button"
            className={`sidebar-link ${activeSection === "organizations" ? "active" : ""}`}
            onClick={() => setActiveSection("organizations")}
          >
            Registered Organizations
          </button>
          <button
            type="button"
            className={`sidebar-link ${activeSection === "login_history" ? "active" : ""}`}
            onClick={() => setActiveSection("login_history")}
          >
            Admin Login History
          </button>
          <button
            type="button"
            className={`sidebar-link ${activeSection === "workflow" ? "active" : ""}`}
            onClick={() => setActiveSection("workflow")}
          >
            Application Workflow
          </button>
        </nav>
      </aside>

      <div className="admin-content stack">
        {error && (
          <div className="alert error">
            <span>{error}</span>{" "}
            <button type="button" className="btn small secondary" onClick={() => void loadData()}>
              Retry
            </button>
          </div>
        )}

        {loading && <div className="card muted">Loading Super Admin console...</div>}

        {!loading && activeSection === "overview" && overview && (
          <>
            <section className="card">
              <div className="section-header">
                <div>
                  <h2>Super Admin Platform Overview</h2>
                  <p className="muted">
                    System-wide organization governance and authentication audit. Private
                    organization documents and recipient PII are strictly isolated.
                  </p>
                </div>
                <button type="button" className="btn secondary" onClick={() => void loadData()}>
                  Refresh
                </button>
              </div>

              <div className="stats-grid">
                <div className="stat-box">
                  <div className="stat-label">Registered Organizations</div>
                  <div className="stat-value">{overview.total_organizations}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Organization Admins</div>
                  <div className="stat-value">{overview.total_org_admins}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Successful Admin Logins</div>
                  <div className="stat-value">{overview.total_successful_logins}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Protected Documents (Total)</div>
                  <div className="stat-value">{overview.total_documents_protected}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Enrolled Recipients (Total)</div>
                  <div className="stat-value">{overview.total_recipients_enrolled}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Provenance Ledger Blocks</div>
                  <div className="stat-value">{overview.total_ledger_blocks}</div>
                </div>
              </div>
            </section>

            <section className="card stack">
              <h3>Organizations by Industry</h3>
              {overview.industry_breakdown.length === 0 ? (
                <p className="muted">No organizations registered yet.</p>
              ) : (
                overview.industry_breakdown.map((item) => {
                  const pct =
                    overview.total_organizations > 0
                      ? Math.round((item.count / overview.total_organizations) * 100)
                      : 0;
                  return (
                    <div key={item.industry_type} className="bar-row">
                      <div className="bar-meta">
                        <span>{item.industry_type}</span>
                        <strong>
                          {item.count} ({pct}%)
                        </strong>
                      </div>
                      <div className="bar-track">
                        <div className="bar-fill blue" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })
              )}
            </section>
          </>
        )}

        {!loading && activeSection === "organizations" && (
          <section className="card stack">
            <div className="section-header">
              <div>
                <h2>Registered Organizations ({filteredOrgs.length})</h2>
                <p className="muted">
                  All organizations onboarded to ProvenanceGuard with their Industry and Admin
                  details.
                </p>
              </div>
              <input
                type="search"
                className="search-input"
                value={orgSearch}
                onChange={(e) => setOrgSearch(e.target.value)}
                placeholder="Search organization, industry, admin..."
              />
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Organization Name</th>
                    <th>Industry</th>
                    <th>Org Type &amp; Department</th>
                    <th>Organization Admin</th>
                    <th>Contact</th>
                    <th>Counts</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredOrgs.map((org) => (
                    <tr key={org.id}>
                      <td>
                        <strong>{org.organization_name}</strong>
                      </td>
                      <td>
                        {org.industry_type === "Custom" && org.custom_industry_name
                          ? `${org.custom_industry_name} (Custom)`
                          : org.industry_type}
                      </td>
                      <td>
                        <div>{org.organization_type || "Not Assigned"}</div>
                        <div className="muted small">{org.department || "Not Assigned"}</div>
                      </td>
                      <td>
                        <div>{org.admin_name}</div>
                        <div className="mono small">{org.admin_username}</div>
                      </td>
                      <td>
                        <div>{org.admin_email || "Not Available"}</div>
                        <div className="muted small">{org.admin_phone || "Not Available"}</div>
                      </td>
                      <td>
                        <div>{org.document_count} docs</div>
                        <div className="muted small">{org.recipient_count} recipients</div>
                      </td>
                      <td>{new Date(org.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {filteredOrgs.length === 0 && (
                    <tr>
                      <td colSpan={7} className="muted">
                        No registered organizations match your filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {!loading && activeSection === "login_history" && (
          <section className="card stack">
            <div className="section-header">
              <div>
                <h2>Admin Login History ({filteredHistory.length})</h2>
                <p className="muted">
                  Backend-recorded successful logins with UTC timestamps. Passwords are never
                  logged or stored.
                </p>
              </div>
              <input
                type="search"
                className="search-input"
                value={historySearch}
                onChange={(e) => setHistorySearch(e.target.value)}
                placeholder="Search Login ID, admin, organization..."
              />
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Login ID</th>
                    <th>Admin Name</th>
                    <th>Username</th>
                    <th>Organization</th>
                    <th>Industry</th>
                    <th>Login Date</th>
                    <th>Login Time</th>
                    <th>Login Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHistory.map((h) => {
                    const dt = new Date(h.login_at);
                    return (
                      <tr key={h.id}>
                        <td className="mono">{h.login_id}</td>
                        <td>{h.admin_name}</td>
                        <td className="mono">{h.username}</td>
                        <td>{h.organization_name || "Platform"}</td>
                        <td>{h.industry_type || "Platform"}</td>
                        <td>{dt.toLocaleDateString()}</td>
                        <td>{dt.toLocaleTimeString()}</td>
                        <td>
                          <span className="badge active">{h.login_status}</span>
                        </td>
                      </tr>
                    );
                  })}
                  {filteredHistory.length === 0 && (
                    <tr>
                      <td colSpan={8} className="muted">
                        No admin login history recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {!loading && activeSection === "workflow" && (
          <section className="card stack">
            <h2>ProvenanceGuard Application Workflow</h2>
            <p className="muted">
              End-to-end cryptographic protection and governance pipeline across isolated
              organizations:
            </p>
            <ol className="stack" style={{ paddingLeft: "1.25rem" }}>
              <li>
                <strong>Organization Onboarding &amp; Industry Configuration:</strong> Organizations
                register with their industry (Government, Defence, Healthcare, Education, Banking,
                Corporate, Legal, Research, or Custom) and dedicated Organization Admin.
              </li>
              <li>
                <strong>Document Registration &amp; SHA-256 Hashing:</strong> Organization Admins
                upload documents; the backend computes canonical SHA-256 hashes and records them in
                the tamper-evident Provenance Ledger.
              </li>
              <li>
                <strong>Recipient-Specific Forensic Watermarking &amp; AES-256-GCM Encryption:</strong>{" "}
                Each authorized recipient receives a uniquely watermarked derivative copy encrypted
                with a per-document DEK wrapped via ephemeral X25519 + HKDF-SHA256.
              </li>
              <li>
                <strong>Signed Decryption Receipts &amp; Offline Sync:</strong> Recipients decrypt
                and verify documents locally, generating Ed25519-signed receipts that synchronize
                to the organization ledger.
              </li>
              <li>
                <strong>Forensic Leak Investigation &amp; Evidence Export:</strong> Organization
                Admins inspect suspected leaks for HMAC-verified watermarks and export JSON/CSV/PDF
                verification reports.
              </li>
            </ol>
          </section>
        )}
      </div>
    </div>
  );
}
