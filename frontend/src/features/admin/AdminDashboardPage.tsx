import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminApi, ApiError } from "../../services/api";
import type {
  ActivityLogEntry,
  AuthenticatedUser,
  RecipientCreateResponse,
  RecipientDetail,
  RecipientSummary,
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

export function AdminDashboardPage({ user, onOpenDocument }: Props) {
  const [recipients, setRecipients] = useState<RecipientSummary[]>([]);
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
      const [recs, logs] = await Promise.all([
        adminApi.listRecipients(),
        adminApi.listActivity(20),
      ]);
      setRecipients(recs);
      setActivity(logs);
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
  const revokedCount = recipients.filter((r) => r.status === "REVOKED").length;

  return (
    <div className="dashboard-grid">
      <section className="card span-full">
        <div className="section-head">
          <div>
            <h2>Main Officer Command Center</h2>
            <p className="muted">
              Signed in as <strong>{user.full_name}</strong> ({user.username})
            </p>
          </div>
          <button type="button" className="btn secondary" onClick={() => void loadDashboard()}>
            Refresh
          </button>
        </div>

        <div className="kpi-row">
          <div className="kpi">
            <span className="kpi-label">Total Recipients</span>
            <strong className="kpi-value">{recipients.length}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Active</span>
            <strong className="kpi-value">{activeCount}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Pending Enrollment</span>
            <strong className="kpi-value">{pendingCount}</strong>
          </div>
          <div className="kpi">
            <span className="kpi-label">Revoked</span>
            <strong className="kpi-value">{revokedCount}</strong>
          </div>
        </div>
      </section>

      {error && <div className="alert error span-full">{error}</div>}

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
            Provide these credentials securely out-of-band. The temporary credential will not be
            shown again.
          </p>
          <div className="cred-box">
            <div>
              <strong>Recipient ID:</strong> <code>{createdBanner.recipient.recipient_code}</code>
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
            <span>Custom Recipient ID (optional, auto-generated if blank)</span>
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
        <h3>Recent Activity</h3>
        {activity.length === 0 ? (
          <p className="muted">No activity recorded yet.</p>
        ) : (
          <ul className="activity-list">
            {activity.map((item) => (
              <li key={item.id}>
                <span className="badge">{item.action}</span>
                <span className="muted">
                  {new Date(item.created_at).toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card span-full">
        <h3>Authorized Recipients</h3>
        {loading ? (
          <p className="muted">Loading recipients...</p>
        ) : recipients.length === 0 ? (
          <p className="muted">No recipients provisioned yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Recipient ID</th>
                  <th>Name</th>
                  <th>Vessel / Unit</th>
                  <th>Status</th>
                  <th>Devices</th>
                  <th>Last Login</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {recipients.map((rec) => (
                  <tr key={rec.id}>
                    <td>
                      <code>{rec.recipient_code}</code>
                    </td>
                    <td>{rec.full_name}</td>
                    <td>{rec.vessel_or_unit || "—"}</td>
                    <td>
                      <span className={`status-tag ${rec.status.toLowerCase()}`}>
                        {rec.status}
                      </span>
                    </td>
                    <td>{rec.device_count}</td>
                    <td>
                      {rec.last_login_at
                        ? new Date(rec.last_login_at).toLocaleString()
                        : "Never"}
                    </td>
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

      <AdminDocumentsSection recipients={recipients} onOpenDocument={onOpenDocument} />
      <CryptographicActivitySection />
      <LeakInvestigationSection />
      <VerificationReportsSection />
      <LedgerSection />
    </div>
  );
}
