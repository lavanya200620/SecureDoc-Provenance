import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, adminApi } from "../../services/api";

export type SecurityAnomaliesResponse = Awaited<ReturnType<typeof adminApi.getSecurityAnomalies>>;
export type SecurityAnomalyAlert = SecurityAnomaliesResponse["alerts"][number];
export type AnomalySeverity = "CRITICAL" | "HIGH" | "MEDIUM";

interface Props {
  userRole?: string;
  initialState?: {
    loading?: boolean;
    error?: string | null;
    data?: SecurityAnomaliesResponse | null;
  };
}

export function isAuthorizedAnomalyRole(role?: string): boolean {
  return role === "ADMIN" || role === "SUPER_ADMIN";
}

export function classifyAnomalySeverity(alert: Pick<SecurityAnomalyAlert, "anomaly_type" | "decryption_result">): AnomalySeverity {
  if (
    alert.anomaly_type === "REVOKED_ACCESS_ATTEMPT" ||
    alert.decryption_result === "REVOKED" ||
    alert.decryption_result === "INVALID_AUTH_TAG"
  ) {
    return "CRITICAL";
  }
  if (
    alert.anomaly_type === "REPEATED_DECRYPTION_FAILURE" ||
    alert.anomaly_type === "ATTEMPT_LIMIT_EXCEEDED" ||
    alert.anomaly_type === "PERMISSION_DENIED_ATTEMPT" ||
    alert.decryption_result === "PERMISSION_DENIED"
  ) {
    return "HIGH";
  }
  return "MEDIUM";
}

export function formatAnomalyTypeLabel(anomalyType: string): string {
  switch (anomalyType) {
    case "REVOKED_ACCESS_ATTEMPT":
      return "Revoked Access Attempt";
    case "ATTEMPT_LIMIT_EXCEEDED":
      return "Attempt Limit Exceeded";
    case "PERMISSION_DENIED_ATTEMPT":
      return "Permission Denied Event";
    case "REPEATED_DECRYPTION_FAILURE":
      return "Repeated Failed Decryption";
    default:
      return anomalyType.replace(/_/g, " ");
  }
}

function severityBadgeStyle(severity: AnomalySeverity): { backgroundColor: string; borderColor: string; color: string } {
  if (severity === "CRITICAL") {
    return { backgroundColor: "#fee2e2", borderColor: "#fca5a5", color: "#991b1b" };
  }
  if (severity === "HIGH") {
    return { backgroundColor: "#ffedd5", borderColor: "#fdba74", color: "#9a3412" };
  }
  return { backgroundColor: "#eaf5ff", borderColor: "#93c5fd", color: "#155eef" };
}

export function SecurityAnomaliesSection({ userRole = "ADMIN", initialState }: Props) {
  const authorized = isAuthorizedAnomalyRole(userRole);
  const [data, setData] = useState<SecurityAnomaliesResponse | null>(initialState?.data ?? null);
  const [typeFilter, setTypeFilter] = useState("");
  const [search, setSearch] = useState("");
  const [selectedAlert, setSelectedAlert] = useState<SecurityAnomalyAlert | null>(null);
  const [loading, setLoading] = useState<boolean>(
    initialState?.loading !== undefined ? initialState.loading : authorized
  );
  const [error, setError] = useState<string | null>(initialState?.error ?? null);

  const loadAnomalies = useCallback(async () => {
    if (!authorized) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await adminApi.getSecurityAnomalies();
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load security anomalies.");
    } finally {
      setLoading(false);
    }
  }, [authorized]);

  useEffect(() => {
    if (initialState !== undefined) return;
    void loadAnomalies();
  }, [initialState, loadAnomalies]);

  const alerts = useMemo(() => data?.alerts ?? [], [data]);

  const filteredAlerts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (typeFilter && alert.anomaly_type !== typeFilter) {
        return false;
      }
      if (!q) return true;
      const hay = [
        alert.event_id,
        alert.anomaly_type,
        alert.recipient_code || "",
        alert.recipient_name || "",
        alert.document_code || "",
        alert.document_name || "",
        alert.device_reference || "",
        alert.failure_reason || "",
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [alerts, search, typeFilter]);

  const counts = useMemo(() => {
    let critical = 0;
    let repeatedFailures = 0;
    let permissionDenied = 0;
    for (const alert of alerts) {
      if (classifyAnomalySeverity(alert) === "CRITICAL") critical += 1;
      if (alert.anomaly_type === "REPEATED_DECRYPTION_FAILURE") repeatedFailures += 1;
      if (alert.anomaly_type === "PERMISSION_DENIED_ATTEMPT") permissionDenied += 1;
    }
    return {
      total: data?.total_anomalies ?? alerts.length,
      critical,
      repeatedFailures,
      permissionDenied,
    };
  }, [alerts, data?.total_anomalies]);

  if (!authorized) {
    return (
      <section className="card stack">
        <h2>Security Anomalies</h2>
        <div className="alert error" role="alert">
          Access restricted: Admin or Super Admin authorization is required to view security anomalies.
        </div>
      </section>
    );
  }

  return (
    <div className="stack">
      <section className="card stack">
        <div className="section-header">
          <div>
            <h2>Security Anomalies &amp; Threat Alerts</h2>
            <p className="muted">
              Automated detection of suspicious recipient activity, repeated failed decryption
              attempts, permission-denied access attempts, and device telemetry.
            </p>
          </div>
          <div className="inline-actions">
            <button
              type="button"
              className="btn small secondary"
              onClick={() => void loadAnomalies()}
              disabled={loading}
            >
              {loading ? "Refreshing..." : "Refresh Alerts"}
            </button>
          </div>
        </div>

        <div className="stats-grid">
          <div className="stat-box">
            <div className="stat-label">Total Anomalies</div>
            <div className="stat-value">{counts.total}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Critical Severity</div>
            <div className="stat-value">{counts.critical}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Repeated Failures</div>
            <div className="stat-value">{counts.repeatedFailures}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Permission Denied</div>
            <div className="stat-value">{counts.permissionDenied}</div>
          </div>
        </div>

        <div className="grid-two">
          <input
            type="search"
            className="search-input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search recipient, document, device, or event ID..."
          />
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
            <option value="">All Anomaly Types</option>
            <option value="REPEATED_DECRYPTION_FAILURE">Repeated Failed Decryption</option>
            <option value="PERMISSION_DENIED_ATTEMPT">Permission Denied Event</option>
            <option value="REVOKED_ACCESS_ATTEMPT">Revoked Access Attempt</option>
            <option value="ATTEMPT_LIMIT_EXCEEDED">Attempt Limit Exceeded</option>
          </select>
        </div>

        {error && (
          <div className="alert error" role="alert">
            <span>{error}</span>
            <button
              type="button"
              className="btn small secondary"
              style={{ marginLeft: "0.75rem" }}
              onClick={() => void loadAnomalies()}
            >
              Retry
            </button>
          </div>
        )}

        {loading && <p className="muted">Loading security anomaly alerts...</p>}

        {!loading && !error && filteredAlerts.length === 0 && (
          <div className="card" style={{ backgroundColor: "#f0f7ff", borderColor: "#c9e2f8" }}>
            <p className="muted" style={{ margin: 0 }}>
              {alerts.length === 0
                ? "No security anomalies detected. All monitored recipient activity is within normal thresholds."
                : "No anomaly alerts match the selected filter."}
            </p>
          </div>
        )}

        {!loading && filteredAlerts.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Anomaly Type</th>
                  <th>Recipient</th>
                  <th>Document Reference</th>
                  <th>Device Information</th>
                  <th>Outcome / Reason</th>
                  <th>Timestamp (IST)</th>
                </tr>
              </thead>
              <tbody>
                {filteredAlerts.map((alert) => {
                  const severity = classifyAnomalySeverity(alert);
                  return (
                    <tr
                      key={alert.event_id}
                      onClick={() => setSelectedAlert(alert)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <span className="badge" style={severityBadgeStyle(severity)}>
                          {severity}
                        </span>
                      </td>
                      <td>
                        <div>
                          <strong>{formatAnomalyTypeLabel(alert.anomaly_type)}</strong>
                        </div>
                        <div className="mono small muted">{alert.event_id}</div>
                      </td>
                      <td>
                        <div>{alert.recipient_name || "Unknown Recipient"}</div>
                        <div className="mono small">{alert.recipient_code || "N/A"}</div>
                      </td>
                      <td>
                        <div>{alert.document_name || "Unknown Document"}</div>
                        <div className="mono small">{alert.document_code || "N/A"}</div>
                      </td>
                      <td className="mono small">
                        {alert.device_reference || "Not recorded"}
                      </td>
                      <td>
                        <span className="badge">{alert.decryption_result}</span>
                        {alert.failure_reason && (
                          <div className="small muted" style={{ marginTop: "0.25rem" }}>
                            {alert.failure_reason}
                          </div>
                        )}
                      </td>
                      <td className="small">{alert.timestamp_ist}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedAlert && (
        <section className="card stack">
          <div className="section-header">
            <h3>Anomaly Alert Detail — {selectedAlert.event_id}</h3>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setSelectedAlert(null)}
            >
              Close Detail
            </button>
          </div>
          <div className="info-grid">
            <div>
              <span className="label">Severity</span>
              <div>
                <span
                  className="badge"
                  style={severityBadgeStyle(classifyAnomalySeverity(selectedAlert))}
                >
                  {classifyAnomalySeverity(selectedAlert)}
                </span>
              </div>
            </div>
            <div>
              <span className="label">Anomaly Type</span>
              <div>{formatAnomalyTypeLabel(selectedAlert.anomaly_type)}</div>
            </div>
            <div>
              <span className="label">Recipient</span>
              <div>
                {selectedAlert.recipient_name || "Unknown"} (
                <span className="mono">{selectedAlert.recipient_code || "N/A"}</span>)
              </div>
            </div>
            <div>
              <span className="label">Document Reference</span>
              <div>
                {selectedAlert.document_name || "Unknown"} (
                <span className="mono">{selectedAlert.document_code || "N/A"}</span>)
              </div>
            </div>
            <div>
              <span className="label">Device Information</span>
              <div className="mono">{selectedAlert.device_reference || "Not recorded"}</div>
            </div>
            <div>
              <span className="label">Timestamp (IST)</span>
              <div>{selectedAlert.timestamp_ist}</div>
            </div>
            <div>
              <span className="label">Event Outcome</span>
              <div className="mono">{selectedAlert.decryption_result}</div>
            </div>
            <div>
              <span className="label">Failure / Block Reason</span>
              <div className="field-error">
                {selectedAlert.failure_reason || "No additional failure message recorded."}
              </div>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
