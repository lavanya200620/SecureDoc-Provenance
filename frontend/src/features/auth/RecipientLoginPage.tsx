import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, authApi } from "../../services/api";
import { getOrCreateDeviceIdentifier } from "../../services/authStorage";
import { offlineAuth } from "../../services/offlineAuth";
import type { PublicOrganizationOption, TokenResponse } from "../../types/domain";

interface Props {
  onSuccess: (session: TokenResponse) => void;
  onNavigate: (path: string) => void;
}

export function RecipientLoginPage({ onSuccess, onNavigate }: Props) {
  const [organizations, setOrganizations] = useState<PublicOrganizationOption[]>([]);
  const [orgSearch, setOrgSearch] = useState("");
  const [orgId, setOrgId] = useState("");
  const [loadingOrgs, setLoadingOrgs] = useState(true);
  const [orgError, setOrgError] = useState<string | null>(null);

  const [recipientId, setRecipientId] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const loadOrgs = useCallback(async () => {
    setLoadingOrgs(true);
    setOrgError(null);
    try {
      const list = await authApi.listOrganizations();
      setOrganizations(list);
      if (list.length > 0 && !orgId) {
        setOrgId(list[0].id);
      }
    } catch (err) {
      setOrgError(
        err instanceof ApiError
          ? err.message
          : "Unable to load registered organizations. Check backend connection."
      );
    } finally {
      setLoadingOrgs(false);
    }
  }, [orgId]);

  useEffect(() => {
    void loadOrgs();
  }, [loadOrgs]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!orgId) {
      setError("Please select your organization.");
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const session = await authApi.recipientLogin({
        organization_id: orgId,
        recipient_id: recipientId,
        password,
        device_identifier: getOrCreateDeviceIdentifier(),
        device_name: navigator.userAgent.includes("Android") ? "Android Device" : "Web Client",
        platform: navigator.userAgent.includes("Android") ? "ANDROID" : "WEB",
      });
      onSuccess(session);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleOfflineUnlock() {
    setError(null);
    const check = await offlineAuth.verifyOfflineAccess(
      recipientId,
      getOrCreateDeviceIdentifier()
    );
    if (!check.allowed || !check.session) {
      setError(check.reason ?? "Offline access denied.");
      return;
    }
    onSuccess({
      access_token: "",
      token_type: "offline",
      expires_at: check.session.expiresAt,
      user: {
        id: check.session.userId,
        username: check.session.recipientCode.toLowerCase(),
        full_name: check.session.fullName,
        email: null,
        role: "RECIPIENT",
        status: "ACTIVE",
        recipient_code: check.session.recipientCode,
        vessel_or_unit: null,
        last_login_at: check.session.lastOnlineVerifiedAt,
      },
    });
  }

  const filteredOrgs = organizations.filter((o) => {
    if (!orgSearch.trim()) return true;
    const q = orgSearch.trim().toLowerCase();
    return (
      o.organization_name.toLowerCase().includes(q) || o.industry_type.toLowerCase().includes(q)
    );
  });

  return (
    <section className="auth-card">
      <div className="auth-badge recipient">Authorized Recipient Portal</div>
      <h2>Recipient Sign In</h2>
      <p className="muted">
        Select your organization and sign in with your Admin-assigned Recipient ID and password.
      </p>

      {orgError && (
        <div className="alert error">
          <span>{orgError}</span>{" "}
          <button type="button" className="btn small secondary" onClick={() => void loadOrgs()}>
            Retry
          </button>
        </div>
      )}
      {error && <div className="alert error">{error}</div>}

      <form onSubmit={handleSubmit} className="stack">
        {organizations.length > 6 && (
          <label className="field">
            <span>Search Organization</span>
            <input
              type="search"
              value={orgSearch}
              onChange={(e) => setOrgSearch(e.target.value)}
              placeholder="Filter organizations..."
            />
          </label>
        )}

        <label className="field">
          <span>Organization Selection</span>
          <select
            value={orgId}
            onChange={(e) => setOrgId(e.target.value)}
            disabled={loadingOrgs}
            required
          >
            {loadingOrgs ? (
              <option value="">Loading organizations...</option>
            ) : filteredOrgs.length === 0 ? (
              <option value="">No organizations found</option>
            ) : (
              filteredOrgs.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.organization_name} ({org.industry_type})
                </option>
              ))
            )}
          </select>
        </label>

        <label className="field">
          <span>Recipient ID</span>
          <input
            type="text"
            value={recipientId}
            onChange={(e) => setRecipientId(e.target.value)}
            placeholder="RCP-XXXXXXXX"
            required
            autoComplete="username"
          />
        </label>

        <label className="field">
          <span>Password</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            autoComplete="current-password"
          />
        </label>

        <button type="submit" className="btn primary" disabled={loading}>
          {loading ? "Signing In..." : "Sign In as Recipient"}
        </button>
        <button
          type="button"
          className="btn secondary"
          onClick={() => void handleOfflineUnlock()}
          disabled={!recipientId.trim()}
        >
          Open Cached Offline Workspace (No Network)
        </button>
      </form>

      <div className="auth-footer">
        <button type="button" className="btn link" onClick={() => onNavigate("/enroll")}>
          Have a temporary credential? Complete Enrollment
        </button>
        <button type="button" className="btn link" onClick={() => onNavigate("/login")}>
          &larr; Back to Choose Login Portal
        </button>
        <button type="button" className="btn link" onClick={() => onNavigate("/login/officer")}>
          Main Officer Login &rarr;
        </button>
      </div>
    </section>
  );
}
