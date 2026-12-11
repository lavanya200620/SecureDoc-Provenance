import { Capacitor } from "@capacitor/core";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { BrandLogo } from "../../components/BrandLogo";
import {
  ApiError,
  authApi,
  getConfiguredMobileServerUrl,
  setConfiguredMobileServerUrl,
} from "../../services/api";
import { computeDeviceFingerprint, getOrCreateDeviceIdentifier } from "../../services/authStorage";
import { offlineAuth } from "../../services/offlineAuth";
import { offlineEngine } from "../../services/offlineEngine";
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
  const [serverUrlInput, setServerUrlInput] = useState(() => getConfiguredMobileServerUrl());
  const [showServerConfig, setShowServerConfig] = useState(() => Capacitor.isNativePlatform());
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const loadOrgs = useCallback(async () => {
    setLoadingOrgs(true);
    setOrgError(null);
    try {
      const list = await authApi.listOrganizations();
      const safeList = Array.isArray(list) ? list : [];
      setOrganizations(safeList);
      if (safeList.length > 0 && !orgId) {
        setOrgId(safeList[0].id);
      }
    } catch (err) {
      setOrganizations([]);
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
      const deviceFingerprint = await computeDeviceFingerprint().catch(() => undefined);
      const session = await authApi.recipientLogin({
        organization_id: orgId,
        recipient_id: recipientId,
        password,
        device_identifier: getOrCreateDeviceIdentifier(),
        device_name: navigator.userAgent.includes("Android") ? "Android Device" : "Web Client",
        device_fingerprint: deviceFingerprint,
        platform: navigator.userAgent.includes("Android") ? "ANDROID" : "WEB",
      });
      void offlineEngine.cacheAccountCredentials(session.user, password).catch(() => undefined);
      onSuccess(session);
    } catch (err) {
      if (!(err instanceof ApiError) || !navigator.onLine) {
        const offlineRes = await offlineEngine.authenticateOffline("RECIPIENT", recipientId, password);
        if (offlineRes.ok && offlineRes.user) {
          onSuccess({
            access_token: "",
            token_type: "offline",
            expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
            user: offlineRes.user,
          });
          return;
        }
      }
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

  const safeOrganizations = Array.isArray(organizations) ? organizations : [];
  const filteredOrgs = safeOrganizations.filter((o) => {
    if (!orgSearch.trim()) return true;
    const q = orgSearch.trim().toLowerCase();
    return (
      (o.organization_name || "").toLowerCase().includes(q) ||
      (o.industry_type || "").toLowerCase().includes(q)
    );
  });

  function handleSaveServerUrl() {
    setConfiguredMobileServerUrl(serverUrlInput);
    void loadOrgs();
  }

  return (
    <section className="auth-card stack">
      <div className="auth-card-top">
        <button
          type="button"
          className="btn small secondary"
          onClick={() => onNavigate("/")}
        >
          &larr; Back
        </button>
        <BrandLogo size={48} />
        <div>
          <div className="auth-badge recipient">Authorized Recipient Portal</div>
          <h2>Recipient Sign In</h2>
        </div>
        <p className="muted">
          Select your organization and sign in with your Admin-assigned Recipient ID and password.
        </p>
      </div>

      {orgError && (
        <div className="alert error stack">
          <span>{orgError}</span>
          <div className="inline-actions">
            <button type="button" className="btn small secondary" onClick={() => void loadOrgs()}>
              Retry
            </button>
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setShowServerConfig((v) => !v)}
            >
              {showServerConfig ? "Hide Server URL" : "Configure Server URL"}
            </button>
          </div>
        </div>
      )}

      {showServerConfig && (
        <div className="card stack" style={{ marginBottom: "0.75rem" }}>
          <label className="field">
            <span>Backend Server URL (for Mobile / LAN)</span>
            <input
              type="url"
              value={serverUrlInput}
              onChange={(e) => setServerUrlInput(e.target.value)}
              placeholder="http://<laptop-lan-ip>:8000"
            />
          </label>
          <div className="inline-actions">
            <button type="button" className="btn small primary" onClick={handleSaveServerUrl}>
              Save Server URL &amp; Retry
            </button>
          </div>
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
          <div className="password-field-row">
            <input
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              required
              autoComplete="current-password"
            />
            <button
              type="button"
              className="btn small secondary password-toggle-btn"
              onClick={() => setShowPassword((v) => !v)}
            >
              {showPassword ? "Hide" : "Show"}
            </button>
          </div>
        </label>

        <button type="submit" className="btn primary btn-full-mobile" disabled={loading}>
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
        <p className="muted small" style={{ margin: 0 }}>
          Recipient accounts are issued by your Organization Admin. Contact your Admin if you do
          not have credentials or need a password reset.
        </p>
        <button type="button" className="btn link" onClick={() => onNavigate("/login")}>
          &larr; Back to Choose Login Portal
        </button>
        <button type="button" className="btn link" onClick={() => onNavigate("/login/officer")}>
          Organization Admin Login &rarr;
        </button>
      </div>
    </section>
  );
}
