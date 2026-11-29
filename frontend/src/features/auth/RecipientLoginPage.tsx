import { useState, type FormEvent } from "react";
import { ApiError, authApi } from "../../services/api";
import { getOrCreateDeviceIdentifier } from "../../services/authStorage";
import { offlineAuth } from "../../services/offlineAuth";
import type { TokenResponse } from "../../types/domain";

interface Props {
  onSuccess: (session: TokenResponse) => void;
  onNavigate: (path: string) => void;
}

export function RecipientLoginPage({ onSuccess, onNavigate }: Props) {
  const [recipientId, setRecipientId] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const session = await authApi.recipientLogin({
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

  return (
    <section className="auth-card">
      <div className="auth-badge recipient">Authorized Recipient Portal</div>
      <h2>Recipient Sign In</h2>
      <p className="muted">
        Sign in with your assigned Recipient ID and password. First-time recipients must
        complete enrollment first.
      </p>

      {error && <div className="alert error">{error}</div>}

      <form onSubmit={handleSubmit} className="stack">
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
