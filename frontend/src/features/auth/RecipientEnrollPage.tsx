import { useState, type FormEvent } from "react";
import { ApiError, authApi } from "../../services/api";
import { getOrCreateDeviceIdentifier } from "../../services/authStorage";
import type { TokenResponse } from "../../types/domain";

interface Props {
  onSuccess: (session: TokenResponse) => void;
  onNavigate: (path: string) => void;
}

export function RecipientEnrollPage({ onSuccess, onNavigate }: Props) {
  const [recipientId, setRecipientId] = useState("");
  const [tempCredential, setTempCredential] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [deviceName, setDeviceName] = useState("Bridge Workstation");
  const [platform, setPlatform] = useState<"WEB" | "ANDROID">("WEB");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const session = await authApi.recipientEnroll({
        recipient_id: recipientId,
        temporary_credential: tempCredential,
        new_password: newPassword,
        device_identifier: getOrCreateDeviceIdentifier(),
        device_name: deviceName,
        platform,
      });
      onSuccess(session);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Enrollment failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="auth-card">
      <div className="auth-badge recipient">Recipient Onboarding</div>
      <h2>Complete Secure Enrollment</h2>
      <p className="muted">
        Enter the Recipient ID and one-time temporary credential issued by your Main Officer to
        set your password and register this device.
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
          />
        </label>

        <label className="field">
          <span>Temporary Credential</span>
          <input
            type="password"
            value={tempCredential}
            onChange={(e) => setTempCredential(e.target.value)}
            required
          />
        </label>

        <label className="field">
          <span>New Password (min 10 characters)</span>
          <input
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            minLength={10}
            required
            autoComplete="new-password"
          />
        </label>

        <div className="grid-two">
          <label className="field">
            <span>Device Name</span>
            <input
              type="text"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              required
            />
          </label>

          <label className="field">
            <span>Platform</span>
            <select
              value={platform}
              onChange={(e) => setPlatform(e.target.value as "WEB" | "ANDROID")}
            >
              <option value="WEB">Web Browser</option>
              <option value="ANDROID">Android Mobile</option>
            </select>
          </label>
        </div>

        <button type="submit" className="btn primary" disabled={loading}>
          {loading ? "Enrolling..." : "Complete Enrollment"}
        </button>
      </form>

      <div className="auth-footer">
        <button type="button" className="btn link" onClick={() => onNavigate("/login/recipient")}>
          &larr; Back to Recipient Sign In
        </button>
      </div>
    </section>
  );
}
