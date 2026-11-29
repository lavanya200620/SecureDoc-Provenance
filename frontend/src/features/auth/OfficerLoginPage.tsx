import { useState, type FormEvent } from "react";
import { ApiError, authApi } from "../../services/api";
import type { TokenResponse } from "../../types/domain";

interface Props {
  onSuccess: (session: TokenResponse) => void;
  onNavigate: (path: string) => void;
}

export function OfficerLoginPage({ onSuccess, onNavigate }: Props) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const session = await authApi.adminLogin(username, password);
      onSuccess(session);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="auth-card">
      <div className="auth-badge">Main Officer Portal</div>
      <h2>Administrator Sign In</h2>
      <p className="muted">
        Restricted to authorized Main Officers. Public account registration is disabled.
      </p>

      {error && <div className="alert error">{error}</div>}

      <form onSubmit={handleSubmit} className="stack">
        <label className="field">
          <span>Officer Username</span>
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="main_officer"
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
          {loading ? "Verifying..." : "Sign In as Main Officer"}
        </button>
      </form>

      <div className="auth-footer">
        <button type="button" className="btn link" onClick={() => onNavigate("/login")}>
          &larr; Back to Choose Login Portal
        </button>
        <button type="button" className="btn link" onClick={() => onNavigate("/login/recipient")}>
          Authorized Recipient Login &rarr;
        </button>
      </div>
    </section>
  );
}
