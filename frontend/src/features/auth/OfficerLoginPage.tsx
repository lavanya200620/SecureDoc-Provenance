import { useState, type FormEvent } from "react";
import { ApiError, authApi } from "../../services/api";
import type { IndustryType, TokenResponse } from "../../types/domain";

const INDUSTRIES: IndustryType[] = [
  "Government",
  "Defence",
  "Healthcare",
  "Education",
  "Banking",
  "Corporate",
  "Legal",
  "Research",
  "Custom",
];

type AdminAuthMode = "existing" | "register" | "super_admin";

interface Props {
  onSuccess: (session: TokenResponse) => void;
  onNavigate: (path: string) => void;
}

export function OfficerLoginPage({ onSuccess, onNavigate }: Props) {
  const [selectedIndustry, setSelectedIndustry] = useState<IndustryType>("Corporate");
  const [customIndustryName, setCustomIndustryName] = useState("");
  const [mode, setMode] = useState<AdminAuthMode>("existing");

  // A. Existing Organization Account
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  // B. Create New Organization Account
  const [orgName, setOrgName] = useState("");
  const [orgType, setOrgType] = useState("Private Enterprise");
  const [department, setDepartment] = useState("");
  const [adminFullName, setAdminFullName] = useState("");
  const [regUsername, setRegUsername] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regPhone, setRegPhone] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirmPassword, setRegConfirmPassword] = useState("");

  // C. Super Admin Login
  const [superUsername, setSuperUsername] = useState("");
  const [superPassword, setSuperPassword] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleExistingLogin(e: FormEvent) {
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

  async function handleRegisterOrg(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (regPassword !== regConfirmPassword) {
      setError("Password and confirm password do not match.");
      return;
    }
    if (selectedIndustry === "Custom" && !customIndustryName.trim()) {
      setError("Please specify your custom industry name.");
      return;
    }
    setLoading(true);
    try {
      const session = await authApi.registerOrganization({
        organization_name: orgName,
        industry_type: selectedIndustry,
        custom_industry_name: selectedIndustry === "Custom" ? customIndustryName.trim() : null,
        organization_type: orgType || null,
        department: department || null,
        admin_full_name: adminFullName,
        admin_username: regUsername,
        email: regEmail || null,
        phone: regPhone || null,
        password: regPassword,
        confirm_password: regConfirmPassword,
      });
      onSuccess(session);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Organization registration failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleSuperAdminLogin(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const session = await authApi.superAdminLogin(superUsername, superPassword);
      onSuccess(session);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Super Admin authentication failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="auth-card auth-card-wide stack">
      <div>
        <div className="auth-badge">Administrator Portal</div>
        <h2>Admin &amp; Organization Access</h2>
        <p className="muted">
          Select your industry, sign in to an existing organization, register a new organization, or
          access the Super Admin console.
        </p>
      </div>

      {mode !== "super_admin" && (
        <div className="field">
          <span>Industry Selection</span>
          <div className="industry-grid">
            {INDUSTRIES.map((ind) => (
              <button
                key={ind}
                type="button"
                className={`industry-chip ${selectedIndustry === ind ? "active" : ""}`}
                onClick={() => setSelectedIndustry(ind)}
              >
                {ind}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="portal-tabs">
        <button
          type="button"
          className={`portal-tab ${mode === "existing" ? "active" : ""}`}
          onClick={() => {
            setMode("existing");
            setError(null);
          }}
        >
          A. Existing Organization
        </button>
        <button
          type="button"
          className={`portal-tab ${mode === "register" ? "active" : ""}`}
          onClick={() => {
            setMode("register");
            setError(null);
          }}
        >
          B. Create New Organization
        </button>
        <button
          type="button"
          className={`portal-tab ${mode === "super_admin" ? "active" : ""}`}
          onClick={() => {
            setMode("super_admin");
            setError(null);
          }}
        >
          C. Super Admin Login
        </button>
      </div>

      {error && <div className="alert error">{error}</div>}

      {mode === "existing" && (
        <form onSubmit={handleExistingLogin} className="stack">
          <div className="muted small">
            Selected Industry: <strong>{selectedIndustry}</strong>
          </div>
          <label className="field">
            <span>Organization Admin Username</span>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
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
            {loading ? "Authenticating..." : "Login to Organization"}
          </button>
        </form>
      )}

      {mode === "register" && (
        <form onSubmit={handleRegisterOrg} className="stack">
          <div className="grid-two">
            <label className="field">
              <span>Organization Name *</span>
              <input
                type="text"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="e.g., Apex Medical Center"
                required
              />
            </label>
            <label className="field">
              <span>Selected Industry</span>
              <input type="text" value={selectedIndustry} readOnly disabled />
            </label>
          </div>

          {selectedIndustry === "Custom" && (
            <label className="field">
              <span>Custom Industry Name *</span>
              <input
                type="text"
                value={customIndustryName}
                onChange={(e) => setCustomIndustryName(e.target.value)}
                placeholder="e.g., Energy & Utilities"
                required
              />
            </label>
          )}

          <div className="grid-two">
            <label className="field">
              <span>Organization Type</span>
              <select value={orgType} onChange={(e) => setOrgType(e.target.value)}>
                <option value="Private Enterprise">Private Enterprise</option>
                <option value="Government Agency">Government Agency</option>
                <option value="Public Sector">Public Sector</option>
                <option value="Academic Institution">Academic Institution</option>
                <option value="Non-Profit">Non-Profit</option>
                <option value="Other">Other</option>
              </select>
            </label>
            <label className="field">
              <span>Department</span>
              <input
                type="text"
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                placeholder="e.g., Information Security"
              />
            </label>
          </div>

          <div className="grid-two">
            <label className="field">
              <span>Organization Admin Full Name *</span>
              <input
                type="text"
                value={adminFullName}
                onChange={(e) => setAdminFullName(e.target.value)}
                placeholder="e.g., Dr. Priya Nair"
                required
              />
            </label>
            <label className="field">
              <span>Admin Username *</span>
              <input
                type="text"
                value={regUsername}
                onChange={(e) => setRegUsername(e.target.value)}
                placeholder="e.g., priya_admin"
                minLength={3}
                required
              />
            </label>
          </div>

          <div className="grid-two">
            <label className="field">
              <span>Email</span>
              <input
                type="email"
                value={regEmail}
                onChange={(e) => setRegEmail(e.target.value)}
                placeholder="admin@organization.org"
              />
            </label>
            <label className="field">
              <span>Phone</span>
              <input
                type="text"
                value={regPhone}
                onChange={(e) => setRegPhone(e.target.value)}
                placeholder="+91-9876543210"
              />
            </label>
          </div>

          <div className="grid-two">
            <label className="field">
              <span>Password (min 8 characters) *</span>
              <input
                type="password"
                value={regPassword}
                onChange={(e) => setRegPassword(e.target.value)}
                minLength={8}
                required
                autoComplete="new-password"
              />
            </label>
            <label className="field">
              <span>Confirm Password *</span>
              <input
                type="password"
                value={regConfirmPassword}
                onChange={(e) => setRegConfirmPassword(e.target.value)}
                minLength={8}
                required
                autoComplete="new-password"
              />
            </label>
          </div>

          <button type="submit" className="btn primary" disabled={loading}>
            {loading ? "Registering Organization..." : "Register Organization & Sign In"}
          </button>
        </form>
      )}

      {mode === "super_admin" && (
        <form onSubmit={handleSuperAdminLogin} className="stack">
          <div className="alert info">
            <strong>Platform Super Admin Console:</strong> Restricted to the permanent Super Admin
            account. Public registration is disabled.
          </div>
          <label className="field">
            <span>Super Admin Username</span>
            <input
              type="text"
              value={superUsername}
              onChange={(e) => setSuperUsername(e.target.value)}
              placeholder="super_admin"
              required
              autoComplete="username"
            />
          </label>
          <label className="field">
            <span>Super Admin Password</span>
            <input
              type="password"
              value={superPassword}
              onChange={(e) => setSuperPassword(e.target.value)}
              required
              autoComplete="current-password"
            />
          </label>
          <button type="submit" className="btn primary" disabled={loading}>
            {loading ? "Verifying..." : "Sign In as Super Admin"}
          </button>
        </form>
      )}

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
