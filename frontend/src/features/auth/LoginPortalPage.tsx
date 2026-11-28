import { OfficerLoginPage } from "./OfficerLoginPage";
import { RecipientLoginPage } from "./RecipientLoginPage";
import type { TokenResponse } from "../../types/domain";

interface Props {
  activeRoleTab: "select" | "officer" | "recipient";
  onSelectTab: (path: string) => void;
  onSuccess: (session: TokenResponse) => void;
}

export function LoginPortalPage({ activeRoleTab, onSelectTab, onSuccess }: Props) {
  if (activeRoleTab === "officer") {
    return (
      <div className="login-portal-wrap">
        <div className="portal-tabs">
          <button
            type="button"
            className="portal-tab active"
            onClick={() => onSelectTab("/login/officer")}
          >
            Officer Login
          </button>
          <button
            type="button"
            className="portal-tab"
            onClick={() => onSelectTab("/login/recipient")}
          >
            Recipient Login
          </button>
        </div>
        <OfficerLoginPage onSuccess={onSuccess} onNavigate={onSelectTab} />
      </div>
    );
  }

  if (activeRoleTab === "recipient") {
    return (
      <div className="login-portal-wrap">
        <div className="portal-tabs">
          <button
            type="button"
            className="portal-tab"
            onClick={() => onSelectTab("/login/officer")}
          >
            Officer Login
          </button>
          <button
            type="button"
            className="portal-tab active"
            onClick={() => onSelectTab("/login/recipient")}
          >
            Recipient Login
          </button>
        </div>
        <RecipientLoginPage onSuccess={onSuccess} onNavigate={onSelectTab} />
      </div>
    );
  }

  return (
    <section className="portal-landing">
      <div className="portal-intro">
        <div className="auth-badge">Maritime Security Access</div>
        <h2>Select Your Access Portal</h2>
        <p className="muted">
          Choose the Main Officer command portal or the Authorized Recipient portal. Public
          registration is disabled; all accounts are provisioned by an authorized Main Officer.
        </p>
      </div>

      <div className="portal-grid">
        <div className="card portal-option">
          <div className="auth-badge">Main Officer (ADMIN)</div>
          <h3>Officer Login</h3>
          <p className="muted">
            Manage authorized recipients, upload &amp; encrypt maritime documents, verify
            signatures, inspect the provenance ledger, and conduct leak investigations.
          </p>
          <button
            type="button"
            className="btn primary"
            onClick={() => onSelectTab("/login/officer")}
          >
            Continue to Officer Login
          </button>
        </div>

        <div className="card portal-option">
          <div className="auth-badge recipient">Authorized Recipient</div>
          <h3>Recipient Login</h3>
          <p className="muted">
            Access assigned encrypted maritime documents, decrypt and verify integrity online
            or offline, and synchronize signed decryption receipts.
          </p>
          <div className="actions-cell">
            <button
              type="button"
              className="btn primary"
              onClick={() => onSelectTab("/login/recipient")}
            >
              Continue to Recipient Login
            </button>
            <button
              type="button"
              className="btn secondary"
              onClick={() => onSelectTab("/enroll")}
            >
              First-Time Enrollment
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
