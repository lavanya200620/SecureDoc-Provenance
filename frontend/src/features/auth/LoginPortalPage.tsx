import { BrandLogo } from "../../components/BrandLogo";
import { OfficerLoginPage } from "./OfficerLoginPage";
import { RecipientLoginPage } from "./RecipientLoginPage";
import type { TokenResponse } from "../../types/domain";

interface Props {
  activeRoleTab: "select" | "officer" | "recipient";
  onSelectTab: (path: string) => void;
  onSuccess: (session: TokenResponse) => void;
}

function OfficerPortalIcon() {
  return (
    <svg viewBox="0 0 48 48" width="44" height="44" fill="none" aria-hidden="true">
      <rect width="48" height="48" rx="12" fill="#EAF5FF" />
      <path
        d="M24 10L13 14.5V23.5C13 30.6 17.7 36.8 24 39C30.3 36.8 35 30.6 35 23.5V14.5L24 10Z"
        fill="#FFFFFF"
        stroke="#164B7A"
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path
        d="M20 24L22.8 26.8L28.5 21"
        stroke="#398BCB"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function RecipientPortalIcon() {
  return (
    <svg viewBox="0 0 48 48" width="44" height="44" fill="none" aria-hidden="true">
      <rect width="48" height="48" rx="12" fill="#EAF5FF" />
      <circle cx="24" cy="18" r="5" fill="#FFFFFF" stroke="#164B7A" strokeWidth="2.2" />
      <path
        d="M14.5 35C14.5 29.8 18.8 26 24 26C29.2 26 33.5 29.8 33.5 35"
        fill="#FFFFFF"
        stroke="#398BCB"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
    </svg>
  );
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
        <div className="portal-logo-row">
          <BrandLogo size={48} />
        </div>
        <h2>Choose Your Login Portal</h2>
        <p className="muted">
          Select your designated portal to access Maritime ProvenanceGuard.
        </p>
      </div>

      <div className="portal-grid">
        <div className="card portal-option">
          <div className="portal-option-body">
            <OfficerPortalIcon />
            <h3>Officer Login</h3>
            <p className="muted">Access administrative features and oversight tools.</p>
          </div>
          <button
            type="button"
            className="btn primary"
            onClick={() => onSelectTab("/login/officer")}
          >
            Login
          </button>
        </div>

        <div className="card portal-option">
          <div className="portal-option-body">
            <RecipientPortalIcon />
            <h3>Recipient Login</h3>
            <p className="muted">Access your secured documents and services.</p>
          </div>
          <div className="stack">
            <button
              type="button"
              className="btn primary"
              onClick={() => onSelectTab("/login/recipient")}
            >
              Login
            </button>
            <button
              type="button"
              className="btn link"
              onClick={() => onSelectTab("/enroll")}
            >
              First-time recipient? Complete Enrollment
            </button>
          </div>
        </div>
      </div>

      <div className="portal-back">
        <button type="button" className="btn link" onClick={() => onSelectTab("/")}>
          &larr; Back to Welcome
        </button>
      </div>
    </section>
  );
}
