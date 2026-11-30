import { BrandLogo } from "../../components/BrandLogo";

interface Props {
  onGetStarted: () => void;
  onSelectOfficer?: () => void;
  onSelectRecipient?: () => void;
  onEnroll?: () => void;
}

export function WelcomePage({
  onGetStarted,
  onSelectOfficer,
  onSelectRecipient,
  onEnroll,
}: Props) {
  return (
    <section className="welcome-wrap">
      <div className="welcome-card">
        <div className="welcome-logo">
          <BrandLogo size={76} />
        </div>
        <div className="welcome-brand">ProvenanceGuard</div>
        <div className="welcome-tagline">VERIFY &bull; TRUST &bull; PROTECT</div>

        <h2 className="welcome-heading">Secure Document Provenance</h2>
        <p className="welcome-desc">
          Encrypt, watermark, verify, and audit sensitive documents across your organization with
          cryptographic key lifecycle protection.
        </p>

        <div className="welcome-actions stack">
          <button
            type="button"
            className="btn primary welcome-cta"
            onClick={onSelectOfficer ?? onGetStarted}
          >
            Officer / Admin Login
          </button>
          <button
            type="button"
            className="btn secondary welcome-cta"
            onClick={onSelectRecipient ?? onGetStarted}
          >
            Recipient Login
          </button>
          {onEnroll && (
            <button type="button" className="btn link" onClick={onEnroll}>
              First-time recipient? Complete Enrollment
            </button>
          )}
        </div>

        <footer className="welcome-footer">Trusted by Organizations Worldwide</footer>
      </div>
    </section>
  );
}
