import { BrandLogo } from "../../components/BrandLogo";

interface Props {
  onGetStarted: () => void;
}

export function WelcomePage({ onGetStarted }: Props) {
  return (
    <section className="welcome-wrap">
      <div className="welcome-card">
        <div className="welcome-logo">
          <BrandLogo size={72} />
        </div>
        <div className="welcome-brand">Maritime ProvenanceGuard</div>
        <div className="welcome-tagline">Secure. Verify. Trust.</div>

        <h2 className="welcome-heading">Welcome to Maritime ProvenanceGuard</h2>
        <p className="welcome-subtitle">
          Secure Document Provenance, Protection &amp; Forensic Investigation
        </p>
        <p className="welcome-desc">
          Protect, verify and investigate the authenticity of sensitive maritime documents.
        </p>

        <button type="button" className="btn primary welcome-cta" onClick={onGetStarted}>
          Get Started
        </button>

        <footer className="welcome-footer">Trusted by the Maritime Community</footer>
      </div>
    </section>
  );
}
