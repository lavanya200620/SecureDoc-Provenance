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
        <div className="welcome-brand">ProvenanceGuard</div>
        <div className="welcome-tagline">Secure. Verify. Trust.</div>

        <h2 className="welcome-heading">Welcome to ProvenanceGuard</h2>
        <p className="welcome-subtitle">
          General-Purpose Document Security, Cryptographic Provenance &amp; Forensic Investigation
        </p>
        <p className="welcome-desc">
          Protect, encrypt, watermark, verify, and investigate the authenticity of sensitive
          documents across Government, Healthcare, Education, Banking, Legal, Corporate, and Research.
        </p>

        <button type="button" className="btn primary welcome-cta" onClick={onGetStarted}>
          Get Started
        </button>

        <footer className="welcome-footer">Trusted by Organizations Worldwide</footer>
      </div>
    </section>
  );
}
