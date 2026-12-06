import { useState } from "react";
import { BrandLogo } from "../../components/BrandLogo";
import type { AuthenticatedUser } from "../../types/domain";
import "./WebLandingPage.css";

interface Props {
  authenticatedUser?: AuthenticatedUser | null;
  onOpenDashboard?: () => void;
  onGetStarted: () => void;
  onSelectSuperAdmin?: () => void;
  onSelectOfficer: () => void;
  onSelectRecipient: () => void;
}

const FEATURES = [
  {
    title: "AES-256-GCM Document Encryption",
    desc: "Protects sensitive PDFs, images, and files with authenticated AES-256-GCM encryption and unique per-document nonces.",
    icon: "lock",
  },
  {
    title: "Recipient-Specific Key Management",
    desc: "Wraps document encryption keys individually for each authorized recipient using X25519 + HKDF-SHA256.",
    icon: "key",
  },
  {
    title: "Individual Forensic Watermarking",
    desc: "Embeds unique, recipient-specific visible diagonal and HMAC-signed watermarks into distributed copies.",
    icon: "stamp",
  },
  {
    title: "SHA-256 Integrity Verification",
    desc: "Computes and verifies cryptographic SHA-256 digests before and after decryption to detect any tampering.",
    icon: "check",
  },
  {
    title: "Immutable Hash-Chain Provenance",
    desc: "Records upload, distribution, expiry, and verification events in a tamper-evident hash-chain ledger.",
    icon: "chain",
  },
  {
    title: "Photographic Leak Verification",
    desc: "Analyzes suspected leaked photos, screenshots, or files to attribute leaks back to the matching recipient copy.",
    icon: "search",
  },
  {
    title: "Per-Document Expiry Management",
    desc: "Enforces UTC access deadlines on documents with signed Admin expiry extensions and revocation controls.",
    icon: "clock",
  },
  {
    title: "Encrypted & Decrypted Downloads",
    desc: "Supports downloading raw encrypted .enc packages as well as verified, watermarked decrypted originals.",
    icon: "download",
  },
  {
    title: "Download & Decryption Tracking",
    desc: "Audits decryption receipts, failed key attempts, and encrypted or decrypted file downloads per organization.",
    icon: "activity",
  },
  {
    title: "Offline Access & Synchronization",
    desc: "Enables authorized recipients to decrypt cached packages offline and synchronize receipts once reconnected.",
    icon: "sync",
  },
  {
    title: "Verification & Evidence PDF Reports",
    desc: "Generates downloadable PDF reports for encrypted artifacts, decryption activity, and leak investigations.",
    icon: "report",
  },
] as const;

const WORKFLOW_STEPS = [
  {
    step: 1,
    title: "Upload",
    desc: "Admin uploads a sensitive document and registers its SHA-256 digest.",
  },
  {
    step: 2,
    title: "Encrypt",
    desc: "The document is watermarked per recipient and encrypted with AES-256-GCM.",
  },
  {
    step: 3,
    title: "Distribute",
    desc: "Authorized recipients receive their individually wrapped encrypted packages.",
  },
  {
    step: 4,
    title: "Verify",
    desc: "SHA-256 integrity, key ownership, and UTC expiry rules are verified.",
  },
  {
    step: 5,
    title: "Investigate",
    desc: "Forensic watermarking and audit logs help trace any leaked document.",
  },
];

const PROBLEMS = [
  {
    title: "Unauthorized Document Sharing",
    desc: "Sensitive files sent over email or chat can be forwarded without control. ProvenanceGuard binds access to verified recipient keys and expiry policies.",
  },
  {
    title: "Tracing the Source of Leaks",
    desc: "When a document leaks, identical copies make attribution impossible. Individual forensic watermarking links each copy to its recipient.",
  },
  {
    title: "Verifying Document Integrity",
    desc: "Teams need proof that a file was not altered in transit. SHA-256 hashes and AES-256-GCM tags validate authenticity automatically.",
  },
  {
    title: "Accountability Across Operations",
    desc: "Organizations require clear records of who encrypted, accessed, decrypted, or downloaded files in an immutable provenance ledger.",
  },
  {
    title: "Unreliable Field Connectivity",
    desc: "Remote teams often work without internet access. Cached encrypted packages and offline receipt queues preserve security offline.",
  },
];

function FeatureIcon({ name }: { name: string }) {
  switch (name) {
    case "lock":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <rect x="4" y="11" width="16" height="10" rx="2" />
          <path d="M8 11V7a4 4 0 0 1 8 0v4" />
        </svg>
      );
    case "key":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <circle cx="7.5" cy="15.5" r="4.5" />
          <path d="m21 2-9.6 9.6M15.5 7.5l3 3" />
        </svg>
      );
    case "stamp":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M5 20h14M6 16h12v-2a3 3 0 0 0-3-3h-1V7a2 2 0 1 0-4 0v4H9a3 3 0 0 0-3 3v2z" />
        </svg>
      );
    case "check":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M12 2 4 5v6c0 5.5 3.4 10.3 8 11.9 4.6-1.6 8-6.4 8-11.9V5l-8-3z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      );
    case "chain":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M10 13a5 5 0 0 0 7.5.5l2.5-2.5a5 5 0 0 0-7-7L11 6" />
          <path d="M14 11a5 5 0 0 0-7.5-.5L4 13a5 5 0 0 0 7 7l2-2" />
        </svg>
      );
    case "search":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <circle cx="11" cy="11" r="7" />
          <path d="m21 21-4.3-4.3" />
        </svg>
      );
    case "clock":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <circle cx="12" cy="12" r="9" />
          <path d="M12 7v5l3 2" />
        </svg>
      );
    case "download":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M12 3v12m0 0 4-4m-4 4-4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
        </svg>
      );
    case "activity":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
        </svg>
      );
    case "sync":
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M21 12a9 9 0 0 0-15.5-6.3L3 8m0-5v5h5M3 12a9 9 0 0 0 15.5 6.3L21 16m0 5v-5h-5" />
        </svg>
      );
    default:
      return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
          <path d="M14 2v6h6M8 13h8M8 17h6" />
        </svg>
      );
  }
}

export function WebLandingPage({
  authenticatedUser,
  onOpenDashboard,
  onGetStarted,
  onSelectSuperAdmin,
  onSelectOfficer,
  onSelectRecipient,
}: Props) {
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <div className="pg-web">
      <header className="pg-nav">
        <div className="pg-container pg-nav-inner">
          <a href="#top" className="pg-brand">
            <BrandLogo size={38} />
            <div>
              <div className="pg-brand-title">ProvenanceGuard</div>
              <div className="pg-brand-tag">VERIFY &bull; TRUST &bull; PROTECT</div>
            </div>
          </a>

          <nav className={`pg-nav-links ${menuOpen ? "open" : ""}`} aria-label="Primary Navigation">
            <a href="#what-is" onClick={() => setMenuOpen(false)}>Overview</a>
            <a href="#why-needed" onClick={() => setMenuOpen(false)}>Why ProvenanceGuard</a>
            <a href="#how-it-works" onClick={() => setMenuOpen(false)}>How It Works</a>
            <a href="#features" onClick={() => setMenuOpen(false)}>Features</a>
            <a href="#security" onClick={() => setMenuOpen(false)}>Security</a>
            <a href="#login-portal" onClick={() => setMenuOpen(false)}>Login</a>
          </nav>

          <div className="pg-nav-cta">
            {authenticatedUser && onOpenDashboard ? (
              <>
                <span className="pg-session-pill">
                  Signed in: {authenticatedUser.full_name}
                </span>
                <button type="button" className="pg-btn pg-btn-primary" onClick={onOpenDashboard}>
                  Open Dashboard
                </button>
              </>
            ) : (
              <button type="button" className="pg-btn pg-btn-primary" onClick={onGetStarted}>
                Get Started
              </button>
            )}
          </div>

          <button
            type="button"
            className="pg-mobile-toggle"
            aria-label="Toggle navigation menu"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            {menuOpen ? "Close" : "Menu"}
          </button>
        </div>
      </header>

      <main id="top">
        {/* Hero */}
        <section className="pg-hero">
          <div className="pg-hero-orb-1" aria-hidden="true" />
          <div className="pg-hero-orb-2" aria-hidden="true" />
          <svg
            className="pg-hero-wave"
            viewBox="0 0 1440 80"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <path
              d="M0,40 C360,88 1080,-8 1440,42 L1440,80 L0,80 Z"
              fill="#FFFFFF"
            />
          </svg>

          <div className="pg-container pg-hero-inner">
            <div>
              <div className="pg-pill-badge">VERIFY &bull; TRUST &bull; PROTECT</div>
              <h1>Secure Your Documents. Prove Every Action.</h1>
              <p className="pg-hero-lead">
                ProvenanceGuard is a secure document distribution and provenance platform that
                protects sensitive information through encryption, recipient-specific access,
                forensic watermarking and verifiable activity records.
              </p>
              <div className="pg-hero-actions">
                <button type="button" className="pg-btn pg-btn-primary" onClick={onGetStarted}>
                  {authenticatedUser ? "Go to My Dashboard" : "Get Started"}
                </button>
                <a href="#features" className="pg-btn pg-btn-outline">
                  Explore Features
                </a>
              </div>
              <div className="pg-hero-trust">
                <span className="pg-trust-chip">AES-256-GCM</span>
                <span className="pg-trust-chip">X25519 Key Envelopes</span>
                <span className="pg-trust-chip">Forensic Watermarking</span>
                <span className="pg-trust-chip">Hash-Chain Ledger</span>
              </div>
            </div>

            <div className="pg-hero-visual-wrap" aria-hidden="true">
              <div className="pg-float-chip pg-float-chip-top">
                <span>&#10003; SHA-256 Integrity Verified</span>
              </div>
              <div className="pg-hero-visual">
                <svg viewBox="0 0 420 310" width="100%" fill="none" xmlns="http://www.w3.org/2000/svg">
                  <rect x="16" y="16" width="388" height="278" rx="18" fill="#FFFFFF" stroke="#B9DCFF" strokeWidth="2" />
                  <rect x="34" y="34" width="210" height="14" rx="7" fill="#DBEAFE" />
                  <rect x="34" y="58" width="140" height="10" rx="5" fill="#EFF6FF" />

                  <rect x="34" y="90" width="190" height="176" rx="14" fill="#F0F7FF" stroke="#4A90E2" strokeWidth="1.5" />
                  <path d="M74 118h70l24 24v78a8 8 0 0 1-8 8H74a8 8 0 0 1-8-8v-94a8 8 0 0 1 8-8Z" fill="#FFFFFF" stroke="#155EEF" strokeWidth="2" />
                  <path d="M144 118v24h24" stroke="#155EEF" strokeWidth="2" />
                  <rect x="82" y="156" width="66" height="8" rx="4" fill="#B9DCFF" />
                  <rect x="82" y="172" width="52" height="8" rx="4" fill="#DBEAFE" />
                  <rect x="82" y="188" width="60" height="8" rx="4" fill="#DBEAFE" />

                  <rect x="242" y="90" width="144" height="82" rx="14" fill="url(#pgCardGrad)" />
                  <circle cx="272" cy="131" r="16" fill="#FFFFFF" fillOpacity="0.22" />
                  <path d="M266 131l4 4 8-8" stroke="#FFFFFF" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
                  <rect x="298" y="116" width="70" height="9" rx="4.5" fill="#FFFFFF" />
                  <rect x="298" y="133" width="54" height="7" rx="3.5" fill="#B9DCFF" />

                  <rect x="242" y="184" width="144" height="82" rx="14" fill="#E6F2FF" stroke="#4A90E2" strokeWidth="1.5" />
                  <rect x="260" y="204" width="108" height="10" rx="5" fill="#155EEF" />
                  <rect x="260" y="222" width="88" height="8" rx="4" fill="#4A90E2" />
                  <rect x="260" y="238" width="68" height="8" rx="4" fill="#B9DCFF" />
                  <defs>
                    <linearGradient id="pgCardGrad" x1="242" y1="90" x2="386" y2="172" gradientUnits="userSpaceOnUse">
                      <stop stopColor="#155EEF" />
                      <stop offset="1" stopColor="#4A90E2" />
                    </linearGradient>
                  </defs>
                </svg>
              </div>
              <div className="pg-float-chip pg-float-chip-bottom">
                <span>AES-256-GCM &bull; Watermark Active</span>
              </div>
            </div>
          </div>
        </section>

        {/* What Is ProvenanceGuard */}
        <section id="what-is" className="pg-section">
          <div className="pg-container">
            <div className="pg-section-head">
              <span className="pg-eyebrow">Platform Overview</span>
              <h2>What Is ProvenanceGuard?</h2>
              <p>
                ProvenanceGuard helps organizations securely distribute documents, control recipient
                access, verify document integrity, and investigate unauthorized sharing—all backed
                by verifiable cryptographic provenance.
              </p>
            </div>
            <div className="pg-grid-4">
              <article className="pg-card">
                <div className="pg-icon-box pg-icon-tint-0"><FeatureIcon name="lock" /></div>
                <h3>Secure Distribution</h3>
                <p>Files are encrypted with AES-256-GCM and wrapped per recipient before leaving the server.</p>
              </article>
              <article className="pg-card">
                <div className="pg-icon-box pg-icon-tint-1"><FeatureIcon name="key" /></div>
                <h3>Controlled Access</h3>
                <p>Only verified recipient keys within the organization can unwrap keys before UTC expiry.</p>
              </article>
              <article className="pg-card">
                <div className="pg-icon-box pg-icon-tint-2"><FeatureIcon name="check" /></div>
                <h3>Verifiable Integrity</h3>
                <p>SHA-256 hashes and hash-chain ledger blocks prove files remain authentic and untampered.</p>
              </article>
              <article className="pg-card">
                <div className="pg-icon-box pg-icon-tint-3"><FeatureIcon name="search" /></div>
                <h3>Leak Investigation</h3>
                <p>Recipient-specific forensic watermarks help trace suspected leaked documents or photos.</p>
              </article>
            </div>
          </div>
        </section>

        {/* Why Do We Need ProvenanceGuard */}
        <section id="why-needed" className="pg-section pg-section-ice">
          <div className="pg-container">
            <div className="pg-section-head">
              <span className="pg-eyebrow">Real-World Challenges</span>
              <h2>Why Do We Need ProvenanceGuard?</h2>
              <p>
                Traditional file sharing lacks cryptographic accountability. ProvenanceGuard solves
                the critical gaps organizations face when handling confidential documents.
              </p>
            </div>
            <div className="pg-problem-list">
              {PROBLEMS.map((item, idx) => (
                <article key={item.title} className="pg-problem-card">
                  <div
                    className={`pg-icon-box pg-icon-tint-${idx % 4}`}
                    style={{ flexShrink: 0, marginBottom: 0 }}
                  >
                    <FeatureIcon name="check" />
                  </div>
                  <div>
                    <h3 style={{ margin: "0 0 0.35rem", fontSize: "1.03rem" }}>{item.title}</h3>
                    <p style={{ margin: 0, fontSize: "0.92rem", lineHeight: 1.58, color: "var(--pg-muted)" }}>
                      {item.desc}
                    </p>
                  </div>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* How It Works */}
        <section id="how-it-works" className="pg-section">
          <div className="pg-container">
            <div className="pg-section-head">
              <span className="pg-eyebrow">End-to-End Lifecycle</span>
              <h2>How It Works</h2>
              <p>A clear five-step cryptographic workflow from document upload to leak attribution.</p>
            </div>
            <div className="pg-workflow">
              {WORKFLOW_STEPS.map((s) => (
                <article key={s.step} className="pg-step-card">
                  <div className="pg-step-num">{s.step}</div>
                  <h3>{s.title}</h3>
                  <p>{s.desc}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* Main Features */}
        <section id="features" className="pg-section pg-section-ice">
          <div className="pg-container">
            <div className="pg-section-head">
              <span className="pg-eyebrow">Capabilities</span>
              <h2>Main Features</h2>
              <p>
                Built for enterprise document protection, cryptographic verification, and forensic
                traceability.
              </p>
            </div>
            <div className="pg-grid-3">
              {FEATURES.map((feat, idx) => (
                <article key={feat.title} className="pg-card">
                  <div className={`pg-icon-box pg-icon-tint-${idx % 4}`}>
                    <FeatureIcon name={feat.icon} />
                  </div>
                  <h3>{feat.title}</h3>
                  <p>{feat.desc}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* Security, Transparency and Accountability */}
        <section id="security" className="pg-security-section">
          <div className="pg-security-glow" aria-hidden="true" />
          <div className="pg-container">
            <div className="pg-trust-box">
              <span className="pg-eyebrow">Enterprise Assurance</span>
              <h2 style={{ margin: "0 0 0.65rem", fontSize: "clamp(1.6rem, 3vw, 2.2rem)", color: "#FFFFFF" }}>
                Security, Transparency and Accountability
              </h2>
              <p style={{ margin: 0, color: "#E6F2FF", maxWidth: "740px", lineHeight: 1.65 }}>
                Every layer of ProvenanceGuard is designed to protect sensitive files while giving
                administrators verifiable auditability.
              </p>
              <div className="pg-trust-grid">
                <div className="pg-trust-item">
                  <span className="pg-check-badge">&#10003;</span>
                  <span>Documents are protected through authenticated AES-256-GCM encryption.</span>
                </div>
                <div className="pg-trust-item">
                  <span className="pg-check-badge">&#10003;</span>
                  <span>Recipient access is controlled with verified keys and UTC expiry limits.</span>
                </div>
                <div className="pg-trust-item">
                  <span className="pg-check-badge">&#10003;</span>
                  <span>Document integrity can be verified anytime using SHA-256 digests.</span>
                </div>
                <div className="pg-trust-item">
                  <span className="pg-check-badge">&#10003;</span>
                  <span>Recipient-specific forensic watermarks support leak investigations.</span>
                </div>
                <div className="pg-trust-item">
                  <span className="pg-check-badge">&#10003;</span>
                  <span>Distribution, decryption, and download activities can be audited.</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Login Section */}
        <section id="login-portal" className="pg-section pg-section-ice">
          <div className="pg-container">
            <div className="pg-section-head">
              <span className="pg-eyebrow">Access Portal</span>
              <h2>Get Started with ProvenanceGuard</h2>
              <p>
                {authenticatedUser
                  ? `You are currently signed in as ${authenticatedUser.full_name} (${authenticatedUser.role}). Continue to your dashboard or choose a role portal below.`
                  : "Choose your role to sign in to your organization's ProvenanceGuard workspace."}
              </p>
            </div>
            <div className="pg-grid-3">
              <article className="pg-login-card pg-login-admin">
                <div>
                  <span className="pg-role-tag pg-role-tag-admin">Platform Control</span>
                  <div className="pg-icon-box pg-icon-tint-2"><FeatureIcon name="check" /></div>
                  <h3 style={{ fontSize: "1.22rem", margin: "0 0 0.5rem" }}>Super Admin Login</h3>
                  <p style={{ margin: 0, color: "var(--pg-muted)", lineHeight: 1.6 }}>
                    View all registered organizations, manage organization Admins, inspect login
                    history, and audit platform-wide activity.
                  </p>
                </div>
                <div>
                  <button
                    type="button"
                    className="pg-btn pg-btn-primary"
                    onClick={onSelectSuperAdmin ?? onGetStarted}
                  >
                    Super Admin Login
                  </button>
                </div>
              </article>

              <article className="pg-login-card pg-login-admin">
                <div>
                  <span className="pg-role-tag pg-role-tag-admin">Organization Management</span>
                  <div className="pg-icon-box pg-icon-tint-0"><FeatureIcon name="lock" /></div>
                  <h3 style={{ fontSize: "1.22rem", margin: "0 0 0.5rem" }}>Organization Admin Login</h3>
                  <p style={{ margin: 0, color: "var(--pg-muted)", lineHeight: 1.6 }}>
                    Manage recipients, document encryption, expiry, access, and forensic leak
                    investigations for your organization.
                  </p>
                </div>
                <div>
                  <button type="button" className="pg-btn pg-btn-primary" onClick={onSelectOfficer}>
                    Organization Admin Login
                  </button>
                </div>
              </article>

              <article className="pg-login-card pg-login-recipient">
                <div>
                  <span className="pg-role-tag pg-role-tag-recipient">Authorized Document Access</span>
                  <div className="pg-icon-box pg-icon-tint-1"><FeatureIcon name="key" /></div>
                  <h3 style={{ fontSize: "1.22rem", margin: "0 0 0.5rem" }}>Recipient Login</h3>
                  <p style={{ margin: 0, color: "var(--pg-muted)", lineHeight: 1.6 }}>
                    Sign in with credentials assigned by your Organization Admin to verify, decrypt,
                    and manage authorized downloads.
                  </p>
                </div>
                <div>
                  <button type="button" className="pg-btn pg-btn-primary" onClick={onSelectRecipient}>
                    Recipient Login
                  </button>
                </div>
              </article>
            </div>
          </div>
        </section>
      </main>

      <footer className="pg-footer">
        <div className="pg-container">
          <div className="pg-footer-grid">
            <div>
              <div className="pg-brand" style={{ marginBottom: "0.75rem" }}>
                <BrandLogo size={36} />
                <div>
                  <div className="pg-brand-title">ProvenanceGuard</div>
                  <div className="pg-brand-tag">VERIFY &bull; TRUST &bull; PROTECT</div>
                </div>
              </div>
              <p style={{ margin: 0, fontSize: "0.9rem", lineHeight: 1.6, color: "var(--pg-muted)", maxWidth: "360px" }}>
                Enterprise document security, forensic watermarking, and verifiable provenance for
                modern organizations.
              </p>
            </div>

            <div>
              <h4>Navigation</h4>
              <ul>
                <li><a href="#what-is">Overview</a></li>
                <li><a href="#why-needed">Why ProvenanceGuard</a></li>
                <li><a href="#how-it-works">How It Works</a></li>
                <li><a href="#features">Main Features</a></li>
                <li><a href="#login-portal">Login Portal</a></li>
              </ul>
            </div>

            <div>
              <h4>Security &amp; Product</h4>
              <ul>
                <li>AES-256-GCM &amp; X25519</li>
                <li>SHA-256 &amp; Hash-Chain Ledger</li>
                <li>Forensic Watermarking</li>
                <li>Offline Sync &amp; PDF Reports</li>
              </ul>
            </div>
          </div>

          <div className="pg-footer-bottom">
            <span>&copy; {new Date().getFullYear()} ProvenanceGuard. All rights reserved.</span>
            <span>VERIFY &bull; TRUST &bull; PROTECT</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
