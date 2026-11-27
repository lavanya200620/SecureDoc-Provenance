# Maritime ProvenanceGuard

**Maritime ProvenanceGuard** is an offline-first, cryptographically verifiable document provenance, forensic watermarking, and chain-of-custody platform for maritime operations. It enables **Main Officers** (`ADMIN`) and **Authorized Recipients** (`RECIPIENT`) to issue, watermark, encrypt, distribute, verify, and audit sensitive maritime documents across a responsive web app and a Capacitor Android application.

---

## Implemented Features (Phases 1–12)

- **Authentication & Role Separation**: Argon2id password hashing, JWT session tracking with server-side revocation, no public registration, one-time temporary recipient enrollment credentials, and sliding-window login rate limiting.
- **Document Storage & Integrity**: Admin-only multipart upload (PDF, DOC/DOCX, TXT, JPG/JPEG, PNG, XLS/XLSX, PPT/PPTX, ZIP), magic-byte content validation, path-traversal protection, and SHA-256 hashing.
- **AES-256-GCM Encryption & Multi-Recipient Key Envelopes**: Per-document 256-bit DEK and 96-bit nonce with AAD, wrapped per recipient via ephemeral `X25519` + `HKDF-SHA256` + `AES-256-GCM`. Plaintext is zero-overwritten and unlinked after encryption.
- **Digital Signatures & Attribution**: Officer `Ed25519` signed distribution manifests, device-bound recipient `Ed25519` Proof-of-Possession key registration, and monotonic-sequence signed decryption receipts.
- **Immutable Provenance Ledger & Trusted Checkpoint**: `SHA-256` hash-chained ledger blocks anchored to an external `HMAC-SHA256` checkpoint (`ExternalWitnessAdapter` interface + `HttpExternalWitnessAdapter` + `LocalDevWitnessAdapter`).
- **Forensic Watermarking & Leak Investigation**: Recipient-specific `HMAC-SHA256` forensic watermarks for PDF, PNG, and JPEG; admin-only leak investigation module with structured report export.
- **Offline-First Android/Web Client & Disaster Recovery**: Encrypted package caching (`@capacitor-community/sqlite` on Android, IndexedDB on web), `KeystoreBridgePlugin` (`AndroidKeyStore`) / WebCrypto non-extractable key vault, durable receipt sync with exponential backoff, and PBKDF2 + AES-256-GCM encrypted backup/restore.
- **Comprehensive Verification & Audit Exports**: Unified 12-check verification engine with canonical `evidence_sha256` and JSON, CSV, and ReportLab PDF exports.

---

## Repository Structure

```text
SecureDoc-Provenance/
├── backend/                 # Python FastAPI backend, Alembic migrations, crypto & ledger services
├── frontend/                # React 19 + TypeScript + Vite web/PWA & Vitest offline tests
├── mobile/                  # Capacitor 7 Android project & KeystoreBridgePlugin.java
├── ARCHITECTURE.md          # System & cryptographic architecture
├── DATABASE_DESIGN.md       # SQLite schema & PostgreSQL migration design
├── DEPLOYMENT.md            # Setup, production, HTTPS, Android & troubleshooting guide
├── SECURITY_AUDIT_REPORT.md # Phase 11/12 security audit findings & status
├── SIH_DEMONSTRATION.md     # SIH presentation & 9-step live demo script
└── FINAL_PROJECT_STATUS.md  # Complete 12-phase status & readiness summary
```

---

## Quickstart & Test Commands

See [DEPLOYMENT.md](./DEPLOYMENT.md) for full production, PostgreSQL, HTTPS, and Android instructions.

### Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
python -m app.scripts.bootstrap_admin --username main_officer --full-name "Main Officer"
uvicorn app.main:app --reload --port 8000
```

### Frontend & Offline Tests
```bash
cd frontend
npm install
npm run dev      # Dev server: http://localhost:5173
npm run build    # TypeScript check + production bundle
npm test         # Vitest offline & sync/backup test suite
```

### Backend Tests
```bash
cd backend
pytest -v
```

### Android Sync (Capacitor)
```bash
cd frontend && npm run build
cd ../mobile && npm install && npx cap sync android
# Requires Java JDK 17+ & Android SDK:
cd android && ./gradlew assembleDebug
```

---

## Security Considerations & Known Limitations
- **Android Build/Device Verification**: Native `KeystoreBridgePlugin.java` and `CapacitorSQLite` have been synced into `mobile/android`, but Gradle APK compilation and on-device testing require Java JDK 17+ and Android SDK (not installed on this host).
- **External Witness**: `LocalDevWitnessAdapter` is for local development only; production deployments must configure `EXTERNAL_WITNESS_URL` / `EXTERNAL_WITNESS_TOKEN` against an independent remote witness.
- **Multi-Worker Rate Limiting**: The built-in `SlidingWindowRateLimiter` is in-memory per process; multi-worker production deployments must enforce rate limiting via Redis or an API gateway.
- **Offline Revocation & Watermark Scope**: Disconnected devices cannot detect server revocations until reconnecting; structural watermarks (PDF/PNG/JPEG) do not survive screenshots or print/scan cycles.
