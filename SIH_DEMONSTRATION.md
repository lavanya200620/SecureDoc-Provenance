# Maritime ProvenanceGuard — SIH Demonstration Package

## 1. Project Overview & Problem Statement
- **Problem**: Maritime operations exchange sensitive documents (Bills of Lading, Crew Manifests, Port Clearances, Inspection Logs) across vessels and port authorities over intermittent or disconnected networks. Traditional portals fail offline, lack end-to-end cryptographic custody attribution, and cannot trace leaked copies back to a specific distributed recipient copy.
- **Proposed Solution**: **Maritime ProvenanceGuard** is an offline-first, cryptographically verifiable document provenance platform combining **AES-256-GCM** encryption, **X25519 + HKDF-SHA256** multi-recipient key envelopes, **Ed25519** digital signatures (officer manifests & device-bound recipient receipts), **HMAC-SHA256** forensic watermarking, and an immutable **SHA-256** hash-chained provenance ledger anchored to an external **HMAC-SHA256** checkpoint.

---

## 2. Technology Stack & Security Architecture
- **Backend**: Python 3.14, FastAPI, SQLAlchemy 2.0, Alembic, SQLite (PostgreSQL-ready), `cryptography`, `argon2-cffi`, `PyJWT`, `reportlab`.
- **Frontend & Mobile**: React 19, TypeScript, Vite, `@noble/curves` (Ed25519/X25519), `@noble/hashes` (HKDF/SHA-256), WebCrypto AES-GCM, IndexedDB, Capacitor 7 Android (`@capacitor-community/sqlite`, `@capacitor/network`, custom `KeystoreBridgePlugin`).

---

## 3. Live Demonstration Script (Synthetic Demo Data Only)

> **Demo Prerequisites**: Backend running on `http://127.0.0.1:8000`, frontend running on `http://localhost:5173`. Use synthetic demo credentials created via `bootstrap_admin` (never real credentials).

1. **Officer Login**: Open `/login/officer`, sign in as `main_officer`. Show role separation (no public `/register`).
2. **Recipient Creation & Enrollment**: Create recipient `Capt. Demo Alpha` (`RCP-DEMO-01`), copy the one-time temporary credential. In a separate browser/incognito window, open `/enroll`, complete enrollment, and click **Generate & Register Device Keypair** (Ed25519 Proof-of-Possession).
3. **Document Upload & Integrity Hash**: Upload synthetic `demo_port_clearance.pdf` (`Title: MV Horizon Port Clearance`). Point out the generated `DOC-...` ID and original `SHA-256` hash.
4. **Watermarking, Encryption & Signed Manifest**: Open document details, select `RCP-DEMO-01`, and click **Encrypt & Distribute Document**. Show AES-256-GCM state, `PDF-COMMENT-HMAC-SHA256-V1` watermark record, and **Verify Manifest Signature** (`OFFICER SIGNATURE VALID`).
5. **Recipient Decryption & Receipt**: In the recipient window, click **Download for Offline** -> **Decrypt Offline** (or **Decrypt & Sign Receipt**). Show derivative & original SHA-256 verification and the signed Ed25519 receipt (`SYNCED_VERIFIED` when online, `QUEUED_OFFLINE` when offline).
6. **Offline Demonstration (Web DevTools Offline / Airplane Mode)**: Toggle browser DevTools **Offline**, reopen cached document, decrypt locally without network, and show receipt queued as `QUEUED_OFFLINE`; toggle back online and click **Sync / Retry Now**.
7. **Immutable Ledger Verification**: In Officer Dashboard -> **Immutable Provenance Ledger**, click **Verify Ledger Integrity** and show all blocks & external HMAC checkpoint passing.
8. **Leak Investigation**: Download the recipient's decrypted PDF, rename it to `leaked_copy.pdf`, and upload it in **Forensic Leak Investigation**. Show `MATCH_FOUND` -> `RCP-DEMO-01` + attribution disclaimer.
9. **Comprehensive Verification Report Export**: In **Document Verification & Evidence Reports**, click **Verify & Generate Report** and export **JSON**, **CSV**, and **PDF**, noting `evidence_sha256` recalculability.

### Fallback Plan (If Live Network or Android Device Is Unavailable)
- Run the local Vite + FastAPI stack on `127.0.0.1` (zero external internet required).
- Demonstrate offline operation using browser DevTools **Network -> Offline** mode (exercises the exact IndexedDB encrypted cache, WebCrypto vault, offline decryption, and durable `QUEUED_OFFLINE` receipt queue).
- Run `pytest -v` (20 backend tests) and `npm test` (2 Vitest offline/sync suites) live to prove cryptographic, tamper-detection, and offline sync behavior.
