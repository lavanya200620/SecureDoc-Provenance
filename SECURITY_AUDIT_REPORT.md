# Security Audit Report — Maritime ProvenanceGuard (Phase 11)

**Audit Date:** 2026-11-27  
**Scope:** Phases 1–10 (FastAPI Backend, React/TypeScript Frontend, Capacitor Android Project, Cryptographic Services, Provenance Ledger, Offline Storage, Sync, Backup/Restore, Verification Reports).

---

## 1. Security Findings & Remediation Summary

| ID | Severity | Finding | Status | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **AUD-01** | **HIGH** | Missing brute-force / login rate limiting on `/api/v1/auth/*` | **FIXED** | Added `SlidingWindowRateLimiter` (`backend/app/core/rate_limit.py`) enforcing `429 Too Many Requests` + `Retry-After` on `/admin/login`, `/recipient/login`, and `/recipient/enroll`. |
| **AUD-02** | **MEDIUM** | Ephemeral default secrets & `debug=True` allowed when `APP_ENV=production` | **FIXED** | Added `Settings.validate_production_settings()` in `backend/app/core/config.py` (invoked on startup in `main.py`) to fail fast if `DEBUG=true` or required `>=32`-char secrets are missing in production. |
| **AUD-03** | **MEDIUM** | Overly broad CORS methods/headers (`*`) & missing HTTP security headers | **FIXED** | Restricted CORS to `GET, POST, PATCH, DELETE, OPTIONS` and `Authorization, Content-Type`; added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Cache-Control: no-store` on `/auth` and `/package`. |
| **AUD-04** | **MEDIUM** | Phase 10 `overall_status` returned `VERIFIED` when lifecycle evidence (`distribution_manifest_signature` or `decryption_receipt_signatures`) was `NOT_AVAILABLE` | **FIXED** | Updated `verification_service.py` so missing critical lifecycle evidence yields `WARNING` rather than `VERIFIED`. |
| **AUD-05** | **HIGH (Blocker)** | Android APK build & on-device `AndroidKeyStore` / SQLite testing not executed | **OPEN (Env)** | Java JDK, `adb`, and Android SDK are not installed on this Windows host; native Java code (`KeystoreBridgePlugin.java`) was reviewed statically only. Build instructions added in `DEPLOYMENT.md`. |
| **AUD-06** | **MEDIUM** | Local dev witness (`LocalDevWitnessAdapter` + `ledger_checkpoint.json`) resides on same host as SQLite DB | **ADAPTER READY / CONFIG REQUIRED** | Added `HttpExternalWitnessAdapter` (`EXTERNAL_WITNESS_URL` / `EXTERNAL_WITNESS_TOKEN`) in `witness_adapter.py`; production must point to an independent remote witness service. |
| **AUD-07** | **LOW** | In-memory rate limiter is per-process | **INTERFACE READY / CONFIG REQUIRED** | Documented `RateLimiterBackend` interface and `REDIS_URL` in `.env.production.example`; multi-worker production requires Redis or API gateway enforcement. |

---

## 2. Cryptographic & Integrity Review

- **Password Hashing**: `Argon2id` (`argon2-cffi`, `time_cost=3, memory_cost=65536, parallelism=2`).
- **Document Encryption**: Fresh CSPRNG 256-bit DEK (`os.urandom(32)`) and 96-bit nonce (`os.urandom(12)`) per encryption with `AES-256-GCM` and canonical JSON AAD. Plaintext files are zero-overwritten and unlinked after encryption.
- **Key Wrapping**: Ephemeral `X25519` ECDH + `HKDF-SHA256` + `AES-256-GCM` with `envelope_aad` binding `document_id`, `document_code`, and `recipient_id`.
- **Digital Signatures**: `Ed25519` for Officer Distribution Manifests, Proof-of-Possession (`KEY_REGISTER:...`) device-bound key registration, and Recipient Decryption Receipts.
- **Forensic Watermarking**: `HMAC-SHA256` authenticated tokens (`MPGWM1.<b64>.<mac>`) embedded in PDF comments, PNG `tEXt` chunks, and JPEG `COM` markers; unsupported formats preserved unmodified (`UNAVAILABLE`).
- **Provenance Ledger & Checkpoint**: `SHA-256` hash-chained blocks serialized with `_ledger_write_lock` + unique `event_ref` constraints, anchored to an external `HMAC-SHA256` checkpoint file.
- **Backup & Restore**: `PBKDF2-HMAC-SHA256` (100,000 iterations) + `AES-256-GCM` with AAD (`MPG-OFFLINE-BACKUP-V1`); private keys excluded; sequence counters cannot roll back.
- **Secret Hygiene**: `npm audit --omit=dev` reported `0 vulnerabilities`; `.gitignore` excludes `.env`, `*.db`, `*.sqlite*`, `*.pem`, `*.key`, `backend/storage/`.

---

## 3. Regression & Test Summary

- **Passed**:
  - Backend `pytest -v`: **20 passed** (`10.90s`) — covering auth, role separation, rate limiting, SQLi, uploads, AES-GCM encryption/decryption, Ed25519 manifests/PoP/receipts, batch sync/conflicts, watermarking/investigations, ledger tampering, verification reports (JSON/CSV/PDF), and full E2E lifecycle.
  - Frontend `tsc -b && vite build`: **Passed** (`73 modules transformed`).
  - Frontend `vitest run`: **2 passed** (`offline.test.ts`, `syncAndBackup.test.ts`).
  - Capacitor `npx cap sync android`: **Passed**.
- **Blocked / Not Executed**:
  - Android Gradle APK build (`./gradlew assembleDebug`) and emulator/physical-device tests (`KeystoreBridgePlugin`, `@capacitor-community/sqlite` on Android) — **blocked** because Java JDK and Android SDK are not installed on this host.

---

## 4. Production Readiness Assessment

**Not yet production-ready for Android/multi-node deployment** until:
1. Android APK is compiled and tested on an Android emulator/device with `KeystoreBridgePlugin` and `CapacitorSQLite` verified end-to-end.
2. `ExternalWitnessAdapter` is implemented against an independent remote witness service, and persistent `APP_ENV=production` secrets + HTTPS reverse proxy are configured.
