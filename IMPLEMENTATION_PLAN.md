# Implementation Plan — Maritime ProvenanceGuard

## Phase 0: Project Initialization & Foundation (Current Phase)
- [x] Create complete repository folder structure (`backend/`, `frontend/`, `mobile/`).
- [x] Author architectural, database, and roadmap documentation (`README.md`, `ARCHITECTURE.md`, `DATABASE_DESIGN.md`, `IMPLEMENTATION_PLAN.md`).
- [x] Configure `.gitignore`.
- [x] Set up minimal FastAPI backend skeleton with `/health` endpoint and SQLAlchemy SQLite/PostgreSQL-ready configuration.
- [x] Set up minimal React + TypeScript + Vite frontend skeleton with responsive layout shell.
- [x] Verify both backend and frontend start cleanly.

## Phase 1: Database Models, Migrations & Identity/Auth
- Implement SQLAlchemy ORM models (`User`, `UserKey`, `Document`, `DocumentKeyWrap`, `ProvenanceEvent`, `SyncCursor`).
- Configure Alembic for SQLite and PostgreSQL-compatible migrations.
- Implement JWT authentication, Argon2id password hashing, and role-based access dependencies (`MAIN_OFFICER`, `AUTHORIZED_RECIPIENT`).
- Implement user keypair registration & public key directory endpoints.

## Phase 2: Cryptographic Services (Backend & Frontend)
- Backend `CryptoService` using `cryptography`:
  - Ed25519 signature verification for provenance events.
  - SHA-256 canonical event hashing and hash-chain validation.
  - AES-256-GCM + X25519 key wrapping helpers.
- Frontend `crypto` module:
  - Client-side key generation/storage, Ed25519 signing, AES-256-GCM encryption/decryption, and offline chain verification.

## Phase 3: Document & Provenance Core Workflows
- Main Officer document creation, encryption, key wrapping for Authorized Recipients, and genesis provenance event creation.
- Custody transfer workflow and Authorized Recipient acknowledgment workflow.
- Encrypted blob upload/download endpoints with integrity checks.

## Phase 4: Offline-First Storage & Synchronization Engine
- Frontend IndexedDB offline store and `sync_outbox` queue with UUIDv4 idempotency keys.
- Backend `POST /api/v1/sync/push` and `GET /api/v1/sync/pull` endpoints with conflict detection and cursor tracking.
- Network status detection, automatic background retry, and manual sync controls in UI.

## Phase 5: Responsive Web UI & Android Mobile Packaging
- Build Main Officer Dashboard and Authorized Recipient Portal with mobile-first responsive design.
- Add PWA manifest and Service Worker for offline web asset caching.
- Integrate Capacitor (`mobile/capacitor.config.ts`) for Android APK build, native secure storage, and offline SQLite persistence.

## Phase 6: Security Hardening & End-to-End Verification
- Unit and integration tests for crypto verification, tamper detection, role enforcement, and offline sync conflict resolution.
- Security review of key handling, nonce uniqueness, and SQLite/PostgreSQL parity.
