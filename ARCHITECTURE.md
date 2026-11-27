# System Architecture — Maritime ProvenanceGuard

## 1. Architectural Goals
Maritime ProvenanceGuard is designed for high-assurance document integrity, confidentiality, and chain-of-custody tracking in maritime environments characterized by intermittent, low-bandwidth, or completely disconnected satellite/port networks.

Core design principles:
1. **Offline-First Operation**: Clients must be able to view authorized documents, verify cryptographic signatures and provenance chains, and record signed custody actions without network access.
2. **Zero-Trust Provenance**: Every document state transition is backed by a verifiable digital signature (Ed25519) and linked to the preceding event hash (hash chain).
3. **Confidentiality at Rest & in Transit**: Documents are encrypted with AES-256-GCM using per-document Data Encryption Keys (DEKs), wrapped for authorized recipients.
4. **Single Codebase Cross-Platform UI**: A responsive React + TypeScript application serves desktop/tablet browsers and packages cleanly into an Android app via Capacitor.
5. **Database Portability**: SQLAlchemy 2.0 ORM models target SQLite for local/edge deployments and PostgreSQL for centralized fleet/port deployments.

---

## 2. High-Level System Topology

```text
+-------------------------------------------------------------------+
|                   Client Tier (Web & Android)                     |
|  +-------------------------------------------------------------+  |
|  |         React + TypeScript Responsive UI (Vite)             |  |
|  |   [Main Officer Workspace]   [Authorized Recipient Portal]  |  |
|  +-------------------------------------------------------------+  |
|  |   Client Crypto Service (WebCrypto / Ed25519 / AES-GCM)     |  |
|  |   Offline Sync Engine (Outbox Queue + Idempotency Keys)     |  |
|  |   Local Encrypted Storage (IndexedDB / Capacitor SQLite)    |  |
|  +-------------------------------------------------------------+  |
+---------------------------------+---------------------------------+
                                  | HTTPS (REST + JSON + Encrypted Blobs)
                                  | Intermittent / Deferred Sync
+---------------------------------v---------------------------------+
|                   Backend Tier (Python FastAPI)                   |
|  +-------------------------------------------------------------+  |
|  |  API Layer (/api/v1): Auth, Documents, Custody, Sync        |  |
|  +-------------------------------------------------------------+  |
|  |  Service Layer:                                             |  |
|  |   - Provenance Service (Hash-chain & signature verification)|  |
|  |   - Crypto Service (PyCA cryptography: Ed25519, X25519, GCM)|  |
|  |   - Sync Service (Idempotent batch ingestion & delta pull)  |  |
|  +-------------------------------------------------------------+  |
|  |  Persistence Layer (SQLAlchemy 2.0)                         |  |
|  |   - Local SQLite (WAL mode)  --->  Future PostgreSQL        |  |
|  |   - Encrypted Document Blob Store                           |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
```

---

## 3. Roles & Trust Model

### 3.1 Main Officer (`MAIN_OFFICER`)
- Authorized to register vessels/voyages, upload/create maritime documents, compute canonical SHA-256 digests, sign provenance genesis events, encrypt document payloads, and assign Authorized Recipients.
- Can revoke or supersede documents by appending signed revocation/amendment events (never mutating historical ledger records).

### 3.2 Authorized Recipient (`AUTHORIZED_RECIPIENT`)
- Can access only documents explicitly shared with their identity (via wrapped DEK).
- Can verify the entire provenance chain offline using cached/pinned public keys.
- Can sign **custody acknowledgment** or **receipt verification** events while offline, queued for synchronization.

---

## 4. Cryptographic Architecture (No Dummy Implementations)

All cryptographic operations use vetted, standard primitives:
- **Hashing**: `SHA-256` for document content digests (`content_hash`) and provenance event chaining (`prev_event_hash` -> `event_hash`).
- **Digital Signatures**: `Ed25519` for user identity keys and signing every provenance event (`actor_signature`).
- **Symmetric Encryption**: `AES-256-GCM` with unique 96-bit nonces per encryption operation for document payloads and offline local cache encryption.
- **Key Exchange / Key Wrapping**: `X25519` (ECDH) + `HKDF-SHA256` to derive a Key Encryption Key (KEK) for wrapping per-document `DEK`s for each Authorized Recipient.
- **Password & Local Key Protection**: `Argon2id` (server-side password hashing) and `PBKDF2-HMAC-SHA256` / `Argon2id` + OS keystore (Android Keystore via Capacitor / WebCrypto non-extractable keys where supported) for protecting private keys at rest.

---

## 5. Offline-First & Synchronization Architecture

1. **Local Read Cache**:
   - Authorized documents (encrypted blobs + wrapped DEKs + verified provenance chain) are stored locally in IndexedDB (Web) or SQLite (Android).
2. **Offline Outbox Queue**:
   - Actions performed offline (e.g., recipient receipt acknowledgment, officer document issuance) are written as signed events to a local `sync_outbox` table with a client-generated UUIDv4 `idempotency_key`.
3. **Deterministic Sync Protocol**:
   - On reconnect, client sends `POST /api/v1/sync/push` with queued signed events.
   - Server verifies each event's signature, role authorization, and `prev_event_hash` continuity before committing.
   - Client calls `GET /api/v1/sync/pull?since=<cursor>` to retrieve new documents, key wraps, and provenance events.
4. **Conflict Handling**:
   - Provenance events are append-only. Duplicate submissions with the same `idempotency_key` are safely deduplicated.
   - Conflicting state transitions (e.g., two incompatible custody claims on the same `prev_event_hash`) are rejected with `409 Conflict` and surfaced to the Main Officer for resolution.

---

## 6. Responsive Web & Android Mobile Strategy

- **Web**: React 18 + TypeScript + Vite with responsive CSS/layout breakpoints for desktop bridge displays, tablets, and phones. Service Worker / PWA manifest enables offline app shell loading.
- **Android**: Capacitor wraps the compiled `frontend/dist` bundle into an Android WebView project (`mobile/capacitor.config.ts`). Native plugins (planned in later phases) provide hardware-backed keystore access, SQLite storage, and filesystem blob caching.
