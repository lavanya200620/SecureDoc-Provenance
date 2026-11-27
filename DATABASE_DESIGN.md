# Database Design — Maritime ProvenanceGuard

## 1. Storage Strategy: SQLite First, PostgreSQL Ready

The backend uses **SQLAlchemy 2.0** with strict dialect-agnostic modeling so the application runs out-of-the-box on **SQLite** (local/vessel node) and transitions cleanly to **PostgreSQL** (centralized fleet/port server) via configuration (`DATABASE_URL`).

### Portability Rules Applied
- **Primary Keys**: String-serialized UUIDv4 (`CHAR(36)` in SQLite, native `UUID` or `CHAR(36)` via SQLAlchemy `Uuid` type in PostgreSQL).
- **Timestamps**: Timezone-aware UTC `DateTime(timezone=True)` stored consistently.
- **Structured Metadata**: SQLAlchemy `JSON` type (maps to `TEXT`/JSON1 in SQLite and `JSONB`/`JSON` in PostgreSQL).
- **SQLite Pragmas**: Enable `PRAGMA foreign_keys=ON` and `PRAGMA journal_mode=WAL` on SQLite connections for concurrency and referential integrity.
- **No Dialect-Specific SQL**: All queries use SQLAlchemy Core/ORM constructs; migrations will be managed via Alembic.

---

## 2. Logical Entity-Relationship Overview

```text
users (1) ──────< (N) user_keys
  │
  ├──────< (N) documents (created_by)
  │              │
  │              ├──────< (N) document_key_wraps (recipient_id)
  │              │
  │              └──────< (N) provenance_events (document_id)
  │
  └──────< (N) sync_cursors (user_id, device_id)
```

---

## 3. Core Tables (Planned Schema)

### 3.1 `users`
Stores authenticated actors and their system role.
- `id` (UUID, PK)
- `username` (String(100), Unique, Not Null)
- `email` (String(255), Unique, Not Null)
- `full_name` (String(255), Not Null)
- `role` (Enum: `MAIN_OFFICER` | `AUTHORIZED_RECIPIENT`, Not Null)
- `password_hash` (String(255), Not Null — Argon2id)
- `is_active` (Boolean, Default True)
- `created_at`, `updated_at` (UTC DateTime)

### 3.2 `user_keys`
Stores public cryptographic identities for signature verification and key wrapping.
- `id` (UUID, PK)
- `user_id` (UUID, FK -> `users.id`, Indexed)
- `signing_public_key` (String(128), Not Null — Base64 Ed25519)
- `encryption_public_key` (String(128), Not Null — Base64 X25519)
- `key_fingerprint` (String(64), Unique, Not Null — SHA-256 of public keys)
- `revoked_at` (UTC DateTime, Nullable)
- `created_at` (UTC DateTime)

### 3.3 `documents`
Stores immutable metadata and encrypted blob references for maritime documents.
- `id` (UUID, PK)
- `title` (String(255), Not Null)
- `document_type` (String(64), Not Null — e.g., `BILL_OF_LADING`, `CREW_MANIFEST`, `PORT_CLEARANCE`)
- `vessel_imo` (String(32), Nullable)
- `voyage_ref` (String(64), Nullable)
- `content_hash` (String(64), Not Null — SHA-256 of plaintext)
- `encrypted_blob_path` (String(512), Not Null)
- `encryption_nonce` (String(64), Not Null — Base64 AES-GCM nonce)
- `created_by` (UUID, FK -> `users.id`, Not Null)
- `current_custodian_id` (UUID, FK -> `users.id`, Not Null)
- `status` (Enum: `ISSUED` | `IN_TRANSIT` | `ACKNOWLEDGED` | `REVOKED`, Not Null)
- `created_at`, `updated_at` (UTC DateTime)

### 3.4 `document_key_wraps`
Stores per-recipient wrapped Data Encryption Keys (DEKs) so only authorized recipients can decrypt a document.
- `id` (UUID, PK)
- `document_id` (UUID, FK -> `documents.id`, Indexed)
- `recipient_id` (UUID, FK -> `users.id`, Indexed)
- `wrapped_dek` (Text, Not Null — AES-GCM / X25519 wrapped key)
- `ephemeral_public_key` (String(128), Not Null)
- `wrap_nonce` (String(64), Not Null)
- `created_at` (UTC DateTime)
- Unique constraint on `(document_id, recipient_id)`

### 3.5 `provenance_events`
Append-only, hash-chained ledger of every document lifecycle and custody action.
- `id` (UUID, PK)
- `document_id` (UUID, FK -> `documents.id`, Indexed)
- `sequence_no` (Integer, Not Null)
- `event_type` (Enum: `CREATED` | `TRANSFERRED` | `ACKNOWLEDGED` | `VERIFIED` | `REVOKED`, Not Null)
- `actor_id` (UUID, FK -> `users.id`, Not Null)
- `target_user_id` (UUID, FK -> `users.id`, Nullable)
- `payload_json` (JSON, Not Null)
- `prev_event_hash` (String(64), Nullable — null only for `sequence_no = 1`)
- `event_hash` (String(64), Unique, Not Null — SHA-256 of canonical event + `prev_event_hash`)
- `actor_signature` (String(128), Not Null — Ed25519 signature over `event_hash`)
- `idempotency_key` (String(64), Unique, Not Null — prevents duplicate offline syncs)
- `occurred_at` (UTC DateTime, Not Null — client-recorded timestamp)
- `synced_at` (UTC DateTime, Not Null — server receipt timestamp)
- Unique constraint on `(document_id, sequence_no)`

### 3.6 `sync_cursors`
Tracks per-device delta synchronization state.
- `id` (UUID, PK)
- `user_id` (UUID, FK -> `users.id`, Indexed)
- `device_id` (String(128), Not Null)
- `last_pulled_at` (UTC DateTime, Not Null)
- `updated_at` (UTC DateTime, Not Null)
- Unique constraint on `(user_id, device_id)`

---

## 4. Client-Side Offline Storage (Web & Android)

- **Web**: IndexedDB (`provenance_guard_offline`) with object stores for `documents`, `encrypted_blobs`, `provenance_events`, `sync_outbox`, and `key_material`.
- **Android**: Capacitor SQLite plugin mirroring the same logical stores, with private keys protected by Android Keystore.

---

## 5. Future PostgreSQL Migration Path

1. Update `DATABASE_URL` in `.env` from `sqlite:///./provenance_guard.db` to `postgresql+psycopg://user:pass@host:5432/provenance_guard`.
2. Install `psycopg[binary]` in `backend/requirements.txt`.
3. Run Alembic migrations (`alembic upgrade head`) against the PostgreSQL instance.
4. No application repository or service code changes required.
