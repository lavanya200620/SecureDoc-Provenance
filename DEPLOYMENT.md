# Deployment & Operations Guide — Maritime ProvenanceGuard

## 1. Prerequisites
- **Python**: 3.11+ (tested on Python 3.14)
- **Node.js**: 20+ (tested on Node 24) and npm 10+
- **Database**: SQLite (built-in, default) or PostgreSQL 15+ (with `psycopg[binary]`)
- **Android Builds (Optional)**: Java JDK 17+, Android SDK (API 34/35), and Android Studio / `adb`

---

## 2. Backend Setup & Database Migrations

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Run Alembic migrations to initialize or upgrade the database schema:
```bash
alembic upgrade head
```

### Initial Main Officer (Administrator) Onboarding
There is **no public registration**. Create the initial Main Officer via CLI:
```bash
python -m app.scripts.bootstrap_admin --username main_officer --full-name "Main Officer"
```
(You will be prompted securely for a password of at least 10 characters.)

Start the API server (development):
```bash
uvicorn app.main:app --reload --port 8000
```

---

## 3. Frontend Setup & Production Build

```bash
cd frontend
npm install
npm run dev      # Development server on http://localhost:5173
npm run build    # TypeScript check + Vite production bundle in frontend/dist/
npm test         # Vitest offline & sync test suite
```

---

## 4. Production Environment & HTTPS Configuration

1. Copy `backend/.env.production.example` to `backend/.env`.
2. Set `APP_ENV=production` and `DEBUG=false`.
3. Generate four independent 64-hex-char secrets (`JWT_SECRET_KEY`, `KEY_ENCRYPTION_SECRET`, `CHECKPOINT_HMAC_SECRET`, `WATERMARK_HMAC_SECRET`) via `python -c "import secrets; print(secrets.token_hex(32))"`.
4. Configure `DATABASE_URL` to PostgreSQL (`postgresql+psycopg://...`) and run `alembic upgrade head`.
5. Place `DOCUMENT_STORAGE_DIR` and `LEDGER_CHECKPOINT_PATH` on private, non-web-accessible storage with restricted OS permissions.
6. Terminate TLS/HTTPS at a reverse proxy (Nginx, Caddy, or cloud load balancer) forwarding to Uvicorn/Gunicorn (`--proxy-headers`), and restrict `CORS_ORIGINS` to your exact HTTPS domain and Capacitor origins.
7. Configure `EXTERNAL_WITNESS_URL` + `EXTERNAL_WITNESS_TOKEN` for an independent remote witness, and enforce multi-worker rate limiting at your API gateway or Redis layer.

---

## 5. Android Build Instructions (Capacitor)

1. Build the frontend bundle and sync Capacitor:
   ```bash
   cd frontend && npm run build
   cd ../mobile && npm install && npx cap sync android
   ```
2. Install **Java JDK 17+** and **Android SDK** (`ANDROID_HOME` configured).
3. Build the debug APK:
   ```bash
   cd mobile/android
   ./gradlew assembleDebug   # Windows: gradlew.bat assembleDebug
   ```
4. Install on an emulator or USB-debugging device:
   ```bash
   adb install app/build/outputs/apk/debug/app-debug.apk
   ```

---

## 6. Recipient Enrollment & Backup/Recovery

- **Recipient Enrollment**: Main Officer creates the recipient in the Officer Dashboard and securely shares the generated `Recipient ID` (`RCP-...`) and one-time `temporary_credential`. The recipient opens `/enroll` (or the Android app), sets their password, and generates/registers their device-bound Ed25519 + X25519 keypair.
- **Backup & Recovery**: Recipients can export an AES-256-GCM encrypted `.mpgbackup.json` backup from their dashboard using a strong passphrase. Private keys are never exported; restoring an older backup never rolls back `device_sequence_no`.

---

## 7. Troubleshooting

- **`APP_ENV=production` startup error**: Ensure `DEBUG=false` and all 4 secret env vars are `>=32` characters and not placeholder strings.
- **Database schema mismatch**: Run `alembic upgrade head` from `backend/`.
- **Android Gradle build fails**: Verify `java -version` (JDK 17+) and `ANDROID_HOME` point to a valid Android SDK installation.
