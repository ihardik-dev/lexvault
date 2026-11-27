# LexVault

A case-based legal document and police asset management workspace. P0 implements server-enforced access control, encrypted/versioned document storage, integrity checks, a hash-chained audit log, expiring document shares, metadata search, a visibly simulated AI risk scan, and QR-tracked physical police assets.

> **Scope note:** This repository implements both the **Document Management** core and the **Police Assets & Physical Chain-of-Custody** module (asset registration, officer/department transfers, inspection/maintenance/return logs, and QR tracking) sharing the same hash-chained `AuditLog`.

## Stack

- **API:** Node 22, TypeScript, Express, Mongoose, Zod, Multer, JWT, bcrypt
- **Database:** MongoDB 7
- **Encrypted object storage:** MinIO
- **Web:** React 18, TypeScript, Vite
- **Deployment:** Docker Compose
- **Tests:** Jest + unit tests for the encryption and file-signature primitives

## Start locally with Docker

Prerequisites: Docker Desktop with Docker Compose v2, and Node.js 20+ (Node 22 recommended).

```bash
npm run setup
```

This creates a private `.env` with fresh random master and JWT secrets. It does not overwrite an existing `.env`.

```bash
docker compose up --build -d
```

Seed the four demo identities:

```bash
docker compose exec api npm run seed
```

Open:

- Web app: http://localhost:8080
- API health: http://localhost:4000/api/health
- MinIO console: http://localhost:9001

The MinIO console uses `MINIO_ACCESS_KEY` and `MINIO_SECRET_KEY` from `.env`. The API stores encrypted objects in the private `lexvault-encrypted` bucket; the browser never receives MinIO credentials.

### Demo accounts

| Role | Email | Password |
|---|---|---|
| Admin | `admin@lexvault.local` | `Admin@LexVault2026!` |
| Investigating Officer | `io@lexvault.local` | `Officer@LexVault2026!` |
| Legal Officer | `legal@lexvault.local` | `Legal@LexVault2026!` |
| Auditor | `auditor@lexvault.local` | `Audit@LexVault2026!` |

These are local demonstration credentials (with 1-click quick-fill buttons on the local login screen). Change them before sharing the environment. Seed is idempotent for users (`--reset` clears and re-seeds cases, documents, assets, and audit logs).

> **Demo data notice:** The 5 seeded historical cases (`LV-2008-MUM-001` through `LV-2016-TS-005`), 36 PDFs, and 8 police assets are **illustrative demo data with fictionalized document contents** created solely for hackathon demonstration.

## Local development without Docker

Start MongoDB and MinIO yourself, then configure `.env` with local addresses and valid credentials. From the project root:

```bash
npm run setup
npm --prefix server install
npm --prefix client install
npm --prefix server run seed:dev
npm run dev:server
```

In a second terminal:

```bash
npm run dev:client
```

Vite serves http://localhost:5173 and proxies `/api` to http://localhost:4000. For this local mode, set `MINIO_ENDPOINT=127.0.0.1`, `MINIO_PORT=9000`, and `MONGO_URI=mongodb://127.0.0.1:27017/lexvault` in `.env`.

## P0 behaviour implemented

### Identity and access

- No public signup. Admin creates accounts and assigns global roles.
- Short-lived JWT access tokens (default 15 minutes), opaque rotating refresh tokens in an HttpOnly, SameSite=Strict cookie, hashed refresh secrets in session records, and server-side session revocation checks.
- API rate limit: 300 requests per IP per minute; login is additionally limited to `40` attempts per IP per 15 minutes (configurable via `LOGIN_RATE_LIMIT`).
- Case roles: `view`, `contribute`, `manage`; optional membership expiry.
- Document shares: `view` or `contribute`, optional expiry, immediate revocation.
- Access is checked server-side on every document operation. Search applies permissions before returning records. Auditors cannot read document content. Admins need active case membership to read content even though they can manage case metadata and review scan flags.
- Confidential and Top Secret documents require higher case roles or an explicit document share. Document confidentiality cannot be lower than the parent case.

### File security

- Accepted formats: PDF, DOCX, JPG, PNG. 25 MB request limit.
- Uploads are checked against file signatures and extension before storage.
- SHA-256 is computed from original plaintext bytes.
- Every version receives a new random 256-bit data key and 96-bit GCM IV. The data key is wrapped with the 256-bit `MASTER_KEY` from `.env`.
- MinIO receives ciphertext only. The MongoDB version record stores IV, authentication tag, wrapped key, key ID, object key, size, original filename, and plaintext SHA-256.
- Every download decrypts, authenticates and recomputes SHA-256 before returning content. Failed GCM authentication or hash comparison returns `409 Mismatch detected` and does not deliver the file.
- Versions are immutable records; new uploads increment the version counter atomically and never overwrite an earlier object.

### Audit log

- Every important application event is appended to a sequential SHA-256 hash chain.
- Writes are serialized in the API process.
- The Auditor role can filter entries and run whole-chain verification.
- There is intentionally no application route to update or delete audit entries.
- **P0 deployment constraint:** run exactly one API replica. The in-process queue is not a distributed lock. Do not scale API replicas until the writer is moved to an atomic/distributed mechanism. Full database write access can still rewrite the complete chain; independent hash anchoring remains a roadmap item.

### Mock scan

- Upload schedules an in-process asynchronous mock scan after its status is persisted.
- The result is always marked `Simulated`; it is advisory and is not an authenticity finding.
- The mock flags filenames containing `suspicious`, `forged`, or `edited` so the demo can predictably show the review workflow.
- A filename containing `scan-fail` simulates a transient provider failure on the first attempt. It leaves the scan `Pending Scan`; the document remains usable and an Admin can manually retry. The retry succeeds in the mock provider so the demo proves recovery, and the manual retry is audit-logged.
- P0 has no automatic retry and no recovery guarantee after an API restart. BullMQ + Redis for durable jobs, retries and recovery is P1.
- Confidential and Top Secret documents skip the scan under policy.

### Search

P0 searches metadata only: document title, FIR number, tags, case number, type, confidentiality, uploader, and date range. No OCR or full-text extraction is included in P0.

## Demo path

1. Sign in as IO; create a case and upload a PDF or image.
2. Open the document version and use **Verify & view**. The API decrypts and re-hashes before returning it.
3. Upload a new version to show immutable version history.
4. Share a document with a Legal Officer, optionally with an expiry; sign in as that user and verify access.
5. Sign in as Admin. Use the review queue for the simulated suspicious/failed-scan workflow. (Admins still need case membership to read content.)
6. To demonstrate tampering, sign in as Admin and call the demo endpoint for a document in a case the Admin belongs to:

```bash
curl -X POST http://localhost:4000/api/documents/DOCUMENT_ID/demo-tamper \
  -H "Authorization: Bearer ADMIN_ACCESS_TOKEN"
```

Then attempt to download that version as an authorized case member. The API should return `409 Mismatch detected`.

7. Sign in as Auditor, open **Audit trail**, and verify the chain.

## Tests and builds

```bash
npm --prefix server test
npm run build:server
npm run build:client
```

The included automated unit tests cover AES-GCM round-tripping and tamper rejection, independent per-version key material, constant-time hash comparison, upload magic-byte checks, and mock-scan failure/retry behavior. The API-level security suite is opt-in and destructive to its dedicated test database. Start MongoDB and MinIO first, then run it with a separate test database:

```bash
RUN_INTEGRATION_TESTS=true TEST_MONGO_URI=mongodb://127.0.0.1:27017/lexvault_integration_test MINIO_ENDPOINT=127.0.0.1 npm --prefix server test
```

It covers IDOR/search filtering, share expiry and revocation, concurrent version creation, scan failure/manual retry, confidentiality gates, upload validation, audit-write rollback, file tampering, and audit-chain tampering. Never point `TEST_MONGO_URI` at a real project database.

## Current P0 boundaries

- The in-process scan is deliberately lightweight, not durable. P1 adds BullMQ + Redis.
- There is no OCR/full-text search, legal-hold workflow, malware scanner, TOTP 2FA, digital signature, or Section 63 certificate generation in this build.
- The mock scanner is not a real AI model.
- The audit chain is tamper-evident within its stated threat model, not immutable against a database administrator controlling all copies.
- The integrity report is not implemented in P0. A SHA-256 hash is not proof that a document was genuine before upload.
- This software is a hackathon demonstration, not a certified evidence-management product or a claim of DPDP/BSA compliance.

## Before deploying to a public or shared server

The defaults in this repository are tuned for a local hackathon demo. Before exposing LexVault on any shared or public host:

1. **Disable demo tampering:** Set `ENABLE_DEMO_TAMPER=false` in `.env`.
2. **Remove prefilled demo credentials:** Disable or remove the prefilled IO credentials and 1-click role quick-fill buttons in `client/src/App.tsx`, and rotate all seeded passwords.
3. **Lock down Docker ports & database auth:** `docker-compose.yml` exposes MongoDB (`27017`, no auth) and MinIO (`9000`/`9001`) to the host for local debugging/testing—remove those host port bindings and enable MongoDB authentication + TLS in production.
4. **Harden secrets & custody:** Move `MASTER_KEY` to an external KMS/Vault, enforce `COOKIE_SECURE=true` over HTTPS, add independent audit hash anchoring, use a distributed serialized audit writer, and have statutory workflows reviewed by qualified counsel.
