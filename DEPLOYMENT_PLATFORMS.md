# MarkSmart multi-platform deployment guide

## Architecture found in source

MarkSmart is a Python 3.11 Flask monolith using Jinja templates and static JavaScript/CSS. SQLite remains the default local/single-instance database; PostgreSQL is selectable with `DATABASE_URL`. Face embeddings are stored as database BLOB/BYTEA values. Student photos and QR images use a local or S3-compatible storage adapter. Face recognition uses dlib/face-recognition, NumPy and headless OpenCV. Pandas/openpyxl support Excel import/export. The optional chatbot uses the maintained `google-genai` SDK.

## Important deployment constraints

- SQLite and local media are stateful. The container root filesystem is ephemeral on several providers. Configure `DATA_DIR`, `UPLOADS_DIR`, `QR_DIR`, and `FACES_DIR` to persistent mounted paths.
- Current SQLite/local-file storage is a **single-instance** architecture. Do not scale replicas against separate local volumes or share one SQLite file over network storage. Move to managed PostgreSQL and object storage before horizontal scaling.
- Face recognition is CPU/memory intensive. Start with one Gunicorn worker and measure before increasing concurrency.
- This branch includes a PostgreSQL DB-API adapter, S3-compatible media backend, shared Redis rate-limit configuration and migration utilities. The adapter code is covered by CI tests, but a live managed PostgreSQL/Redis/S3 provider integration has not yet been run.
- The exact Koyeb storage failure needs the deployment error/build log and instance metrics to identify conclusively. The source does write DB/uploads/QR/log data to filesystem paths.

## Platform compatibility

| Platform | Compatibility | Notes |
|---|---|---|
| Koyeb | Docker-compatible | Prefer managed PostgreSQL + private S3-compatible storage + Redis. Local SSD is ephemeral. Volumes remain public preview, only 1–10 GB in Washington DC/Frankfurt, scale-one, and unavailable to Free/Eco instances; Singapore deployments cannot attach them. |
| Render | Docker web service | `render.yaml` uses the Standard legacy plan (1 CPU/2 GB RAM) and a paid persistent disk. A disk-backed service is single-instance; use PostgreSQL/S3/Redis and remove the disk to scale. Free services have ephemeral filesystems. |
| Railway | Docker-compatible | Attach a volume at `/data` for SQLite/local media; Railway volumes cannot be used with replicas. For multi-instance use PostgreSQL, S3 and Redis without a local data volume. |
| Fly.io | Docker-compatible | Volume attaches to one Machine and is not replicated. Use one Machine for SQLite; use PostgreSQL/S3/Redis for multiple Machines. |
| Vercel | Not recommended for full app | Python Functions have bundle/runtime limits; current native dlib/OpenCV workload and persistent SQLite/media model are a poor fit. Could host a future separated static frontend. |
| Hugging Face Spaces | Demo only | Docker Space possible, but free hardware sleeps and local disk is not persistent; do not store real student biometric data there. |
| Docker VPS | Strong fit | Mount persistent host storage at `/data`; operator manages TLS, firewall, backups and monitoring. |

## Environment variables

Required in production: `APP_ENV=production`, stable independent `SECRET_KEY` and `JWT_SECRET_KEY`, comma-separated `ADMIN_USERNAMES`, canonical `PUBLIC_BASE_URL=https://...`, and shared `RATELIMIT_STORAGE_URI=rediss://...` for multi-worker or multi-instance operation. In-memory rate limits require the explicit `ALLOW_IN_MEMORY_RATE_LIMITS=true` exception and must be limited to one instance/process.

Storage: `DATA_DIR`, `UPLOADS_DIR`, `QR_DIR`, `FACES_DIR`, `STORAGE_BACKEND=local|s3`; S3 mode also requires `S3_BUCKET` and private bucket credentials/configuration.

Runtime: `HOST=0.0.0.0`, platform-provided `PORT` (default 5000), `WEB_CONCURRENCY=1`, and `INSTANCE_COUNT` set to the actual number of app instances, plus `MAX_CONTENT_LENGTH` and `LOG_LEVEL`. Leave `LOG_FILE` unset in containers to log to stdout.

Optional: `DATABASE_URL` (PostgreSQL), `SMTP_HOST`/`SMTP_PORT`/`SMTP_USERNAME`/`SMTP_PASSWORD`/`SMTP_FROM`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_ALLOW_ATTENDANCE_DATA`, `ADMIN_DEPARTMENT_CODE`, `TRUSTED_ORIGINS`, and `PROXY_FIX_HOPS`. Gemini attendance-data sharing is disabled by default; when enabled, only pseudonymized aggregate statistics are sent, not names or enrollment numbers.

Never commit `.env`; use provider secret management. `.env.example` contains placeholders only.

## Docker / VPS

Build: `docker build -t marksmart .`

Run with a persistent volume mounted at `/data` for SQLite/local media, or configure PostgreSQL + S3 + Redis for a stateless app container. Set `DATA_DIR=/data`, `UPLOADS_DIR=/data/uploads`, `QR_DIR=/data/qr_codes`, `FACES_DIR=/data/faces`, `APP_ENV=production`, both secrets, `ADMIN_USERNAMES`, `PUBLIC_BASE_URL`, and `RATELIMIT_STORAGE_URI`. The Dockerfile runs Gunicorn on `0.0.0.0:$PORT`, defaults to one worker, and logs to stdout/stderr. Start with at least 2 GB RAM for the dlib/OpenCV workload; measure actual peak memory before reducing it.

Back up the volume before upgrades. Never regenerate session/JWT secrets on every restart.

## Render

- Create a Docker Web Service using the root Dockerfile or `render.yaml`.
- Health check path: `/healthz`.
- Attach a persistent disk mounted at `/var/data`; only paths under this mount persist.
- Set the environment paths in `render.yaml`; generated secret values are created for the service.
- `render.yaml` selects `plan: standard` (1 CPU/2 GB RAM) because the native face-recognition stack is memory intensive, and mounts a paid disk at `/var/data`.
- Free web services have ephemeral filesystems, spin down after 15 minutes idle, cannot attach persistent disks, and cannot send outbound SMTP on ports 25/465/587. Free is for testing, not attendance data or password-reset email.
- A disk-backed service is single-instance and deploys with brief downtime. To scale, set `INSTANCE_COUNT` to the actual replica count and use managed PostgreSQL + private S3-compatible storage + Redis; remove the service disk.

## Koyeb

- Deploy the repository as a Docker service using the root Dockerfile.
- Configure service HTTP port to match injected `PORT` (image defaults to 5000).
- Set production secrets, `DATABASE_URL`, `STORAGE_BACKEND=s3`, private S3 settings, and `RATELIMIT_STORAGE_URI` for production.
- Koyeb local SSD is ephemeral. Volumes are public preview, currently restricted to Washington DC and Frankfurt, 1–10 GB, scale-one, and unavailable on Free/Eco instances. They are not available in Singapore.
- For an India/Singapore deployment, use external managed PostgreSQL + object storage rather than depending on a Koyeb volume. Use a standard instance with at least 2 GB RAM for face recognition; the 512 MB free instance is not a production target.

## Railway

- Deploy from GitHub; Railway uses the Dockerfile.
- For SQLite/local media, attach a Volume at `/data` and set `DATA_DIR=/data`, `UPLOADS_DIR=/data/uploads`, `QR_DIR=/data/qr_codes`, `FACES_DIR=/data/faces`.
- Add `APP_ENV`, both secrets, `ADMIN_USERNAMES`, `PUBLIC_BASE_URL`, and `RATELIMIT_STORAGE_URI` as service variables. Use a Redis service/connection for `RATELIMIT_STORAGE_URI`; only set `ALLOW_IN_MEMORY_RATE_LIMITS=true` if intentionally running one process and one replica.
- Volume mounts are runtime-only; do not rely on writing durable data during image build. Volumes are not available with replicas.
- For multi-instance deployment, use PostgreSQL + S3 + Redis and do not mount a local data volume.

## Fly.io

- Create a volume in the same region as `primary_region`: `fly volumes create marksmart_data --region sin --size 1`.
- Change `app` in `fly.toml` to a globally unique Fly app name before the first deploy.
- Set secrets: `fly secrets set APP_ENV=production SECRET_KEY=<stable-secret> JWT_SECRET_KEY=<independent-secret> ADMIN_USERNAMES=<admin-usernames> PUBLIC_BASE_URL=https://<your-domain> RATELIMIT_STORAGE_URI=rediss://<redis-url>`.
- If using PostgreSQL and S3 instead of the local volume, also set `DATABASE_URL`, `STORAGE_BACKEND=s3`, `S3_BUCKET`, and provider credentials/endpoint.
- Deploy with `fly deploy`; `fly.toml` mounts the volume at `/data`.
- One volume attaches to one Machine and is not replicated. Keep one Machine for SQLite; use managed PostgreSQL + S3 + Redis for multi-Machine HA. Fly volumes are encrypted and snapshotted, but snapshots do not replace application backups.

## Hugging Face Spaces

A Docker Space can run the image for a demonstration. Configure `APP_ENV`, both secrets, `ADMIN_USERNAMES`, `PUBLIC_BASE_URL`, and a shared Redis URL; use external PostgreSQL and private S3-compatible storage. Free hardware sleeps after inactivity and local disk is not persistent. Keep the Space private and do not store real student biometrics on ephemeral storage.

## Vercel

Do not deploy the current complete repository as a Vercel project. Vercel Python Functions have a 500 MB uncompressed bundle limit and a 4.5 MB request/response payload limit; the app currently accepts up to 8 MB and depends on native dlib/OpenCV face processing. Its persistent SQLite/local media assumptions also do not fit serverless execution. A separately built static frontend could be hosted there after backend/storage separation.

## Remaining production blockers

1. **Server-side biometric liveness:** the attendance endpoint still trusts browser-supplied `liveness_passed` and `liveness_score`. These values can be forged by a crafted request. Face matching is server-side, but liveness is not. Do not use this as secure anti-spoofing until a server-verified challenge/response with frame sequences is implemented and tested.
2. **Real provider integration:** PostgreSQL, Redis and S3 adapters need live integration tests against the exact provider/bucket/Redis instance selected for deployment. CI uses a PostgreSQL service but does not test provider IAM, TLS or S3 policies.
3. **Backups:** `backup_database.py` creates ZIP archives that are not encrypted by the script. Store them only on encrypted disks or encrypt them with a managed KMS before off-host storage; restrict access and test restore procedures.
4. **Sensitive tracked files:** `data/admins.xlsx` and `data/students.xlsx` remain tracked because they may contain the only copies of real records. The repo is public. The owner must make it private and arrange verified backup/migration before removing these files from Git tracking/history. QR PNG artifacts were removed from this branch, but remain in `main` and prior Git history until an authorized merge/history cleanup.
5. **End-to-end face verification:** CI exercises app startup, QR token validation, attendance idempotency, student-list redaction, image rejection and local storage writes, but it does not validate face matching against real enrollment images or spoofing resistance.
6. **Live platform deploys and sizing:** no Koyeb, Render, Railway, Fly.io or VPS deployment was run. Capture image size, cold-start time, peak RSS, CPU, disk usage and latency on the target hardware before choosing a smaller instance.

## Verification status

Five dependency-light security/SQLite helper tests were run in an isolated local harness and passed. The repository's GitHub Actions workflow adds Python compilation, dependency audit, SQLite tests, PostgreSQL tests, a Docker build and runtime smoke tests; the latest runs were still queued at the time of this report. No Docker daemon, cloud credentials, managed PostgreSQL/Redis/S3 service, or real biometric test set was available in this environment. Therefore no full Docker build, full dependency install, live PostgreSQL/S3 integration, or production deployment is claimed.

## Database backends and migration

### SQLite (local development / single instance)
- Leave `DATABASE_URL` unset.
- SQLite is stored at `DATA_DIR/marksmart.db`; WAL and a 30-second busy timeout are enabled.
- SQLite is a single-instance database. Do not mount one SQLite file into multiple app replicas or use it as a shared network database.

### PostgreSQL (recommended for multi-instance production)
- Set `DATABASE_URL=postgresql://...` using the provider's secret manager.
- The application creates missing tables and indexes at startup; it does not drop existing tables or records.
- Install/enable Redis and set `RATELIMIT_STORAGE_URI=rediss://...` for multiple replicas.
- Set `ADMIN_USERNAMES` to a comma-separated allowlist of admin login usernames. Admin-only APIs deny access when the allowlist is empty.
- PostgreSQL support is implemented through a compatibility adapter for the existing qmark SQL. The PostgreSQL CI job is queued; do not treat it as verified until the job completes successfully.

### Non-destructive SQLite to PostgreSQL migration

1. Put the app in maintenance/read-only mode and stop writes.
2. Create and verify a backup using `python backup_database.py`.
3. Copy the SQLite database from its persistent volume to a secure migration host.
4. Configure `DATABASE_URL` to the target PostgreSQL database.
5. Run a source-count check: `python migrate_sqlite_to_postgres.py --source /secure/path/marksmart.db --dry-run`.
6. Run the migration: `python migrate_sqlite_to_postgres.py --source /secure/path/marksmart.db`.
7. Compare source row counts with destination row counts for users, students, attendance and feedback. Test face matching and attendance writes before reopening traffic.
8. Keep the original SQLite database and pre-migration backup unchanged until sign-off. The migration uses conflict-skipping inserts and never deletes the source database.

The script does not automatically switch the app back to SQLite or delete source records.

## Media storage

- Default: `STORAGE_BACKEND=local`; mount persistent storage for `UPLOADS_DIR` and `QR_DIR`.
- Object storage: set `STORAGE_BACKEND=s3`, `S3_BUCKET`, and optionally `S3_REGION`, `S3_ENDPOINT_URL`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`. Compatible services such as AWS S3 and Cloudflare R2 can be configured through the endpoint.
- Keep the bucket private. The app serves student photos only after authentication; QR images use short-lived signed URLs when stored remotely.
- Enable bucket versioning and provider-side backups/retention. Do not grant public read access to student images or biometric data.

## Shared rate limiting

- `memory://` is acceptable only for local development or a single process.
- For multiple processes/replicas, configure a shared Redis-compatible URI using `RATELIMIT_STORAGE_URI`.
- Redis is an external service; provision it separately and use TLS credentials in production.

## Password reset email

Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, and `SMTP_USE_TLS`. Reset links are signed and expire after 30 minutes. If SMTP is not configured, password-reset emails are not sent and the password is not changed.

## Backups and restore

- Set `BACKUP_DIR` to a persistent, access-controlled location.
- Run `python backup_database.py` on a schedule. SQLite uses the online backup API; PostgreSQL requires `pg_dump` installed in PATH. Local or S3 media is included in the archive.
- Backups contain student records and biometric material. `backup_database.py` writes an atomic ZIP archive with restrictive POSIX permissions, but the contents are unencrypted; only store it on an encrypted volume or encrypt it with a managed KMS before off-site storage. Restrict access and test restores periodically.

SQLite restore: stop the application, preserve a copy of the current database/media, extract the backup into a separate staging directory, verify the restored `marksmart.db` with SQLite integrity checks, then replace `DATA_DIR/marksmart.db` and restore media into the configured storage backend. Restart and verify student counts, face matching and attendance reads before reopening writes. Never restore over the only copy of production data.

PostgreSQL restore: restore the custom-format `.dump` into a separate recovery database first with `pg_restore --no-owner --dbname="$RECOVERY_DATABASE_URL" <file.dump>`, compare table counts and test app reads/writes, then perform an approved cutover. Do not use `--clean` against the production database without a reviewed recovery plan. Media restore from the archive must also be completed and verified before switching traffic.
- For PostgreSQL restore, extract the `.dump` file and use `pg_restore --clean --if-exists` only against a separately prepared restore database. Do not run destructive restore commands against production without an approved recovery plan.

## Configuration checklist

Required in production: `APP_ENV=production`, stable independent `SECRET_KEY` and `JWT_SECRET_KEY`, `ADMIN_USERNAMES`, and either a persistent local volume or external database/object storage. Configure SMTP for password resets and Redis for multi-instance rate limiting.

### Migrating existing local media to S3-compatible storage

1. Back up the database and local media first.
2. Configure `STORAGE_BACKEND=s3` and all required S3 settings.
3. Run `python migrate_media_to_s3.py` while the current local files are still available.
4. Confirm the script's counts and verify student photos and QR images through the application.
5. Only then switch traffic to the object-storage deployment. The script preserves local source files and does not change stored filenames or delete anything.

### Platform-specific operational caveats

- **Koyeb:** Its current volume documentation labels volumes public preview/testing-only. Local SSD is ephemeral; a volume is region-bound, currently restricted to Washington DC and Frankfurt, 1–10 GB, and scale-one. Use managed PostgreSQL and object storage for critical production records.
- **Render:** Persistent disks are supported on paid web services, not Free web services. Free web services spin down after inactivity and lose local files on restart/redeploy. Free web services also block outbound SMTP on ports 25, 465 and 587, which prevents this SMTP-based password-reset flow on that plan.
- **Railway:** Volumes mount at the configured absolute path at runtime, not during image build. Our `/data` configuration is independent of the `/app` working directory.
- **Fly.io:** A volume attaches to one Machine and is not shared or replicated. Daily snapshots are useful but do not replace application-level backups. Keep one Machine with SQLite, or use PostgreSQL for multi-Machine deployments.
- **Vercel:** Python functions can be used for a future separate API/frontend, but current image uploads can exceed Vercel's 4.5 MB function payload limit and the native face-recognition stack is a poor serverless fit.
- **Hugging Face Spaces:** Treat as a demonstration environment. Free hardware sleeps when idle; use external persistent storage and private visibility for any non-sensitive demo. Do not store real student biometric records on ephemeral disk.


Email activation and reset links use `PUBLIC_BASE_URL` rather than the incoming HTTP Host header. Set it to the canonical HTTPS application origin (for example `https://attendance.example.com`) together with SMTP settings. If it is missing or not HTTPS, email activation/reset is disabled rather than generating an untrusted link.


## Reverse proxy and rate-limit client identity

`PROXY_FIX_HOPS` controls how many trusted reverse proxies Flask trusts for forwarded client IP, scheme and host headers. The production default is one hop for common managed-hosting ingress; verify the provider's actual proxy chain. Set `PROXY_FIX_HOPS=0` when exposing a VPS directly without a trusted reverse proxy. Incorrectly trusting forwarded headers can allow spoofed client IPs and weaken rate-limit accuracy.
