# MarkSmart multi-platform deployment guide

## Architecture found in source

MarkSmart is a Python 3.11 Flask monolith using Jinja templates and static JavaScript/CSS. SQLite is the active database (`data/marksmart.db`); face embeddings are stored as BLOBs. Student image uploads and QR images are written to local directories. Face recognition uses dlib/face-recognition, NumPy and headless OpenCV. Pandas/openpyxl support Excel import/export. Gemini is optional.

## Important deployment constraints

- SQLite and local media are stateful. The container root filesystem is ephemeral on several providers. Configure `DATA_DIR`, `UPLOADS_DIR`, `QR_DIR`, and `FACES_DIR` to persistent mounted paths.
- Current SQLite/local-file storage is a **single-instance** architecture. Do not scale replicas against separate local volumes or share one SQLite file over network storage. Move to managed PostgreSQL and object storage before horizontal scaling.
- Face recognition is CPU/memory intensive. Start with one Gunicorn worker and measure before increasing concurrency.
- This branch now includes a PostgreSQL DB-API adapter and S3-compatible media backend. These adapters still require integration testing against the target provider before production cutover.
- The exact Koyeb storage failure needs the deployment error/build log and instance metrics to identify conclusively. The source does write DB/uploads/QR/log data to filesystem paths.

## Platform compatibility

| Platform | Compatibility | Notes |
|---|---|---|
| Koyeb | Docker-compatible | Local SSD is ephemeral; use a persistent database/object store. Koyeb Volumes are public preview, limited to Washington DC/Frankfurt and 1–10 GB per current docs. |
| Render | Docker web service | Persistent disks require paid service; free web services lose local files on restart/redeploy and cannot attach disks. |
| Railway | Docker-compatible | Attach a volume at `/data`, set the data paths; current SQLite setup remains single replica. |
| Fly.io | Docker-compatible | Volume is attached to one Machine, not replicated; current SQLite setup remains one Machine. |
| Vercel | Not recommended for full app | Python Functions have bundle/runtime limits; current native dlib/OpenCV workload and persistent SQLite/media model are a poor fit. Could host a future separated static frontend. |
| Hugging Face Spaces | Demo only | Docker Space possible, but free hardware sleeps and local disk is not persistent; do not store real student biometric data there. |
| Docker VPS | Strong fit | Mount persistent host storage at `/data`; operator manages TLS, firewall, backups and monitoring. |

## Environment variables

Required in production: `APP_ENV=production`, stable independent `SECRET_KEY`, stable independent `JWT_SECRET_KEY`.

Storage: `DATA_DIR`, `UPLOADS_DIR`, `QR_DIR`, `FACES_DIR`.

Runtime: `HOST=0.0.0.0`, platform-provided `PORT` (default 5000), `WEB_CONCURRENCY=1`, `MAX_CONTENT_LENGTH`, `LOG_LEVEL`. Leave `LOG_FILE` unset in containers to log to stdout.

Optional: `GEMINI_API_KEY`, `ADMIN_USERNAMES`, `ADMIN_DEPARTMENT_CODE`, `RATELIMIT_STORAGE_URI`. Use shared Redis for rate limits before multi-instance deployment.

Never commit `.env`; use provider secret management. `.env.example` contains placeholders only.

## Docker / VPS

Build: `docker build -t marksmart .`

Run with persistent volume mounted at `/data`; set `DATA_DIR=/data`, `UPLOADS_DIR=/data/uploads`, `QR_DIR=/data/qr_codes`, `FACES_DIR=/data/faces`, `APP_ENV=production`, `SECRET_KEY`, and `JWT_SECRET_KEY`. The Dockerfile runs Gunicorn on `0.0.0.0:$PORT`, defaults to one worker, and logs to stdout/stderr.

Back up the volume before upgrades. Never regenerate session/JWT secrets on every restart.

## Render

- Create a Docker Web Service using the root Dockerfile or `render.yaml`.
- Health check path: `/healthz`.
- Attach a persistent disk mounted at `/var/data`; only paths under this mount persist.
- Set the environment paths in `render.yaml`; generated secret values are created for the service.
- Free web services have ephemeral filesystems, spin down after idle, and cannot attach persistent disks. Free is for testing, not persistent attendance data.
- Current SQLite design must remain one instance; managed PostgreSQL is the future scale-out path.

## Koyeb

- Deploy the repository as a Docker service using the root Dockerfile.
- Configure service HTTP port to match injected `PORT` (image defaults to 5000).
- Set production secrets and storage paths. Koyeb local SSD is ephemeral.
- Koyeb Volumes are currently public preview and limited by region and size; verify availability in the intended region and instance type. If unavailable, use external managed database and object storage.
- Keep one instance while SQLite/local media remain in use.

## Railway

- Deploy from GitHub; Railway uses the Dockerfile.
- Attach a Volume to the service at `/data`.
- Set `DATA_DIR=/data`, `UPLOADS_DIR=/data/uploads`, `QR_DIR=/data/qr_codes`, `FACES_DIR=/data/faces`.
- Add `APP_ENV`, `SECRET_KEY`, and `JWT_SECRET_KEY` as service variables.
- Volume mounts are runtime-only; do not rely on writing durable data during image build.
- Keep one replica with SQLite.

## Fly.io

- Create a volume in the same region as `primary_region`: `fly volumes create marksmart_data --region sin --size 1`.
- Set secrets: `fly secrets set APP_ENV=production SECRET_KEY=<stable-secret> JWT_SECRET_KEY=<independent-secret>`.
- Deploy with `fly deploy`; `fly.toml` mounts the volume at `/data`.
- One volume attaches to one Machine and is not replicated. Keep one Machine for SQLite; use managed Postgres for multi-machine HA.

## Hugging Face Spaces

A Docker Space can run the image for a demonstration. Use external managed persistence and Space secrets. Free hardware sleeps after inactivity and local disk is not persistent. Keep the Space private and do not store real student biometrics on ephemeral storage.

## Vercel

Do not deploy the current complete repository as a Vercel project. Vercel Python Functions have a 500 MB uncompressed bundle limit and a 4.5 MB request/response payload limit; the app currently accepts up to 8 MB and depends on native dlib/OpenCV face processing. Its persistent SQLite/local media assumptions also do not fit serverless execution. A separately built static frontend could be hosted there after backend/storage separation.

## Outstanding production work

1. Implement and test a PostgreSQL adapter and a safe SQLite-to-PostgreSQL migration.
2. Implement S3-compatible object storage for student photos and generated QR assets, with authenticated access.
3. Use shared Redis for rate limiting before multiple app instances.
4. Add automated functional tests for auth, attendance uniqueness, uploads/ZIP extraction, database migrations and face matching.
5. Review tracked generated artifacts and personal data. Back up/migrate before removing anything from Git history.
6. Run real platform builds/deployments and capture image size, memory, disk and response-time measurements.

## Verification status

Source files and platform documentation were inspected. No cloud deployment credentials, local checkout or Docker daemon were available in this environment. Therefore no live deploy, Docker build, package installation, or end-to-end runtime test is claimed.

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
- PostgreSQL support is implemented through a compatibility adapter for the existing qmark SQL. It must pass the PostgreSQL CI job before being treated as verified.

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
- Backups contain student records and biometric material. Encrypt archives at rest, restrict access, store an off-site copy, and test restores periodically.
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
