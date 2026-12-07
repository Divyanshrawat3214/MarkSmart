# MarkSmart multi-platform deployment guide

## Architecture found in source

MarkSmart is a Python 3.11 Flask monolith using Jinja templates and static JavaScript/CSS. SQLite is the active database (`data/marksmart.db`); face embeddings are stored as BLOBs. Student image uploads and QR images are written to local directories. Face recognition uses dlib/face-recognition, NumPy and headless OpenCV. Pandas/openpyxl support Excel import/export. Gemini is optional.

## Important deployment constraints

- SQLite and local media are stateful. The container root filesystem is ephemeral on several providers. Configure `DATA_DIR`, `UPLOADS_DIR`, `QR_DIR`, and `FACES_DIR` to persistent mounted paths.
- Current SQLite/local-file storage is a **single-instance** architecture. Do not scale replicas against separate local volumes or share one SQLite file over network storage. Move to managed PostgreSQL and object storage before horizontal scaling.
- Face recognition is CPU/memory intensive. Start with one Gunicorn worker and measure before increasing concurrency.
- PostgreSQL and S3-compatible adapters are not implemented yet; this branch does not claim otherwise.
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

Do not deploy the current complete repository as a Vercel project. Vercel Functions have package size, request payload and execution-duration limits; current native face-recognition dependencies, biometric processing and local persistent-state assumptions make this an unsuitable runtime. A separately built static frontend could be hosted there after backend/storage separation.

## Outstanding production work

1. Implement and test a PostgreSQL adapter and a safe SQLite-to-PostgreSQL migration.
2. Implement S3-compatible object storage for student photos and generated QR assets, with authenticated access.
3. Use shared Redis for rate limiting before multiple app instances.
4. Add automated functional tests for auth, attendance uniqueness, uploads/ZIP extraction, database migrations and face matching.
5. Review tracked generated artifacts and personal data. Back up/migrate before removing anything from Git history.
6. Run real platform builds/deployments and capture image size, memory, disk and response-time measurements.

## Verification status

Source files and platform documentation were inspected. No cloud deployment credentials, local checkout or Docker daemon were available in this environment. Therefore no live deploy, Docker build, package installation, or end-to-end runtime test is claimed.