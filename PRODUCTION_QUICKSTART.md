# MarkSmart — Production Quick Start

**Use the Docker deployment guide as the default.** This page is a short checklist; platform-specific instructions live in `DEPLOYMENT_PLATFORMS.md`.

## 1. Configure secrets

Generate two independent keys and store them in your provider's secret manager:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Required production settings:

- `APP_ENV=production`
- `SECRET_KEY` and `JWT_SECRET_KEY` (different values, at least 32 characters)
- `ADMIN_USERNAMES` (comma-separated allowlist)
- `PUBLIC_BASE_URL=https://your-domain.example` (origin only, no path)
- `RATELIMIT_STORAGE_URI=rediss://...` (shared Redis). `memory://` is allowed only when `ALLOW_IN_MEMORY_RATE_LIMITS=true` is deliberately set for a single instance.

Choose persistence:

- Single instance: persistent volume mounted at `/data`, SQLite and local media.
- Multiple instances: managed PostgreSQL (`DATABASE_URL`), private S3-compatible storage (`STORAGE_BACKEND=s3`, `S3_BUCKET`), and Redis.

## 2. Build and run Docker

```bash
docker build -t marksmart:latest .
docker run --rm -p 5000:5000 --env-file .env -v marksmart-data:/data marksmart:latest
```

The image uses Gunicorn, one worker by default, two threads, dynamic `$PORT`, a non-root runtime user, stdout/stderr logs and `/healthz` readiness checks.

## 3. Verify

- `GET /healthz` returns 200 only when the database can answer `SELECT 1`.
- Create an administrator using `python setup_admin.py` and add that username to `ADMIN_USERNAMES`.
- Verify login, student management, QR generation, attendance, reports and photo authorization before enabling traffic.
- Confirm database, media and backup persistence after a redeploy.

## 4. Important security limitations

- Browser blink/head-turn checks are not server-verified and can be forged; do not treat them as production anti-spoofing.
- `backup_database.py` writes unencrypted ZIP archives; store them only on encrypted storage or encrypt with managed KMS before off-site storage.
- The repository currently tracks `data/admins.xlsx` and `data/students.xlsx` and is public. The owner must make it private and complete a verified backup/migration before removing these records from Git tracking/history.

## Full deployment guide

See `DEPLOYMENT_PLATFORMS.md` for Koyeb, Render, Railway, Fly.io, Hugging Face Spaces, Vercel suitability, Docker VPS, migrations, backups and known limitations.

