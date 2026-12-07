# MarkSmart — Production Deployment

This document is the overview. **`DEPLOYMENT_PLATFORMS.md` is the authoritative current guide** for Koyeb, Render, Railway, Fly.io, Hugging Face Spaces, Vercel suitability and Docker VPS.

## Supported architecture

MarkSmart is a Python 3.11 Flask/Jinja monolith. Deploy the complete application as a Docker web service. Do not deploy the current full application as a Vercel serverless project.

Persistence modes:

1. **Single instance:** SQLite under a persistent mounted `DATA_DIR`, local uploads and QR media under persistent paths.
2. **Multi-instance:** PostgreSQL through `DATABASE_URL`, S3-compatible private media through `STORAGE_BACKEND=s3`, and shared Redis through `RATELIMIT_STORAGE_URI`. Do not scale replicas that each use independent SQLite files or local media directories.

## Required production configuration

- `APP_ENV=production`
- independent strong `SECRET_KEY` and `JWT_SECRET_KEY`
- `ADMIN_USERNAMES` allowlist
- `PUBLIC_BASE_URL` canonical HTTPS origin
- shared Redis `RATELIMIT_STORAGE_URI`, unless the explicit single-instance memory exception is enabled
- persistent local paths or PostgreSQL + S3-compatible object storage
- `PROXY_FIX_HOPS` set to the actual trusted reverse-proxy hop count (0 for direct access without a trusted proxy)

Copy `.env.example` as a reference. Never commit `.env` or provider credentials.

## Docker VPS quick start

```bash
docker build -t marksmart:latest .
docker run -d --name marksmart --restart unless-stopped \
  --env-file /etc/marksmart/marksmart.env \
  -p 127.0.0.1:5000:5000 \
  -v marksmart-data:/data \
  marksmart:latest
```

Place Nginx/Caddy in front of the service for TLS. If there is exactly one trusted reverse proxy, set `PROXY_FIX_HOPS=1`; otherwise set the exact number of trusted hops. Never trust arbitrary forwarded headers from the public internet.

## Reverse proxy example (Nginx)

```nginx
# Place this log format inside the Nginx http{} block. It intentionally omits
# request URI, query strings and client IPs (QR tokens must not enter access logs).
log_format marksmart_safe '$status $body_bytes_sent $request_time';

server {
    listen 80;
    server_name attendance.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name attendance.example.com;
    # Configure certificate paths and modern TLS policy here.
    client_max_body_size 8m;
    access_log /var/log/nginx/marksmart_access.log marksmart_safe;
    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_connect_timeout 60s;
        proxy_read_timeout 120s;
    }
}
```

## Health and shutdown

- `GET /healthz` performs a lightweight database connectivity probe; it does not run face recognition.
- Gunicorn defaults to one worker and two threads; increase only after load testing and after using shared PostgreSQL, S3 and Redis.
- The container uses graceful Gunicorn shutdown settings and writes logs to stdout/stderr.

## Database migration and backups

- Back up the SQLite database and media before migration.
- Run `python migrate_sqlite_to_postgres.py --dry-run` first, then migrate into a fresh empty PostgreSQL database using the instructions in `DEPLOYMENT_PLATFORMS.md`.
- `migrate_media_to_s3.py` copies local media into the configured private bucket; verify object counts and access before switching `STORAGE_BACKEND`.
- `backup_database.py` creates unencrypted ZIP archives. Protect them with encrypted storage/KMS and test restore into a separate recovery target before cutover.

## Production blockers

- Browser-provided liveness fields are forgeable; server-verified anti-spoofing is still required.
- Real provider integrations and live deployment tests have not been completed.
- `data/admins.xlsx` and `data/students.xlsx` remain tracked in this public repository. Do not delete these records; make the repository private and complete a verified backup/migration before removing them from Git history.

