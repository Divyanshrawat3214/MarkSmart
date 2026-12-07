# MarkSmart — Setup Guide

MarkSmart is a Flask-based attendance application with server-side face matching, QR/JWT attendance sessions, student management, geolocation capture, attendance reporting and feedback.

## Current architecture

- Python 3.11 + Flask/Jinja templates + static JavaScript/CSS.
- SQLite by default for local development and single-instance deployments; PostgreSQL via `DATABASE_URL` for multi-instance deployments.
- Local filesystem media by default; S3-compatible private object storage via `STORAGE_BACKEND=s3`.
- dlib/face-recognition, NumPy and headless OpenCV for face matching.
- Excel import/export remains supported; SQLite/PostgreSQL is the active application database.
- Redis-backed rate limiting is required for multi-worker/multi-instance production.

## Local development

1. Create and activate a Python 3.11 virtual environment.
2. Install dependencies: `pip install -r requirements.txt`. Native dlib may require a C++ build toolchain and CMake; Docker is the most reproducible setup.
3. Set an administrator allowlist before creating the account:

```bash
export ADMIN_USERNAMES=your-admin-username
python setup_admin.py
```

4. Start the development server:

```bash
export APP_ENV=development
python app.py
```

Open `http://localhost:5000`. There is no default admin account or default password. Use the account created by `setup_admin.py`.

On Windows PowerShell, set `$env:ADMIN_USERNAMES='your-admin-username'` before running the setup script.

## Main features

- Administrator authentication and allowlisted admin-only actions.
- Student registration/login and student dashboard.
- Daily attendance QR generation using signed JWTs (default 30-minute expiry). QR generation is admin-only.
- Server-side face matching against stored face embeddings.
- Student add/edit and bulk Excel + ZIP photo import.
- Attendance records with timestamps and optional geolocation.
- Attendance filters, dashboard statistics and Excel export.
- Feedback submission and optional aggregate attendance summary.

**Liveness limitation:** blink/head-turn checks currently run in the browser. The server still receives client-supplied liveness fields; those values can be forged. Do not treat this as secure anti-spoofing for high-stakes attendance until server-verified challenge/response liveness is implemented.

## Data and privacy

- SQLite database: `DATA_DIR/marksmart.db`.
- Student photos: `UPLOADS_DIR` (local) or private S3 bucket.
- QR images: `QR_DIR` (local) or private S3 bucket.
- Face embeddings are stored in the database as BLOB/BYTEA values.
- Student records, photographs and face embeddings are sensitive personal/biometric data. Do not commit them to Git or expose them in public repositories.
- `data/admins.xlsx` and `data/students.xlsx` remain tracked in this repository because they may contain the only copy of real records. The repository owner must make the repository private and arrange a verified migration/backup before removing these files from tracking/history.
- Gemini data sharing is disabled by default. Set `GEMINI_ALLOW_ATTENDANCE_DATA=true` only after the institution approves sending pseudonymized aggregate attendance statistics to Google; names and enrollment numbers are not sent.

## Configuration

Copy `.env.example` and configure the values appropriate to your environment. Production requires independent `SECRET_KEY` and `JWT_SECRET_KEY`, `ADMIN_USERNAMES`, `PUBLIC_BASE_URL`, and Redis rate-limit storage unless the one-instance in-memory exception is explicitly enabled.

## Deployment

Use [`DEPLOYMENT_PLATFORMS.md`](DEPLOYMENT_PLATFORMS.md) as the authoritative and current deployment guide for Koyeb, Render, Railway, Fly.io, Hugging Face Spaces, Vercel suitability and Docker VPS.

## Troubleshooting

- **dlib build failure:** use Python 3.11 and install CMake + C++ build tools, or build with the provided Dockerfile.
- **Production startup failure:** verify all required environment variables; production intentionally refuses weak/missing secrets, missing admin allowlist, invalid canonical HTTPS origin, or unapproved in-memory rate limiting.
- **Storage disappearing after redeploy:** mount persistent storage or use PostgreSQL + private S3-compatible object storage.
- **Camera unavailable:** browser camera access requires HTTPS except on localhost.
- **No enrolled students:** add students and upload valid JPEG/PNG face images.

