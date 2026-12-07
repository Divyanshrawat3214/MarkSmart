# MarkSmart security and production-readiness audit

Branch: \`deployment/portable-runtime\`

## Implemented in this branch (source changes)

- Added shared validation for same-origin redirect targets and ZIP archive member paths.
- Removed unrestricted ZIP extraction. Bulk imports stream allowed image entries into a temporary staging directory, reject traversal/symlink paths, enforce file-count and expanded-size limits, validate image content and always clean the staging directory.
- Added image content validation (JPEG/PNG only, minimum dimensions and pixel ceiling) for student photo uploads.
- Restricted student CRUD, attendance administration, QR issuance, QR image retrieval and uploaded student-photo retrieval to the configured administrator allowlist.
- Redacted student identifiers, IP addresses, image paths and request text from application logs.
- Removed face embeddings and password hashes from the student-list API response.
- Replaced student self-registration that could create/claim arbitrary enrollment numbers with activation of an administrator-preloaded record using a short-lived email token.
- Replaced password reset based only on an email address with a signed 30-minute email token. Tokens are invalidated after password change by binding them to the current password hash.
- Emailed links are built from the configured HTTPS \`PUBLIC_BASE_URL\`, not the incoming Host header.
- Added administrator-managed student email fields to manual and bulk import flows.
- Added local and S3-compatible storage adapters for student photos and QR images.
- Added a non-destructive local-media-to-S3 migration utility.
- Added SQLite/PostgreSQL database adapter and a non-destructive SQLite-to-PostgreSQL copy utility.
- Added consistent SQLite online backups, PostgreSQL \`pg_dump\` backups and media backup support.
- Added Docker, Render and Fly.io deployment configuration, deployment documentation and a CI workflow.
- Removed tracked Python bytecode cache files. Sensitive spreadsheets and generated QR files were deliberately left in place; no student records were deleted.

## Critical risks requiring operator action

### Public repository contains data files

The GitHub repository is currently public. Its tracked tree includes:
- \`data/admins.xlsx\`
- \`data/students.xlsx\`
- multiple generated QR PNGs under \`static/qr_codes/\`

These files may contain personal data, account data, or QR bearer tokens. Their contents were not opened or copied into this report. The spreadsheets were not deleted because the project instruction explicitly prohibits deleting student records or biometric data. \`.gitignore\` and \`.dockerignore\` now prevent future additions and prevent the spreadsheets/QR images from being baked into new Docker images, but ignore rules do not remove already tracked files or Git history.

Treat this as a potential data exposure. An authorized repository owner should make the repository private and arrange a verified backup/migration before deciding how to remove sensitive files from Git tracking and history. Rotate any credentials or QR signing secrets that may have been exposed. Do not assume deleting a file in a later commit erases its history.

### Client-side liveness is not server-side anti-spoofing

The attendance endpoint still receives \`liveness_passed=true\` and \`liveness_score\` from the browser. The current browser-side face-api checks are not cryptographically bound to the uploaded frame and can be bypassed by a crafted HTTP request. Face matching is performed server-side, but the liveness claim is not. Do not describe this as secure biometric anti-spoofing until a server-verified challenge/response using captured frame sequences is implemented and tested.

### Deployment and runtime verification

No live deployment was performed. The current-head GitHub Actions run (47926002648) is queued; no completed job logs or conclusions were returned during this audit. Therefore:
- Docker image build: not verified
- Full dependency installation: not verified
- Flask/Gunicorn startup: not verified
- PostgreSQL adapter against a live server: not verified
- S3-compatible upload/download against a real bucket: not verified
- SMTP delivery and token activation/reset: not verified
- Attendance/face-recognition/QR end-to-end flows: not verified
- Koyeb, Render, Railway, Fly.io and VPS deployments: not verified

The CI workflow now contains Python compilation, SQLite tests, PostgreSQL tests, a Docker image build and a container smoke test for Flask startup and SQLite connectivity. A queued workflow is not a passing test.

## Required production environment

- \`APP_ENV=production\`
- stable independent \`SECRET_KEY\` and \`JWT_SECRET_KEY\`
- \`ADMIN_USERNAMES\` containing the exact administrator login allowlist
- canonical \`PUBLIC_BASE_URL=https://...\`
- SMTP settings for student activation and admin password reset
- either persistent local volume paths or S3-compatible storage
- PostgreSQL and shared Redis before horizontal scaling

## Storage and scaling rules

- SQLite plus local media is a single-instance configuration.
- Multiple app replicas require PostgreSQL, shared object storage and Redis-backed Flask-Limiter storage.
- S3 bucket access must remain private; student photos are returned only to authenticated administrators.
- Backups contain biometric and personal data. Encrypt and access-control backup archives and test restores.

## Verification boundary

This report records source changes and repository inspection only. It does not claim a live production deployment or successful runtime tests. Merge is not authorized by this report.
