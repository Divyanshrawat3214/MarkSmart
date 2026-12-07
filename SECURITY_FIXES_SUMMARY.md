# MarkSmart — Security and Deployment Fix Summary

This file records changes made on `deployment/portable-runtime`. It is not a certification that the application is production-ready.

## Implemented in this branch

### Authentication and authorization
- Production requires independent strong `SECRET_KEY` and `JWT_SECRET_KEY`, an administrator allowlist, and a canonical HTTPS origin.
- QR token issuance is restricted to allowlisted administrators.
- Login, registration and password-reset endpoints receive stricter rate limits.
- Production rate limiting requires shared Redis unless the operator explicitly enables the one-instance in-memory exception.
- Student photo downloads are limited to allowlisted administrators or the student who owns the exact photo filename.
- Student-list results omit face embeddings and password hashes.
- Canonical HTTPS redirects, production QR links and attendance Origin checks do not trust the incoming Host header.
- New QR bearer tokens use URL fragments and are excluded from HTTP access logs; Gunicorn and documented Nginx access logs omit request URLs.
- The scanner page uses the existing face-api.js flow, removes the one-frame movement bypass, requires movement samples plus blink/head-turn checks, and no longer submits a fabricated perfect liveness score.

### Uploads and storage
- ZIP member validation rejects traversal, absolute paths, symlinks and special files.
- Bulk ZIP entry count, per-image size and total extracted image size are bounded; extraction is manual rather than `extractall()`.
- Student add/edit images are staged in temporary directories; bulk imports use temporary-directory cleanup.
- Local photo and QR writes use temporary files and atomic replacement.
- Storage adapters support local filesystem and S3-compatible private object storage.

### Database and operations
- SQLite remains the local/single-instance backend; PostgreSQL is supported through `DATABASE_URL`.
- Database connections are scoped to each transaction and closed after use.
- QR attendance writes use transaction locking to prevent concurrent duplicate daily records, while legacy import inserts preserve historical duplicates.
- Excel migration tuple handling was corrected.
- Container startup is non-root, uses a dynamic port, one worker by default, stdout/stderr logs, graceful Gunicorn timeouts and a database-backed `/healthz` check.
- Production startup scripts no longer install dependencies dynamically.
- Outdated Flask/Werkzeug and other runtime dependencies were refreshed.
- Gemini uses the maintained Google Gen AI SDK. Attendance-data sharing is disabled by default; opt-in sends pseudonymized aggregate statistics without names or enrollment numbers.

## Tests added

- Security helper tests: redirect validation, ZIP member validation and canonical public URL validation.
- SQLite adapter tests: schema initialization, qmark conversion, BLOB handling and connection closure.
- PostgreSQL adapter tests in GitHub Actions.
- Docker runtime smoke tests: app health, QR token round-trip, attendance idempotency, preservation of duplicate legacy imports, student-list redaction, invalid image rejection, local atomic storage, photo ownership and QR admin authorization.
- Dependency audit step via `pip-audit`.

## Remaining critical blockers

1. **Server-side liveness is not implemented.** The browser still sends `liveness_passed`; a crafted client can forge this boolean. Client-supplied `liveness_score` is ignored by the server. Face matching is server-side, but anti-spoofing is not. Do not claim secure biometric liveness until server-verified challenge/response frames are added and tested.
2. **CI has not yet completed.** The latest GitHub Actions runs were queued when this report was updated. No completed Docker build, full dependency installation, PostgreSQL test result or runtime smoke result is claimed until logs show success.
3. **Live S3/Redis provider integration and platform deployments have not been run.** Provider credentials, IAM policies, TLS, bucket privacy, region and volume behavior must be verified in the selected accounts.
4. **Backups are unencrypted ZIP files.** Store only on encrypted storage or encrypt with a managed KMS before off-site transfer; test restore to a separate target.
5. **Sensitive files remain tracked in a public repository.** `data/admins.xlsx` and `data/students.xlsx` were preserved, not opened or deleted. Make the repository private and perform verified backup/migration before removing these files from Git history.
6. **Face matching has not been end-to-end tested against a consented test dataset.** Do not use real student biometrics in CI fixtures or public issues.

## Verification honesty

An isolated local harness containing the branch's security helper and SQLite adapter logic ran five dependency-light tests successfully. The repository CI pipeline is the source of truth for full compilation, dependency audit, PostgreSQL and Docker tests; its runs were still queued. No live production deployment or anti-spoofing test is claimed.

