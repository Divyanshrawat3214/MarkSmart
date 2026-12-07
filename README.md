---
title: MarkSmart Attendance
emoji: 🧑‍🎓
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 5000
pinned: false
---

# MarkSmart

MarkSmart is a Flask-based attendance application with QR/JWT attendance sessions, student management and server-side face matching.

## Hugging Face Spaces suitability

This repository can run as a Docker Space for a **demo only**. Configure `APP_ENV`, independent `SECRET_KEY` and `JWT_SECRET_KEY`, `ADMIN_USERNAMES`, `PUBLIC_BASE_URL`, and shared `RATELIMIT_STORAGE_URI` in Space secrets. Use external managed PostgreSQL and private S3-compatible storage; do not rely on the Space's local filesystem for persistence.

Do not upload real student records, face photographs or biometric embeddings to a public Space. Keep the Space private and follow institutional privacy/consent requirements.

**Security limitation:** attendance liveness is currently checked in the browser and can be forged by a crafted client. Do not use this demo for high-stakes attendance or anti-spoofing.

See `DEPLOYMENT_PLATFORMS.md` for deployment details and known limitations.

