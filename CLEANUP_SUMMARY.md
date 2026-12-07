# MarkSmart — Cleanup and Repository Hygiene

## Changes on `deployment/portable-runtime`

- Added `.dockerignore` and retained `.gitignore` rules for runtime data, secrets, generated QR images, uploads, caches and logs.
- Removed eight expired generated QR PNG artifacts from this development branch; they remain in `main` and earlier Git history until an authorized merge/history cleanup.
- Added environment-driven storage/configuration and deployment documentation.
- Added Docker, Render and Fly.io deployment configuration.
- Added test and CI workflows.

## Data deliberately preserved

- `data/admins.xlsx` and `data/students.xlsx` remain tracked and were not opened, modified or deleted because they may contain real records.
- No student rows, face embeddings, database records or uploaded student photographs were deleted.
- `.gitignore` and `.dockerignore` do not remove files that are already tracked by Git.

## Repository privacy warning

The repository is currently public and contains the tracked Excel files listed above. They may contain personal information or credentials. The owner should make the repository private immediately and arrange a verified backup/migration before removing these files from Git tracking/history. Do not publish their contents in issues, logs or deployment artifacts.

## Generated artifacts

New runtime QR images, uploaded photos, databases, logs, backups, `.env` files and Python caches are excluded from Docker build context and ignored for future Git additions. Existing historical Git blobs are not erased by ignore rules.

