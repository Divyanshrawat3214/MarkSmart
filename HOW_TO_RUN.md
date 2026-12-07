# How to Run MarkSmart

## Local development (Python 3.11)

```powershell
.\venv311\Scripts\Activate.ps1
pip install -r requirements.txt
$env:APP_ENV='development'
$env:ADMIN_USERNAMES='your-admin-username'
python setup_admin.py
python app.py
```

Open `http://localhost:5000`. There are **no default login credentials**. Sign in with the account you created using `setup_admin.py`.

On Linux/macOS:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export APP_ENV=development
export ADMIN_USERNAMES=your-admin-username
python setup_admin.py
python app.py
```

## Production

Do not use `python app.py` as the production server. Configure all production environment variables first, then run the pinned WSGI server.

Required values:

- `APP_ENV=production`
- independent random `SECRET_KEY` and `JWT_SECRET_KEY`
- `ADMIN_USERNAMES` containing the allowlisted administrator usernames
- `PUBLIC_BASE_URL` set to the canonical HTTPS origin (no path)
- `RATELIMIT_STORAGE_URI` set to Redis for production; `ALLOW_IN_MEMORY_RATE_LIMITS=true` is an explicit single-instance-only exception
- persistent `DATA_DIR` for SQLite/local media, or PostgreSQL + private S3-compatible storage for multi-instance use

Example secret generation:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Use the production launcher:

```bash
python start_production.py
```

Windows PowerShell can use `start_production.ps1`; it checks required configuration and starts Waitress. Linux uses Gunicorn. Both default to one worker and two request threads.

## Docker

```bash
docker build -t marksmart .
docker run --rm -p 5000:5000 --env-file .env -v marksmart-data:/data marksmart
```

Ensure `.env` contains valid production values and is never committed. For the SQLite/local-media mode, the mounted `/data` volume must be persistent. For multi-instance deployment, use PostgreSQL, Redis and S3-compatible storage.

## Documentation

- Setup and features: `README_SETUP.md`
- Platform compatibility and deployment: `DEPLOYMENT_PLATFORMS.md`
- Security findings and verification: `SECURITY_AUDIT.md`

