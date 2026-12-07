"""Environment-driven configuration for MarkSmart."""
import os
import secrets
from urllib.parse import urlsplit

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
ENV = os.environ.get("APP_ENV", os.environ.get("FLASK_ENV", "development")).lower()
IS_PRODUCTION = ENV == "production"

def _secret(name):
    value = os.environ.get(name)
    if IS_PRODUCTION and not value:
        raise RuntimeError(f"{name} must be set in production; configure it as a deployment secret.")
    return value or secrets.token_hex(32)

SECRET_KEY = _secret("SECRET_KEY")
JWT_SECRET_KEY = _secret("JWT_SECRET_KEY")

# Redirect writable paths to platform-mounted storage using environment variables.
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data")))
QR_DIR = os.path.abspath(os.environ.get("QR_DIR", os.path.join(DATA_DIR, "qr_codes")))
UPLOADS_DIR = os.path.abspath(os.environ.get("UPLOADS_DIR", os.path.join(BASE_DIR, "uploads")))
FACES_DIR = os.path.abspath(os.environ.get("FACES_DIR", os.path.join(DATA_DIR, "faces")))

ATTENDANCE_FILE = os.path.join(DATA_DIR, "attendance.xlsx")
STUDENTS_FILE = os.path.join(DATA_DIR, "students.xlsx")
FEEDBACK_FILE = os.path.join(DATA_DIR, "feedback.xlsx")
ADMINS_FILE = os.path.join(DATA_DIR, "admins.xlsx")

for directory in (DATA_DIR, QR_DIR, UPLOADS_DIR, FACES_DIR):
    os.makedirs(directory, exist_ok=True)

MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", str(8 * 1024 * 1024)))
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg"}
JWT_EXPIRY_MINUTES = int(os.environ.get("JWT_EXPIRY_MINUTES", "30"))
FACE_TOLERANCE = float(os.environ.get("FACE_TOLERANCE", "0.6"))

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = IS_PRODUCTION
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_NAME = "marksmart_session"
PERMANENT_SESSION_LIFETIME = 86400
DEBUG = not IS_PRODUCTION
TESTING = False
PREFERRED_URL_SCHEME = "https" if IS_PRODUCTION else "http"
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "5000"))
WORKERS = max(1, int(os.environ.get("WEB_CONCURRENCY", os.environ.get("WORKERS", "1"))))
INSTANCE_COUNT = max(1, int(os.environ.get("INSTANCE_COUNT", "1"))))
PROXY_FIX_HOPS = max(0, int(os.environ.get("PROXY_FIX_HOPS", "1" if IS_PRODUCTION else "0")))

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
# Containers should log to stdout/stderr unless a mounted log file is explicitly configured.
LOG_FILE = os.environ.get("LOG_FILE", "").strip()
LOG_MAX_BYTES = int(os.environ.get("LOG_MAX_BYTES", str(5 * 1024 * 1024)))
LOG_BACKUP_COUNT = int(os.environ.get("LOG_BACKUP_COUNT", "2"))
if LOG_FILE:
    LOG_FILE = os.path.abspath(LOG_FILE)
    log_dir = os.path.dirname(LOG_FILE)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
GEMINI_ALLOW_ATTENDANCE_DATA = os.environ.get("GEMINI_ALLOW_ATTENDANCE_DATA", "false").lower() == "true"
ADMIN_USERNAMES = [u.strip().lower() for u in os.environ.get("ADMIN_USERNAMES", "").split(",") if u.strip()]
ADMIN_DEPARTMENT_CODE = os.environ.get("ADMIN_DEPARTMENT_CODE", "").strip()
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
STORAGE_BACKEND = os.environ.get("STORAGE_BACKEND", "local").strip().lower()
S3_BUCKET = os.environ.get("S3_BUCKET", "").strip()
S3_REGION = os.environ.get("S3_REGION", "ap-south-1").strip()
S3_ENDPOINT_URL = os.environ.get("S3_ENDPOINT_URL", "").strip() or None
S3_ACCESS_KEY_ID = os.environ.get("S3_ACCESS_KEY_ID", "").strip() or None
S3_SECRET_ACCESS_KEY = os.environ.get("S3_SECRET_ACCESS_KEY", "").strip() or None
BACKUP_DIR = os.path.abspath(os.environ.get("BACKUP_DIR", os.path.join(DATA_DIR, "backups")))
TRUSTED_ORIGINS = [v.strip().lower() for v in os.environ.get("TRUSTED_ORIGINS", "").split(",") if v.strip()]
RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "").strip() or "memory://"
ALLOW_IN_MEMORY_RATE_LIMITS = os.environ.get("ALLOW_IN_MEMORY_RATE_LIMITS", "false").lower() == "true"

PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "").strip()
SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "true").lower() == "true"

if STORAGE_BACKEND not in ("local", "s3"):
    raise RuntimeError("STORAGE_BACKEND must be 'local' or 's3'")
if STORAGE_BACKEND == "s3" and not S3_BUCKET:
    raise RuntimeError("S3_BUCKET is required when STORAGE_BACKEND=s3")

if IS_PRODUCTION:
    if len(SECRET_KEY) < 32 or len(JWT_SECRET_KEY) < 32 or SECRET_KEY == JWT_SECRET_KEY:
        raise RuntimeError("SECRET_KEY and JWT_SECRET_KEY must be independent secrets of at least 32 characters")
    if not ADMIN_USERNAMES:
        raise RuntimeError("ADMIN_USERNAMES must contain at least one allowlisted administrator in production")
    try:
        _public_url = urlsplit(PUBLIC_BASE_URL)
        _public_port = _public_url.port
    except ValueError as exc:
        raise RuntimeError("PUBLIC_BASE_URL must be a valid canonical HTTPS origin") from exc
    if (
        _public_url.scheme != "https" or not _public_url.hostname
        or _public_url.username or _public_url.password
        or _public_url.path not in ("", "/") or _public_url.query or _public_url.fragment
        or (_public_port is not None and not 1 <= _public_port <= 65535)
    ):
        raise RuntimeError("PUBLIC_BASE_URL must be a valid canonical HTTPS origin without path, credentials, query or fragment")
    if RATELIMIT_STORAGE_URI.startswith("memory://"):
        if not ALLOW_IN_MEMORY_RATE_LIMITS:
            raise RuntimeError("Configure Redis via RATELIMIT_STORAGE_URI in production, or explicitly allow memory storage only for a single-instance deployment")
        if WORKERS != 1 or INSTANCE_COUNT != 1:
            raise RuntimeError("In-memory rate limiting is allowed only with one worker and one application instance")
    if INSTANCE_COUNT > 1:
        if not DATABASE_URL.startswith(("postgres://", "postgresql://")):
            raise RuntimeError("Multiple instances require PostgreSQL via DATABASE_URL")
        if STORAGE_BACKEND != "s3":
            raise RuntimeError("Multiple instances require shared S3-compatible media storage via STORAGE_BACKEND=s3")
