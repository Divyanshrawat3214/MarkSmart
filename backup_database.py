"""Consistent SQLite/PostgreSQL + media backup.

For PostgreSQL, pg_dump must be installed in PATH. Backups contain sensitive
student records and biometrics; store them on encrypted, access-controlled storage.
"""
import datetime
import os
import shutil
import sqlite3
import subprocess
import tempfile
import zipfile
from urllib.parse import parse_qs, unquote, urlsplit

import config
from database import get_db_path, is_postgres
from storage import get_storage


def _backup_postgres(destination):
    dsn = os.environ.get("DATABASE_URL", "").strip()
    parsed = urlsplit(dsn)
    if not parsed.hostname or not parsed.path.strip("/"):
        raise RuntimeError("DATABASE_URL is missing PostgreSQL host or database name")
    executable = shutil.which("pg_dump")
    if not executable:
        raise RuntimeError("pg_dump is required for PostgreSQL backups")
    child_env = os.environ.copy()
    if parsed.password:
        child_env["PGPASSWORD"] = unquote(parsed.password)
    query = parse_qs(parsed.query)
    if query.get("sslmode"):
        child_env["PGSSLMODE"] = query["sslmode"][0]
    command = [
        executable, "--format=custom", "--no-owner", "--no-acl",
        "--host", parsed.hostname,
        "--port", str(parsed.port or 5432),
        "--username", unquote(parsed.username or ""),
        "--dbname", unquote(parsed.path.lstrip("/")),
        "--file", destination,
    ]
    subprocess.run(command, env=child_env, check=True, capture_output=True, timeout=900)


def _backup_sqlite(destination):
    source_path = get_db_path()
    if not os.path.isfile(source_path):
        raise FileNotFoundError("SQLite database file not found")
    source = sqlite3.connect(source_path, timeout=30)
    target = sqlite3.connect(destination)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


def backup_database():
    backup_dir = os.path.abspath(os.environ.get("BACKUP_DIR", os.path.join(config.DATA_DIR, "backups")))
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(backup_dir, 0o700)
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    archive_path = os.path.join(backup_dir, f"marksmart_backup_{timestamp}.zip")
    temp_fd, temp_archive = tempfile.mkstemp(prefix=".marksmart-backup-", suffix=".tmp", dir=backup_dir)
    os.close(temp_fd)

    try:
        with tempfile.TemporaryDirectory(prefix="marksmart-backup-") as work_dir:
            database_name = "marksmart.dump" if is_postgres() else "marksmart.db"
            database_path = os.path.join(work_dir, database_name)
            if is_postgres():
                _backup_postgres(database_path)
            else:
                _backup_sqlite(database_path)

            media_dir = os.path.join(work_dir, "media")
            get_storage().backup_media(media_dir)
            with zipfile.ZipFile(temp_archive, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.write(database_path, database_name)
                for root, _, files in os.walk(media_dir):
                    for filename in files:
                        path = os.path.join(root, filename)
                        archive.write(path, os.path.relpath(path, media_dir))
            if os.name == "posix":
                os.chmod(temp_archive, 0o600)
            os.replace(temp_archive, archive_path)

    finally:
        if os.path.exists(temp_archive):
            os.remove(temp_archive)

    backups = sorted(
        name for name in os.listdir(backup_dir)
        if name.startswith("marksmart_backup_") and name.endswith(".zip")
    )
    for old_name in backups[:-30]:
        os.remove(os.path.join(backup_dir, old_name))
    return archive_path


if __name__ == "__main__":
    print("Created backup:", backup_database())
