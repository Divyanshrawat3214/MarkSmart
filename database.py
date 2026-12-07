"""SQLite/PostgreSQL database adapter with request-scoped connections.

SQLite is intended for local development and one-instance deployments.
PostgreSQL is required for horizontally scaled deployments.
"""
import contextlib
import logging
import os
import re
import sqlite3

import numpy as np
import config

logger = logging.getLogger(__name__)


def get_database_url():
    return (getattr(config, "DATABASE_URL", None) or os.environ.get("DATABASE_URL", "")).strip()


def is_postgres():
    dsn = get_database_url()
    if not dsn:
        return False
    if dsn.startswith(("postgres://", "postgresql://")):
        return True
    raise RuntimeError("DATABASE_URL must use a postgresql:// scheme; unset it to use SQLite locally")


def get_db_path():
    return os.path.join(config.DATA_DIR, "marksmart.db")


def _qmark_to_format(statement):
    """Translate DB-API qmark placeholders without touching quoted SQL strings."""
    output = []
    single = False
    double = False
    i = 0
    while i < len(statement):
        char = statement[i]
        if char == "'" and not double:
            output.append(char)
            if single and i + 1 < len(statement) and statement[i + 1] == "'":
                output.append("'")
                i += 2
                continue
            single = not single
        elif char == '"' and not single:
            output.append(char)
            if double and i + 1 < len(statement) and statement[i + 1] == '"':
                output.append('"')
                i += 2
                continue
            double = not double
        elif char == "?" and not single and not double:
            output.append("%s")
        else:
            output.append(char)
        i += 1
    return "".join(output)


class _PostgresCursor:
    def __init__(self, connection):
        from psycopg2.extras import RealDictCursor
        self._cursor = connection.cursor(cursor_factory=RealDictCursor)

    def execute(self, statement, params=None):
        self._cursor.execute(_qmark_to_format(statement), params or ())
        return self

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    @property
    def rowcount(self):
        return self._cursor.rowcount

    @property
    def description(self):
        return self._cursor.description

    def close(self):
        self._cursor.close()


class _PostgresConnection:
    def __init__(self, raw):
        self.raw = raw

    def cursor(self):
        return _PostgresCursor(self.raw)

    def commit(self):
        self.raw.commit()

    def rollback(self):
        self.raw.rollback()

    def close(self):
        self.raw.close()


def get_connection():
    """Create a new connection; its owner must close it."""
    if is_postgres():
        import psycopg2
        dsn = get_database_url()
        if dsn.startswith("postgres://"):
            dsn = "postgresql://" + dsn[len("postgres://"):]
        return _PostgresConnection(psycopg2.connect(
            dsn,
            connect_timeout=int(os.environ.get("DB_CONNECT_TIMEOUT", "10")),
            application_name="MarkSmart",
            keepalives=1,
            keepalives_idle=30,
            keepalives_interval=10,
            keepalives_count=3,
        ))

    db_path = get_db_path()
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    connection = sqlite3.connect(db_path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


@contextlib.contextmanager
def get_db():
    """Yield a transaction-scoped connection and always release it."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_database():
    """Create missing schema and indexes without dropping or rewriting records."""
    postgres = is_postgres()
    if not postgres:
        os.makedirs(os.path.dirname(get_db_path()), exist_ok=True)

    with get_db() as conn:
        cursor = conn.cursor()
        if not postgres:
            cursor.execute("PRAGMA journal_mode = WAL")

        id_type = "BIGSERIAL PRIMARY KEY" if postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
        blob_type = "BYTEA" if postgres else "BLOB"
        cursor.execute(f"""CREATE TABLE IF NOT EXISTS users (
            id {id_type}, email TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
        cursor.execute(f"""CREATE TABLE IF NOT EXISTS students (
            enroll_no TEXT PRIMARY KEY, name TEXT NOT NULL, class TEXT DEFAULT '',
            photo_filename TEXT DEFAULT '', face_embedding {blob_type}, password_hash TEXT,
            email TEXT, metadata TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
        cursor.execute(f"""CREATE TABLE IF NOT EXISTS attendance (
            id {id_type}, enroll_no TEXT NOT NULL, name TEXT NOT NULL, date TEXT NOT NULL,
            time TEXT NOT NULL, latitude TEXT, longitude TEXT, liveness_score TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
        cursor.execute(f"""CREATE TABLE IF NOT EXISTS feedback (
            id {id_type}, name TEXT NOT NULL, message TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")

        if postgres:
            for column, declaration in (
                ("password_hash", "TEXT"), ("email", "TEXT"),
                ("class", "TEXT DEFAULT ''"), ("photo_filename", "TEXT DEFAULT ''"),
            ):
                cursor.execute(f"ALTER TABLE students ADD COLUMN IF NOT EXISTS {column} {declaration}")
        else:
            existing = {row[1] for row in cursor.execute("PRAGMA table_info(students)").fetchall()}
            for column, declaration in (
                ("password_hash", "TEXT"), ("email", "TEXT"),
                ("class", "TEXT DEFAULT ''"), ("photo_filename", "TEXT DEFAULT ''"),
            ):
                if column not in existing:
                    cursor.execute(f"ALTER TABLE students ADD COLUMN {column} {declaration}")

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_attendance_date ON attendance(date)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_attendance_enroll ON attendance(enroll_no)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_students_class ON students(class)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)")
    logger.info("Database initialized successfully (%s)", "postgresql" if postgres else "sqlite")


def encode_embedding(embedding):
    if embedding is None:
        return None
    return np.asarray(embedding, dtype=np.float64).tobytes()


def decode_embedding(blob_data):
    if blob_data is None:
        return None
    try:
        return np.frombuffer(bytes(blob_data), dtype=np.float64)
    except Exception:
        logger.exception("Unable to decode stored face embedding")
        return None
