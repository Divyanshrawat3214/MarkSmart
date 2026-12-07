"""Database adapter for MarkSmart: SQLite locally, PostgreSQL in production."""
import contextlib
import logging
import os
import re
import sqlite3
import threading
import numpy as np
import config

logger = logging.getLogger(__name__)
_thread_local = threading.local()

def get_database_url():
    return (getattr(config, "DATABASE_URL", None) or os.environ.get("DATABASE_URL", "")).strip()

def is_postgres():
    return get_database_url().startswith(("postgres://", "postgresql://"))

def get_db_path():
    """SQLite database path (used by local mode and SQLite backup tools)."""
    return os.path.join(config.DATA_DIR, "marksmart.db")

class _PostgresCursor:
    """Small DB-API compatibility shim for existing qmark-style model SQL."""
    def __init__(self, connection):
        from psycopg2.extras import RealDictCursor
        self._cursor = connection.cursor(cursor_factory=RealDictCursor)
    def execute(self, statement, params=None):
        statement = re.sub(r"\?", "%s", statement)
        self._cursor.execute(statement, params or ())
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

def _connect_postgres():
    import psycopg2
    dsn = get_database_url()
    if dsn.startswith("postgres://"):
        dsn = "postgresql://" + dsn[len("postgres://"):]
    return _PostgresConnection(psycopg2.connect(dsn, connect_timeout=10))

def get_connection():
    """Return one connection per worker thread; reconnect after server disconnects."""
    connection = getattr(_thread_local, "connection", None)
    if is_postgres():
        if connection is None or getattr(getattr(connection, "raw", None), "closed", 1):
            _thread_local.connection = _connect_postgres()
    elif connection is None:
        db_path = get_db_path()
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        connection = sqlite3.connect(db_path, timeout=30, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA busy_timeout = 30000")
        _thread_local.connection = connection
    return _thread_local.connection

@contextlib.contextmanager
def get_db():
    """Transaction context. Existing model methods may also commit explicitly."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise

def init_database():
    """Create schema for SQLite or PostgreSQL without dropping existing rows."""
    postgres = is_postgres()
    if not postgres:
        os.makedirs(os.path.dirname(get_db_path()), exist_ok=True)
    with get_db() as conn:
        cursor = conn.cursor()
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
        feedback_id = "BIGSERIAL PRIMARY KEY" if postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
        cursor.execute(f"""CREATE TABLE IF NOT EXISTS feedback (
            id {feedback_id}, name TEXT NOT NULL, message TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
        if postgres:
            cursor.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS password_hash TEXT")
            cursor.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS email TEXT")
            cursor.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS class TEXT DEFAULT ''")
            cursor.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS photo_filename TEXT DEFAULT ''")
        else:
            existing = {row[1] for row in cursor.execute("PRAGMA table_info(students)").fetchall()}
            for column, declaration in (("password_hash", "TEXT"), ("email", "TEXT"), ("class", "TEXT DEFAULT ''"), ("photo_filename", "TEXT DEFAULT ''")):
                if column not in existing:
                    cursor.execute(f"ALTER TABLE students ADD COLUMN {column} {declaration}")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_attendance_date ON attendance(date)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_attendance_enroll ON attendance(enroll_no)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_students_class ON students(class)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)")
        conn.commit()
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
