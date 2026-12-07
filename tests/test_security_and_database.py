import os
import stat
import tempfile
import unittest
import zipfile
import uuid

from security import safe_archive_member, safe_redirect_target, build_public_url


class SecurityHelperTests(unittest.TestCase):
    def test_safe_redirect_accepts_local_path(self):
        self.assertEqual(safe_redirect_target("/dashboard?tab=attendance"), "/dashboard?tab=attendance")

    def test_safe_redirect_rejects_external_or_malformed_targets(self):
        for target in ("https://evil.example/", "//evil.example/", r"/\evil.example", "/ok\r\nLocation: https://evil.example"):
            with self.subTest(target=target):
                self.assertIsNone(safe_redirect_target(target))

    def test_safe_zip_member_accepts_nested_image(self):
        self.assertTrue(safe_archive_member(zipfile.ZipInfo("class_a/student_1.jpg")))

    def test_safe_zip_member_rejects_traversal_and_absolute_paths(self):
        for name in ("../escape.png", "a/../../escape.png", "/tmp/escape.png", r"..\escape.png", "C:/escape.png"):
            with self.subTest(name=name):
                self.assertFalse(safe_archive_member(zipfile.ZipInfo(name)))

    def test_safe_zip_member_rejects_symlink(self):
        info = zipfile.ZipInfo("link.jpg")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.assertFalse(safe_archive_member(info))

    def test_email_links_require_configured_https_origin(self):
        self.assertEqual(
            build_public_url("https://attendance.example.com", "/student/register?token=abc"),
            "https://attendance.example.com/student/register?token=abc",
        )
        self.assertIsNone(build_public_url("http://attendance.example.com", "/reset"))
        self.assertIsNone(build_public_url("https://user:pass@attendance.example.com", "/reset"))


class DatabaseAdapterTests(unittest.TestCase):
    def test_database_initialization_and_qmark_compatibility(self):
        import config
        import database

        if database.is_postgres():
            database.init_database()
            with database.get_db() as conn:
                row = conn.cursor().execute("SELECT ? AS value", (42,)).fetchone()
                self.assertEqual(row["value"], 42)
                cursor = conn.cursor()
                probe = uuid.uuid4().hex
                cursor.execute(
                    "INSERT INTO students (enroll_no, name, class, photo_filename, face_embedding, email, metadata) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (probe, "CI Probe", "CI", "", b"\x00\x01", "ci-" + probe + "@example.invalid", ""),
                )
                saved = cursor.execute("SELECT face_embedding FROM students WHERE enroll_no = ?", (probe,)).fetchone()
                self.assertEqual(bytes(saved["face_embedding"]), b"\x00\x01")
                cursor.execute("DELETE FROM students WHERE enroll_no = ?", (probe,))
            return

        with tempfile.TemporaryDirectory(prefix="marksmart-test-db-") as directory:
            old_dir = config.DATA_DIR
            old_url = config.DATABASE_URL
            old_connection = getattr(database._thread_local, "connection", None)
            try:
                if old_connection is not None:
                    old_connection.close()
                    del database._thread_local.connection
                config.DATA_DIR = directory
                config.DATABASE_URL = ""
                database.init_database()
                with database.get_db() as conn:
                    row = conn.cursor().execute("SELECT ? AS value", (42,)).fetchone()
                    self.assertEqual(row["value"], 42)
                    cursor = conn.cursor()
                    probe = uuid.uuid4().hex
                    cursor.execute(
                        "INSERT INTO students (enroll_no, name, class, photo_filename, face_embedding, email, metadata) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (probe, "CI Probe", "CI", "", b"\x00\x01", "ci-" + probe + "@example.invalid", ""),
                    )
                    saved = cursor.execute("SELECT face_embedding FROM students WHERE enroll_no = ?", (probe,)).fetchone()
                    self.assertEqual(bytes(saved["face_embedding"]), b"\x00\x01")
                    cursor.execute("DELETE FROM students WHERE enroll_no = ?", (probe,))
            finally:
                connection = getattr(database._thread_local, "connection", None)
                if connection is not None:
                    connection.close()
                    del database._thread_local.connection
                config.DATA_DIR = old_dir
                config.DATABASE_URL = old_url


if __name__ == "__main__":
    unittest.main()
