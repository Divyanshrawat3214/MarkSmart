import os
import stat
import tempfile
import unittest
import zipfile
import uuid

from security import safe_archive_member, safe_redirect_target, build_public_url


class SecurityHelperTests(unittest.TestCase):
    def test_safe_redirect_accepts_local_path(self):
        self.assertEqual(safe_redirect_target('/dashboard?tab=attendance'), '/dashboard?tab=attendance')

    def test_safe_redirect_rejects_external_or_malformed_targets(self):
        targets = ('https://evil.example/', '//evil.example/', r'/\\evil.example', '/ok\\r\\nLocation: https://evil.example', '/%2f%2fevil.example')
        for target in targets:
            with self.subTest(target=target):
                self.assertIsNone(safe_redirect_target(target))

    def test_safe_zip_member_accepts_nested_image(self):
        self.assertTrue(safe_archive_member(zipfile.ZipInfo('class_a/student_1.jpg')))

    def test_safe_zip_member_rejects_traversal_and_absolute_paths(self):
        names = ('../escape.png', 'a/../../escape.png', '/tmp/escape.png', r'..\\escape.png', 'C:/escape.png', 'folder//image.png')
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(safe_archive_member(zipfile.ZipInfo(name)))

    def test_safe_zip_member_rejects_symlinks_and_special_files(self):
        symlink = zipfile.ZipInfo('link.jpg')
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.assertFalse(safe_archive_member(symlink))
        fifo = zipfile.ZipInfo('pipe.jpg')
        fifo.external_attr = (stat.S_IFIFO | 0o600) << 16
        self.assertFalse(safe_archive_member(fifo))

    def test_email_links_require_configured_https_origin(self):
        self.assertEqual(build_public_url('https://attendance.example.com', '/student/register?token=abc'), 'https://attendance.example.com/student/register?token=abc')
        for origin in ('http://attendance.example.com', 'https://user:pass@attendance.example.com', 'https://attendance.example.com/path', 'https://evil.example.com\\\\@attendance.example.com'):
            with self.subTest(origin=origin):
                self.assertIsNone(build_public_url(origin, '/reset'))


class DatabaseAdapterTests(unittest.TestCase):
    def test_qmark_conversion_does_not_rewrite_quoted_question_marks(self):
        from database import _qmark_to_format
        self.assertEqual(_qmark_to_format("SELECT '?' AS literal, ? AS value, \"?\" AS quoted"), "SELECT '?' AS literal, %s AS value, \"?\" AS quoted")

    def test_database_initialization_and_connection_cleanup(self):
        import config
        import database

        if database.is_postgres():
            database.init_database()
            with database.get_db() as conn:
                row = conn.cursor().execute('SELECT ? AS value', (42,)).fetchone()
                self.assertEqual(row['value'], 42)
                cursor = conn.cursor()
                probe = uuid.uuid4().hex
                cursor.execute(
                    'INSERT INTO students (enroll_no, name, class, photo_filename, face_embedding, email, metadata) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    (probe, 'CI Probe', 'CI', '', b'\\x00\\x01', 'ci-' + probe + '@example.invalid', ''),
                )
                saved = cursor.execute('SELECT face_embedding FROM students WHERE enroll_no = ?', (probe,)).fetchone()
                self.assertEqual(bytes(saved['face_embedding']), b'\\x00\\x01')
                cursor.execute('DELETE FROM students WHERE enroll_no = ?', (probe,))
            self.assertEqual(conn.raw.closed, 1)
            return

        with tempfile.TemporaryDirectory(prefix='marksmart-test-db-') as directory:
            old_dir = config.DATA_DIR
            old_url = config.DATABASE_URL
            try:
                config.DATA_DIR = directory
                config.DATABASE_URL = ''
                database.init_database()
                with database.get_db() as conn:
                    row = conn.cursor().execute('SELECT ? AS value', (42,)).fetchone()
                    self.assertEqual(row['value'], 42)
                    cursor = conn.cursor()
                    probe = uuid.uuid4().hex
                    cursor.execute(
                        'INSERT INTO students (enroll_no, name, class, photo_filename, face_embedding, email, metadata) VALUES (?, ?, ?, ?, ?, ?, ?)',
                        (probe, 'CI Probe', 'CI', '', b'\\x00\\x01', 'ci-' + probe + '@example.invalid', ''),
                    )
                    saved = cursor.execute('SELECT face_embedding FROM students WHERE enroll_no = ?', (probe,)).fetchone()
                    self.assertEqual(bytes(saved['face_embedding']), b'\\x00\\x01')
                    cursor.execute('DELETE FROM students WHERE enroll_no = ?', (probe,))
                with self.assertRaises(Exception):
                    conn.execute('SELECT 1')
            finally:
                config.DATA_DIR = old_dir
                config.DATABASE_URL = old_url


if __name__ == '__main__':
    unittest.main()
