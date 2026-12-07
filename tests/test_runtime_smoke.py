import os
import tempfile
import unittest
import uuid

@unittest.skipUnless(os.environ.get('MARKSMART_RUNTIME_TESTS') == '1', 'run inside the production container smoke test')
class RuntimeSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import app
        cls.app = app

    def setUp(self):
        self.client = self.app.test_client()

    def test_health_endpoint(self):
        response = self.client.get('/healthz')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['status'], 'ok')
        self.assertEqual(response.headers.get('X-Frame-Options'), 'DENY')
        self.assertEqual(response.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertIn("object-src 'none'", response.headers.get('Content-Security-Policy', ''))

    def test_https_redirect_uses_canonical_origin_not_host_header(self):
        import config
        response = self.client.get('/auth', base_url='http://attacker.example')
        self.assertEqual(response.status_code, 308)
        self.assertTrue(response.headers['Location'].startswith(config.PUBLIC_BASE_URL + '/'))
        self.assertNotIn('attacker.example', response.headers['Location'])
    def test_qr_token_round_trip(self):
        from app import generate_qr_token, verify_qr_token
        token = generate_qr_token()
        payload = verify_qr_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload.get('iss'), 'marksmart')
        self.assertEqual(payload.get('aud'), 'attendance')

    def test_attendance_insert_is_idempotent(self):
        from models import AttendanceModel
        from database import get_db
        enroll = 'ci-' + uuid.uuid4().hex
        date = '2099-01-01'
        first = AttendanceModel.add_once(enroll, 'CI Student', date, '10:00:00', '0', '0', 1.0)
        second = AttendanceModel.add_once(enroll, 'CI Student', date, '10:00:01', '0', '0', 1.0)
        try:
            self.assertTrue(first[0], first[1])
            self.assertFalse(second[0])
            self.assertIn('already marked', second[1].lower())
        finally:
            with get_db() as conn:
                conn.cursor().execute('DELETE FROM attendance WHERE enroll_no = ? AND date = ?', (enroll, date))

    def test_student_listing_omits_biometric_and_password_fields(self):
        from database import get_db
        from models import StudentModel
        enroll = 'ci-' + uuid.uuid4().hex
        with get_db() as conn:
            conn.cursor().execute(
                'INSERT INTO students (enroll_no, name, class, photo_filename, face_embedding, password_hash, email, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                (enroll, 'CI Student', 'CI', 'ci.jpg', b'\\x00\\x01', 'not-a-real-hash', None, ''),
            )
        try:
            student = next(item for item in StudentModel.get_all() if item['enroll_no'] == enroll)
            self.assertNotIn('face_embedding', student)
            self.assertNotIn('password_hash', student)
        finally:
            with get_db() as conn:
                conn.cursor().execute('DELETE FROM students WHERE enroll_no = ?', (enroll,))

    def test_legacy_attendance_imports_can_preserve_same_day_rows(self):
        from models import AttendanceModel
        from database import get_db
        enroll = 'ci-import-' + uuid.uuid4().hex
        date = '2099-01-02'
        try:
            self.assertTrue(AttendanceModel.add(enroll, 'CI Import', date, '09:00:00')[0])
            self.assertTrue(AttendanceModel.add(enroll, 'CI Import', date, '10:00:00')[0])
            with get_db() as conn:
                count = conn.cursor().execute('SELECT COUNT(*) AS n FROM attendance WHERE enroll_no = ? AND date = ?', (enroll, date)).fetchone()['n']
            self.assertEqual(count, 2)
        finally:
            with get_db() as conn:
                conn.cursor().execute('DELETE FROM attendance WHERE enroll_no = ? AND date = ?', (enroll, date))

    def test_invalid_upload_bytes_are_rejected(self):
        from app import validate_image_file
        with tempfile.TemporaryDirectory(prefix='marksmart-invalid-image-') as directory:
            path = os.path.join(directory, 'invalid.jpg')
            with open(path, 'wb') as handle:
                handle.write(b'not-an-image')
            self.assertFalse(validate_image_file(path))

    def test_local_storage_writes_are_atomic(self):
        import config
        from storage import LocalStorage
        from PIL import Image
        with tempfile.TemporaryDirectory(prefix='marksmart-storage-') as directory:
            old_uploads, old_qr = config.UPLOADS_DIR, config.QR_DIR
            try:
                config.UPLOADS_DIR = os.path.join(directory, 'uploads')
                config.QR_DIR = os.path.join(directory, 'qr')
                storage = LocalStorage()
                source = os.path.join(directory, 'source.jpg')
                with open(source, 'wb') as handle:
                    handle.write(b'test-photo-bytes')
                storage.save_upload_path(source, 'student-ci.jpg')
                with open(storage.upload_path('student-ci.jpg'), 'rb') as handle:
                    self.assertEqual(handle.read(), b'test-photo-bytes')
                storage.save_qr_image(Image.new('RGB', (8, 8), 'white'), 'ci.png')
                self.assertTrue(os.path.isfile(storage.qr_path('ci.png')))
                self.assertFalse(any(name.startswith('.marksmart-') for name in os.listdir(config.UPLOADS_DIR)))
                self.assertFalse(any(name.startswith('.marksmart-') for name in os.listdir(config.QR_DIR)))
            finally:
                config.UPLOADS_DIR, config.QR_DIR = old_uploads, old_qr

    def test_backup_is_atomic_private_and_contains_database_and_media(self):
        import config
        from database import init_database
        from backup_database import backup_database
        import zipfile
        with tempfile.TemporaryDirectory(prefix='marksmart-backup-test-') as directory:
            old_data, old_uploads, old_qr = config.DATA_DIR, config.UPLOADS_DIR, config.QR_DIR
            old_backup = os.environ.get('BACKUP_DIR')
            try:
                config.DATA_DIR = os.path.join(directory, 'data')
                config.UPLOADS_DIR = os.path.join(directory, 'uploads')
                config.QR_DIR = os.path.join(directory, 'qr')
                backup_dir = os.path.join(directory, 'backups')
                os.environ['BACKUP_DIR'] = backup_dir
                os.makedirs(config.UPLOADS_DIR, exist_ok=True)
                os.makedirs(config.QR_DIR, exist_ok=True)
                with open(os.path.join(config.UPLOADS_DIR, 'photo.bin'), 'wb') as handle:
                    handle.write(b'private-media')
                with open(os.path.join(config.QR_DIR, 'qr.png'), 'wb') as handle:
                    handle.write(b'qr-media')
                init_database()
                archive_path = backup_database()
                self.assertTrue(os.path.isfile(archive_path))
                if os.name == 'posix':
                    self.assertEqual(os.stat(archive_path).st_mode & 0o777, 0o600)
                with zipfile.ZipFile(archive_path) as archive:
                    self.assertIsNone(archive.testzip())
                    self.assertIn('marksmart.db', archive.namelist())
                    self.assertIn('uploads/photo.bin', archive.namelist())
                    self.assertIn('qr_codes/qr.png', archive.namelist())
                self.assertFalse(any(name.endswith('.tmp') for name in os.listdir(backup_dir)))
            finally:
                config.DATA_DIR, config.UPLOADS_DIR, config.QR_DIR = old_data, old_uploads, old_qr
                if old_backup is None:
                    os.environ.pop('BACKUP_DIR', None)
                else:
                    os.environ['BACKUP_DIR'] = old_backup
    def test_gemini_summary_defaults_to_local_and_keeps_student_identifiers_local(self):
        import config
        from chatbot_utils import generate_gemini_summary
        old_key = config.GEMINI_API_KEY
        old_opt_in = config.GEMINI_ALLOW_ATTENDANCE_DATA
        try:
            config.GEMINI_API_KEY = 'not-used-in-this-test'
            config.GEMINI_ALLOW_ATTENDANCE_DATA = False
            stats = {'student': {'name': 'Private Student', 'enroll_no': 'PRIVATE-123'}, 'total_days_present': 8, 'total_days_absent': 2, 'total_days_in_period': 10, 'attendance_percentage': 80.0, 'monthly_breakdown': {}}
            summary = generate_gemini_summary(stats)
            self.assertIn('Private Student', summary)
            self.assertIn('PRIVATE-123', summary)
            self.assertIn('80.00%', summary)
        finally:
            config.GEMINI_API_KEY = old_key
            config.GEMINI_ALLOW_ATTENDANCE_DATA = old_opt_in

    def test_student_can_only_read_own_photo(self):
        import config
        from database import get_db
        with tempfile.TemporaryDirectory(prefix='marksmart-photo-access-') as directory:
            old_uploads = config.UPLOADS_DIR
            enroll = 'ci-photo-' + uuid.uuid4().hex
            try:
                config.UPLOADS_DIR = directory
                owned = 'owned-' + uuid.uuid4().hex + '.jpg'
                other = 'other-' + uuid.uuid4().hex + '.jpg'
                for filename in (owned, other):
                    with open(os.path.join(directory, filename), 'wb') as handle:
                        handle.write(b'private-test-file')
                with get_db() as conn:
                    conn.cursor().execute(
                        'INSERT INTO students (enroll_no, name, class, photo_filename, face_embedding, password_hash, email, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                        (enroll, 'CI Photo Owner', 'CI', owned, None, 'test-only-hash', None, ''),
                    )
                with self.client.session_transaction() as session:
                    session['_user_id'] = 'student:' + enroll
                    session['_fresh'] = True
                own_response = self.client.get('/uploads/' + owned)
                other_response = self.client.get('/uploads/' + other)
                self.assertEqual(own_response.status_code, 200)
                self.assertEqual(other_response.status_code, 404)
                qr_response = self.client.get('/generate_qr')
                self.assertIn(qr_response.status_code, (302, 403))
            finally:
                with get_db() as conn:
                    conn.cursor().execute('DELETE FROM students WHERE enroll_no = ?', (enroll,))
                config.UPLOADS_DIR = old_uploads
    def test_private_photo_route_requires_authentication(self):
        response = self.client.get('/uploads/not-a-real-student-photo.jpg')
        self.assertIn(response.status_code, (302, 401))


if __name__ == '__main__':
    unittest.main()
