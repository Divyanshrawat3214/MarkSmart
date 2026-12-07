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
        cls.client = app.test_client()

    def test_health_endpoint(self):
        response = self.client.get('/healthz')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['status'], 'ok')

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
        second = AttendanceModel.add(enroll, 'CI Student', date, '10:00:01', '0', '0', 1.0)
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

    def test_private_photo_route_requires_authentication(self):
        response = self.client.get('/uploads/not-a-real-student-photo.jpg')
        self.assertIn(response.status_code, (302, 401))


if __name__ == '__main__':
    unittest.main()
