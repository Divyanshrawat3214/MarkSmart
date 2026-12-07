import os
import io
import datetime
import secrets
import uuid
import jwt
import cv2
import numpy as np
import qrcode
import face_recognition
import bcrypt
import shutil
import pandas as pd
from flask import Flask, Blueprint, render_template, request, send_file, jsonify, redirect, url_for, flash
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from PIL import Image
import zipfile
import tempfile
import stat
import posixpath
import config
from models import StudentModel, AttendanceModel, FeedbackModel, UserModel, compute_face_embedding
from auth import init_auth, login_required, login_manager, User
from functools import wraps
from flask_login import current_user, UserMixin, login_user as flask_login_user, logout_user
from student_auth import validate_password, hash_password, verify_password
from database import get_db, init_database
import re
from urllib.parse import urlsplit
from security import safe_archive_member, build_public_url
from storage import get_storage
import logging
import smtplib
from email.message import EmailMessage
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
if config.PROXY_FIX_HOPS > 0:
    # Trust only the configured number of reverse-proxy hops. Set to 0 for direct VPS exposure.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=config.PROXY_FIX_HOPS, x_proto=config.PROXY_FIX_HOPS, x_host=config.PROXY_FIX_HOPS, x_port=config.PROXY_FIX_HOPS, x_prefix=config.PROXY_FIX_HOPS)

@app.get('/healthz')
def healthz():
    # Lightweight readiness check: verify DB connectivity, never run face recognition.
    try:
        with get_db() as conn:
            conn.cursor().execute('SELECT 1')
        return jsonify({'status': 'ok'}), 200
    except Exception as exc:
        app.logger.error('Health check database probe failed: %s', type(exc).__name__)
        return jsonify({'status': 'unavailable'}), 503
app.config['SECRET_KEY'] = config.SECRET_KEY
app.config['MAX_CONTENT_LENGTH'] = config.MAX_CONTENT_LENGTH
app.config['SESSION_COOKIE_HTTPONLY'] = config.SESSION_COOKIE_HTTPONLY
app.config['SESSION_COOKIE_SECURE'] = config.SESSION_COOKIE_SECURE
app.config['SESSION_COOKIE_SAMESITE'] = config.SESSION_COOKIE_SAMESITE
app.config['PERMANENT_SESSION_LIFETIME'] = config.PERMANENT_SESSION_LIFETIME
app.config['PREFERRED_URL_SCHEME'] = config.PREFERRED_URL_SCHEME
app.config['JSON_SORT_KEYS'] = False

# Production security: Disable debug mode
if config.IS_PRODUCTION:
    app.config['DEBUG'] = False
    app.config['TESTING'] = False

# Initialize CSRF protection
csrf = CSRFProtect(app)

# Initialize rate limiting
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=config.RATELIMIT_STORAGE_URI
)

# Initialize database
init_database()

# Student User class for Flask-Login
class StudentUser(UserMixin):
    def __init__(self, enroll_no):
        self.id = f"student:{enroll_no}"
        self.enroll_no = enroll_no
        self.user_type = "student"
        self.is_authenticated = True
        self.is_active = True
        self.is_anonymous = False

# Initialize authentication (admin)
init_auth(app)

# Override user_loader to handle both students and admins
@login_manager.user_loader
def load_user(user_id):
    """Load user from session"""
    try:
        if user_id.startswith("student:"):
            enroll_no = user_id.split(":", 1)[1]
            student = StudentModel.get_by_enroll(enroll_no)
            if student and student.get('password_hash'):
                return StudentUser(enroll_no)
        else:
            # Admin user
            user = UserModel.get_by_username(user_id)
            if user: 
                return User(user_id)
    except Exception as e:
        app.logger.error("%s: %s", "Error loading user", type(e).__name__, exc_info=not config.IS_PRODUCTION)
    return None

# Add security headers middleware
@app.after_request
def set_security_headers(response):
    """Add security headers to all responses"""
    if config.IS_PRODUCTION: 
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        
        if config.SESSION_COOKIE_SECURE: 
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "object-src 'none'; "
            "form-action 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://code.jquery.com https://cdn.datatables.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdn.datatables.net; "
            "img-src 'self' data: https:; "
            "font-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com; "
            "connect-src 'self' https://cdn.jsdelivr.net https://raw.githubusercontent.com; "
            "frame-ancestors 'none';"
        )
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = (
            'geolocation=(self), '
            'camera=(self), '
            'microphone=(), '
            'payment=()'
        )
    return response

# Force HTTPS in production
@app.before_request
def force_https():
    """Redirect to the configured canonical HTTPS origin without trusting Host."""
    if request.endpoint == 'healthz' or not config.IS_PRODUCTION or request.is_secure:
        return None
    if request.host.split(":", 1)[0].lower() in ("localhost", "127.0.0.1"):
        return None
    base_url = getattr(config, "PUBLIC_BASE_URL", "").rstrip("/")
    if not base_url.startswith("https://"):
        app.logger.error("HTTPS redirect blocked because PUBLIC_BASE_URL is not configured")
        return "Canonical HTTPS origin is not configured", 503
    path = request.full_path
    if path.endswith("?"):
        path = path[:-1]
    return redirect(base_url + path, code=308)

# Main blueprint for dashboard routes

main_bp = Blueprint('main', __name__)

def admin_required(f):
    """Decorator to require admin access"""
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
        
        if not hasattr(current_user, 'username'):
            return jsonify({'status': 'error', 'message': 'Admin access required'}), 403
        
        username = current_user.username.lower()
        admin_usernames = getattr(config, 'ADMIN_USERNAMES', [])
        if not admin_usernames or username not in admin_usernames:
            app.logger.warning("Non-administrator attempted an administrator-only endpoint")
            return jsonify({'status': 'error', 'message': 'Admin access required'}), 403
        
        return f(*args, **kwargs)
    return decorated_function

def validate_image_file(path):
    """Validate image bytes, format, dimensions and decompression-bomb limits."""
    try:
        with Image.open(path) as image:
            if image.format not in {'JPEG', 'PNG'}:
                return False
            width, height = image.size
            if width < 200 or height < 200 or width * height > 25_000_000:
                return False
            image.verify()
        return True
    except Exception:
        return False


def allowed_file(filename):
    """Check if file extension is allowed"""
    if not filename or '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    allowed = getattr(config, 'ALLOWED_EXTENSIONS', {'jpg', 'jpeg', 'png', 'gif'})
    return ext in allowed

def generate_qr_token():
    """Generate JWT token for QR code"""
    now = datetime.datetime.now()
    expiry_minutes = getattr(config, 'JWT_EXPIRY_MINUTES', 30)
    payload = {
        'date': now.strftime('%Y-%m-%d'),
        'nonce': secrets.token_hex(16),
        'iss': 'marksmart',
        'aud': 'attendance',
        'exp': int((now + datetime.timedelta(minutes=expiry_minutes)).timestamp())
    }
    token = jwt.encode(payload, config.JWT_SECRET_KEY, algorithm='HS256')
    return token

def verify_qr_token(token):
    """Verify JWT token from QR code"""
    try: 
        payload = jwt.decode(
            token,
            config.JWT_SECRET_KEY,
            algorithms=['HS256'],
            audience='attendance',
            issuer='marksmart'
        )
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError) as e:
        app.logger.debug("QR token validation rejected a token")
        return None
    except Exception as e:
        app.logger.error("QR token validation failed: %s", type(e).__name__)
        return None

@main_bp.route('/dashboard')
@admin_required
def dashboard():
    """Main dashboard"""
    return render_template('dashboard.html')

@main_bp.route('/generate_qr', methods=['GET', 'POST'])
@admin_required
def generate_qr():
    """Generate QR code with JWT token"""
    if request.method == 'POST': 
        try:
            token = generate_qr_token()
            # Keep QR bearer tokens in a fragment so they are not sent to HTTP access logs.
            base_url = config.PUBLIC_BASE_URL if config.IS_PRODUCTION else request.url_root.rstrip('/')
            qr_data = f"{base_url.rstrip('/')}/scan#token={token}"
            
            qr = qrcode.QRCode(version=1, box_size=10, border=5)
            qr.add_data(qr_data)
            qr.make(fit=True)
            img = qr.make_image(fill_color="black", back_color="white")
            
            qr_dir = getattr(config, 'QR_DIR', 'static/qr_codes')
            os.makedirs(qr_dir, exist_ok=True)
            
            today = datetime.date.today().strftime('%Y-%m-%d')
            qr_filename = f"{today}_{secrets.token_hex(8)}.png"
            qr_path = os.path.join(qr_dir, qr_filename)
            get_storage().save_qr_image(img, qr_filename)
            
            expiry_minutes = getattr(config, 'JWT_EXPIRY_MINUTES', 30)
            return jsonify({
                'status': 'success',
                'qr_url': f'/qr/{qr_filename}',
                'token': token,
                'expires_in': expiry_minutes * 60
            })
        except Exception as e:
            app.logger.error("%s: %s", "Error generating QR code", type(e).__name__, exc_info=not config.IS_PRODUCTION)
            return jsonify({'status': 'error', 'message': 'Failed to generate QR code'}), 500
    
    return render_template('qr_generate.html')

@app.route('/scan')
def scan():
    """Render scanner UI; new QR tokens are carried in the URL fragment, not request logs."""
    # Keep query-token support temporarily for old QR codes, but new codes use #token=.
    token = request.args.get('token')
    if token:
        payload = verify_qr_token(token)
        if not payload:
            return render_template('scan.html', error='Invalid or expired token. Please scan a fresh QR code.', token=None)
        return render_template('scan.html', token=token, date=payload.get('date'))
    return render_template('scan.html', token=None, date=None)

@app.route('/api/attendance/verify', methods=['POST'])
@csrf.exempt
@limiter.limit("5 per minute")
def verify_attendance():
    """Verify attendance with face recognition and liveness"""
    if config.IS_PRODUCTION:
        supplied_origin = request.headers.get('Origin') or request.headers.get('Referer', '')
        try:
            parsed_origin = urlsplit(supplied_origin)
            normalized_origin = f"{parsed_origin.scheme}://{parsed_origin.netloc}".lower()
            if config.IS_PRODUCTION:
                trusted = {value.rstrip('/').lower() for value in getattr(config, 'TRUSTED_ORIGINS', [])}
                trusted.add(config.PUBLIC_BASE_URL.rstrip('/').lower())
                allowed_origin = bool(supplied_origin) and parsed_origin.scheme == 'https' and normalized_origin in trusted
            else:
                request_origin = f"{request.scheme}://{request.host}".lower()
                allowed_origin = bool(supplied_origin) and parsed_origin.scheme in ('http', 'https') and normalized_origin == request_origin
        except (TypeError, ValueError):
            allowed_origin = False
        if not allowed_origin:
            app.logger.warning("Rejected attendance verification request with untrusted origin")
            return jsonify({'status': 'error', 'message': 'Request origin is not allowed'}), 403
    
    token = request.form.get('token')
    if not token:
        app.logger.warning("Attendance verification request missing QR token")
        return jsonify({'status': 'error', 'message': 'No token provided'}), 400
    
    payload = verify_qr_token(token)
    if not payload: 
        return jsonify({'status': 'error', 'message': 'Invalid or expired token'}), 400
    
    liveness_passed = request.form.get('liveness_passed', 'false').lower() == 'true'
    # Client-provided liveness scores are untrusted; do not persist them as verified scores.
    liveness_score = None
    
    if not liveness_passed: 
        return jsonify({'status': 'error', 'message': 'Liveness check failed'}), 400
    
    latitude = request.form.get('latitude')
    longitude = request.form.get('longitude')
    
    if not latitude or not longitude:
        app.logger.warning("Attendance verification request missing location")
        return jsonify({'status': 'error', 'message': 'Location is required to mark attendance'}), 400
    
    try:
        latitude_float = float(latitude)
        longitude_float = float(longitude)
        
        if not (-90 <= latitude_float <= 90):
            return jsonify({'status': 'error', 'message': 'Invalid latitude value'}), 400
        
        if not (-180 <= longitude_float <= 180):
            return jsonify({'status': 'error', 'message': 'Invalid longitude value'}), 400
        
        latitude = str(latitude_float)
        longitude = str(longitude_float)
    except (ValueError, TypeError):
        app.logger.warning("Attendance verification request contained invalid location values")
        return jsonify({'status': 'error', 'message': 'Invalid location format'}), 400
    
    file = request.files.get('photo')
    if not file:
        return jsonify({'status': 'error', 'message': 'No photo uploaded'}), 400

    img_bytes = file.read()
    if not img_bytes:
        return jsonify({'status': 'error', 'message': 'Empty file uploaded'}), 400
    
    if len(img_bytes) < 10000:
        return jsonify({
            'status': 'error',
            'message': 'Image quality too low. Please ensure you are using a live camera (not a photo).'
        }), 400
    
    try:
        npimg = np.frombuffer(img_bytes, dtype=np.uint8)
        img = cv2.imdecode(npimg, cv2.IMREAD_COLOR)
        if img is None:
            return jsonify({'status': 'error', 'message': 'Could not decode image'}), 400
    except Exception as e:
        app.logger.error("%s: %s", "Error decoding image", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Could not process image'}), 400
    
    height, width = img.shape[:2]
    if width < 200 or height < 200:
        return jsonify({
            'status': 'error',
            'message': 'Image resolution too low. Please use a live camera with good quality.'
        }), 400
    
    rgb = img[:, :, ::-1]

    try:
        faces = face_recognition.face_locations(rgb)
        app.logger.info(f"Face detection: Found {len(faces)} face(s)")
        
        if len(faces) > 1:
            app.logger.warning(f"Multiple faces detected ({len(faces)})")
            return jsonify({
                'status': 'error',
                'message': 'Multiple faces detected. Please ensure only one person is in the frame.'
            }), 400
        
        encodings = face_recognition.face_encodings(rgb, faces)
        
        if len(encodings) == 0:
            app.logger.warning("No face detected in image")
            return jsonify({
                'status': 'error',
                'message': 'No face found in image. Please ensure your face is clearly visible and try again.'
            }), 400
    except Exception as e:
        app.logger.error("%s: %s", "Error during face detection", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Face detection error. Please try again.'}), 500
    
    try:
        student_embeddings, student_names, student_enrolls = StudentModel.get_all_embeddings()
        
        if len(student_embeddings) == 0:
            app.logger.error("No enrolled students found in database")
            return jsonify({
                'status': 'error',
                'message': 'No enrolled students found. Please add students first via the admin panel.'
            }), 500
        
        app.logger.info(f"Face verification: Found {len(student_embeddings)} embeddings")
    except Exception as e:
        app.logger.error("%s: %s", "Error retrieving student embeddings", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Database error. Please try again.'}), 500
    
    best_distance_overall = float('inf')
    best_match_enroll = None
    best_match_name = None
    face_tolerance = getattr(config, 'FACE_TOLERANCE', 0.6)
    
    for detected_encoding in encodings:
        try:
            distances = face_recognition.face_distance(student_embeddings, detected_encoding)
            min_idx = int(np.argmin(distances))
            min_distance = float(distances[min_idx])
            
            app.logger.debug(f"Face encoding comparison: min_distance={min_distance:.4f}")
            
            if min_distance < best_distance_overall:
                best_distance_overall = min_distance
                best_match_enroll = student_enrolls[min_idx]
                best_match_name = student_names[min_idx]
        
        except Exception as ex:
            app.logger.error("%s: %s", "Error during face comparison", type(ex).__name__, exc_info=not config.IS_PRODUCTION)
            return jsonify({
                'status': 'error',
                'message': 'Face recognition error. Please try again.'
            }), 500
    
    if best_match_enroll is None or best_distance_overall > face_tolerance: 
        app.logger.warning(f"Failed face match: distance={best_distance_overall:.4f}")
        return jsonify({
            'status': 'error',
            'message': 'No matching student found. Please ensure:\n- You are enrolled in the system\n- Your face is clearly visible\n- Good lighting conditions'
        }), 404
    
    match_enroll = best_match_enroll
    match_name = best_match_name
    app.logger.info("Face verification matched an enrolled student")
    
    try:
        today = datetime.datetime.now().strftime('%Y-%m-%d')
        today_records = AttendanceModel.get_by_date(today)
        for record in today_records:
            if record.get('enroll_no') == match_enroll:
                return jsonify({
                    'status': 'warning',
                    'message': f'Attendance already marked for {match_name} today',
                    'student_name': match_name
                }), 200
    except Exception as e:
        app.logger.error("%s: %s", "Error checking attendance", type(e).__name__, exc_info=not config.IS_PRODUCTION)
    
    try:
        now = datetime.datetime.now()
        date_str = now.strftime('%Y-%m-%d')
        time_str = now.strftime('%H:%M:%S')
        
        attendance_saved, attendance_message = AttendanceModel.add_once(
            enroll_no=match_enroll,
            name=match_name,
            date=date_str,
            time=time_str,
            latitude=latitude,
            longitude=longitude,
            liveness_score=liveness_score
        )
        if not attendance_saved:
            if attendance_message == 'Attendance already marked for this student today':
                return jsonify({'status': 'warning', 'message': f'Attendance already marked for {match_name} today', 'student_name': match_name}), 200
            return jsonify({'status': 'error', 'message': 'Failed to save attendance'}), 500
    except Exception as e:
        app.logger.error("%s: %s", "Error adding attendance", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to save attendance'}), 500
    
    return jsonify({
        'status': 'success',
        'message': f'Attendance marked successfully for {match_name}',
        'student_name': match_name,
        'enroll_no': match_enroll,
        'time': time_str
    })

@main_bp.route('/api/students', methods=['GET'])
@admin_required
def get_students():
    """Get all students"""
    try:
        students = StudentModel.get_all()
        # Biometric embeddings and password hashes must never leave the server.
        for student in students:
            student.pop('face_embedding', None)
            student.pop('password_hash', None)
        return jsonify({'status': 'success', 'students': students})
    except Exception as e:
        app.logger.error("%s: %s", "Error retrieving students", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to retrieve students'}), 500

@main_bp.route('/api/students/add', methods=['POST'])
@admin_required
def add_student():
    """Add a student after validating and temporarily staging the uploaded image."""
    filename = None
    stored = False
    storage = None
    try:
        enroll_no = request.form.get('enroll_no', '').strip()
        name = request.form.get('name', '').strip()
        class_name = request.form.get('class', '').strip()
        metadata = request.form.get('metadata', '').strip()
        email = request.form.get('email', '').strip().lower()
        if not enroll_no or not name or not class_name:
            return jsonify({'status': 'error', 'message': 'Missing required fields'}), 400
        photo = request.files.get('photo')
        if not photo or not photo.filename:
            return jsonify({'status': 'error', 'message': 'Photo is required'}), 400
        if not allowed_file(photo.filename):
            return jsonify({'status': 'error', 'message': 'Invalid file type'}), 400
        extension = os.path.splitext(photo.filename)[1].lower()
        filename = 'student_' + enroll_no[:80] + '_' + uuid.uuid4().hex + extension
        filename = secure_filename(filename)
        with tempfile.TemporaryDirectory(prefix='marksmart-photo-') as work_dir:
            staged_path = os.path.join(work_dir, 'photo' + extension)
            photo.save(staged_path)
            if not validate_image_file(staged_path):
                return jsonify({'status': 'error', 'message': 'Uploaded file is not a valid supported image'}), 400
            face_embedding = compute_face_embedding(staged_path)
            if face_embedding is None:
                return jsonify({'status': 'error', 'message': 'Could not detect face in photo'}), 400
            storage = get_storage()
            storage.save_upload_path(staged_path, filename)
            stored = True
            success, message = StudentModel.add(enroll_no=enroll_no, name=name, class_name=class_name, photo_filename=filename, face_embedding=face_embedding, email=email or None, metadata=metadata)
            if not success:
                storage.delete_upload(filename)
                stored = False
                return jsonify({'status': 'error', 'message': message}), 400
        return jsonify({'status': 'success', 'message': 'Student added successfully'})
    except Exception as e:
        if stored and storage and filename:
            try:
                storage.delete_upload(filename)
            except Exception:
                app.logger.error('Unable to remove an unreferenced student upload')
        app.logger.error('Error adding student: %s', type(e).__name__)
        return jsonify({'status': 'error', 'message': 'Failed to add student'}), 500

@main_bp.route('/api/students/edit/<enroll_no>', methods=['POST'])
@admin_required
def edit_student(enroll_no):
    """Update student details; stage replacement photos outside persistent storage."""
    photo_filename = None
    stored = False
    student_updated = False
    storage = None
    try:
        name = request.form.get('name', '').strip()
        class_name = request.form.get('class', '').strip()
        metadata = request.form.get('metadata', '').strip()
        email = request.form.get('email', '').strip().lower()
        face_embedding = None
        photo = request.files.get('photo')
        if photo and photo.filename:
            if not allowed_file(photo.filename):
                return jsonify({'status': 'error', 'message': 'Invalid file type'}), 400
            extension = os.path.splitext(photo.filename)[1].lower()
            photo_filename = secure_filename('student_' + enroll_no[:80] + '_' + uuid.uuid4().hex + extension)
            with tempfile.TemporaryDirectory(prefix='marksmart-photo-edit-') as work_dir:
                staged_path = os.path.join(work_dir, 'photo' + extension)
                photo.save(staged_path)
                if not validate_image_file(staged_path):
                    return jsonify({'status': 'error', 'message': 'Uploaded file is not a valid supported image'}), 400
                face_embedding = compute_face_embedding(staged_path)
                if face_embedding is None:
                    return jsonify({'status': 'error', 'message': 'Could not detect face in photo'}), 400
                storage = get_storage()
                storage.save_upload_path(staged_path, photo_filename)
                stored = True
        success, message = StudentModel.update(enroll_no=enroll_no, name=name if name else None, class_name=class_name if class_name else None, photo_filename=photo_filename, face_embedding=face_embedding, metadata=metadata if metadata else None)
        if not success:
            if stored and storage and photo_filename:
                storage.delete_upload(photo_filename)
                stored = False
            return jsonify({'status': 'error', 'message': message}), 400
        student_updated = True
        if 'email' in request.form:
            with get_db() as conn:
                cursor = conn.cursor()
                cursor.execute('UPDATE students SET email = ? WHERE enroll_no = ?', (email or None, enroll_no))
        return jsonify({'status': 'success', 'message': message})
    except Exception as e:
        if stored and not student_updated and storage and photo_filename:
            try:
                storage.delete_upload(photo_filename)
            except Exception:
                app.logger.error('Unable to remove an unreferenced replacement photo')
        app.logger.error('Error editing student: %s', type(e).__name__)
        return jsonify({'status': 'error', 'message': 'Failed to edit student'}), 500

@main_bp.route('/api/students/delete/<enroll_no>', methods=['POST'])
@admin_required
def delete_student(enroll_no):
    """Delete student"""
    try: 
        success, message = StudentModel.delete(enroll_no)
        if success:
            return jsonify({'status': 'success', 'message': message})
        else:
            return jsonify({'status': 'error', 'message': message}), 400
    except Exception as e:
        app.logger.error("%s: %s", "Error deleting student", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to delete student'}), 500

@main_bp.route('/api/students/bulk_upload', methods=['POST'])
@admin_required
def bulk_upload_students():
    """Bulk upload students with archive validation and guaranteed temp cleanup."""
    excel_file = request.files.get('excel_file')
    if not excel_file or not excel_file.filename or not excel_file.filename.lower().endswith(('.xlsx', '.xls')):
        return jsonify({'status': 'error', 'message': 'A valid Excel file is required'}), 400

    uploads_dir = os.path.abspath(config.UPLOADS_DIR)
    os.makedirs(uploads_dir, exist_ok=True)
    success_count = 0
    error_count = 0
    errors = []
    try:
        # TemporaryDirectory removes the Excel, ZIP and extracted staging files
        # on every return path, including malformed archives and exceptions.
        with tempfile.TemporaryDirectory(prefix='marksmart-bulk-') as work_dir:
            excel_extension = '.xls' if excel_file.filename.lower().endswith('.xls') else '.xlsx'
            excel_path = os.path.join(work_dir, 'students' + excel_extension)
            excel_file.save(excel_path)
            excel_engine = 'xlrd' if excel_extension == '.xls' else 'openpyxl'
            df = pd.read_excel(excel_path, engine=excel_engine)
            required_columns = {'enroll_no', 'name', 'class'}
            if not required_columns.issubset(set(df.columns)):
                return jsonify({'status': 'error', 'message': 'Excel must contain enroll_no, name and class columns'}), 400
            if len(df.index) > 5000:
                return jsonify({'status': 'error', 'message': 'Excel file contains too many rows (maximum 5000)'}), 400

            photos_dict = {}
            photos_zip = request.files.get('photos_zip')
            if photos_zip and photos_zip.filename:
                zip_path = os.path.join(work_dir, 'photos.zip')
                photos_zip.save(zip_path)
                staged_photos = os.path.join(work_dir, 'photos')
                os.makedirs(staged_photos, exist_ok=True)
                try:
                    with zipfile.ZipFile(zip_path, 'r') as archive:
                        archive_members = archive.infolist()
                        if len(archive_members) > 5000:
                            raise ValueError('ZIP contains too many entries')
                        members = [info for info in archive_members if not info.is_dir()]
                        if len(members) > 5000:
                            raise ValueError('ZIP contains too many files')
                        total_size = 0
                        for info in members:
                            raw_name = info.filename.replace('\\', '/')
                            normalized = posixpath.normpath(raw_name)
                            if not safe_archive_member(info) or normalized in ('.', '..'):
                                raise ValueError('ZIP contains an unsafe file path')
                            if not normalized.lower().endswith(('.jpg', '.jpeg', '.png')):
                                continue
                            if info.file_size > 10 * 1024 * 1024:
                                raise ValueError('An image in the ZIP exceeds 10 MB')
                            total_size += info.file_size
                            if total_size > 100 * 1024 * 1024:
                                raise ValueError('ZIP expands beyond the 100 MB limit')
                            enrollment = os.path.splitext(os.path.basename(normalized))[0].strip()
                            if not enrollment or enrollment in photos_dict:
                                raise ValueError('ZIP has an empty or duplicate enrollment filename')
                            staged_path = os.path.join(staged_photos, uuid.uuid4().hex + os.path.splitext(normalized)[1].lower())
                            with archive.open(info, 'r') as source, open(staged_path, 'xb') as target:
                                copied = 0
                                while True:
                                    chunk = source.read(1024 * 1024)
                                    if not chunk:
                                        break
                                    copied += len(chunk)
                                    if copied > info.file_size or copied > 10 * 1024 * 1024:
                                        raise ValueError('ZIP member exceeded its declared size')
                                    target.write(chunk)
                            photos_dict[enrollment] = staged_path
                except (zipfile.BadZipFile, RuntimeError, ValueError) as archive_error:
                    return jsonify({'status': 'error', 'message': str(archive_error) if config.IS_PRODUCTION else 'Invalid or unsafe ZIP archive'}), 400

            for _, row in df.iterrows():
                enroll_no = str(row.get('enroll_no', '')).strip()
                name = str(row.get('name', '')).strip()
                class_name = str(row.get('class', '')).strip()
                photo_filename = str(row.get('photo_filename', '')).strip()
                metadata = str(row.get('metadata', '')).strip()
                email_value = str(row.get('email', '')).strip().lower()
                email = email_value if email_value and email_value not in ('nan', 'none') else None
                if not enroll_no or not name:
                    errors.append('A row is missing enrollment number or name')
                    error_count += 1
                    continue

                photo_path = photos_dict.get(enroll_no)
                if not photo_path and photo_filename:
                    # Only allow a plain filename located directly inside uploads.
                    if os.path.basename(photo_filename) == photo_filename and '/' not in photo_filename and '\\\\' not in photo_filename:
                        candidate = os.path.realpath(os.path.join(uploads_dir, photo_filename))
                        if os.path.commonpath([uploads_dir, candidate]) == uploads_dir and os.path.isfile(candidate):
                            photo_path = candidate
                if not photo_path or not os.path.isfile(photo_path) or not validate_image_file(photo_path):
                    errors.append(f'{enroll_no}: Photo missing or invalid')
                    error_count += 1
                    continue

                face_embedding = compute_face_embedding(photo_path)
                if face_embedding is None:
                    errors.append(f'{enroll_no}: No face detected in photo')
                    error_count += 1
                    continue

                ext = os.path.splitext(photo_path)[1].lower()
                final_filename = secure_filename(f'student_{enroll_no[:80]}_{uuid.uuid4().hex}{ext}')
                final_path = os.path.join(uploads_dir, final_filename)
                try:
                    shutil.copyfile(photo_path, final_path)
                    storage = get_storage()
                    if storage.is_remote:
                        storage.save_upload_path(final_path, final_filename)
                        os.remove(final_path)
                    success, message = StudentModel.add(
                        enroll_no=enroll_no, name=name, class_name=class_name,
                        photo_filename=final_filename, face_embedding=face_embedding, email=email, metadata=metadata
                    )
                    if success:
                        success_count += 1
                    else:
                        if storage.is_remote:
                            storage.delete_upload(final_filename)
                        elif os.path.exists(final_path):
                            os.remove(final_path)
                        errors.append(f'{enroll_no}: {message}')
                        error_count += 1
                except Exception:
                    if os.path.exists(final_path):
                        os.remove(final_path)
                    errors.append(f'{enroll_no}: Failed to save student photo')
                    error_count += 1

        return jsonify({
            'status': 'success',
            'message': f'Processed {success_count} students, {error_count} errors',
            'success_count': success_count, 'error_count': error_count, 'errors': errors[:10]
        })
    except Exception as exc:
        app.logger.error('Bulk upload failed: %s', type(exc).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Error processing file. Please check the format and try again.'}), 500

@main_bp.route('/api/attendance', methods=['GET'])
@admin_required
def get_attendance():
    """Get attendance records with optional filters"""
    try:
        date_from = request.args.get('date_from')
        date_to = request.args.get('date_to')
        enroll_no = request.args.get('enroll_no')
        
        filters = {}
        if date_from:
            filters['date_from'] = date_from
        if date_to:
            filters['date_to'] = date_to
        if enroll_no:
            filters['enroll_no'] = enroll_no
        
        records = AttendanceModel.get_all()
        
        if filters: 
            filtered = []
            for record in records: 
                if 'date_from' in filters and record.get('date', '') < filters['date_from']:
                    continue
                if 'date_to' in filters and record.get('date', '') > filters['date_to']:
                    continue
                if 'enroll_no' in filters and record.get('enroll_no', '') != filters['enroll_no']: 
                    continue
                filtered.append(record)
            records = filtered
        
        return jsonify({'status': 'success', 'records': records})
    except Exception as e:
        app.logger.error("%s: %s", "Error retrieving attendance", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to retrieve attendance'}), 500

@main_bp.route('/api/attendance/today', methods=['GET'])
@admin_required
def get_today_attendance():
    """Get today's attendance"""
    try:
        records = AttendanceModel.get_today()
        return jsonify({'status': 'success', 'records': records, 'count': len(records)})
    except Exception as e:
        app.logger.error("%s: %s", "Error retrieving attendance", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to retrieve attendance'}), 500

@main_bp.route('/api/attendance/delete/<int:index>', methods=['POST'])
@admin_required
def delete_attendance(index):
    """Delete attendance record by index"""
    try:
        success = AttendanceModel.delete_by_index(index)
        if success:
            return jsonify({'status': 'success', 'message': 'Attendance record deleted'})
        else:
            return jsonify({'status': 'error', 'message': 'Record not found'}), 404
    except Exception as e:
        app.logger.error("%s: %s", "Error deleting attendance", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to delete'}), 500

@main_bp.route('/api/attendance/export', methods=['GET'])
@admin_required
def export_attendance():
    """Export attendance to Excel"""
    try:
        date_from = request.args.get('date_from')
        date_to = request.args.get('date_to')
        enroll_no = request.args.get('enroll_no')
        
        filters = {}
        if date_from:
            filters['date_from'] = date_from
        if date_to:
            filters['date_to'] = date_to
        if enroll_no: 
            filters['enroll_no'] = enroll_no
        
        df = AttendanceModel.export_filtered(filters)
        
        output = io.BytesIO()
        df.to_excel(output, index=False, engine='openpyxl')
        output.seek(0)
        
        filename = f"attendance_export_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        return send_file(output, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                        as_attachment=True, download_name=filename)
    except Exception as e:
        app.logger.error("%s: %s", "Error exporting attendance", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to export'}), 500

@main_bp.route('/api/dashboard/stats', methods=['GET'])
@admin_required
def dashboard_stats():
    """Get dashboard statistics"""
    try:
        records = AttendanceModel.get_all()
        students = StudentModel.get_all()
        
        student_stats = []
        for student in students: 
            enroll_no = student.get('enroll_no', '')
            student_records = [r for r in records if r.get('enroll_no') == enroll_no]
            total_days = len(set([r.get('date') for r in student_records]))
            student_stats.append({
                'enroll_no': enroll_no,
                'name': student.get('name', ''),
                'total_days': total_days
            })
        
        monthly_stats = {}
        for record in records:
            date_str = record.get('date', '')
            if date_str: 
                try:
                    date_obj = datetime.datetime.strptime(date_str, '%Y-%m-%d')
                    month_key = date_obj.strftime('%Y-%m')
                    monthly_stats[month_key] = monthly_stats.get(month_key, 0) + 1
                except ValueError:
                    pass
        
        return jsonify({
            'status': 'success',
            'student_stats': student_stats,
            'monthly_stats': monthly_stats
        })
    except Exception as e:
        app.logger.error("%s: %s", "Error computing stats", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to compute stats'}), 500

@main_bp.route('/feedback', methods=['GET', 'POST'])
@admin_required
def feedback():
    """Feedback page"""
    if request.method == 'POST':
        try:
            name = request.form.get('name', '').strip()
            message = request.form.get('message', '').strip()
            
            if not name or not message: 
                return jsonify({'status': 'error', 'message': 'Name and message required'}), 400
            
            FeedbackModel.add(name, message)
            return jsonify({'status': 'success', 'message': 'Feedback submitted'})
        except Exception as e:
            app.logger.error("%s: %s", "Error submitting feedback", type(e).__name__, exc_info=not config.IS_PRODUCTION)
            return jsonify({'status': 'error', 'message': 'Failed to submit feedback'}), 500
    
    return render_template('feedback.html')

@main_bp.route('/student/register', methods=['GET', 'POST'])
@limiter.limit("5 per hour")
def student_register():
    """Activate only pre-provisioned student accounts after email ownership verification."""
    serializer = URLSafeTimedSerializer(config.SECRET_KEY, salt="marksmart-student-activation")
    token = request.args.get("token") or request.form.get("token", "")

    if request.method == "GET":
        if token:
            try:
                payload = serializer.loads(token, max_age=900)
                student = StudentModel.get_by_enroll(payload.get("enroll_no", ""))
                if (not student or student.get("password_hash")
                    or (student.get("email") or "").lower() != payload.get("email")
                    or student.get("name", "").casefold() != payload.get("name", "").casefold()):
                    raise BadSignature("Student activation no longer valid")
                return render_template("student_register.html", show_password_form=True, registration_token=token)
            except (BadSignature, SignatureExpired, AttributeError):
                return render_template("student_register.html", registration_error="Activation link is invalid or expired.")
        return render_template("student_register.html", show_password_form=False)

    if token:
        try:
            payload = serializer.loads(token, max_age=900)
        except (BadSignature, SignatureExpired):
            return jsonify({"status": "error", "message": "Activation link is invalid or expired. Request a new one."}), 400
        enroll_no = payload.get("enroll_no", "")
        student = StudentModel.get_by_enroll(enroll_no)
        if (not student or student.get("password_hash")
            or student.get("email", "").lower() != payload.get("email")
            or student.get("name", "").casefold() != payload.get("name", "").casefold()):
            return jsonify({"status": "error", "message": "Student activation is no longer available."}), 400
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if password != confirm_password:
            return jsonify({"status": "error", "message": "Passwords do not match."}), 400
        is_valid, error_msg = validate_password(password)
        if not is_valid:
            return jsonify({"status": "error", "message": error_msg}), 400
        password_hash = hash_password(password)
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE students SET password_hash = ? WHERE enroll_no = ? AND password_hash IS NULL",
                (password_hash, enroll_no),
            )
            if cursor.rowcount != 1:
                return jsonify({"status": "error", "message": "Student account has already been activated."}), 409
        app.logger.info("Student account activated")
        return jsonify({"status": "success", "message": "Registration complete. You can now sign in."})

    enroll_no = request.form.get("enroll_no", "").strip()
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    if not enroll_no or not name or not email:
        return jsonify({"status": "error", "message": "Enrollment number, registered name and email are required."}), 400

    student = StudentModel.get_by_enroll(enroll_no)
    if not student or student.get("password_hash"):
        return jsonify({"status": "error", "message": "A matching unactivated student record was not found. Contact your administrator."}), 400
    registered_email = (student.get("email") or "").strip().lower()
    if not registered_email or registered_email != email or student.get("name", "").strip().casefold() != name.casefold():
        return jsonify({"status": "error", "message": "The details do not match the student record. Contact your administrator."}), 400
    if not (config.SMTP_HOST and config.SMTP_FROM and config.PUBLIC_BASE_URL):
        return jsonify({"status": "error", "message": "Student email verification is not configured. Contact your administrator."}), 503

    activation_token = serializer.dumps({
        "enroll_no": enroll_no,
        "email": registered_email,
        "name": student.get("name", ""),
    })
    activation_path = url_for("main.student_register", token=activation_token)
    activation_url = build_public_url(config.PUBLIC_BASE_URL, activation_path)
    if not activation_url:
        return jsonify({"status": "error", "message": "Account activation email is not configured. Contact your administrator."}), 503
    message = EmailMessage()
    message["Subject"] = "Activate your MarkSmart student account"
    message["From"] = config.SMTP_FROM
    message["To"] = registered_email
    message.set_content(
        "A MarkSmart student account activation was requested.\n\n"
        f"Open this link within 15 minutes:\n{activation_url}\n\n"
        "If you did not request this, ignore this email."
    )
    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15) as server:
            if config.SMTP_USE_TLS:
                server.starttls()
            if config.SMTP_USERNAME:
                server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD)
            server.send_message(message)
    except Exception as exc:
        app.logger.error("Student activation email delivery failed: %s", type(exc).__name__)
        return jsonify({"status": "error", "message": "Unable to send verification email. Try again later."}), 503
    return jsonify({"status": "success", "message": "A verification link has been sent to the email registered by your administrator."})

@main_bp.route('/student/login', methods=['GET', 'POST'])
def student_login():
    """Student login"""
    if request.method == 'POST':
        try:
            enroll_no = request.form.get('enroll_no', '').strip()
            password = request.form.get('password', '')
            
            if not enroll_no or not password:
                return jsonify({'status': 'error', 'message': 'Missing required fields'}), 400
            
            student = StudentModel.get_by_enroll(enroll_no)
            if not student:
                app.logger.warning("Student login rejected: account not found")
                return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401
            
            password_hash = student.get('password_hash')
            if not password_hash:
                return jsonify({'status': 'error', 'message': 'Account not activated'}), 401
            
            if not verify_password(password, password_hash):
                app.logger.warning("Student login rejected: invalid credentials")
                return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401
            
            student_user = StudentUser(enroll_no)
            flask_login_user(student_user, remember=True)
            app.logger.info("Student login successful")
            # FIX 2: Removed space after main.
            return jsonify({'status': 'success', 'message': 'Login successful', 'redirect': url_for('main.student_dashboard')})
        except Exception as e: 
            app.logger.error("%s: %s", "Error during login", type(e).__name__, exc_info=not config.IS_PRODUCTION)
            return jsonify({'status': 'error', 'message': 'Login failed'}), 500
    
    return render_template('student_login.html')

@main_bp.route('/student/logout')
def student_logout():
    """Student logout"""
    if current_user.is_authenticated:
        logout_user()
    return redirect(url_for('main.student_login'))

def student_required(f):
    """Decorator to require student login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            if request.is_json:
                return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
            return redirect(url_for('main.student_login'))
        
        if not hasattr(current_user, 'user_type') or current_user.user_type != 'student':
            if request.is_json:
                return jsonify({'status': 'error', 'message': 'Student access required'}), 403
            return redirect(url_for('main.student_login'))
        
        try:
            enroll_no = current_user.enroll_no
            student = StudentModel.get_by_enroll(enroll_no)
            if not student or not student.get('password_hash'):
                if request.is_json:
                    return jsonify({'status': 'error', 'message': 'Access required'}), 403
                return redirect(url_for('main.student_login'))
        except Exception as e:
            app.logger.error("%s: %s", "Error in student_required", type(e).__name__, exc_info=not config.IS_PRODUCTION)
            if request.is_json:
                return jsonify({'status': 'error', 'message': 'Access required'}), 403
            return redirect(url_for('main.student_login'))
        
        return f(*args, **kwargs)
    return decorated_function

@main_bp.route('/student/dashboard')
@student_required
def student_dashboard():
    """Student personal dashboard"""
    try:
        from chatbot_utils import compute_student_statistics
        
        enroll_no = current_user.enroll_no
        stats = compute_student_statistics(enroll_no)
        
        if not stats:
            return jsonify({'status': 'error', 'message': 'Student data not found'}), 404
        
        student = stats['student']
        
        if request.headers.get('Accept', '').startswith('text/html'):
            return render_template('student_dashboard.html')
        
        return jsonify({
            'status': 'success',
            'student': {
                'enroll_no': student.get('enroll_no'),
                'name': student.get('name'),
                'class': student.get('class', ''),
                'email': student.get('email')
            },
            'statistics': {
                'total_days_present': stats['total_days_present'],
                'total_days_absent': stats['total_days_absent'],
                'total_days_in_period': stats['total_days_in_period'],
                'attendance_percentage': stats['attendance_percentage'],
                'first_attendance_date': stats['first_attendance_date'],
                'last_attendance_date': stats['last_attendance_date'],
                'monthly_breakdown': stats['monthly_breakdown']
            }
        })
    except Exception as e:
        app.logger.error("%s: %s", "Error loading dashboard", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Failed to load'}), 500

@app.route('/auth', methods=['GET'])
def unified_auth_page():
    """Unified authentication page"""
    if current_user.is_authenticated:
        if hasattr(current_user, "user_type") and current_user.user_type == "student": 
            return redirect(url_for("main.student_dashboard"))
        # FIX 3: Removed space after main.
        return redirect(url_for("main.dashboard"))
    return render_template("auth_unified.html")

@app.route('/api/auth', methods=['POST'])
@limiter.limit("10 per minute")
def unified_auth_api():
    """Unified authentication endpoint"""
    try:
        role = (request.form.get("role") or "").strip().lower()
        mode = (request.form.get("mode") or "").strip().lower()

        if role not in ("admin", "student") or mode not in ("login", "register"):
            return jsonify({"status": "error", "message": "Invalid role or mode"}), 400

        email = (request.form.get("email") or "").strip().lower()
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        department_code = (request.form.get("department_code") or "").strip()

        if not email or not username or not password: 
            return jsonify({"status": "error", "message": "Missing required fields"}), 400

        valid, msg = validate_password(password)
        if not valid:
            return jsonify({"status": "error", "message": msg}), 400

        if mode == "register":
            if password != confirm_password:
                return jsonify({"status": "error", "message": "Passwords do not match"}), 400
            if role == "admin" and (len(password) < 12 or len(password.encode("utf-8")) > 72):
                return jsonify({"status": "error", "message": "Administrator passwords must be 12 to 72 UTF-8 bytes."}), 400

        if role == "student":
            enroll_no = username

            if mode == "register":
                return jsonify({
                    "status": "error",
                    "message": "Student activation requires an administrator-preloaded record and email verification.",
                    "redirect": url_for("main.student_register"),
                }), 403
                existing = StudentModel.get_by_enroll(enroll_no)
                if existing and existing.get("password_hash"):
                    return jsonify({"status": "error", "message": "Already registered"}), 400

                password_hash = hash_password(password)

                if existing:
                    success, message = StudentModel.update(
                        enroll_no=enroll_no,
                        name=existing.get("name"),
                        class_name=existing.get("class", ""),
                        photo_filename=existing.get("photo_filename", ""),
                        face_embedding=None,
                        metadata=existing.get("metadata", ""),
                    )
                    if not success:
                        return jsonify({"status": "error", "message": message}), 400

                    with get_db() as conn:
                        cursor = conn.cursor()
                        cursor.execute(
                            "UPDATE students SET password_hash = ?, email = ? WHERE enroll_no = ?",
                            (password_hash, email, str(enroll_no)),
                        )
                        conn.commit()
                    app.logger.info("Student account activation completed")
                    return jsonify({"status": "success", "message": "Registration successful"})

                password_hash = hash_password(password)
                success, message = StudentModel.add(
                    enroll_no=enroll_no,
                    name=username,
                    class_name="",
                    photo_filename="",
                    face_embedding=None,
                    password_hash=password_hash,
                    email=email if email else None,
                    metadata="",
                )
                if success:
                    app.logger.info("Student account activation completed")
                    return jsonify({"status": "success", "message": "Registration successful"})
                return jsonify({"status": "error", "message": message}), 400

            # Login
            student = StudentModel.get_by_enroll(enroll_no)
            if not student: 
                app.logger.warning("Student login rejected: account not found")
                return jsonify({"status": "error", "message": "Invalid credentials"}), 401

            password_hash = student.get("password_hash")
            if not password_hash: 
                return jsonify({"status": "error", "message": "Not activated"}), 401

            if not verify_password(password, password_hash):
                app.logger.warning("Student login rejected: invalid credentials")
                return jsonify({"status": "error", "message": "Invalid credentials"}), 401

            student_user = StudentUser(enroll_no)
            flask_login_user(student_user, remember=True)
            app.logger.info("Student login successful")
            # FIX 4: Removed space after main.
            return jsonify(
                {"status": "success", "message": "Login successful", "redirect": url_for("main.student_dashboard")}
            )

        # Admin
        if not department_code: 
            return jsonify({"status": "error", "message": "Department code required"}), 400

        admin_dept_code = getattr(config, 'ADMIN_DEPARTMENT_CODE', None)
        if admin_dept_code and department_code != admin_dept_code:
            return jsonify({"status": "error", "message": "Invalid department code"}), 401

        if mode == "register":
            blocked_usernames = ["admin", "administrator", "root", "system", "service", "support"] + config.ADMIN_USERNAMES
            if username.lower() in blocked_usernames: 
                return jsonify({"status": "error", "message": "Username not allowed"}), 400

            if UserModel.get_by_email(email):
                return jsonify({"status": "error", "message": "Email already registered"}), 400
            if UserModel.get_by_username(username):
                return jsonify({"status": "error", "message": "Username taken"}), 400

            password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
            success, message = UserModel.add(email, username, password_hash)
            if success:
                app.logger.info("Administrator account registered")
                return jsonify({"status": "success", "message": "Registration successful"})
            return jsonify({"status": "error", "message": message}), 400

        # Admin login
        user = UserModel.get_by_username(username)
        if user: 
            password_hash = user.get("password_hash", "")
            try:
                if bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8")):
                    user_obj = User(username)
                    flask_login_user(user_obj, remember=True)
                    app.logger.info("Administrator login successful")
                    # FIX 5: Removed space after main.
                    return jsonify(
                        {"status": "success", "message": "Login successful", "redirect": url_for("main.dashboard")}
                    )
                else:
                    app.logger.warning("Administrator login rejected: invalid credentials")
                    return jsonify({"status": "error", "message": "Invalid credentials"}), 401
            except Exception as e:
                app.logger.error("%s: %s", "Error checking password", type(e).__name__, exc_info=not config.IS_PRODUCTION)
                return jsonify({"status": "error", "message": "Auth error"}), 500

        app.logger.warning("Administrator login rejected: account not found")
        return jsonify({"status": "error", "message": "Invalid credentials"}), 401
    except Exception as e:
        app.logger.error("%s: %s", "Error in auth", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({"status": "error", "message": "Auth error"}), 500

@main_bp.route('/admin/chatbot', methods=['GET'])
@admin_required
def chatbot_page():
    """Admin-only chatbot page"""
    return render_template('admin_chatbot.html')

@main_bp.route('/api/admin/chatbot/student-summary', methods=['POST'])
@admin_required
@limiter.limit("20 per hour")
def chatbot_student_summary():
    """Admin chatbot endpoint"""
    try:
        from chatbot_utils import get_student_by_enroll_or_name, compute_student_statistics, generate_gemini_summary
        
        data = request.get_json()
        if not data: 
            return jsonify({'status': 'error', 'message': 'Invalid request'}), 400
        
        query = data.get('query', '').strip()
        if not query:
            return jsonify({'status': 'error', 'message': 'Query required'}), 400
        
        app.logger.info("Administrator chatbot request received")
        
        student = get_student_by_enroll_or_name(query)
        if not student:
            return jsonify({'status': 'error', 'message': 'Student not found'}), 404
        
        enroll_no = student.get('enroll_no')
        stats = compute_student_statistics(enroll_no)
        
        if not stats:
            return jsonify({'status': 'error', 'message': 'Failed to compute'}), 500
        
        summary = generate_gemini_summary(stats)
        
        app.logger.info("Student attendance summary generated")
        
        return jsonify({
            'status': 'success',
            'student': {
                'name': stats['student'].get('name'),
                'enroll_no': stats['student'].get('enroll_no'),
                'class': stats['student'].get('class')
            },
            'statistics': {
                'total_days_present': stats['total_days_present'],
                'total_days_absent': stats['total_days_absent'],
                'total_days_in_period': stats['total_days_in_period'],
                'attendance_percentage': stats['attendance_percentage'],
                'first_attendance_date': stats['first_attendance_date'],
                'last_attendance_date': stats['last_attendance_date'],
                'monthly_breakdown': stats['monthly_breakdown']
            },
            'summary': summary
        })
    except Exception as e:
        app.logger.error("%s: %s", "Error in chatbot", type(e).__name__, exc_info=not config.IS_PRODUCTION)
        return jsonify({'status': 'error', 'message': 'Chatbot error'}), 500

# Register blueprint
app.register_blueprint(main_bp)

# Apply shared authentication throttles after both blueprints are registered.
for _endpoint in ('auth.login', 'auth.register', 'auth.forgot_password', 'main.student_login', 'main.student_register'):
    _view = app.view_functions.get(_endpoint)
    if _view is not None:
        app.view_functions[_endpoint] = limiter.limit('5 per minute')(_view)

# Serve uploaded files
@app.route('/qr/<filename>')
@admin_required
def qr_image(filename):
    """Serve short-lived QR images from local or S3-compatible storage."""
    try:
        if not filename or secure_filename(filename) != filename:
            return jsonify({'status': 'error', 'message': 'Not found'}), 404
        storage = get_storage()
        if storage.is_remote:
            response = redirect(storage.qr_url(filename, expires=300), code=302)
        else:
            path = storage.qr_path(filename)
            if not os.path.isfile(path):
                return jsonify({'status': 'error', 'message': 'Not found'}), 404
            response = send_file(path, mimetype='image/png', max_age=0)
        response.headers['Cache-Control'] = 'private, no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response
    except Exception:
        app.logger.warning("QR image retrieval failed")
        return jsonify({'status': 'error', 'message': 'Not found'}), 404

@app.route('/uploads/<filename>')
@login_required
def uploaded_file(filename):
    """Serve a student photo only to an allowlisted admin or its owning student."""
    try:
        if not filename or secure_filename(filename) != filename or filename in ('.', '..'):
            return jsonify({'status': 'error', 'message': 'Not found'}), 404
        is_admin = (hasattr(current_user, 'username') and current_user.username.lower() in getattr(config, 'ADMIN_USERNAMES', []))
        if not is_admin:
            if getattr(current_user, 'user_type', None) != 'student':
                return jsonify({'status': 'error', 'message': 'Forbidden'}), 403
            owner = StudentModel.get_by_enroll(current_user.enroll_no)
            if not owner or owner.get('photo_filename') != filename:
                return jsonify({'status': 'error', 'message': 'Not found'}), 404
        storage = get_storage()
        if storage.is_remote:
            import mimetypes
            response = send_file(io.BytesIO(storage.read_upload(filename)), mimetype=mimetypes.guess_type(filename)[0] or 'application/octet-stream', max_age=0)
        else:
            uploads_dir = os.path.realpath(config.UPLOADS_DIR)
            file_path = os.path.realpath(os.path.join(uploads_dir, filename))
            if os.path.commonpath([uploads_dir, file_path]) != uploads_dir or not os.path.isfile(file_path):
                return jsonify({'status': 'error', 'message': 'Not found'}), 404
            response = send_file(file_path, conditional=True, max_age=0)
        response.headers['Cache-Control'] = 'private, no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response
    except Exception as e:
        app.logger.error('Student photo retrieval failed: %s', type(e).__name__)
        return jsonify({'status': 'error', 'message': 'Not found'}), 404

# Routes

@app.route('/')
def index():
    """Root endpoint"""
    if current_user.is_authenticated:
        # FIX 6: Removed space after main.
        return redirect(url_for('main.dashboard'))
    return redirect(url_for('unified_auth_page'))

@app.route('/home')
@login_required
def home():
    """Home endpoint"""
    # FIX 7: Removed space after main.
    return redirect(url_for('main.dashboard'))

# Error handlers
@app.errorhandler(404)
def not_found_error(error):
    """Handle 404"""
    if request.is_json:
        return jsonify({'status': 'error', 'message': 'Not found'}), 404
    flash('Page not found.', 'error')
    # FIX 8: Removed space after main.
    return redirect(url_for('main.dashboard')), 404

@app.errorhandler(500)
def internal_error(error):
    """Handle 500"""
    app.logger.error("%s: %s", "Internal error", type(error).__name__, exc_info=not config.IS_PRODUCTION)
    if request.is_json:
        msg = 'Error occurred' if config.IS_PRODUCTION else str(error)
        return jsonify({'status': 'error', 'message': msg}), 500
    flash('An error occurred.', 'error')
    # FIX 9: Removed space after main.
    return redirect(url_for('main.dashboard')), 500

@app.errorhandler(Exception)
def handle_exception(error):
    """Handle all exceptions"""
    app.logger.error("%s: %s", "Exception", type(error).__name__, exc_info=not config.IS_PRODUCTION)
    if request.is_json:
        msg = 'Error occurred' if config.IS_PRODUCTION else str(error)
        return jsonify({'status': 'error', 'message': msg}), 500
    flash('An error occurred.', 'error')
    # FIX 10: Removed space after main.
    return redirect(url_for('main.dashboard')), 500

if __name__ == "__main__":
    import sys
    
    if config.IS_PRODUCTION:
        print("=" * 60)
        print("⚠️  PRODUCTION MODE")
        print("=" * 60)
        print("For production, use WSGI server:")
        print("  Windows: waitress-serve --host=0.0.0.0 --port=5000 wsgi:app")
        print("  Linux:   gunicorn -w 4 -b 0.0.0.0:5000 wsgi:app")
        print("=" * 60)
        response = input("Continue with dev server? [y/N]: ")
        if response.lower() != 'y':
            print("Exiting.")
            sys.exit(0)
    
    print("=" * 60)
    print("MarkSmart - Starting Server")
    print("=" * 60)
    print(f"\nEnvironment: {config.ENV}")
    print(f"Debug: {not config.IS_PRODUCTION}")
    print(f"\nServer: http://{config.HOST}:{config.PORT}")
    print("\nPress Ctrl+C to stop")
    print("=" * 60)
    print()
    
    app.run(
        debug=not config.IS_PRODUCTION,
        host=config.HOST,
        port=config.PORT,
        use_reloader=not config.IS_PRODUCTION
    )
