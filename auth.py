from urllib.parse import urlsplit
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, current_app
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required as flask_login_required, current_user
from werkzeug.security import check_password_hash
from security import safe_redirect_target, build_public_url
import bcrypt
import smtplib
from email.message import EmailMessage
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import config
from models import UserModel

# Export login_required for use in app.py
login_required = flask_login_required

login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'info'

class User(UserMixin):
    def __init__(self, username):
        self.id = username
        self.username = username

@login_manager.user_loader
def load_user(username):
    user = UserModel.get_by_username(username)
    if user:
        return User(username)
    return None

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/signin', methods=['GET'])
def signin():
    """Redirect /signin to /login"""
    return redirect(url_for('auth.login'))

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """User login (Sign In)"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            flash('Please provide both username and password.', 'error')
            return render_template('login.html')
        
        user = UserModel.get_by_username(username)
        if user:
            # Check password using bcrypt
            password_hash = user.get('password_hash', '')
            try:
                if bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8')):
                    user_obj = User(username)
                    login_user(user_obj, remember=True)
                    current_app.logger.info("Administrator login successful")
                    next_page = request.args.get('next')
                    return redirect(safe_redirect_target(next_page) or url_for('main.dashboard'))
                else:
                    current_app.logger.warning("Administrator login rejected: invalid credentials")
                    flash('Invalid username or password.', 'error')
            except Exception as e:
                current_app.logger.error("%s: %s", "Error checking password", type(e).__name__)
                flash('Authentication error. Please try again.', 'error')
        else:
            current_app.logger.warning("Administrator login rejected: account not found")
            flash('Invalid username or password.', 'error')
    
    return render_template('login.html')

@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))

@auth_bp.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    """Settings page to change username and password"""
    if request.method == 'POST':
        action = request.form.get('action')
        username = current_user.username
        
        if action == 'change_password':
            current_password = request.form.get('current_password', '')
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')
            
            if not current_password or not new_password or not confirm_password:
                flash('All password fields are required.', 'error')
                return render_template('settings.html')
            
            if new_password != confirm_password:
                flash('New passwords do not match.', 'error')
                return render_template('settings.html')

            if len(new_password) < 12 or len(new_password.encode('utf-8')) > 72:
                flash('New password must contain at least 12 characters and no more than 72 UTF-8 bytes.', 'error')
                return render_template('settings.html')
            
            # Verify current password
            user = UserModel.get_by_username(username)
            if user:
                password_hash = user.get('password_hash', '')
                try:
                    if not bcrypt.checkpw(current_password.encode('utf-8'), password_hash.encode('utf-8')):
                        current_app.logger.warning("Password change rejected: current password mismatch")
                        flash('Current password is incorrect.', 'error')
                        return render_template('settings.html')
                except Exception as e:
                    current_app.logger.error("%s: %s", "Error checking password", type(e).__name__)
                    flash('Error verifying current password.', 'error')
                    return render_template('settings.html')
            
            # Update password
            current_app.logger.info("Account password changed successfully")
            new_password_hash = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            success, message = UserModel.update_password_by_username(username, new_password_hash)
            
            if success:
                flash('Password changed successfully!', 'success')
            else:
                flash(f'Error: {message}', 'error')
        
        elif action == 'change_username':
            current_password = request.form.get('current_password_username', '')
            new_username = request.form.get('new_username', '').strip()
            
            if not current_password or not new_username:
                flash('All fields are required.', 'error')
                return render_template('settings.html')
            
            if new_username == username:
                flash('New username must be different from current username.', 'error')
                return render_template('settings.html')
            
            # Verify current password
            user = UserModel.get_by_username(username)
            if user:
                password_hash = user.get('password_hash', '')
                try:
                    if not bcrypt.checkpw(current_password.encode('utf-8'), password_hash.encode('utf-8')):
                        current_app.logger.warning("Username change rejected: current password mismatch")
                        flash('Current password is incorrect.', 'error')
                        return render_template('settings.html')
                except Exception as e:
                    current_app.logger.error("%s: %s", "Error checking password", type(e).__name__)
                    flash('Error verifying current password.', 'error')
                    return render_template('settings.html')
            
            # Update username
            current_app.logger.info("Account username change requested")
            success, message = UserModel.update_username(username, new_username)
            
            if success:
                # Logout user - they need to login again with new username
                logout_user()
                flash('Username changed successfully! Please log in again with your new username.', 'success')
                return redirect(url_for('auth.login'))
            else:
                flash(f'Error: {message}', 'error')
    
    return render_template('settings.html')

@auth_bp.route('/signup', methods=['GET'])
def signup():
    """Redirect /signup to /register"""
    return redirect(url_for('auth.register'))

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    """User registration (Sign Up)"""
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        # Validation
        if not email or not username or not password:
            flash('All fields are required.', 'error')
            return render_template('register.html')
        
        if password != confirm_password:
            flash('Passwords do not match.', 'error')
            return render_template('register.html')
        
        if len(password) < 12 or len(password.encode('utf-8')) > 72:
            flash('Password must be between 12 and 72 UTF-8 bytes.', 'error')
            return render_template('register.html')
        
        # Block default/reserved usernames for security
        blocked_usernames = ['admin', 'administrator', 'root', 'system', 'service', 'support'] + config.ADMIN_USERNAMES
        if username.lower() in blocked_usernames:
            flash('This username is not allowed. Please choose another.', 'error')
            return render_template('register.html')
        
        # Check if email already exists
        existing_user = UserModel.get_by_email(email)
        if existing_user:
            flash('This email is already registered. Please use "Forgot Password" if you forgot your credentials.', 'error')
            return render_template('register.html')
        
        # Check if username already exists
        if UserModel.get_by_username(username):
            flash('Username already taken. Please choose another.', 'error')
            return render_template('register.html')
        
        # Hash password and create user
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        success, message = UserModel.add(email, username, password_hash)
        
        if success:
            flash('Registration successful! Please login with your credentials.', 'success')
            return redirect(url_for('auth.login'))
        else:
            flash(f'Registration failed: {message}', 'error')
    
    return render_template('register.html')

@auth_bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Password reset using a signed, expiring token delivered by email."""
    serializer = URLSafeTimedSerializer(config.SECRET_KEY, salt="marksmart-password-reset")
    token = request.args.get("token") or request.form.get("token", "")

    if token:
        try:
            token_data = serializer.loads(token, max_age=1800)
            email = token_data.get('email') if isinstance(token_data, dict) else None
            token_password_hash = token_data.get('password_hash') if isinstance(token_data, dict) else None
            if not email or not token_password_hash:
                raise BadSignature('Invalid reset payload')
        except (BadSignature, SignatureExpired):
            flash("This password reset link is invalid or has expired. Request a new one.", "error")
            return render_template("forgot_password.html", show_reset=False)
        if request.method == "GET":
            return render_template("forgot_password.html", show_reset=True, email=email, reset_token=token)
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")
        if len(new_password) < 12 or len(new_password.encode('utf-8')) > 72:
            flash("Use a password between 12 and 72 UTF-8 bytes.", "error")
            return render_template("forgot_password.html", show_reset=True, email=email, reset_token=token)
        if new_password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("forgot_password.html", show_reset=True, email=email, reset_token=token)
        reset_user = UserModel.get_by_email(email)
        if not reset_user or reset_user.get('password_hash') != token_password_hash:
            flash("This reset link is no longer valid. Request a new one.", "error")
            return render_template("forgot_password.html", show_reset=False)
        password_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        success, _message = UserModel.update_password(email, password_hash)
        if success:
            flash("Password reset successful. Please sign in with your new password.", "success")
            return redirect(url_for("auth.login"))
        flash("Unable to reset the password. Please request a new link.", "error")
        return render_template("forgot_password.html", show_reset=False)

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        # Do not reveal whether an account exists.
        generic_message = "If the account exists and email delivery is configured, a reset link will be sent."
        user = UserModel.get_by_email(email) if email else None
        mail_ready = bool(config.SMTP_HOST and config.SMTP_FROM and config.PUBLIC_BASE_URL)
        if user and mail_ready:
            reset_token = serializer.dumps({'email': email, 'password_hash': user.get('password_hash')})
            reset_path = url_for("auth.forgot_password", token=reset_token)
            reset_url = build_public_url(config.PUBLIC_BASE_URL, reset_path)
            if not reset_url:
                current_app.logger.error("Password reset public URL is not configured safely")
                flash(generic_message, "info")
                return redirect(url_for("auth.forgot_password"))
            message = EmailMessage()
            message["Subject"] = "MarkSmart password reset"
            message["From"] = config.SMTP_FROM
            message["To"] = email
            message.set_content(
                "A password reset was requested for your MarkSmart account.\n\n"
                f"Open this link within 30 minutes:\n{reset_url}\n\n"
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
                current_app.logger.error("Password reset email delivery failed: %s", type(exc).__name__)
        elif user and not mail_ready:
            current_app.logger.error("Password reset requested but SMTP is not configured")
        flash(generic_message, "info")
        return redirect(url_for("auth.forgot_password"))

    return render_template("forgot_password.html", show_reset=False)

def init_auth(app):
    """Initialize authentication with Flask app"""
    login_manager.init_app(app)
    app.register_blueprint(auth_bp)

