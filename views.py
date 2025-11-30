import re
import secrets
import requests
from datetime import datetime, timedelta

from flask import (
    render_template, request, redirect, url_for,
    flash, session, abort
)
from flask_mail import Message
from itsdangerous import  BadSignature, SignatureExpired, URLSafeTimedSerializer

from app import app, db, ts, MAX_FAILED, LOCKOUT_MINUTES, mail
from models import User, LoginAttempt
from forms import RegisterForm, LoginForm


PASSWORD_POLICY = {
    'min_length': 8,
    'uppercase': True,
    'lowercase': True,
    'digits': True,
    'special': True,
}
password_policy_re = re.compile(
    r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{%d,}$' % PASSWORD_POLICY['min_length']
)


def check_password_policy(pw: str) -> (bool, str):
    if len(pw) < PASSWORD_POLICY['min_length']:
        return False, f'Password must be at least {PASSWORD_POLICY["min_length"]} characters.'
    if PASSWORD_POLICY['uppercase'] and not re.search(r'[A-Z]', pw):
        return False, 'Password must include at least one uppercase letter.'
    if PASSWORD_POLICY['lowercase'] and not re.search(r'[a-z]', pw):
        return False, 'Password must include at least one lowercase letter.'
    if PASSWORD_POLICY['digits'] and not re.search(r'\d', pw):
        return False, 'Password must include at least one digit.'
    if PASSWORD_POLICY['special'] and not re.search(r'[^A-Za-z0-9]', pw):
        return False, 'Password must include at least one special character (e.g. !@#$).'
    return True, 'OK'


def send_confirmation_email(user):
    token = generate_confirmation_token(user.email)
    confirm_url = url_for('confirm_email', token=token, _external=True)

    html = f"""
    <p>Hello, {user.email}!</p>
    <p>Click the link below to confirm your account:</p>
    <p><a href="{confirm_url}">{confirm_url}</a></p>
    """

    msg = Message("Confirm Your Account", recipients=[user.email])
    msg.html = html
    mail.send(msg)


def generate_confirmation_token(email):
    serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])
    return serializer.dumps(email, salt='email-confirm')


def confirm_token(token, expiration=3600):
    serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])
    try:
        email = serializer.loads(
            token,
            salt='email-confirm',
            max_age=expiration
        )
    except:
        return False
    return email


def is_locked(user: User) -> (bool, str):
    now = datetime.now()
    if user.locked_until and user.locked_until > now:
        remaining = user.locked_until - now
        return True, f'Account locked due to failed attempts. Try again in {int(remaining.total_seconds() // 60)} minutes.'
    return False, ''



@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()

    if form.validate_on_submit():
        recaptcha_response = request.form.get("g-recaptcha-response", "")
        secret = app.config["RECAPTCHA_SECRET_KEY"]

        verify_url = "https://www.google.com/recaptcha/api/siteverify"
        payload = {"secret": secret, "response": recaptcha_response}
        result = requests.post(verify_url, data=payload).json()

        if not result.get("success"):
            flash("Google reCAPTCHA verification failed.", "danger")
            return redirect(url_for("register"))

        ok, msg = check_password_policy(form.password.data)
        if not ok:
            flash(msg, 'danger')
            return redirect(url_for('register'))

        exist = User.query.filter((User.email == form.email.data) | (User.username == form.username.data)).first()
        if exist:
            flash('User with provided email or username already exists.', 'warning')
            return redirect(url_for('register'))

        u = User(email=form.email.data, username=form.username.data)
        u.set_password(form.password.data)
        db.session.add(u)
        db.session.commit()

        send_confirmation_email(u)

        flash('Registered successfully! Check your email for activation link.', 'success')
        return redirect(url_for('index'))

    return render_template('register.html', form=form, recaptcha_site_key=app.config["RECAPTCHA_SITE_KEY"])


@app.route('/confirm/<token>')
def confirm_email(token):
    email = confirm_token(token)
    if not email:
        flash('Confirmation link is invalid or expired.', 'danger')
        return redirect(url_for('index'))

    user = User.query.filter_by(email=email).first_or_404()

    if user.is_active:
        flash("Account already confirmed. Please log in.", "info")
    else:
        user.is_active = True

        db.session.commit()
        flash('Email confirmed! You can now log in.', 'success')

    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        identifier = form.email.data.strip()
        user = User.query.filter((User.email == identifier) | (User.username == identifier)).first()
        ip = request.remote_addr or 'unknown'
        ua = request.headers.get('User-Agent', '')[:250]

        if not user:
            log = LoginAttempt(email_entered=identifier, success=False, ip=ip, user_agent=ua,
                               info='No such user')
            db.session.add(log)
            db.session.commit()
            flash('No account with that email/username. Please register first.', 'warning')
            return redirect(url_for('register'))

        locked, msg = is_locked(user)
        if locked:
            log = LoginAttempt(email_entered=identifier, success=False, ip=ip, user_agent=ua, info='Locked')
            db.session.add(log); db.session.commit()
            flash(msg, 'danger')
            return redirect(url_for('login'))

        if user.check_password(form.password.data):
            user.failed_attempts = 0
            user.last_failed_at = None
            user.locked_until = None
            db.session.commit()
            log = LoginAttempt(email_entered=identifier, success=True, ip=ip, user_agent=ua, info='Login success')
            db.session.add(log); db.session.commit()
            if not user.is_active:
                send_confirmation_email(user)
                flash('Please confirm your email before logging in.', 'warning')
                return redirect(url_for('index'))
            session['user_id'] = user.id
            flash('Logged in!', 'success')
            return redirect(url_for('profile'))
        else:
            now = datetime.now()
            user.failed_attempts = (user.failed_attempts or 0) + 1
            user.last_failed_at = now
            info = f'Failed attempt {user.failed_attempts}'
            if user.failed_attempts >= MAX_FAILED:
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                info += f' - locked until {user.locked_until}'
            db.session.commit()
            log = LoginAttempt(email_entered=identifier, success=False, ip=ip, user_agent=ua, info=info)
            db.session.add(log); db.session.commit()
            flash('Invalid credentials.', 'danger')
            return redirect(url_for('login'))

    return render_template('login.html', form=form)


@app.route('/profile')
def profile():
    uid = session.get('user_id')
    if not uid:
        flash('Please log in.', 'warning')
        return redirect(url_for('login'))
    user = User.query.get(uid)
    if not user:
        flash('User not found.', 'danger')
        return redirect(url_for('login'))
    return render_template('profile.html', user=user)


@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('Logged out.', 'info')
    return redirect(url_for('index'))


@app.route('/admin/login_attempts')
def view_attempts():
    attempts = LoginAttempt.query.order_by(LoginAttempt.timestamp.desc()).limit(200).all()
    return render_template('entrylogs.html', attempts=attempts)
