from passlib.hash import bcrypt
from datetime import datetime

from app import db


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(320), unique=True, nullable=False)  # RFC max length
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=False)  # activated via email
    created_at = db.Column(db.DateTime, default=datetime.now())

    failed_attempts = db.Column(db.Integer, default=0)
    last_failed_at = db.Column(db.DateTime, nullable=True)
    locked_until = db.Column(db.DateTime, nullable=True)

    def check_password(self, password: str) -> bool:
        return bcrypt.verify(password, self.password_hash)

    def set_password(self, password: str):
        self.password_hash = bcrypt.hash(password)


class LoginAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email_entered = db.Column(db.String(320))
    success = db.Column(db.Boolean)
    ip = db.Column(db.String(50))
    user_agent = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime, default=datetime.now())
    info = db.Column(db.String(255))