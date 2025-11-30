from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_mail import Mail
from itsdangerous import URLSafeTimedSerializer


app = Flask(__name__)
app.config.from_object("config")


mail = Mail(app)
db = SQLAlchemy(app)

ts = URLSafeTimedSerializer(app.config['SECRET_KEY'])

MAX_FAILED = 5
LOCKOUT_MINUTES = 15

import views

if __name__ == '__main__':
    db.create_all()
    app.run(debug=True)
