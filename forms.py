from flask_wtf import FlaskForm
from wtforms import (
    StringField, PasswordField, SubmitField, IntegerField, HiddenField
)
from wtforms.validators import DataRequired, Email, Length


class RegisterForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=320)])
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    submit = SubmitField('Register')


class LoginForm(FlaskForm):
    email = StringField('Email or Username', validators=[DataRequired(), Length(min=3, max=320)])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Sign in')