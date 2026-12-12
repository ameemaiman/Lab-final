"""Flask-WTF forms for registration, login and MFA."""

from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Length, Regexp


_USERNAME_RE = r"\A[A-Za-z0-9_]+\Z"


class RegisterForm(FlaskForm):
    """Registration form; password rules are enforced in the route."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(),
            Length(min=3, max=32),
            Regexp(_USERNAME_RE, message="Only letters, digits and underscore."),
        ],
    )
    password = PasswordField(
        "Password", validators=[DataRequired(), Length(min=12, max=128)]
    )
    confirm = PasswordField(
        "Confirm password", validators=[DataRequired(), Length(min=12, max=128)]
    )
    submit = SubmitField("Register")


class LoginForm(FlaskForm):
    """First-step login form (username + password)."""

    username = StringField("Username", validators=[DataRequired(), Length(max=32)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Continue")


class LogoutForm(FlaskForm):
    """Empty form whose only job is to carry a CSRF token."""

    submit = SubmitField("Log out")


class MfaSetupConfirmForm(FlaskForm):
    """Confirm the first TOTP code during enrolment."""

    code = StringField(
        "6-digit code",
        validators=[DataRequired(), Length(min=6, max=6), Regexp(r"^\d{6}$")],
    )
    submit = SubmitField("Enable MFA")


class MfaVerifyForm(FlaskForm):
    """Second-step login: TOTP code or a recovery code."""

    code = StringField(
        "Code", validators=[DataRequired(), Length(min=6, max=16)]
    )
    submit = SubmitField("Verify")


class RoleChangeForm(FlaskForm):
    """Change a user's role."""

    role = StringField(
        "Role", validators=[DataRequired(), Regexp(r"^(admin|analyst)$")]
    )
    submit = SubmitField("Save")