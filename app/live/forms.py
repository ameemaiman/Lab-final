"""Forms for the live firewall page."""
from flask_wtf import FlaskForm
from wtforms import BooleanField, FloatField, SelectField, StringField, SubmitField
from wtforms.validators import DataRequired, NumberRange, Optional


class SettingsForm(FlaskForm):
    model_id = SelectField("Model", coerce=int, validators=[Optional()])
    threshold = FloatField("Threshold", validators=[DataRequired(), NumberRange(min=0.0, max=1.0)])
    firewall_on = BooleanField("Firewall On")
    submit = SubmitField("Save Settings")


class GatewayLoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = StringField("Password", validators=[DataRequired()])
    submit = SubmitField("Send to Bank")


class GatewaySearchForm(FlaskForm):
    q = StringField("Query", validators=[DataRequired()])
    submit = SubmitField("Search")