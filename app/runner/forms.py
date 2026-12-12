from flask_wtf import FlaskForm
from wtforms import SelectField, FloatField, IntegerField, SubmitField
from wtforms.validators import DataRequired, NumberRange, Optional

class NewRunForm(FlaskForm):
    model_id = SelectField("Model", coerce=int, validators=[DataRequired()])
    suite_id = SelectField("Test Suite", coerce=int, validators=[DataRequired()])
    threshold = FloatField("Threshold override (optional)", validators=[Optional(), NumberRange(min=0.0, max=1.0)])
    sample_limit = IntegerField("Sample limit (optional)", validators=[Optional(), NumberRange(min=1)])
    submit = SubmitField("Start Run")