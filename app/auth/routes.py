"""Registration, login, MFA and logout routes."""

import hmac
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError
from ..extensions import db, limiter
from ..audit.service import log_event
from ..models import RecoveryCode, User
from .forms import (
    LoginForm,
    LogoutForm,
    MfaSetupConfirmForm,
    MfaVerifyForm,
    RegisterForm,
)
from .mfa import (
    decrypt_secret,
    encrypt_secret,
    generate_recovery_codes,
    hash_recovery_code,
    new_totp_secret,
    provisioning_uri,
    qr_data_uri,
    verify_totp,
)
from .security import (
    dummy_verify,
    hash_password,
    needs_rehash,
    password_fingerprint,
    validate_password,
    verify_password,
)

bp = Blueprint("auth", __name__)

LOCKOUT_THRESHOLD = 5
LOCKOUT_DURATION = timedelta(minutes=15)


def _now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(timezone.utc)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    """Parse an ISO timestamp string and ensure UTC tzinfo."""
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _touch_last_seen() -> None:
    """Record activity time for idle-timeout enforcement."""
    session["last_seen"] = _now().isoformat()


def _clear_pending() -> None:
    """Remove the pending-MFA session keys."""
    for key in ("pending_user_id", "pending_started", "pending_pwd_fp"):
        session.pop(key, None)


def _complete_login(user: User) -> None:
    """Start a fresh authenticated session with idle, lifetime, and password tracking."""
    session.clear()
    session.permanent = True
    login_user(user)
    now_iso = _now().isoformat()
    session["login_at"] = now_iso
    session["last_seen"] = now_iso
    session["pwd_fp"] = password_fingerprint(user.password_hash)


@bp.before_app_request
def _enforce_idle_timeout():
    """Log out authenticated users past timeout, lifetime, or password change."""
    if request.endpoint == "static" or not current_user.is_authenticated:
        return None
    now = _now()

    fresh_hash = db.session.execute(
        db.select(User.password_hash).where(User.id == current_user.id)
    ).scalar_one_or_none()
    stored_fp = session.get("pwd_fp")
    if (
        not fresh_hash
        or not stored_fp
        or not hmac.compare_digest(stored_fp, password_fingerprint(fresh_hash))
    ):
        logout_user()
        session.clear()
        flash("Session expired. Please log in again.", "warning")
        return redirect(url_for("auth.login_page"))

    lifetime = current_app.config["PERMANENT_SESSION_LIFETIME"]
    max_age = (
        lifetime.total_seconds()
        if isinstance(lifetime, timedelta)
        else float(lifetime)
    )
    login_at = _parse_iso_utc(session.get("login_at"))
    last_seen = _parse_iso_utc(session.get("last_seen"))
    if (
        login_at is None
        or last_seen is None
        or (now - login_at).total_seconds() > max_age
        or (now - last_seen).total_seconds() > current_app.config["IDLE_TIMEOUT_SECONDS"]
    ):
        logout_user()
        session.clear()
        flash("Session expired. Please log in again.", "warning")
        return redirect(url_for("auth.login_page"))

    _touch_last_seen()
    return None


@bp.get("/register")
def register_page():
    """Show the registration form."""
    return render_template("auth/register.html", form=RegisterForm())


@bp.post("/register")
@limiter.limit("3 per minute")
def register_submit():
    """Create a new user with an Argon2id hash."""
    form = RegisterForm()
    if not form.validate_on_submit():
        return render_template("auth/register.html", form=form), 400

    username = form.username.data.strip()
    password = form.password.data

    if form.password.data != form.confirm.data:
        flash("Passwords do not match.", "error")
        return render_template("auth/register.html", form=form), 400

    pwd_error = validate_password(password, username)
    if pwd_error:
        flash(pwd_error, "error")
        return render_template("auth/register.html", form=form), 400

    if db.session.execute(
        db.select(User).where(db.func.lower(User.username) == username.lower())
    ).scalar_one_or_none():
        flash("That username is already taken.", "error")
        return render_template("auth/register.html", form=form), 400

    user = User(
        username=username,
        password_hash=hash_password(password, current_app.config["PASSWORD_PEPPER"]),
        role="analyst",
    )
    try:
        db.session.add(user)
        db.session.flush()  # assign user.id so the audit row can reference it
        log_event("register", user_id=user.id, details={"username": username})
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("That username is already taken.", "error")
        return render_template("auth/register.html", form=form), 400

    flash("Account created. Please log in.", "success")
    return redirect(url_for("auth.login_page"))


@bp.get("/login")
def login_page():
    """Show the first-step login form."""
    return render_template("auth/login.html", form=LoginForm())



@bp.post("/login")
@limiter.limit("5 per minute")
def login_submit():
    """Verify username+password; then either go to MFA or finish login."""
    form = LoginForm()
    if not form.validate_on_submit():
        return render_template("auth/login.html", form=form), 400

    username = form.username.data.strip()
    password = form.password.data
    generic = "Invalid username or password."

    user = db.session.execute(
        db.select(User).filter_by(username=username)
    ).scalar_one_or_none()

    if user is None:
        dummy_verify(current_app.config["PASSWORD_PEPPER"])
        log_event("login_failed", user_id=None, details={"reason": "unknown_user"})
        db.session.commit()
        flash(generic, "error")
        return render_template("auth/login.html", form=form), 401

    if user.is_locked() or not user.is_active:
        log_event(
            "login_failed",
            user_id=user.id,
            details={"reason": "locked_or_inactive"},
        )
        db.session.commit()
        flash(generic, "error")
        return render_template("auth/login.html", form=form), 401

    if not verify_password(
        password, user.password_hash, current_app.config["PASSWORD_PEPPER"]
    ):
        user.failed_login_count = (user.failed_login_count or 0) + 1
        log_event(
            "login_failed",
            user_id=user.id,
            details={"reason": "bad_password"},
        )
        if user.failed_login_count >= LOCKOUT_THRESHOLD:
            user.locked_until = _now() + LOCKOUT_DURATION
            user.failed_login_count = 0
            log_event(
                "account_locked",
                user_id=user.id,
                details={"until": user.locked_until.isoformat()},
            )
        db.session.commit()
        flash(generic, "error")
        return render_template("auth/login.html", form=form), 401

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(
            password, current_app.config["PASSWORD_PEPPER"]
        )

    if user.mfa_enabled:
        # Keep failed_login_count intact until the MFA step also succeeds.
        db.session.commit()
        session.clear()
        session["pending_user_id"] = user.id
        session["pending_started"] = _now().isoformat()
        session["pending_pwd_fp"] = password_fingerprint(user.password_hash)
        return redirect(url_for("auth.login_mfa_page"))

    # No MFA: finish login now.
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = _now()
    log_event("login_success", user_id=user.id, details={"mfa": "none"})
    db.session.commit()
    _complete_login(user)
    return redirect(url_for("auth.dashboard"))


@bp.get("/login/mfa")
def login_mfa_page():
    """Show the second-step login form; requires a valid pending session."""
    if "pending_user_id" not in session:
        flash("Please log in with your password first.", "warning")
        return redirect(url_for("auth.login_page"))
    started = _parse_iso_utc(session.get("pending_started"))
    if (
        not started
        or (_now() - started).total_seconds()
        > current_app.config["MFA_PENDING_LIFETIME"]
    ):
        _clear_pending()
        flash("Verification window expired. Please log in again.", "warning")
        return redirect(url_for("auth.login_page"))
    return render_template("auth/mfa_verify.html", form=MfaVerifyForm())


@bp.route("/login/mfa", methods=["POST"])
@limiter.limit("5 per minute")
def login_mfa_submit():
    """Verify TOTP or recovery code for a pending user."""
    if "pending_user_id" not in session:
        flash("Please log in with your password first.", "warning")
        return redirect(url_for("auth.login_page"))

    started = _parse_iso_utc(session.get("pending_started"))
    if (
        not started
        or (_now() - started).total_seconds()
        > current_app.config["MFA_PENDING_LIFETIME"]
    ):
        _clear_pending()
        flash("Verification window expired. Please log in again.", "warning")
        return redirect(url_for("auth.login_page"))

    form = MfaVerifyForm()
    if not form.validate_on_submit():
        return render_template("auth/mfa_verify.html", form=form), 400

    user = db.session.get(User, session["pending_user_id"])
    if (
        user is None
        or user.is_locked()
        or not user.is_active
        or not user.mfa_enabled
        or not user.mfa_secret_encrypted
    ):
        _clear_pending()
        flash("Invalid username or password.", "error")
        return redirect(url_for("auth.login_page"))

    pending_fp = session.get("pending_pwd_fp")
    if not pending_fp or not hmac.compare_digest(
        pending_fp, password_fingerprint(user.password_hash)
    ):
        _clear_pending()
        flash("Verification window expired. Please log in again.", "warning")
        return redirect(url_for("auth.login_page"))

    code = form.code.data.strip()
    secret = decrypt_secret(
        user.mfa_secret_encrypted, current_app.config["MFA_ENC_KEY"]
    )

    # Try TOTP first (6 digits), then recovery code.
    ok = False
    used_recovery_id = None
    if code.isdigit() and len(code) == 6:
        ok, matched_step = verify_totp(secret, code, user.mfa_last_step or -1)
        if ok:
            user.mfa_last_step = matched_step
    if not ok:
        code_hash = hash_recovery_code(code)
        rc = db.session.execute(
            db.select(RecoveryCode).filter_by(
                user_id=user.id, code_hash=code_hash, used_at=None
            )
        ).scalar_one_or_none()
        if rc is not None:
            rc.used_at = _now()
            used_recovery_id = rc.id
            ok = True

    if not ok:
        user.failed_login_count = (user.failed_login_count or 0) + 1
        log_event("mfa_failed", user_id=user.id, details={})
        if user.failed_login_count >= current_app.config["MFA_MAX_ATTEMPTS"]:
            user.locked_until = _now() + LOCKOUT_DURATION
            user.failed_login_count = 0
            _clear_pending()
            log_event(
                "account_locked",
                user_id=user.id,
                details={"until": user.locked_until.isoformat()},
            )
        db.session.commit()
        flash("Invalid code.", "error")
        return render_template("auth/mfa_verify.html", form=form), 401

    # Success.
    if used_recovery_id is not None:
        log_event(
            "recovery_code_used",
            user_id=user.id,
            details={"code_id": used_recovery_id},
        )
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = _now()
    log_event(
        "login_success",
        user_id=user.id,
        details={"mfa": "recovery" if used_recovery_id else "totp"},
    )
    db.session.commit()

    _clear_pending()
    _complete_login(user)
    return redirect(url_for("auth.dashboard"))


@bp.post("/logout")
@login_required
def logout_submit():
    """Log out via POST with a CSRF token."""
    form = LogoutForm()
    if not form.validate_on_submit():
        return redirect(url_for("auth.dashboard"))
    log_event("logout", user_id=current_user.id, details={})
    db.session.commit()
    logout_user()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login_page"))


@bp.get("/dashboard")
@login_required
def dashboard():
    """Protected page that shows the current user's name and role."""
    return render_template(
        "dashboard.html",
        user=current_user,
        logout_form=LogoutForm(),
    )


@bp.get("/account/mfa/setup")
@login_required
def mfa_setup_page():
    """Show a fresh secret and QR code for enrolment (only if not yet enabled)."""
    if current_user.mfa_enabled:
        flash("MFA is already enabled.", "info")
        return redirect(url_for("auth.dashboard"))

    secret = session.get("pending_mfa_secret")
    if not secret:
        secret = new_totp_secret()
        # Stash the not-yet-confirmed secret in the session so refreshes preserve it.
        session["pending_mfa_secret"] = secret
        log_event("mfa_setup_started", user_id=current_user.id, details={})
        db.session.commit()
    uri = provisioning_uri(secret, current_user.username)
    return render_template(
        "auth/mfa_setup.html",
        form=MfaSetupConfirmForm(),
        secret=secret,
        qr=qr_data_uri(uri),
    )


@bp.post("/account/mfa/setup")
@login_required
def mfa_setup_submit():
    """Verify the first TOTP code, then store the encrypted secret and recovery codes."""
    if current_user.mfa_enabled:
        flash("MFA is already enabled.", "info")
        return redirect(url_for("auth.dashboard"))

    secret = session.get("pending_mfa_secret")
    if not secret:
        flash("Please start the setup again.", "warning")
        return redirect(url_for("auth.mfa_setup_page"))

    form = MfaSetupConfirmForm()
    if not form.validate_on_submit():
        return (
            render_template(
                "auth/mfa_setup.html",
                form=form,
                secret=secret,
                qr=qr_data_uri(provisioning_uri(secret, current_user.username)),
            ),
            400,
        )

    ok, step = verify_totp(secret, form.code.data.strip(), -1)
    if not ok:
        log_event("mfa_setup_failed", user_id=current_user.id, details={})
        db.session.commit()
        flash("That code was not valid. Try again.", "error")
        return (
            render_template(
                "auth/mfa_setup.html",
                form=form,
                secret=secret,
                qr=qr_data_uri(provisioning_uri(secret, current_user.username)),
            ),
            400,
        )

    user = db.session.get(User, current_user.id)
    user.mfa_enabled = True
    user.mfa_secret_encrypted = encrypt_secret(
        secret, current_app.config["MFA_ENC_KEY"]
    )
    user.mfa_last_step = step

    # Issue recovery codes, store only their hashes.
    codes = generate_recovery_codes(current_app.config["RECOVERY_CODE_COUNT"])
    for c in codes:
        db.session.add(
            RecoveryCode(user_id=user.id, code_hash=hash_recovery_code(c))
        )

    log_event("mfa_enabled", user_id=user.id, details={})
    db.session.commit()
    session.pop("pending_mfa_secret", None)
    # Show the codes once.
    return render_template(
        "auth/mfa_setup.html", codes=codes, form=None, secret=None, qr=None
    )