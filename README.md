# ML-WAF Test Bench

A secure Flask web application for testing machine-learning web application
firewalls against SQL injection. Built module by module; this repository
currently contains **Modules 0, 1 and 2**:

- Module 0 — skeleton: app factory, configs, `/` and `/health`, `flask init-db`.
- Module 1 — registration, login, logout, lockout, Argon2id + pepper, CSRF.
- Module 2 — TOTP MFA, recovery codes, roles (`admin` / `analyst`), `create-admin`.

Later modules (audit log, demo bank, plugins, runner, results, comparison,
real adapters, hardening) will be added on top.

---

## Requirements

- **Python 3.11 or newer** (3.12/3.13/3.14 also work).
- A terminal: **PowerShell** on Windows, **bash/zsh** on Linux/macOS.
- An authenticator app on your phone (Google Authenticator, Microsoft
  Authenticator, Aegis, 1Password, …) — needed to finish MFA setup.
- Git.

> On Windows, if `python` opens the Microsoft Store instead of running Python,
> use `py` everywhere this README says `python`. The two are equivalent.

---

## 1. Clone the repository

```bash
git clone <your-repo-url> mlwaf-testbench
cd mlwaf-testbench
```

The folders `venv/`, `__pycache__/`, `instance/` and any `*.db` files are
**not** in the repo — they are generated locally by the steps below and are
listed in `.gitignore`.

---

## 2. Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
```

If PowerShell refuses with *"running scripts is disabled"*, run once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

then activate again. You should see `(venv)` at the start of the prompt.

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

> Do not commit `venv/`. It is machine-specific; every user creates their own.

---

## 3. Install dependencies

**Windows (recommended, avoids the blocked-`pip.exe` issue on some Windows 11
machines):**

```powershell
py -m pip install -r requirements.txt
```

If that is still blocked by Application Control, use the venv's Python
directly:

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**

```bash
python -m pip install -r requirements.txt
```

---

## 4. Create `.env` from the template

**Windows:**

```powershell
Copy-Item .env.example .env
```

**Linux / macOS:**

```bash
cp .env.example .env
```

Open `.env` in your editor and set the three secrets. **Never commit `.env`.**

### 4a. `SECRET_KEY`

Any long random string. Generate one:

**Windows:**

```powershell
py -c "import secrets; print(secrets.token_urlsafe(48))"
```

**Linux / macOS:**

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Copy the output into `.env`:

```
SECRET_KEY=<paste here>
```

### 4b. `PEPPER`

Another long random string, used together with Argon2id when hashing
passwords. Generate it the same way as `SECRET_KEY` and paste it in:

```
PEPPER=<paste here>
```

### 4c. `MFA_ENC_KEY` — a Fernet key

This key encrypts each user's TOTP secret at rest. **Generate it once and do
not rotate it** while you have MFA-enabled accounts, or they will be unable to
log in.

**Windows:**

```powershell
py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

**Linux / macOS:**

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Copy the 44-character string into `.env`:

```
MFA_ENC_KEY=<paste here>
```

Your `.env` should now look like:

```
APP_CONFIG=dev
SECRET_KEY=...
PEPPER=...
MFA_ENC_KEY=...
DATABASE_URL=sqlite:///testbench.db
```

---

## 5. Initialise the database

The database file is created under `instance/` (Flask-SQLAlchemy's default
location for a relative `sqlite:///…` URL). It is git-ignored.

**Windows:**

```powershell
py -m flask --app run.py init-db
```

**Linux / macOS:**

```bash
flask --app run.py init-db
```

**Expected:** `Database initialised.`

To start from a clean DB at any time (for example after a schema change in a
later module), stop the server first, then:

**Windows:**

```powershell
Get-ChildItem -Recurse -Filter *.db -ErrorAction SilentlyContinue | Remove-Item -Force
py -m flask --app run.py init-db
```

**Linux / macOS:**

```bash
find . -name '*.db' -delete
flask --app run.py init-db
```

---

## 6. Create the first admin

**Windows:**

```powershell
py -m flask --app run.py create-admin
```

**Linux / macOS:**

```bash
flask --app run.py create-admin
```

It prompts three times:

- `Admin username:` → e.g. `admin`
- `Admin password:` (hidden) → at least 12 characters
- `Confirm password:` (hidden) → the same again

**Expected:** `Admin admin created. They will be forced to set up MFA on first login.`

---

## 7. Run the app

**Windows:**

```powershell
py run.py
```

**Linux / macOS:**

```bash
python run.py
```

**Expected:** the server prints `Running on http://127.0.0.1:5000`. The app
binds to **127.0.0.1 only** on purpose. Leave this terminal running.

Open <http://127.0.0.1:5000> in your browser. You should see the home page.
<http://127.0.0.1:5000/health> returns `{"status": "ok"}`.

---

## 8. First-run walkthrough

### 8a. Enrol the admin in MFA

1. Log in at `/login` as the admin you just created.
2. Because this admin has no MFA yet, you are redirected **automatically**
   to `/account/mfa/setup`. This page shows a QR code and the base32 secret
   in text.
3. In your authenticator app, add a new **time-based** account and either scan
   the QR or enter the secret manually. Set the account name to
   `ML-WAF Test Bench`.
4. Wait for a fresh 6-digit code (the app's counter should have just reset),
   type it into the box, click **Enable MFA**.
5. The next page shows **8 recovery codes**. **Copy them somewhere safe
   before leaving the page** — they are shown only once.
6. Click **Go to dashboard**.

**Important:** do not reload `/account/mfa/setup` after scanning. Each reload
generates a **new** secret and invalidates the one on your phone. If that
happens, delete the entry in the app, reload the setup page once, and scan
the new QR.

### 8b. Normal users

Register at `/register` with any username (letters, digits, underscore) and a
password of at least 12 characters that is not in `app/common_passwords.txt`
and not equal to the username. New users get the role **analyst**.

An analyst can log in and reach `/dashboard`, but cannot reach any `/admin/*`
page (they receive HTTP 403).

### 8c. Two-step login

Once a user has MFA enabled, `/login` becomes two steps:

1. Username + password → `/login/mfa`.
2. 6-digit code (or a one-time recovery code) → dashboard.

The pending step expires after 5 minutes. A TOTP code cannot be reused inside
its 30-second window. A recovery code works exactly once.

### 8d. Admin pages

An admin who has completed MFA setup can open `/admin/users`. From there they
can change roles, unlock accounts and disable accounts. An admin cannot
demote or disable their own account.

---

## 9. Running the tests

Stop the running dev server first (the tests use their own in-memory database
and do not touch `instance/testbench.db`).

**Windows:**

```powershell
py -m pytest
```

**Linux / macOS:**

```bash
pytest
```

**Expected:** all tests pass — `22 passed` for the current repository (Module
0 smoke tests + Module 1 auth tests + Module 2 MFA and role tests). If a test
fails, paste the failing test name and its traceback in the issue tracker.

The tests do **not** need `.env`: the Test config supplies fixed test-only
secrets and uses an in-memory SQLite database.

---

## 10. Repository layout

```
mlwaf-testbench/
  app/                     # the Flask application
    __init__.py            # create_app() and the CLI commands
    config.py              # Dev / Test / Prod configs
    extensions.py          # db, login_manager, csrf
    models.py              # User, RecoveryCode
    routes.py              # / and /health
    auth/                  # register, login, MFA, logout, dashboard
    admin/                 # /admin/users and actions
    templates/             # base + auth + admin templates
    static/style.css
    common_passwords.txt
  tests/                   # pytest suite
  instance/                # auto-created by Flask; ignored by git
  run.py
  requirements.txt
  .env.example
  .gitignore
  README.md
```

---

## 11. Security notes

- Passwords are stored as **Argon2id** hashes with an HMAC-SHA256 **pepper**
  (`PEPPER`); the plain password is never stored or logged.
- All POST requests are CSRF-protected by `Flask-WTF` `CSRFProtect` (CSRF is
  disabled only in the Test config so the tests can run).
- Login errors are **generic** (“Invalid username or password.”) whether the
  username exists or not, and a dummy Argon2 verification equalises timing.
- Five wrong password attempts lock the account for 15 minutes. MFA does the
  same on five wrong codes.
- A successful login calls `session.clear()` first, to prevent session
  fixation.
- TOTP secrets are stored **encrypted** with `MFA_ENC_KEY` (Fernet).
  Recovery codes are stored **hashed** (SHA-256) and are single-use.
- Session cookie: `HttpOnly`, `SameSite=Strict`; `Secure` in production.
  30-minute idle timeout, 8-hour absolute lifetime.
- Every new route declares `@login_required` and/or `role_required("admin")`.
  Deny by default.
- The app binds to `127.0.0.1` only. Do not expose it on `0.0.0.0` while
  developing.
- Never commit `.env`. The production config **refuses to start** without
  `SECRET_KEY`, `PEPPER` and `MFA_ENC_KEY`.

---

## 12. Common problems

| Symptom | Cause | Fix |
| --- | --- | --- |
| `flask : The term 'flask' is not recognized` (Windows) | venv not activated, or `flask.exe` not on PATH | `.\venv\Scripts\Activate.ps1` then `py -m flask ...` |
| `pip.exe failed to run: Application Control policy has blocked this file` | Windows Smart App Control blocks the unsigned pip shim | Use `py -m pip install ...` or `.\venv\Scripts\python.exe -m pip install ...` |
| `ImportError: DLL load failed while importing _collections_cy` | Smart App Control blocks the SQLAlchemy C extension | `$env:DISABLE_SQLALCHEMY_CEXT=1; py -m pip install --no-binary sqlalchemy sqlalchemy` |
| `Could not import 'run'` / `No such command 'init-db'` | you are not in the project root, or `run.py` is missing | `cd` to the folder that contains `run.py` and `app/` |
| `sqlite3.OperationalError: no such column: user.active` | DB was created by an older version of the models | stop the server, delete every `*.db`, re-run `init-db` |
| `ImportError: cannot import name 'bp' from 'app.routes'` | stale `__pycache__` | delete every `__pycache__/` folder, re-run |
| `MFA: code not valid` on enrolment | page was reloaded after scanning, so the secret changed | delete the app entry, reload `/account/mfa/setup` **once**, scan the new QR |
| `MFA: code not valid` with no reload | phone clock off by >30 s | on the phone enable automatic date & time, reboot, retry |
| `MFA_ENC_KEY` changed after MFA was enabled | secrets cannot be decrypted | delete every `*.db`, re-run `init-db`, re-create admin, re-enrol |

---

## 13. What is coming next

Modules 3–12 add: a hash-chained audit log, a deliberately vulnerable demo
bank, the model plug-in interface and registry, a live firewall gateway, the
test suite, the test runner, the results dashboard, run comparison and report
export, real model adapters (scikit-learn, Hugging Face, ONNX, LLM), and
hardening (rate limits, security headers, subprocess model loading, bandit,
pip-audit). Each will be pushed as its own commit; update the “currently
contains” list at the top of this README when that happens.