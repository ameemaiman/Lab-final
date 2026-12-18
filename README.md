# ML-WAF Test Bench

A Flask-based Machine Learning Web Application Firewall (ML-WAF) test bench for SQL injection detection.

The application lets you register validated model packages, run reproducible evaluations against labelled SQL injection suites, inspect metrics and threshold sweeps, compare runs side by side, inspect a tamper-evident hash-chained audit log, and test live request inspection against an isolated synthetic Demo Bank target (`127.0.0.1:5001`) supporting both vulnerable and secure modes.

## Requirements

- **Python 3.14** (tested on Python 3.14.7; pinned `requirements.txt` verified with `pip check`).
- **PowerShell** on Windows or **bash/zsh** on Linux/macOS.
- An authenticator app (Google Authenticator, Microsoft Authenticator, etc.) for Admin MFA.

> *Windows note: If `python` invokes the Microsoft Store stub, use `.\venv\Scripts\python.exe` or `py`.*

## 1. Clean Installation

```powershell
git clone <your-repo-url> mlwaf-testbench
cd mlwaf-testbench

py -m venv venv
.\venv\Scripts\Activate.ps1
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

On Linux/macOS:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
```

## 2. Environment Configuration

Copy `.env.example` to `.env` (never commit `.env`):

```powershell
Copy-Item .env.example .env
```

Generate valid values for the three mandatory secrets (`DevConfig` and `ProdConfig` refuse to start with missing or placeholder values):

```powershell
# SECRET_KEY and PEPPER (generate two distinct values):
.\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"

# MFA_ENC_KEY (valid Fernet key):
.\venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

In production (`APP_CONFIG=prod`), `DATABASE_URL` is also required, `DEBUG` is `False`, `SESSION_COOKIE_SECURE` is `True`, and `Strict-Transport-Security` is emitted.

## 3. Database Initialization & Migrations

Relative `sqlite:///` paths resolve under `instance/` regardless of working directory. Always back up an existing database before upgrading migrations:

```powershell
# Backup (existing DB only):
.\venv\Scripts\python.exe -m flask --app run.py backup-db

# Fresh DB initialization (runs Alembic migrations to head) or existing-DB schema drift check:
.\venv\Scripts\python.exe -m flask --app run.py init-db

# Apply Alembic migrations explicitly when upgrading an existing DB:
.\venv\Scripts\python.exe -m flask --app run.py db upgrade
```

Generate and load the 360-sample evaluation suite (`benign.csv` and `base_malicious.csv` are source inputs to `build_suite.py`, not direct suite CSVs):

```powershell
.\venv\Scripts\python.exe testsuite/build_suite.py
.\venv\Scripts\python.exe -m flask --app run.py load-suite testsuite/suite_v1.csv --name suite --version 1
```

Use `--deduplicate` with `load-suite` if you want to drop exact duplicate `(text, label)` pairs (by default, `suite_v1.csv` preserves all 360 rows including 9 obfuscation-identity collisions).

## 4. Create the First Admin

Admin accounts cannot be self-registered. Create one via CLI (they must enroll MFA on first login):

```powershell
.\venv\Scripts\python.exe -m flask --app run.py create-admin
```

## 5. Model Store Layout & Verification

Place model packages inside `model_store/<name>/<version>/` with a `manifest.yml`:

```text
model_store/
  <model_name>/
    <version>/
      manifest.yml
      model files (e.g., model.safetensors, config.json, tokenizer.json, or model.joblib)
```

Verify a package from the CLI before registering in **Manage Models**:

```powershell
.\venv\Scripts\python.exe -m flask --app run.py check-model <name> <version>
```

For Hugging Face DistilBERT classifiers, `config.json` must define unambiguous `id2label` / `label2id` mappings so the malicious SQL injection class index is resolved safely.

## 6. Running the Application Locally

Start both servers on `127.0.0.1` only:

**Terminal 1 — Testbench (`http://127.0.0.1:5000`):**

```powershell
.\venv\Scripts\python.exe run.py
```

**Terminal 2 — Demo Bank (`http://127.0.0.1:5001`):**

```powershell
.\venv\Scripts\python.exe -m demo_bank.seed
# Vulnerable mode (default, educational SQL injection target):
.\venv\Scripts\python.exe -m demo_bank.run

# Secure mode (parameterized queries + salted scrypt password checks):
$env:BANK_SECURE_MODE="1"
.\venv\Scripts\python.exe -m demo_bank.run
```

> **Production note:** `run.py` runs Flask's built-in development server. For production deployment, place the WSGI app (`run:app`) behind a production WSGI server (e.g., Gunicorn on Linux or Waitress on Windows) and a TLS-terminating reverse proxy, configure a shared rate-limit backend for `Flask-Limiter` (instead of in-memory storage), and never expose `demo_bank` to untrusted networks.

## 7. Running the Test Suite

The automated pytest suite uses isolated temporary/in-memory databases and does not modify `instance/testbench.db` or require downloading large models:

```powershell
.\venv\Scripts\python.exe -m compileall -q app demo_bank migrations tests testsuite run.py
.\venv\Scripts\python.exe -m pytest -v --tb=short
```

GitHub Actions CI is configured in `.github/workflows/ci.yml` to run syntax checks, targeted security/integration tests, and the full pytest suite on pushes and pull requests.

## 8. Key Security Controls & Known Boundaries

- **Auth & Sessions:** Argon2id + HMAC-SHA256 pepper (`PEPPER`), Fernet-encrypted TOTP MFA (`MFA_ENC_KEY`), hashed single-use recovery codes, session fixation protection, 30-min idle / 8-hr absolute lifetimes, CSRF protection, and login/MFA rate limiting.
- **RBAC & Rule-Based Policy:** Centralized backend policy in `app/auth/policy.py` (Admin + MFA required for user/model/audit/firewall configuration; lab toggle; ownership checks against IDOR).
- **Model Registry & Live WAF:** Store-contained package paths (blocks traversal/symlinks), SHA-256 verification before loading, signature-validated adapter cache, fail-closed `503` on missing model or inference errors, password exclusion/redaction, and request size limits.
- **Audit Log:** SHA-256 hash chain with secret redaction, delimiter validation, process-local locking, and detailed tamper diagnostics. A local hash chain is tamper-evident, not tamper-proof against attackers who can rewrite the database and recompute the chain.
- **Demo Bank:** Separate SQLite database (`bank.db`) with synthetic data only, preserving intentional `# VULNERABLE BY DESIGN` SQLi routes in default mode alongside parameterized secure mode (`BANK_SECURE_MODE=1`).
