Here is the completely rewritten and updated `README.md`. 

I have removed the outdated notes (like "currently contains Modules 0-4"), updated the test count, fixed the folder structure to match your actual project, and added the step-by-step instructions on how a stranger can clone and run the entire app.

Replace your `README.md` with this:

```markdown
# ML-WAF Test Bench

A secure Flask web application for testing Machine Learning Web Application Firewalls (ML-WAF) against SQL injection. 

This platform allows you to plug in trained classification models, run them against a labelled suite of SQL injection payloads and benign traffic, measure their performance (detection rate, false positives, latency), and see them act as a live firewall in front of a deliberately vulnerable demo bank.

**Currently Contains Modules 0 through 10:** 
Skeleton, secure Auth (Argon2id + MFA), Hash-chained Audit Log, Vulnerable Demo Bank, Model Plug-in Registry, Live Firewall Gateway, Test Suite, Background Test Runner, Results Dashboard, and Run Comparison/Export.

---

## Requirements

- **Python 3.11 or newer** (3.12/3.13/3.14 also work).
- A terminal: **PowerShell** on Windows, **bash/zsh** on Linux/macOS.
- An authenticator app on your phone (Google Authenticator, Microsoft Authenticator, etc.) for MFA.
- Git.

> *Note for Windows users: If `python` opens the Microsoft Store instead of running Python, use `py` everywhere this README says `python`.*

---

## 1. Setup & Installation

**Clone the repository:**
```bash
git clone <your-repo-url> mlwaf-testbench
cd mlwaf-testbench
```

**Create and activate a virtual environment:**
*Windows:*
```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
```
*(If PowerShell blocks the script, run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` once, then try again).*

*Linux / macOS:*
```bash
python3 -m venv venv
source venv/bin/activate
```

**Install dependencies:**
```powershell
py -m pip install -r requirements.txt
```

---

## 2. Environment Configuration

Copy the `.env` template file:
*Windows:* `Copy-Item .env.example .env`
*Linux/macOS:* `cp .env.example .env`

Open `.env` and generate the three required secrets. **Never commit `.env` to Git.**

1. **`SECRET_KEY`** (Flask session signing):
   `py -c "import secrets; print(secrets.token_urlsafe(48))"`
2. **`PEPPER`** (Mixed into password hashing):
   Run the same command above to generate another random string.
3. **`MFA_ENC_KEY`** (Encrypts TOTP secrets):
   `py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

Your `.env` should look like this:
```text
APP_CONFIG=dev
SECRET_KEY=...
PEPPER=...
MFA_ENC_KEY=...
DATABASE_URL=sqlite:///testbench.db
```

---

## 3. Database Initialization

Create the SQLite database and generate the test suite:

```powershell
# 1. Create the database tables
py -m flask --app run.py init-db

# 2. Generate the 360-sample test suite (SQLi payloads + benign traffic)
py testsuite/build_suite.py

# 3. Load the generated CSV into the database
py -m flask --app run.py load-suite testsuite/suite_v1.csv --name suite --version 1
```

---

## 4. Create the First Admin

Because admin accounts require MFA and cannot be registered from the public login page, you must create the first one via the CLI:

```powershell
py -m flask --app run.py create-admin
```
- Enter a username (e.g., `admin`).
- Enter a strong password (at least 12 characters) twice.

---

## 5. Running the App

You need to run **two** separate servers for the Live Firewall to work.

**Terminal 1 (Main Testbench):**
```powershell
py run.py
```
*(Runs on `http://127.0.0.1:5000`)*

**Terminal 2 (Demo Bank):**
Open a new terminal, activate the venv again, and run:
```powershell
py -m demo_bank.seed
py -m demo_bank.run
```
*(Runs on `http://127.0.0.1:5001`)*

### First Login
1. Go to `http://127.0.0.1:5000/login`.
2. Log in with the admin account you created. 
3. You will be forced to set up MFA. Scan the QR code with your phone, enter the 6-digit code, and **save the 8 recovery codes**.
4. Once on the dashboard, go to **Manage Models** in the navigation bar. Register the two built-in dummy models (`keyword_rule` and `allow_all`).
5. You can now use the **Live Firewall**, run the **Test Suite**, and view the **Results Dashboard**.

---

## 6. Running the Tests

The pytest suite uses an in-memory database and does not touch your real data. Stop your running servers, then run:

```powershell
py -m pytest -v
```
**Expected:** All tests pass (60+ tests covering Auth, MFA, Audit Logs, Plugins, DB Models, and the Demo Bank).

---

## 7. Project Architecture

```text
mlwaf-testbench/
  app/                     # The Flask Testbench Application
    auth/                  # Login, Argon2id hashing, MFA, Role decorators
    admin/                 # Admin panel (user management)
    audit/                 # Hash-chained audit logs (SHA-256)
    plugins/               # Model adapters (BaseAdapter, Builtin, Loader)
    registry/              # Model registration & file hash verification
    live/                  # Live Firewall gateway (inspects traffic)
    suite/                 # Test data loader and browser
    runner/                # Background worker for running models
    results/               # Metrics calculation & Chart.js dashboard
    compare/               # Side-by-side comparison & CSV/MD export
    models.py              # All SQLAlchemy database tables
    __init__.py            # App Factory & CLI commands
  demo_bank/               # Separately run vulnerable target app (:5001)
  model_store/             # Where model packages and manifest.yml live
  testsuite/               # CSV payloads and obfuscation script
  tests/                   # Pytest suite for the Testbench
  run.py                   # Entry point
```

---

## 8. Security Notes (Implemented Concepts)

- **Password Security:** Argon2id hashing with an HMAC-SHA256 pepper. Passwords are never logged.
- **MFA:** TOTP (Time-based One-Time Passwords) via authenticator apps. TOTP secrets are encrypted at rest using Fernet (`MFA_ENC_KEY`).
- **Session Security:** `session.clear()` on login to prevent session fixation. 30-minute idle timeout, 8-hour absolute lifetime.
- **CSRF Protection:** All POST requests require a valid CSRF token (Flask-WTF).
- **Authorization:** Role-based access control (Least Privilege). Admins cannot access the system without MFA; analysts cannot access admin pages.
- **Audit Log:** Every security event is logged in a tamper-evident SHA-256 hash-chain.
- **Model Integrity:** Models are rejected at runtime if their file hashes (SHA-256) do not match the hash recorded at registration.
- **Path Traversal Prevention:** `manifest.yml` files are strictly validated.
- **Network Isolation:** The app binds strictly to `127.0.0.1`. The gateway can only communicate with the hard-coded Demo Bank URL.




The app is a complete **Security Laboratory**. It has five main rooms: **Registration (Models)**, **The Exam (Suites)**, **The Test Run (Runner)**, **The Report Card (Results)**, and **The Showdown (Compare)**. Plus, the **Live Guard (Firewall)**.


---

### 1. The Model Registry (The Guards)
**Where:** `/models` and `/admin/models`
**What it does:** 
You train Machine Learning models (like a Random Forest or an AI LLM) separately. You put the files into the `model_store/` folder along with a `manifest.yml` file (which tells the app how to load the model). When you register a model in the app, the app calculates the **SHA-256 hash** of every file. This is a security feature: if someone secretly tampers with your model file on the server, the hash changes, and the app will refuse to load it.

### 2. The Test Suite (The Exam Paper)
**Where:** `/suites`
**What it does:**
You cannot test a guard without giving them a test. The suite is a list of **360 inputs**:
- **Attacks:** 300 SQL injection payloads (e.g., `UNION SELECT`, `' OR 1=1 --`). Some are plain, some are obfuscated (e.g., replacing spaces with `/**/` or URL-encoding them) to see if the model can see through tricks.
- **Benign (Normal) traffic:** 60 normal strings (e.g., "John Smith", "Union Station", "5 -- 3"). 
Why? Because if you only test with attacks, the model might just block everything and look perfect. By including "Union Station", we force the model to prove it is smart enough to not block normal words.

### 3. The Test Runner (The Exam)
**Where:** `/runs/new`
**What it does:**
You select a Model and a Test Suite. You click "Start Run". 
Because testing 360 payloads takes time (especially with a heavy AI model), the app spawns a **background thread**. It feeds the text of every single sample in the suite to the model in batches of 32. It records the model's prediction (Benign or Malicious), the raw score (e.g., 0.85), and the exact time it took (latency).

### 4. The Results Dashboard (The Report Card)
**Where:** `/runs/<id>/results`
**What it does:**
Once the run finishes, you go here to see the math. It reads the raw database results and calculates:
- **Confusion Matrix:** How many attacks did it catch (True Positives)? How many did it miss (False Negatives)? How many normal users did it block by mistake (False Positives)?
- **Metrics:** Recall (Detection Rate), FPR (False Positive Rate), Precision, and F1 Score.
- **Latency:** How many milliseconds it takes per request.
- **Threshold Sweep Chart:** The model outputs a score from 0.0 to 1.0. The "Threshold" is the cut-off (e.g., 0.5). If you set the threshold to 0.9, the model blocks fewer things (higher precision, lower recall). This chart draws a line showing how the model's performance changes as you raise or lower the threshold.
- **Breakdowns:** It breaks down the scores by attack category (`UNION`, `auth_bypass`, etc.) and by obfuscation level (Level 0 = plain, Level 4 = double URL encoded). This shows you exactly *where* the model is weak.

### 5. The Compare Models Run (The Showdown)
**Where:** `/compare`
**What it does:**
Let's say you trained two models: a Random Forest and an AI DistilBERT. You run both of them on the same Test Suite. You go to the Compare page and select Run 1 (Random Forest) and Run 2 (DistilBERT).
- It puts their metrics **side-by-side** so you can see which is faster, which is more accurate, and which has fewer false alarms.
- It shows you a **Disagreements Table**: This is the most powerful feature. It finds the exact payloads where Model A said "Malicious" but Model B said "Benign". 
- **Export:** You can export the results as a Markdown report or a CSV file to put in your lab report.

### 6. The Live Firewall (The Real World)
**Where:** `/live`
**What it does:**
This proves the model actually works to stop hackers. You can turn the firewall ON and select your model.
- When you type a payload into the gateway, it doesn't go straight to the bank. It goes to the **Gateway**.
- The Gateway asks the model to score the input. 
- If the score is higher than the threshold (e.g., > 0.5), the Gateway **blocks** the request. The bank never sees it.
- If the score is lower, it forwards the request to the Demo Bank.
- **The Demo:** You can turn the firewall OFF, send the `' OR 1=1 --` payload, and watch the attack succeed (hacking into Alice's account). Then, turn the firewall ON with your ML model, send it again, and watch it get blocked.

### 7. The Underlying Security (The Foundation)
To make sure the lab itself is secure (so hackers can't hack the lab), we built:
- **Auth & MFA:** Argon2id passwords, TOTP phone codes.
- **Audit Log:** A tamper-evident database log where every entry is hashed with the previous entry (like a blockchain). If someone deletes a row, the chain breaks and the admin can see it.
- **CSRF Protection:** Every form is protected.
- **Demo Bank:** A separate app on port 5001 with *deliberate* SQL injection flaws for you to attack.

### To summarize the workflow:
1. You drop your ML model in `model_store/`.
2. You register it in **Manage Models**.
3. You go to **Test Runs**, choose the model and the **Suite**, and click Start.
4. You view the **Results** to see its math and charts.
5. You go to **Compare** to see if it beat your other model.
6. You go to **Live Firewall** to play the role of a hacker and see the model block you in real-time.
```

WHERE TO ADD MODEL FILES

Lab final/
└── model_store/
    ├── your_model_1_name/
    │   └── 1/
    │       ├── manifest.yml
    │       └── (your model files, e.g., model.pkl or model.safetensors)
    │
    └── your_model_2_name/
        └── 1/
            ├── manifest.yml
            └── (your model files)