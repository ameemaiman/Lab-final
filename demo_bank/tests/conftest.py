"""Fixtures: isolated temp DB per test, app built fresh in each mode."""

import os
import sys
import tempfile

import pytest

# Make `demo_bank` importable when pytest is run from the repo root or demo_bank/.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(HERE)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


@pytest.fixture
def temp_db(monkeypatch):
    """Point the app at a fresh temporary DB and seed it."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.remove(path)  # seed.py creates it
    monkeypatch.setenv("BANK_DB_PATH", path)

    # Re-import the modules so they pick up the new BANK_DB_PATH.
    import importlib
    import demo_bank.db as db_mod
    import demo_bank.seed as seed_mod
    import demo_bank.app as app_mod
    importlib.reload(db_mod)
    importlib.reload(seed_mod)
    importlib.reload(app_mod)

    seed_mod.seed()
    yield path
    try:
        os.remove(path)
    except OSError:
        pass


@pytest.fixture
def vulnerable_app(temp_db, monkeypatch):
    monkeypatch.delenv("BANK_SECURE_MODE", raising=False)
    import importlib
    import demo_bank.app as app_mod
    importlib.reload(app_mod)
    app = app_mod.create_app()
    app.config["TESTING"] = True
    return app


@pytest.fixture
def secure_app(temp_db, monkeypatch):
    monkeypatch.setenv("BANK_SECURE_MODE", "1")
    import importlib
    import demo_bank.app as app_mod
    importlib.reload(app_mod)
    app = app_mod.create_app()
    app.config["TESTING"] = True
    return app