"""Fixtures: isolated temp DB per test, app built fresh in each mode."""

import os
import shutil
import sys
import tempfile

import pytest

# Make `demo_bank` importable when pytest is run from the repo root or demo_bank/.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(HERE)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


@pytest.fixture(scope="session")
def _seeded_bank_template(tmp_path_factory):
    """Seed one real demo bank DB per session; each test copies it for full isolation."""
    template_path = tmp_path_factory.mktemp("bank_template") / "bank.db"
    old_val = os.environ.get("BANK_DB_PATH")
    os.environ["BANK_DB_PATH"] = str(template_path)
    try:
        import importlib
        import demo_bank.db as db_mod
        import demo_bank.seed as seed_mod
        importlib.reload(db_mod)
        importlib.reload(seed_mod)
        seed_mod.seed()
    finally:
        if old_val is None:
            os.environ.pop("BANK_DB_PATH", None)
        else:
            os.environ["BANK_DB_PATH"] = old_val
    return str(template_path)


@pytest.fixture
def temp_db(monkeypatch, _seeded_bank_template):
    """Point the app at a fresh isolated copy of the seeded temporary DB."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    shutil.copy2(_seeded_bank_template, path)
    monkeypatch.setenv("BANK_DB_PATH", path)

    # Re-import the modules so they pick up the new BANK_DB_PATH.
    import importlib
    import demo_bank.db as db_mod
    import demo_bank.seed as seed_mod
    import demo_bank.app as app_mod
    importlib.reload(db_mod)
    importlib.reload(seed_mod)
    importlib.reload(app_mod)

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