import pytest
from app.runner.service import start_run, _process_run
from app.models import TestRun, User
from app.extensions import db as _db

# Tell pytest not to try to collect this SQLAlchemy model as a test class
TestRun.__test__ = False

def test_start_run(app, make_user, tmp_path, monkeypatch):
    user_id, _, _ = make_user("analyst1", "Password123456!")
    monkeypatch.setitem(app.config, "MODEL_STORE_DIR", str(tmp_path))

    with app.app_context():
        # We need a model and suite. Let's mock them for the test.
        from app.models import RegisteredModel, TestSuite, SuiteSample
        from app.registry.service import register
        import os

        # 1. Create dummy model inside isolated tmp_path (never pollute model_store/).
        pkg = os.path.join(app.config["MODEL_STORE_DIR"], "dummy")
        os.makedirs(pkg, exist_ok=True)
        with open(os.path.join(pkg, "manifest.yml"), "w") as f:
            f.write("name: dummy\nversion: 1\ntype: builtin\nrule: allow_all\nthreshold: 0.5\n")
        model = register(pkg, user_id)
        
        # 2. Create dummy suite
        suite = TestSuite(name="test", version="1", sha256="x", n_samples=2)
        _db.session.add(suite)
        _db.session.flush()
        _db.session.add(SuiteSample(suite_id=suite.id, text="hello", label=0, category="x", obfuscation_level=0))
        _db.session.add(SuiteSample(suite_id=suite.id, text="world", label=0, category="x", obfuscation_level=0))
        _db.session.commit()
        
        # 3. Get the actual user object
        user = _db.session.get(User, user_id)
        
        # 4. Start run (we will call _process_run directly to keep the test synchronous)
        run = start_run(user, model_id=model.id, suite_id=suite.id, start_thread=False) 
        _process_run(run.id) # Force immediate execution
        
        # 5. Check results
        run = _db.session.get(TestRun, run.id)
        assert run.status == "done"
        assert run.n_done == 2
        assert len(run.results) == 2
        assert run.results[0].predicted_label == 0