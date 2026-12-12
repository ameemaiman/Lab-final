from app.models import TestResult, SuiteSample
from app.models import TestResult
TestResult.__test__ = False

def test_results_dashboard(app, client, make_user, login):
    user_id, pwd, _ = make_user("result1", "Password123456!")
    login("result1", pwd)
    
    # We mock a finished run by creating it and its results directly in the DB
    from app.extensions import db as _db
    from app.models import TestRun, TestSuite, RegisteredModel, User
    
    with app.app_context():
        u = _db.session.get(User, user_id)
        suite = TestSuite(name="x", version="1", sha256="x", n_samples=2)
        _db.session.add(suite)
        _db.session.flush()
        model = RegisteredModel(name="x", version="1", type="builtin", manifest_json="{}", package_path="/x", file_hashes_json="{}", threshold=0.5, registered_by=user_id)
        _db.session.add(model)
        _db.session.flush()
        
        run = TestRun(user_id=user_id, model_id=model.id, suite_id=suite.id, threshold=0.5, status="done")
        _db.session.add(run)
        _db.session.flush()
        
        s1 = SuiteSample(suite_id=suite.id, text="malicious", label=1, category="x", obfuscation_level=0)
        s2 = SuiteSample(suite_id=suite.id, text="benign", label=0, category="x", obfuscation_level=0)
        _db.session.add_all([s1, s2])
        _db.session.flush()
        
        _db.session.add(TestResult(run_id=run.id, sample_id=s1.id, score=0.9, predicted_label=1, latency_ms=10))
        _db.session.add(TestResult(run_id=run.id, sample_id=s2.id, score=0.1, predicted_label=0, latency_ms=12))
        _db.session.commit()
        
        run_id = run.id
        
    r = client.get(f"/runs/{run_id}/results")
    assert r.status_code == 200
    assert b"Detection Rate" in r.data