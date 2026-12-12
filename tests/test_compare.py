import pytest
from app.models import TestRun, TestResult, TestSuite, RegisteredModel, SuiteSample
from app.extensions import db as _db
from app.results.metrics import compute_metrics
TestRun.__test__ = False
TestResult.__test__ = False
TestSuite.__test__ = False

def test_compare_and_export(app, client, make_user, login):
    user_id, pwd, _ = make_user("compare1", "Password123456!")
    login("compare1", pwd)
    
    with app.app_context():
        # Setup suite
        suite = TestSuite(name="x", version="1", sha256="hash123", n_samples=2)
        _db.session.add(suite)
        _db.session.flush()
        
        s1 = SuiteSample(suite_id=suite.id, text="bad", label=1, category="x", obfuscation_level=0)
        s2 = SuiteSample(suite_id=suite.id, text="good", label=0, category="x", obfuscation_level=0)
        _db.session.add_all([s1, s2])
        _db.session.flush()
        
        # Setup two models
        mod_a = RegisteredModel(name="A", version="1", type="builtin", manifest_json="{}", package_path="/x", file_hashes_json="{}", threshold=0.5, registered_by=user_id)
        mod_b = RegisteredModel(name="B", version="1", type="builtin", manifest_json="{}", package_path="/x", file_hashes_json="{}", threshold=0.5, registered_by=user_id)
        _db.session.add_all([mod_a, mod_b])
        _db.session.flush()
        
        # Setup two runs
        run_a = TestRun(user_id=user_id, model_id=mod_a.id, suite_id=suite.id, threshold=0.5, status="done")
        run_b = TestRun(user_id=user_id, model_id=mod_b.id, suite_id=suite.id, threshold=0.5, status="done")
        _db.session.add_all([run_a, run_b])
        _db.session.flush()
        
        # Model A gets both right. Model B misses the attack.
        _db.session.add(TestResult(run_id=run_a.id, sample_id=s1.id, score=0.9, predicted_label=1, latency_ms=10))
        _db.session.add(TestResult(run_id=run_a.id, sample_id=s2.id, score=0.1, predicted_label=0, latency_ms=10))
        
        _db.session.add(TestResult(run_id=run_b.id, sample_id=s1.id, score=0.4, predicted_label=0, latency_ms=10))
        _db.session.add(TestResult(run_id=run_b.id, sample_id=s2.id, score=0.1, predicted_label=0, latency_ms=10))
        _db.session.commit()
        
        a_id = run_a.id
        b_id = run_b.id
        
    # 1. Test Compare Page
    r = client.get(f"/compare?a={a_id}&b={b_id}")
    assert r.status_code == 200
    assert b"Disagreements (1)" in r.data
    assert b"Run A" in r.data
    
    # 2. Test Export MD
    r = client.get(f"/runs/{a_id}/export?format=md")
    assert r.status_code == 200
    assert r.mimetype == "text/markdown"
    assert b"Run Report:" in r.data
    
    # 3. Test Export CSV
    r = client.get(f"/runs/{a_id}/export?format=csv")
    assert r.status_code == 200
    assert r.mimetype == "text/csv"