"""Phase 08 tests: dataset validation, stratified sampling/splitting, runner reliability, metrics, and compare."""

import csv
import math
import os
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.extensions import db as _db
from app.models import RegisteredModel, SuiteSample, TestResult, TestRun, TestSuite, User
from app.plugins.base import Prediction
from app.registry.service import register
from app.results.metrics import breakdown_by, compute_metrics, threshold_sweep
from app.runner.service import _process_run, cancel_run, start_run, stratified_sample, stratified_split
from app.suite.loader import get_suite_metadata, inspect_suite_csv, load_suite_csv

TestRun.__test__ = False
TestResult.__test__ = False
TestSuite.__test__ = False

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _write_csv(path, header, rows, encoding="utf-8"):
    with open(path, "w", encoding=encoding, newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return str(path)


def _register_builtin(app, tmp_path, user_id, name="p8_mod", version="1", rule="keyword", threshold=0.5):
    pkg = tmp_path / f"{name}_{version}"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "manifest.yml").write_text(
        f"name: {name}\nversion: {version}\ntype: builtin\nrule: {rule}\nthreshold: {threshold}\n"
    )
    return register(str(pkg), user_id)


def _make_suite(name="p8_suite", version="1", n_benign=20, n_malicious=40):
    suite = TestSuite(name=name, version=version, sha256=f"{name}_{version}_hash", n_samples=n_benign + n_malicious)
    _db.session.add(suite)
    _db.session.flush()
    for i in range(n_benign):
        _db.session.add(
            SuiteSample(suite_id=suite.id, text=f"hello world {i}", label=0, category="benign", obfuscation_level=0)
        )
    for i in range(n_malicious):
        _db.session.add(
            SuiteSample(
                suite_id=suite.id,
                text=f"' OR {i}={i} --",
                label=1,
                category="auth_bypass",
                obfuscation_level=i % 5,
            )
        )
    _db.session.commit()
    return suite


# ---------- 1. Dataset loader & suite routes ----------


def test_real_project_csv_files_schema_compatibility(app):
    suite_v1 = os.path.join(REPO_ROOT, "testsuite", "suite_v1.csv")
    benign_csv = os.path.join(REPO_ROOT, "testsuite", "benign.csv")
    malicious_csv = os.path.join(REPO_ROOT, "testsuite", "base_malicious.csv")

    meta = inspect_suite_csv(suite_v1)
    assert meta["n_samples"] == 360
    assert meta["class_distribution"] == {0: 60, 1: 300}
    assert meta["duplicate_count"] == 9  # obfuscation-identity collisions preserved by default

    dedup = inspect_suite_csv(suite_v1, deduplicate=True)
    assert dedup["n_samples"] == 351
    assert dedup["skipped_duplicates"] == 9

    for src in (benign_csv, malicious_csv):
        with pytest.raises(ValueError, match="missing required column.*build_suite.py"):
            inspect_suite_csv(src)

    with app.app_context():
        loaded = load_suite_csv(suite_v1, "suite_v1_test", "1")
        assert loaded.n_samples == 360
        db_meta = get_suite_metadata(loaded)
        assert db_meta["class_distribution"] == {0: 60, 1: 300}
        assert db_meta["duplicate_count"] == 9


def test_loader_rejects_invalid_schemas_rows_encoding_and_limits(app, tmp_path):
    # Missing header / empty file
    empty_file = tmp_path / "empty.csv"
    empty_file.write_bytes(b"")
    with pytest.raises(ValueError, match="empty"):
        inspect_suite_csv(str(empty_file))

    # Header-only file (no rows)
    hdr_only = _write_csv(tmp_path / "hdr.csv", ["text", "label", "category", "obfuscation_level"], [])
    with pytest.raises(ValueError, match="no valid sample rows"):
        inspect_suite_csv(hdr_only)

    # Duplicate header
    dup_hdr = _write_csv(tmp_path / "duph.csv", ["text", "text", "label", "category", "obfuscation_level"], [["a", "b", 0, "c", 0]])
    with pytest.raises(ValueError, match="duplicate column"):
        inspect_suite_csv(dup_hdr)

    # Invalid rows (bad label, empty text, negative obfuscation level, category too long, extra column)
    bad_rows = _write_csv(
        tmp_path / "bad.csv",
        ["text", "label", "category", "obfuscation_level"],
        [
            ["", "0", "benign", "0"],
            ["valid", "2", "benign", "0"],
            ["valid2", "1", "", "-1"],
            ["valid3", "1", "x" * 40, "0"],
            ["valid4", "0", "benign", "0", "extra"],
        ],
    )
    with pytest.raises(ValueError, match="5 invalid row"):
        inspect_suite_csv(bad_rows)

    # Non-UTF-8 encoding
    bad_enc = tmp_path / "bad_enc.csv"
    bad_enc.write_bytes(b"text,label,category,obfuscation_level\n\xff\xfe,0,c,0\n")
    with pytest.raises(ValueError, match="UTF-8"):
        inspect_suite_csv(str(bad_enc))

    # UTF-8 BOM accepted cleanly
    bom_csv = _write_csv(
        tmp_path / "bom.csv",
        ["text", "label", "category", "obfuscation_level"],
        [["hello", "0", "names", "0"], ["' OR 1=1", "1", "auth_bypass", "0"]],
        encoding="utf-8-sig",
    )
    assert inspect_suite_csv(bom_csv)["n_samples"] == 2

    # Size and row limits
    with pytest.raises(ValueError, match="maximum allowed size"):
        inspect_suite_csv(bom_csv, max_bytes=10)
    with pytest.raises(ValueError, match="maximum allowed row count"):
        inspect_suite_csv(bom_csv, max_rows=1)

    # CLI returns non-zero exit code cleanly on invalid CSV
    res = app.test_cli_runner().invoke(args=["load-suite", bad_rows, "--name", "bad", "--version", "1"])
    assert res.exit_code == 1
    assert "FAIL:" in res.output


def test_suite_detail_validates_query_params_and_shows_distribution(app, client, make_user, login):
    _, pw, _ = make_user("suite_viewer", "Password123456!", role="analyst")
    login("suite_viewer", pw)
    with app.app_context():
        suite = _make_suite(n_benign=4, n_malicious=6)
        sid = suite.id

    r_ok = client.get(f"/suites/{sid}")
    assert r_ok.status_code == 200
    assert b"Benign: 4" in r_ok.data
    assert b"Malicious: 6" in r_ok.data

    assert client.get(f"/suites/{sid}?page=abc").status_code == 400
    assert client.get(f"/suites/{sid}?level=xyz").status_code == 400
    assert client.get(f"/suites/{sid}?label=2").status_code == 400


# ---------- 2. Stratified sampling & splitting ----------


def test_stratified_sample_preserves_balance_and_is_reproducible():
    samples = [SimpleNamespace(id=i, label=0) for i in range(20)] + [
        SimpleNamespace(id=100 + i, label=1) for i in range(80)
    ]
    s1 = stratified_sample(samples, limit=25, seed=7)
    s2 = stratified_sample(samples, limit=25, seed=7)
    assert [x.id for x in s1] == [x.id for x in s2]
    assert len(s1) == 25
    assert sum(1 for x in s1 if x.label == 0) == 5
    assert sum(1 for x in s1 if x.label == 1) == 20

    # Minority class guaranteed at least 1 item when limit >= number of classes.
    tiny = stratified_sample(samples, limit=2, seed=1)
    assert {x.label for x in tiny} == {0, 1}

    # Full run returns all samples when limit >= len(samples).
    assert len(stratified_sample(samples, limit=200, seed=1)) == 100

    with pytest.raises(ValueError):
        stratified_sample(samples, limit=0, seed=1)
    with pytest.raises(ValueError):
        stratified_sample(samples, limit=True, seed=1)


def test_stratified_split_and_group_leakage_prevention():
    suite_v1 = os.path.join(REPO_ROOT, "testsuite", "suite_v1.csv")
    with open(suite_v1, encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    train1, test1 = stratified_split(rows, train_ratio=0.75, seed=42, group_key="group_id")
    train2, test2 = stratified_split(rows, train_ratio=0.75, seed=42, group_key="group_id")
    assert [r["id"] for r in train1] == [r["id"] for r in train2]
    assert [r["id"] for r in test1] == [r["id"] for r in test2]

    # ZERO group leakage across obfuscation variants!
    train_groups = {r["group_id"] for r in train1}
    test_groups = {r["group_id"] for r in test1}
    assert train_groups.isdisjoint(test_groups)
    assert len(train1) + len(test1) == len(rows)

    # Non-grouped split preserves class balance.
    t_a, t_b = stratified_split(rows, train_ratio=0.5, seed=123, group_key=None)
    assert len(t_a) == 180 and len(t_b) == 180
    assert sum(1 for r in t_a if r["label"] == "0") == 30
    assert sum(1 for r in t_a if r["label"] == "1") == 150

    with pytest.raises(ValueError):
        stratified_split(rows, train_ratio=1.0)


# ---------- 3. Experiment runner reliability ----------


def test_runner_stratified_sampling_threshold_zero_and_input_validation(app, tmp_path, make_user):
    uid, _, _ = make_user("runner_user", "Password123456!", role="analyst")
    with app.app_context():
        model = _register_builtin(app, tmp_path, uid, name="r_kw", threshold=0.5)
        suite = _make_suite(n_benign=20, n_malicious=40)
        empty_suite = TestSuite(name="empty", version="1", sha256="empty_h", n_samples=0)
        _db.session.add(empty_suite)
        _db.session.commit()
        user = _db.session.get(User, uid)

        # Validation failures
        with pytest.raises(ValueError, match="no samples"):
            start_run(user, model.id, empty_suite.id, start_thread=False)
        with pytest.raises(ValueError, match="not found"):
            start_run(user, model.id, 99999, start_thread=False)
        for bad_thr in (-0.1, 1.1, float("nan"), True):
            with pytest.raises(ValueError, match="Threshold"):
                start_run(user, model.id, suite.id, threshold=bad_thr, start_thread=False)
        for bad_lim in (0, -5, True):
            with pytest.raises(ValueError, match="Sample limit"):
                start_run(user, model.id, suite.id, sample_limit=bad_lim, start_thread=False)

        # Threshold 0.0 and stratified sample_limit=15 (5 benign, 10 malicious) preserved.
        run = start_run(user, model.id, suite.id, threshold=0.0, sample_limit=15, start_thread=False)
        assert run.threshold == 0.0
        _process_run(run.id)

        run = _db.session.get(TestRun, run.id)
        assert run.status == "done"
        assert run.n_total == 15 and run.n_done == 15
        labels = [r.sample.label for r in run.results]
        assert labels.count(0) == 5 and labels.count(1) == 10
        assert all(r.predicted_label == 1 for r in run.results)  # threshold=0.0 flags all
        assert all(r.latency_ms >= 0.0 for r in run.results)


def test_runner_concurrency_guard_and_race_protection(app, tmp_path, make_user):
    uid, _, _ = make_user("conc_runner", "Password123456!", role="analyst")
    with app.app_context():
        model = _register_builtin(app, tmp_path, uid, name="r_conc")
        suite = _make_suite(n_benign=5, n_malicious=5)
        model_id, suite_id = model.id, suite.id

    outcomes: list[str] = []
    lock = threading.Lock()

    def _try_start():
        with app.app_context():
            u = SimpleNamespace(
                id=uid,
                role="analyst",
                active=True,
                is_active=True,
                mfa_enabled=False,
                is_authenticated=True,
            )
            try:
                start_run(u, model_id, suite_id, start_thread=False)
                with lock:
                    outcomes.append("ok")
            except ValueError:
                with lock:
                    outcomes.append("rejected")

    threads = [threading.Thread(target=_try_start) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert outcomes.count("ok") == 1
    assert outcomes.count("rejected") == 3

    # Direct _process_run collision marks only the second run failed, leaving the running run intact.
    with app.app_context():
        first = _db.session.execute(_db.select(TestRun)).scalar_one()
        first.status = "running"
        second = TestRun(user_id=uid, model_id=model_id, suite_id=suite_id, threshold=0.5, status="queued")
        _db.session.add(second)
        _db.session.commit()
        second_id = second.id

        with pytest.raises(ValueError, match="already in progress"):
            _process_run(second_id)

        assert _db.session.get(TestRun, first.id).status == "running"
        s_after = _db.session.get(TestRun, second_id)
        assert s_after.status == "failed"
        assert s_after.finished_at is not None


def test_runner_worker_failure_cleans_partial_results_and_invalid_preds(app, tmp_path, make_user):
    uid, _, _ = make_user("fail_runner", "Password123456!", role="analyst")
    with app.app_context():
        model = _register_builtin(app, tmp_path, uid, name="r_fail")
        # 40 samples -> 2 batches (32 + 8).
        suite = _make_suite(n_benign=10, n_malicious=30)
        user = _db.session.get(User, uid)

        # Case 1: Fail on batch 2 after batch 1 commits -> partial TestResult rows deleted!
        run = start_run(user, model.id, suite.id, start_thread=False)
        call_count = {"n": 0}

        class _FlakyAdapter:
            def predict_batch(self, texts, thr):
                call_count["n"] += 1
                if call_count["n"] == 2:
                    raise RuntimeError("GPU OOM")
                return [Prediction(score=0.1, label=0) for _ in texts]

        with patch("app.runner.service.get_loaded_adapter", return_value=_FlakyAdapter()):
            with pytest.raises(RuntimeError, match="GPU OOM"):
                _process_run(run.id)

        run_after = _db.session.get(TestRun, run.id)
        assert run_after.status == "failed"
        assert run_after.n_done == 0
        assert "GPU OOM" in run_after.error_message
        assert run_after.finished_at is not None
        assert _db.session.execute(_db.select(TestResult).where(TestResult.run_id == run.id)).scalars().all() == []

        # Case 2: Mismatched prediction count fails run instead of silently marking done.
        run2 = start_run(user, model.id, suite.id, start_thread=False)

        class _ShortAdapter:
            def predict_batch(self, texts, thr):
                return [Prediction(score=0.1, label=0)]  # wrong count

        with patch("app.runner.service.get_loaded_adapter", return_value=_ShortAdapter()):
            with pytest.raises(RuntimeError, match="predictions"):
                _process_run(run2.id)
        assert _db.session.get(TestRun, run2.id).status == "failed"

        # Case 3: Non-finite score fails run cleanly.
        run3 = start_run(user, model.id, suite.id, start_thread=False)

        class _NaNAdapter:
            def predict_batch(self, texts, thr):
                return [Prediction(score=float("nan"), label=0) for _ in texts]

        with patch("app.runner.service.get_loaded_adapter", return_value=_NaNAdapter()):
            with pytest.raises(RuntimeError, match="invalid score"):
                _process_run(run3.id)
        assert _db.session.get(TestRun, run3.id).status == "failed"


def test_runner_cancellation_and_monotonic_latency_excludes_load(app, tmp_path, make_user):
    uid, _, _ = make_user("cancel_runner", "Password123456!", role="analyst")
    with app.app_context():
        model = _register_builtin(app, tmp_path, uid, name="r_cancel")
        suite = _make_suite(n_benign=10, n_malicious=30)
        user = _db.session.get(User, uid)

        # Cancel queued run cleanly.
        r_q = start_run(user, model.id, suite.id, start_thread=False)
        cancel_run(user, r_q.id)
        assert _db.session.get(TestRun, r_q.id).status == "cancelled"
        with pytest.raises(ValueError):
            cancel_run(user, r_q.id)

        # Cancel running run cooperatively between batch 1 and batch 2.
        r_mid = start_run(user, model.id, suite.id, start_thread=False)

        class _CancelAdapter:
            def predict_batch(self, texts, thr):
                cancel_run(user, r_mid.id)
                return [Prediction(score=0.2, label=0) for _ in texts]

        with patch("app.runner.service.get_loaded_adapter", return_value=_CancelAdapter()):
            _process_run(r_mid.id)

        r_mid_after = _db.session.get(TestRun, r_mid.id)
        assert r_mid_after.status == "cancelled"
        assert r_mid_after.n_done == 0
        assert _db.session.execute(_db.select(TestResult).where(TestResult.run_id == r_mid.id)).scalars().all() == []

        # Slow adapter load must NOT be included in latency_ms.
        r_lat = start_run(user, model.id, suite.id, sample_limit=4, start_thread=False)

        class _FastAdapter:
            def predict_batch(self, texts, thr):
                time.sleep(0.02)
                return [Prediction(score=0.2, label=0) for _ in texts]

        def _slow_loader(_mid):
            time.sleep(0.25)
            return _FastAdapter()

        with patch("app.runner.service.get_loaded_adapter", side_effect=_slow_loader):
            _process_run(r_lat.id)

        r_lat_after = _db.session.get(TestRun, r_lat.id)
        assert r_lat_after.status == "done"
        total_recorded_ms = sum(res.latency_ms for res in r_lat_after.results)
        assert 5.0 <= total_recorded_ms < 200.0  # excludes the 250ms loader sleep


# ---------- 4. Metrics, edge cases, threshold sweep ----------


def test_metrics_edge_cases_and_zero_f1_fix():
    # Crucial regression: precision == 0.0 and recall == 0.0 MUST return f1 == 0.0, NOT None!
    m_zero = compute_metrics([1, 1, 0, 0], [0.1, 0.2, 0.8, 0.9], 0.5, [1.0, 1.0, 1.0, 1.0])
    assert m_zero["tp"] == 0 and m_zero["fp"] == 2 and m_zero["fn"] == 2 and m_zero["tn"] == 0
    assert m_zero["precision"] == 0.0
    assert m_zero["recall"] == 0.0
    assert m_zero["f1"] == 0.0
    assert m_zero["accuracy"] == 0.0
    assert m_zero["fpr"] == 1.0
    assert m_zero["fnr"] == 1.0
    assert m_zero["latency_total_ms"] == 4.0
    assert "amortized" in m_zero["latency_definition"]

    # No predicted positives -> precision undefined (None), recall 0.0, f1 undefined (None).
    m_no_pos_pred = compute_metrics([1, 1, 0, 0], [0.1, 0.2, 0.1, 0.2], 0.5, [])
    assert m_no_pos_pred["precision"] is None
    assert m_no_pos_pred["recall"] == 0.0
    assert m_no_pos_pred["f1"] is None
    assert m_no_pos_pred["latency_mean"] is None and m_no_pos_pred["latency_total_ms"] is None

    # No actual positives (single-class benign).
    m_benign = compute_metrics([0, 0, 0], [0.8, 0.9, 0.1], 0.5, [])
    assert m_benign["precision"] == 0.0
    assert m_benign["recall"] is None
    assert m_benign["f1"] is None
    assert m_benign["roc_auc"] is None
    assert round(m_benign["fpr"], 4) == round(2 / 3, 4)

    # Single-class malicious.
    m_mal = compute_metrics([1, 1], [0.6, 0.4], 0.5, [])
    assert m_mal["recall"] == 0.5
    assert m_mal["fnr"] == 0.5
    assert m_mal["fpr"] is None
    assert m_mal["roc_auc"] is None

    # Empty result set.
    m_empty = compute_metrics([], [], 0.5, [])
    assert m_empty["n_samples"] == 0
    assert m_empty["accuracy"] is None and m_empty["f1"] is None and m_empty["roc_auc"] is None

    # Boundary: score == threshold is predicted malicious (1).
    m_boundary = compute_metrics([1, 0], [0.5, 0.4999], 0.5, [])
    assert m_boundary["tp"] == 1 and m_boundary["tn"] == 1 and m_boundary["f1"] == 1.0

    # Threshold 0.0 flags all samples >= 0.0.
    m_t0 = compute_metrics([1, 0], [0.0, 0.0], 0.0, [])
    assert m_t0["tp"] == 1 and m_t0["fp"] == 1 and m_t0["recall"] == 1.0 and m_t0["fpr"] == 1.0

    # Invalid scores, labels, lengths, thresholds, latencies rejected.
    with pytest.raises(ValueError, match="Length mismatch"):
        compute_metrics([1], [0.5, 0.2], 0.5, [])
    with pytest.raises(ValueError, match="Non-finite"):
        compute_metrics([1, 0], [float("nan"), 0.2], 0.5, [])
    with pytest.raises(ValueError, match="Invalid score"):
        compute_metrics([1, 0], [None, 0.2], 0.5, [])
    with pytest.raises(ValueError, match="Invalid label"):
        compute_metrics([2, 0], [0.5, 0.2], 0.5, [])
    with pytest.raises(ValueError, match="Threshold"):
        compute_metrics([1, 0], [0.5, 0.2], 1.5, [])
    with pytest.raises(ValueError, match="non-negative"):
        compute_metrics([1, 0], [0.5, 0.2], 0.5, [-1.0, 1.0])


def test_threshold_sweep_includes_boundaries_and_breakdown_by():
    sweep = threshold_sweep([1, 0], [0.9, 0.1])
    assert len(sweep) == 21
    assert sweep[0]["threshold"] == 0.0
    assert sweep[-1]["threshold"] == 1.0
    assert sweep[0]["recall"] == 1.0 and sweep[0]["fpr"] == 1.0
    assert sweep[-1]["recall"] == 0.0 and sweep[-1]["fpr"] == 0.0

    custom = threshold_sweep([1, 0], [0.5, 0.5], thresholds=[0.0, 0.5, 1.0])
    assert [row["threshold"] for row in custom] == [0.0, 0.5, 1.0]
    assert custom[0]["recall"] == 1.0 and custom[1]["recall"] == 1.0 and custom[2]["recall"] == 0.0

    fake_results = [
        SimpleNamespace(sample=SimpleNamespace(category="cat_a", obfuscation_level=0, label=1), predicted_label=0),
        SimpleNamespace(sample=SimpleNamespace(category="cat_a", obfuscation_level=0, label=0), predicted_label=1),
    ]
    bd = breakdown_by(fake_results, "category")
    assert len(bd) == 1
    assert bd[0]["f1"] == 0.0 and bd[0]["precision"] == 0.0 and bd[0]["recall"] == 0.0 and bd[0]["fnr"] == 1.0


# ---------- 5. Compare alignment, versions, and exports ----------


def test_compare_aligns_common_samples_rejects_incomplete_and_exports_metadata(app, client, make_user, login):
    uid, pw, _ = make_user("cmp_p8", "Password123456!", role="analyst")
    login("cmp_p8", pw)

    with app.app_context():
        suite = _make_suite(name="cmp_s", version="2", n_benign=2, n_malicious=2)
        samples = _db.session.execute(
            _db.select(SuiteSample).where(SuiteSample.suite_id == suite.id).order_by(SuiteSample.id)
        ).scalars().all()
        m_a = RegisteredModel(
            name="ModAlpha", version="1.2", type="builtin", manifest_json="{}",
            package_path="/x", file_hashes_json="{}", threshold=0.5, registered_by=uid,
        )
        m_b = RegisteredModel(
            name="ModBeta", version="2.0", type="builtin", manifest_json="{}",
            package_path="/y", file_hashes_json="{}", threshold=0.5, registered_by=uid,
        )
        _db.session.add_all([m_a, m_b])
        _db.session.flush()

        # Run A evaluated all 4 samples; Run B evaluated only first 2 samples.
        r_a = TestRun(user_id=uid, model_id=m_a.id, suite_id=suite.id, threshold=0.5, status="done")
        r_b = TestRun(user_id=uid, model_id=m_b.id, suite_id=suite.id, threshold=0.5, status="done", sample_limit=2)
        r_fail = TestRun(user_id=uid, model_id=m_b.id, suite_id=suite.id, threshold=0.5, status="failed")
        _db.session.add_all([r_a, r_b, r_fail])
        _db.session.flush()

        for s in samples:
            _db.session.add(TestResult(run_id=r_a.id, sample_id=s.id, score=0.9 if s.label == 1 else 0.1, predicted_label=s.label, latency_ms=2.5))
        for s in samples[:2]:
            _db.session.add(TestResult(run_id=r_b.id, sample_id=s.id, score=0.8, predicted_label=1, latency_ms=4.0))
        _db.session.commit()
        a_id, b_id, f_id = r_a.id, r_b.id, r_fail.id

    # Comparing with a failed run returns 400.
    assert client.get(f"/compare?a={a_id}&b={f_id}").status_code == 400

    # Comparing mismatched sample subsets aligns on the 2 common samples and shows versions & note.
    resp = client.get(f"/compare?a={a_id}&b={b_id}")
    assert resp.status_code == 200
    assert b"ModAlpha v1.2" in resp.data
    assert b"ModBeta v2.0" in resp.data
    assert b"Aligned samples: 2" in resp.data
    assert b"aligned on 2 common samples" in resp.data
    assert b"not guaranteed calibrated probabilities" in resp.data

    # CSV and MD exports include model version, suite version, sample mode, and recorded latency.
    csv_resp = client.get(f"/runs/{b_id}/export?format=csv")
    assert csv_resp.status_code == 200
    csv_text = csv_resp.get_data(as_text=True)
    assert "Model Version,2.0" in csv_text
    assert "Suite Version,2" in csv_text
    assert "Sample Mode,sampled (limit=2)" in csv_text
    assert "latency_mean,4.0" in csv_text
    assert "latency_total_ms,8.0" in csv_text

    md_resp = client.get(f"/runs/{a_id}/export?format=md")
    assert md_resp.status_code == 200
    md_text = md_resp.get_data(as_text=True)
    assert "ModAlpha v1.2" in md_text
    assert "Sample Mode:** full" in md_text
    assert "| latency_mean | 2.5000 |" in md_text


def test_new_run_route_threshold_zero_error_handling_and_cancel(app, client, tmp_path, make_user, login):
    uid, pw, _ = make_user("route_runner", "Password123456!", role="analyst")
    login("route_runner", pw)

    with app.app_context():
        model = _register_builtin(app, tmp_path, uid, name="r_route", threshold=0.5)
        suite = _make_suite(name="r_route_s", version="1", n_benign=2, n_malicious=2)
        mid, sid = model.id, suite.id

    started = threading.Event()
    with patch("app.runner.service._worker", side_effect=lambda _app, _rid: started.set()) as mock_worker:
        r_ok = client.post(
            "/runs/new",
            data={"model_id": str(mid), "suite_id": str(sid), "threshold": "0", "sample_limit": ""},
            follow_redirects=False,
        )
        assert r_ok.status_code == 302
        assert started.wait(timeout=5)
        mock_worker.assert_called_once()

        # Starting a second run while first is queued returns 400 cleanly (not 500).
        r_dup = client.post(
            "/runs/new",
            data={"model_id": str(mid), "suite_id": str(sid), "threshold": "0.5", "sample_limit": ""},
        )
        assert r_dup.status_code == 400
        assert b"already queued" in r_dup.data

    with app.app_context():
        run = _db.session.execute(_db.select(TestRun)).scalar_one()
        assert run.threshold == 0.0
        run_id = run.id

    # Cancel queued run via HTTP POST.
    r_cancel = client.post(f"/runs/{run_id}/cancel", follow_redirects=False)
    assert r_cancel.status_code == 302
    with app.app_context():
        assert _db.session.get(TestRun, run_id).status == "cancelled"

