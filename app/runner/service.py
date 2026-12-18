"""Experiment runner with stratified sampling, concurrency guards, and safe failure cleanup."""
from collections import defaultdict
from datetime import datetime, timezone
import math
import random
import threading
import time

from flask import current_app
from ..audit.service import log_event
from ..auth.policy import evaluate_policy
from ..extensions import db
from ..models import RegisteredModel, SuiteSample, TestResult, TestRun, TestSuite
from ..registry.service import get_loaded_adapter

# Process-level mutex preventing concurrent queued/running transitions for the same model.
_RUN_LOCK = threading.Lock()
_BATCH_SIZE = 32


def _read_attr(item, key: str):
    if isinstance(item, dict):
        return item[key]
    return getattr(item, key)


def _largest_remainder_quotas(counts: dict, limit: int) -> dict:
    """Allocate `limit` items across classes proportionally (Hamilton method)."""
    total = sum(counts.values())
    if limit >= total:
        return dict(counts)
    keys = sorted(counts.keys())
    raw = {k: (counts[k] * limit) / total for k in keys}
    quotas = {k: int(math.floor(raw[k])) for k in keys}

    # Guarantee at least 1 sample per present class when limit allows.
    if limit >= len(keys):
        for k in keys:
            if counts[k] > 0 and quotas[k] == 0:
                quotas[k] = 1
        # If forced minimums exceeded limit, decrement from largest classes > 1.
        while sum(quotas.values()) > limit:
            donor = max(
                (k for k in keys if quotas[k] > 1),
                key=lambda k: (quotas[k] - raw[k], quotas[k], k),
            )
            quotas[donor] -= 1

    remaining = limit - sum(quotas.values())
    if remaining > 0:
        order = sorted(
            (k for k in keys if quotas[k] < counts[k]),
            key=lambda k: (raw[k] - quotas[k], -counts[k], k),
            reverse=True,
        )
        for k in order:
            if remaining <= 0:
                break
            quotas[k] += 1
            remaining -= 1
    return quotas


def stratified_sample(samples: list, limit: int, seed: int) -> list:
    """Return a reproducible class-stratified sample of size `limit` ordered by sample id."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("sample_limit must be a positive integer.")
    if not samples or limit >= len(samples):
        return list(samples)

    groups: dict[int, list] = defaultdict(list)
    for sample in samples:
        groups[int(_read_attr(sample, "label"))].append(sample)

    counts = {label: len(items) for label, items in groups.items()}
    quotas = _largest_remainder_quotas(counts, limit)

    rng = random.Random(seed)
    selected: list = []
    for label in sorted(groups.keys()):
        q = quotas[label]
        if q > 0:
            selected.extend(rng.sample(groups[label], q))

    if all(hasattr(s, "id") for s in selected):
        selected.sort(key=lambda s: s.id)
    elif all(isinstance(s, dict) and "id" in s for s in selected):
        selected.sort(key=lambda s: s["id"])
    return selected


def stratified_split(
    samples: list,
    train_ratio: float = 0.8,
    seed: int = 42,
    group_key: str | None = None,
) -> tuple[list, list]:
    """Reproducibly split samples into (train, test) preserving class balance.

    When `group_key` is provided (e.g. "group_id"), all samples sharing a group stay
    in the same partition to prevent obfuscation-variant leakage across train/test.
    """
    if isinstance(train_ratio, bool) or not math.isfinite(float(train_ratio)) or not (0.0 < float(train_ratio) < 1.0):
        raise ValueError("train_ratio must be strictly between 0.0 and 1.0.")
    if len(samples) < 2:
        raise ValueError("At least 2 samples are required to split into train and test sets.")

    rng = random.Random(seed)
    if group_key is None:
        n_train = int(round(len(samples) * train_ratio))
        n_train = max(1, min(len(samples) - 1, n_train))
        groups: dict[int, list] = defaultdict(list)
        for s in samples:
            groups[int(_read_attr(s, "label"))].append(s)
        counts = {lbl: len(items) for lbl, items in groups.items()}
        quotas = _largest_remainder_quotas(counts, n_train)

        train_items: list = []
        test_items: list = []
        for lbl in sorted(groups.keys()):
            items = list(groups[lbl])
            rng.shuffle(items)
            q = quotas[lbl]
            train_items.extend(items[:q])
            test_items.extend(items[q:])
        return train_items, test_items

    # Group-aware stratified split: assign whole groups to train or test by label.
    grouped_items: dict = defaultdict(list)
    group_label: dict = {}
    for s in samples:
        gid = _read_attr(s, group_key)
        lbl = int(_read_attr(s, "label"))
        if gid in group_label and group_label[gid] != lbl:
            raise ValueError(f"Group {gid!r} contains conflicting class labels.")
        group_label[gid] = lbl
        grouped_items[gid].append(s)

    if len(grouped_items) < 2:
        raise ValueError("At least 2 distinct groups are required for a group-aware split.")

    label_to_gids: dict[int, list] = defaultdict(list)
    for gid, lbl in group_label.items():
        label_to_gids[lbl].append(gid)

    n_train_groups = int(round(len(grouped_items) * train_ratio))
    n_train_groups = max(1, min(len(grouped_items) - 1, n_train_groups))
    g_counts = {lbl: len(gids) for lbl, gids in label_to_gids.items()}
    g_quotas = _largest_remainder_quotas(g_counts, n_train_groups)

    train_items = []
    test_items = []
    for lbl in sorted(label_to_gids.keys()):
        gids = list(label_to_gids[lbl])
        rng.shuffle(gids)
        q = g_quotas[lbl]
        for gid in gids[:q]:
            train_items.extend(grouped_items[gid])
        for gid in gids[q:]:
            test_items.extend(grouped_items[gid])
    return train_items, test_items


def _sanitize_error(exc: Exception) -> str:
    """Return a concise, non-leaking error summary suitable for DB storage/UI."""
    msg = str(exc).strip().replace("\n", " ")
    if not msg:
        msg = type(exc).__name__
    return msg[:200]


def _delete_partial_results(run_id: int) -> None:
    db.session.execute(db.delete(TestResult).where(TestResult.run_id == run_id))


def _mark_run_failed(run_id: int, exc: Exception) -> None:
    db.session.rollback()
    run = db.session.get(TestRun, run_id)
    if run and run.status not in ("done", "cancelled", "failed"):
        _delete_partial_results(run_id)
        run.status = "failed"
        run.n_done = 0
        run.error_message = _sanitize_error(exc)
        run.finished_at = datetime.now(timezone.utc)
        log_event(
            "test_run_failed",
            user_id=run.user_id,
            details={"run_id": run.id, "error": run.error_message},
        )
        db.session.commit()


def start_run(
    user,
    model_id: int,
    suite_id: int,
    threshold: float | None = None,
    sample_limit: int | None = None,
    start_thread: bool = True,
) -> TestRun:
    """Validate inputs, enforce per-model concurrency, create the run, and optionally launch worker."""
    with _RUN_LOCK:
        decision = evaluate_policy(user, "run.create")
        if not decision.allowed:
            raise PermissionError(f"Not authorized to start run: {decision.reason}")

        model = db.session.get(RegisteredModel, model_id)
        if model is None or model.status != "active":
            raise ValueError("Selected model is not found or disabled.")

        suite = db.session.get(TestSuite, suite_id)
        if suite is None:
            raise ValueError("Selected test suite is not found.")
        suite_count = db.session.execute(
            db.select(db.func.count()).select_from(SuiteSample).where(SuiteSample.suite_id == suite.id)
        ).scalar_one()
        if suite_count == 0:
            raise ValueError("Selected test suite contains no samples.")

        if threshold is None:
            effective_threshold = float(model.threshold)
        else:
            if isinstance(threshold, bool):
                raise ValueError("Threshold must be between 0.0 and 1.0.")
            effective_threshold = float(threshold)
        if not math.isfinite(effective_threshold) or not (0.0 <= effective_threshold <= 1.0):
            raise ValueError("Threshold must be between 0.0 and 1.0.")

        if sample_limit is not None:
            if isinstance(sample_limit, bool) or not isinstance(sample_limit, int) or sample_limit < 1:
                raise ValueError("Sample limit must be a positive integer.")

        active_run = db.session.execute(
            db.select(TestRun)
            .where(
                TestRun.model_id == model_id,
                TestRun.status.in_(("queued", "running")),
            )
            .order_by(TestRun.id.asc())
        ).scalars().first()
        if active_run is not None:
            raise ValueError(
                f"A run for this model is already {active_run.status} (run #{active_run.id})."
            )

        run = TestRun(
            user_id=user.id,
            model_id=model_id,
            suite_id=suite_id,
            threshold=effective_threshold,
            status="queued",
            sample_limit=sample_limit,
        )
        db.session.add(run)
        db.session.flush()
        log_event(
            "test_run_created",
            user_id=user.id,
            details={
                "run_id": run.id,
                "model_id": model_id,
                "suite_id": suite_id,
                "threshold": effective_threshold,
                "sample_limit": sample_limit,
            },
        )
        db.session.commit()

    if start_thread:
        app = current_app._get_current_object()
        t = threading.Thread(target=_worker, args=(app, run.id), daemon=True)
        t.start()
    return run


def cancel_run(user, run_id: int) -> TestRun:
    """Request cooperative cancellation for a queued or running run owned by user (or admin)."""
    run = db.session.get(TestRun, run_id)
    decision = evaluate_policy(user, "run.view", run)
    if not decision.allowed:
        raise PermissionError("Not authorized to cancel this run.")
    if run.status not in ("queued", "running"):
        raise ValueError(f"Cannot cancel run in status '{run.status}'.")

    with _RUN_LOCK:
        db.session.refresh(run)
        if run.status not in ("queued", "running"):
            raise ValueError(f"Cannot cancel run in status '{run.status}'.")
        was_queued = run.status == "queued"
        run.status = "cancelled"
        if was_queued:
            _delete_partial_results(run.id)
            run.n_done = 0
            run.finished_at = datetime.now(timezone.utc)
        log_event("test_run_cancelled", user_id=user.id, details={"run_id": run.id})
        db.session.commit()
    return run


def _worker(app, run_id: int) -> None:
    with app.app_context():
        try:
            _process_run(run_id)
        except Exception as exc:
            _mark_run_failed(run_id, exc)


def _process_run(run_id: int) -> None:
    try:
        # 1. Atomically transition queued -> running, rejecting duplicate active runs on the same model.
        with _RUN_LOCK:
            run = db.session.get(TestRun, run_id)
            if not run:
                return
            if run.status == "cancelled":
                _delete_partial_results(run.id)
                run.n_done = 0
                if run.finished_at is None:
                    run.finished_at = datetime.now(timezone.utc)
                db.session.commit()
                return
            if run.status != "queued":
                raise ValueError(f"Run #{run_id} cannot start from status '{run.status}'.")

            running = db.session.execute(
                db.select(TestRun)
                .where(
                    TestRun.model_id == run.model_id,
                    TestRun.id != run.id,
                    TestRun.status == "running",
                )
            ).scalars().first()
            if running is not None:
                raise ValueError("A run for this model is already in progress.")

            run.status = "running"
            run.started_at = datetime.now(timezone.utc)
            db.session.commit()

        log_event("test_run_started", user_id=run.user_id, details={"run_id": run.id})

        # 2. Load samples (stratified sampling if sample_limit is smaller than suite).
        stmt = db.select(SuiteSample).filter_by(suite_id=run.suite_id).order_by(SuiteSample.id)
        all_samples = db.session.execute(stmt).scalars().all()
        if not all_samples:
            raise ValueError("Test suite contains no samples.")

        if run.sample_limit is not None and run.sample_limit < len(all_samples):
            samples = stratified_sample(all_samples, run.sample_limit, seed=run.id)
        else:
            samples = all_samples

        run.n_total = len(samples)
        db.session.commit()

        # 3. Load model adapter (outside inference timing loop).
        adapter = get_loaded_adapter(run.model_id)

        # 4. Execute inference in batches using monotonic timing around predict_batch only.
        done_count = 0
        for i in range(0, len(samples), _BATCH_SIZE):
            db.session.expire(run, ["status"])
            if run.status == "cancelled":
                _delete_partial_results(run.id)
                run.n_done = 0
                run.finished_at = datetime.now(timezone.utc)
                db.session.commit()
                return

            batch = samples[i : i + _BATCH_SIZE]
            if not batch:
                continue
            texts = [s.text for s in batch]

            start_t = time.perf_counter()
            preds = adapter.predict_batch(texts, run.threshold)
            batch_time_ms = (time.perf_counter() - start_t) * 1000.0
            latency_per_item = batch_time_ms / len(batch)

            if len(preds) != len(batch):
                raise RuntimeError(
                    f"Model returned {len(preds)} predictions for a batch of {len(batch)} samples."
                )

            for sample, pred in zip(batch, preds):
                score = float(pred.score)
                label = int(pred.label)
                if not math.isfinite(score) or score < 0.0 or score > 1.0:
                    raise RuntimeError(f"Model returned invalid score: {pred.score!r}.")
                if label not in (0, 1):
                    raise RuntimeError(f"Model returned invalid predicted label: {pred.label!r}.")
                db.session.add(
                    TestResult(
                        run_id=run.id,
                        sample_id=sample.id,
                        score=score,
                        predicted_label=label,
                        latency_ms=latency_per_item,
                    )
                )

            done_count += len(batch)
            run.n_done = done_count
            db.session.commit()

        # 5. Respect cancellation requested during final batch.
        db.session.expire(run, ["status"])
        if run.status == "cancelled":
            _delete_partial_results(run.id)
            run.n_done = 0
            run.finished_at = datetime.now(timezone.utc)
            db.session.commit()
            return

        run.status = "done"
        run.finished_at = datetime.now(timezone.utc)
        log_event("test_run_finished", user_id=run.user_id, details={"run_id": run.id})
        db.session.commit()
    except Exception as exc:
        _mark_run_failed(run_id, exc)
        raise