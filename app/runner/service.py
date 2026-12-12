"""Background worker for executing test runs."""
import random
import threading
import time
from datetime import datetime, timezone
from flask import current_app
from ..extensions import db
from ..models import TestRun, TestResult, SuiteSample
from ..registry.service import get_loaded_adapter
from ..audit.service import log_event

def start_run(user, model_id, suite_id, threshold=None, sample_limit=None, start_thread=True):
    """Create the run record and optionally launch the background thread."""
    run = TestRun(
        user_id=user.id,
        model_id=model_id,
        suite_id=suite_id,
        threshold=threshold or 0.5,
        status="queued",
        sample_limit=sample_limit
    )
    db.session.add(run)
    db.session.commit()

    # Start thread with app context only if requested
    if start_thread:
        app = current_app._get_current_object()
        t = threading.Thread(target=_worker, args=(app, run.id))
        t.daemon = True
        t.start()
    return run

def _worker(app, run_id):
    with app.app_context():
        try:
            _process_run(run_id)
        except Exception as e:
            run = db.session.get(TestRun, run_id)
            if run:
                run.status = "failed"
                run.error_message = str(e)[:200]
                run.finished_at = datetime.now(timezone.utc)
                db.session.commit()

def _process_run(run_id):
    run = db.session.get(TestRun, run_id)
    if not run: return

    # 1. Check for already running models
    running = db.session.execute(
        db.select(TestRun).filter(
            TestRun.model_id == run.model_id,
            TestRun.status == "running"
        )
    ).scalar_one_or_none()
    if running:
        raise ValueError("A run for this model is already in progress.")

    run.status = "running"
    run.started_at = datetime.now(timezone.utc)
    db.session.commit()

    log_event("test_run_started", user_id=run.user_id, details={"run_id": run.id})

    # 2. Load samples
    stmt = db.select(SuiteSample).filter_by(suite_id=run.suite_id).order_by(SuiteSample.id)
    all_samples = db.session.execute(stmt).scalars().all()
    
    # Stratified sampling if limit is set
    if run.sample_limit and run.sample_limit < len(all_samples):
        # Seed random with run.id for reproducibility
        rng = random.Random(run.id)
        # Simple sample for now (we can do true stratified later if needed)
        # To keep it simple, just take a random sample of the required size
        samples = rng.sample(all_samples, run.sample_limit)
    else:
        samples = all_samples

    run.n_total = len(samples)
    db.session.commit()

    # 3. Load adapter
    adapter = get_loaded_adapter(run.model_id)

    # 4. Process in batches
    batch_size = 32
    for i in range(0, len(samples), batch_size):
        batch = samples[i:i+batch_size]
        texts = [s.text for s in batch]
        
        start_t = time.time()
        preds = adapter.predict_batch(texts, run.threshold)
        batch_time_ms = (time.time() - start_t) * 1000
        latency_per_item = batch_time_ms / len(batch)

        for sample, pred in zip(batch, preds):
            db.session.add(TestResult(
                run_id=run.id,
                sample_id=sample.id,
                score=pred.score,
                predicted_label=pred.label,
                latency_ms=latency_per_item
            ))
        
        run.n_done += len(batch)
        db.session.commit()

    # 5. Finish
    run.status = "done"
    run.finished_at = datetime.now(timezone.utc)
    db.session.commit()
    
    log_event("test_run_finished", user_id=run.user_id, details={"run_id": run.id})