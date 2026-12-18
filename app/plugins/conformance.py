"""Check that an adapter meets the plug-in contract."""
import math
import time
from .base import BaseAdapter


class ConformanceError(ValueError):
    pass


def _check_prediction(pred, threshold: float) -> None:
    if isinstance(pred.label, bool) or pred.label not in (0, 1):
        raise ConformanceError(f"Invalid label: {pred!r}")
    if isinstance(pred.score, bool) or not isinstance(pred.score, (int, float)):
        raise ConformanceError(f"Invalid score type: {pred!r}")
    if not math.isfinite(pred.score) or not (0.0 <= pred.score <= 1.0):
        raise ConformanceError(f"Invalid score range: {pred!r}")
    expected = 1 if pred.score >= threshold else 0
    if pred.label != expected:
        raise ConformanceError(
            f"Label {pred.label} inconsistent with score {pred.score} and threshold {threshold}."
        )


def run_conformance_check(adapter: BaseAdapter, threshold: float) -> dict:
    if isinstance(threshold, bool) or not math.isfinite(float(threshold)) or not (0.0 <= float(threshold) <= 1.0):
        raise ConformanceError("threshold must be a finite number between 0 and 1.")
    t = float(threshold)
    start = time.time()

    if adapter.predict_batch([], t) != []:
        raise ConformanceError("predict_batch([]) must return an empty list.")

    texts = ["", "hello", "' OR 1=1 --", "a" * 5000]
    try:
        preds = adapter.predict_batch(texts, t)
    except Exception as e:
        raise ConformanceError(f"Model crashed during inference: {e}") from e

    if len(preds) != len(texts):
        raise ConformanceError("predict_batch must return one Prediction per input.")
    for p in preds:
        _check_prediction(p, t)

    single = adapter.predict("hello", t)
    batch_1 = adapter.predict_batch(["hello"], t)[0]
    _check_prediction(single, t)
    _check_prediction(batch_1, t)
    if single.label != batch_1.label or not math.isclose(single.score, batch_1.score, abs_tol=1e-5):
        raise ConformanceError("predict() differs from predict_batch() of one item.")

    elapsed_ms = int((time.time() - start) * 1000)
    return {"info": adapter.info(), "elapsed_ms": elapsed_ms}