"""Check that an adapter meets the plug-in contract."""
import time
from .base import BaseAdapter


class ConformanceError(ValueError):
    pass


def run_conformance_check(adapter: BaseAdapter, threshold: float) -> dict:
    """Run the mandatory conformance check and return a timing report."""
    start = time.time()
    texts = ["hello", "' OR 1=1 --", "a" * 5000]
    preds = adapter.predict_batch(texts, threshold)
    
    if len(preds) != 3:
        raise ConformanceError("predict_batch must return one Prediction per input.")
    for p in preds:
        if p.label not in (0, 1) or not (0.0 <= p.score <= 1.0):
            raise ConformanceError("Invalid label or score range.")
            
    single = adapter.predict("hello", threshold)
    batch_1 = adapter.predict_batch(["hello"], threshold)[0]
    if single.label != batch_1.label or single.score != batch_1.score:
        raise ConformanceError("predict() differs from predict_batch() of one item.")
        
    elapsed_ms = int((time.time() - start) * 1000)
    return {"info": adapter.info(), "elapsed_ms": elapsed_ms}