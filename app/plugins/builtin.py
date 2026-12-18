"""Built-in dummy models for testing the platform."""

import math
import re
from .base import BaseAdapter, Prediction

SQLI_MARKERS = [
    r"'\s*or", r"union\s+select", r"--", r"/\*", r";", r"sleep\(",
    r"benchmark\(", r"information_schema"
]
_COMPILED_MARKERS = [re.compile(m, re.IGNORECASE) for m in SQLI_MARKERS]


def _validate_inputs(texts: list[str], threshold: float) -> float:
    if isinstance(threshold, bool):
        raise ValueError("threshold must be a finite number between 0 and 1.")
    t = float(threshold)
    if not math.isfinite(t) or not (0.0 <= t <= 1.0):
        raise ValueError("threshold must be a finite number between 0 and 1.")
    for item in texts:
        if not isinstance(item, str):
            raise TypeError("All inputs to predict_batch must be strings.")
    return t


class KeywordAdapter(BaseAdapter):
    """Scores high if the text contains common SQL injection markers."""

    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        t = _validate_inputs(texts, threshold)
        results = []
        for text in texts:
            is_malicious = any(m.search(text) for m in _COMPILED_MARKERS)
            score = 0.95 if is_malicious else 0.05
            label = 1 if score >= t else 0
            results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "builtin",
            "notes": "keyword rule",
        }


class AllowAllAdapter(BaseAdapter):
    """Always scores 0.0 (benign)."""

    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        t = _validate_inputs(texts, threshold)
        label = 1 if 0.0 >= t else 0
        return [Prediction(label=label, score=0.0) for _ in texts]

    def info(self) -> dict:
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "builtin",
            "notes": "allow all",
        }