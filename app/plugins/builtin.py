"""Built-in dummy models for testing the platform."""

import re
from .base import BaseAdapter, Prediction

SQLI_MARKERS = [
    r"'\s*or", r"union\s+select", r"--", r"/\*", r";", r"sleep\(", 
    r"benchmark\(", r"information_schema"
]
_COMPILED_MARKERS = [re.compile(m, re.IGNORECASE) for m in SQLI_MARKERS]


class KeywordAdapter(BaseAdapter):
    """Scores high if the text contains common SQL injection markers."""
    
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        results = []
        for text in texts:
            is_malicious = any(m.search(text) for m in _COMPILED_MARKERS)
            score = 0.95 if is_malicious else 0.05
            label = 1 if score >= threshold else 0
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
    """Always scores 0 (benign)."""

    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        return [Prediction(label=0, score=0.0) for _ in texts]

    def info(self) -> dict:
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "builtin",
            "notes": "allow all",
        }