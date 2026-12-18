"""Adapter for scikit-learn pipelines saved with joblib."""
import math
import os
import re

import joblib
import numpy as np
import sklearn

from ..base import BaseAdapter, Prediction
from ..manifest import resolve_inside_package

_ALLOWED_EXTENSIONS = {".joblib", ".pkl"}
_MALICIOUS_TOKENS = {
    "malicious",
    "sql_injection",
    "sqli",
    "injection",
    "attack",
    "unsafe",
    "positive",
    "bad",
}


def _norm_label(raw: object) -> str:
    return re.sub(r"[\s\-]+", "_", str(raw).strip().lower())


def _resolve_col_idx(classes: list, manifest: dict) -> tuple[int, object]:
    if len(classes) < 2:
        raise ValueError(f"scikit-learn model must have at least 2 classes; got {classes!r}.")

    mal_label = manifest.get("malicious_label")
    if mal_label is not None:
        if isinstance(mal_label, bool):
            raise ValueError("manifest malicious_label must not be a boolean.")
        if mal_label in classes:
            idx = classes.index(mal_label)
            return idx, classes[idx]
        if isinstance(mal_label, str):
            norm_m = _norm_label(mal_label)
            matches = [i for i, c in enumerate(classes) if _norm_label(c) == norm_m]
            if len(matches) == 1:
                return matches[0], classes[matches[0]]
        raise ValueError(f"malicious_label {mal_label!r} not found in model classes {classes!r}.")

    semantic = [i for i, c in enumerate(classes) if _norm_label(c) in _MALICIOUS_TOKENS]
    if len(semantic) == 1:
        return semantic[0], classes[semantic[0]]
    raise ValueError(
        f"Cannot unambiguously identify malicious class from sklearn classes_={classes!r}; "
        "set malicious_label in manifest.yml."
    )


class SklearnAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        self.model = None

        # Version warning (compare major.minor).
        trained_version = manifest.get("sklearn_version")
        current_version = sklearn.__version__
        self.version_warning = None
        if trained_version:
            t_parts = str(trained_version).split(".")[:2]
            c_parts = current_version.split(".")[:2]
            if t_parts != c_parts:
                self.version_warning = (
                    f"Warning: Model trained on sklearn {trained_version}, running on {current_version}."
                )

        file_rel = manifest.get("file")
        if not file_rel:
            raise ValueError("Manifest missing 'file' key for sklearn_pipeline.")

        path = resolve_inside_package(package_dir, file_rel)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Model file not found: {path}")
        if os.path.splitext(path)[1].lower() not in _ALLOWED_EXTENSIONS:
            raise ValueError(
                f"Unsupported sklearn model extension {os.path.splitext(path)[1]!r}; "
                "expected .joblib or .pkl."
            )

        # Note: joblib/pickle files are executable formats and must come only from
        # admin-controlled, hash-verified packages in MODEL_STORE_DIR.
        model = joblib.load(path)
        if not hasattr(model, "predict_proba"):
            raise ValueError(
                "Incompatible scikit-learn model: estimator must implement predict_proba(). "
                "Wrap uncalibrated decision_function classifiers in CalibratedClassifierCV."
            )
        if not hasattr(model, "classes_"):
            raise ValueError("Incompatible scikit-learn model: estimator is missing classes_.")

        self.classes = list(model.classes_)
        self.col_idx, self.malicious_class = _resolve_col_idx(self.classes, manifest)
        self.model = model

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        if self.model is None:
            raise ValueError("Model not loaded.")
        if isinstance(threshold, bool):
            raise ValueError("threshold must be a finite number between 0 and 1.")
        t = float(threshold)
        if not math.isfinite(t) or not (0.0 <= t <= 1.0):
            raise ValueError("threshold must be a finite number between 0 and 1.")
        if not texts:
            return []
        for item in texts:
            if not isinstance(item, str):
                raise TypeError("All inputs to predict_batch must be strings.")

        probs = np.asarray(self.model.predict_proba(texts), dtype=float)
        if probs.ndim != 2 or probs.shape != (len(texts), len(self.classes)):
            raise RuntimeError(
                f"Unexpected predict_proba output shape {probs.shape}; "
                f"expected ({len(texts)}, {len(self.classes)})."
            )
        if not np.isfinite(probs).all():
            raise RuntimeError("scikit-learn model produced non-finite probabilities.")

        scores = probs[:, self.col_idx]
        results: list[Prediction] = []
        for s in scores:
            score = float(s)
            if not math.isfinite(score) or not (0.0 <= score <= 1.0):
                raise RuntimeError(f"scikit-learn model produced invalid score: {score!r}")
            label = 1 if score >= t else 0
            results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        notes = self.version_warning or f"malicious_class={self.malicious_class!r}"
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "sklearn_pipeline",
            "notes": notes,
        }