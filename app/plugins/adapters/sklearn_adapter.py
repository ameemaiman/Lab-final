"""Adapter for scikit-learn pipelines saved with joblib."""
import os
import joblib
import numpy as np
import sklearn
from ..base import BaseAdapter, Prediction

class SklearnAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        self.model = None
        
        # Version warning
        trained_version = manifest.get("sklearn_version")
        current_version = sklearn.__version__
        self.version_warning = None
        if trained_version and not current_version.startswith(trained_version.split(".")[0]):
            self.version_warning = f"Warning: Model trained on sklearn {trained_version}, running on {current_version}."

        file_rel = manifest.get("file")
        if not file_rel:
            raise ValueError("Manifest missing 'file' key for sklearn_pipeline.")
            
        path = os.path.join(package_dir, file_rel)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Model file not found: {path}")
            
        self.model = joblib.load(path)

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        if self.model is None:
            raise ValueError("Model not loaded.")
            
        mal_idx = self.manifest.get("malicious_label", 1)
        
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(texts)
            # Find the index of the malicious class
            if hasattr(self.model, "classes_"):
                classes = list(self.model.classes_)
                if mal_idx not in classes:
                    raise ValueError(f"malicious_label {mal_idx} not found in model classes {classes}")
                col_idx = classes.index(mal_idx)
            else:
                col_idx = 1
            scores = probs[:, col_idx]
        elif hasattr(self.model, "decision_function"):
            decisions = self.model.decision_function(texts)
            scores = 1 / (1 + np.exp(-decisions)) # Sigmoid
        else:
            preds = self.model.predict(texts)
            scores = np.where(preds == mal_idx, 1.0, 0.0)
            
        results = []
        for s in scores:
            score = float(s)
            label = 1 if score >= threshold else 0
            results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        notes = self.version_warning or "Loaded successfully"
        return {"name": self.manifest.get("name"), "version": self.manifest.get("version"), "type": "sklearn_pipeline", "notes": notes}