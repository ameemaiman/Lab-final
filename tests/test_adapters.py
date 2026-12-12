import pytest
import os
from app.plugins.adapters.sklearn_adapter import SklearnAdapter
from app.plugins.manifest import load_manifest

def test_sklearn_adapter_conformance(tmp_path):
    import joblib
    from sklearn.pipeline import Pipeline
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    
    # Train a tiny model
    X = ["hello", "world", "' OR 1=1 --", "UNION SELECT", "good text", "bad' or 1=1"]
    y = [0, 0, 1, 1, 0, 1]
    pipe = Pipeline([("tfidf", TfidfVectorizer()), ("clf", LogisticRegression())])
    pipe.fit(X, y)
    
    # Save to temp dir
    pkg_dir = str(tmp_path)
    joblib.dump(pipe, os.path.join(pkg_dir, "model.pkl"))
    
    manifest = {
        "name": "test_sklearn", "version": 1, "type": "sklearn_pipeline",
        "file": "model.pkl", "threshold": 0.5, "malicious_label": 1
    }
    
    adapter = SklearnAdapter()
    adapter.load(manifest, pkg_dir)
    
    preds = adapter.predict_batch(["hello", "' OR 1=1 --"], 0.5)
    assert len(preds) == 2
    assert preds[0].score < 0.5 # Benign
    assert preds[1].score >= 0.5 # Malicious
    
    info = adapter.info()
    assert info["type"] == "sklearn_pipeline"