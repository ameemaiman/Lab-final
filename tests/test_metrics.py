import pytest
from app.results.metrics import compute_metrics, breakdown_by


def test_known_answer_metrics():
    # The exact fixture from the guide
    y_true = [1,1,1,1,1,0,0,0,0,0]
    scores = [0.9,0.8,0.7,0.4,0.2,0.6,0.3,0.2,0.1,0.05]
    threshold = 0.5
    
    m = compute_metrics(y_true, scores, threshold, [])
    
    assert m["tp"] == 3
    assert m["fn"] == 2
    assert m["fp"] == 1
    assert m["tn"] == 4
    assert round(m["accuracy"], 2) == 0.7
    assert round(m["precision"], 2) == 0.75
    assert round(m["recall"], 2) == 0.6
    assert round(m["f1"], 4) == 0.6667
    assert round(m["fpr"], 2) == 0.2
    # roc_auc_score returns 0.86 for this fixture
    assert round(m["roc_auc"], 2) == 0.86


def test_only_benign_does_not_crash():
    m = compute_metrics([0, 0, 0], [0.1, 0.2, 0.1], 0.5, [])
    assert m["recall"] is None
    assert m["roc_auc"] is None