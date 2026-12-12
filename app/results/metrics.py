"""Pure functions to calculate evaluation metrics. No Flask/DB imports."""
from typing import Iterable
import numpy as np
from sklearn.metrics import roc_auc_score


def compute_metrics(
    y_true: list[int], 
    scores: list[float], 
    threshold: float, 
    latencies_ms: list[float]
) -> dict:
    """Calculate standard classification and latency metrics."""
    y_true = np.array(y_true)
    scores = np.array(scores)
    y_pred = (scores >= threshold).astype(int)
    lat = np.array(latencies_ms) if latencies_ms else np.array([])

    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    f1 = (2 * precision * recall) / (precision + recall) if precision and recall else None
    accuracy = (tp + tn) / (tp + fp + tn + fn) if len(y_true) > 0 else None
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None
    fnr = fn / (fn + tp) if (fn + tp) > 0 else None

    # ROC AUC requires both classes to be present
    roc_auc = None
    if len(set(y_true)) > 1:
        try:
            roc_auc = float(roc_auc_score(y_true, scores))
        except ValueError:
            pass

    # Latency stats
    lat_mean = float(np.mean(lat)) if lat.size > 0 else None
    lat_median = float(np.median(lat)) if lat.size > 0 else None
    lat_p95 = float(np.percentile(lat, 95)) if lat.size > 0 else None

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": accuracy, "precision": precision, "recall": recall, "f1": f1,
        "fpr": fpr, "fnr": fnr, "roc_auc": roc_auc,
        "latency_mean": lat_mean, "latency_median": lat_median, "latency_p95": lat_p95
    }


def threshold_sweep(y_true: list[int], scores: list[float]) -> list[dict]:
    """Calculate metrics at thresholds from 0.05 to 0.95."""
    results = []
    for t in np.arange(0.05, 0.96, 0.05):
        m = compute_metrics(y_true, scores, float(t), [])
        results.append({
            "threshold": round(float(t), 2),
            "precision": m["precision"],
            "recall": m["recall"],
            "f1": m["f1"],
            "fpr": m["fpr"]
        })
    return results


def breakdown_by(samples: list, key_attr: str) -> list[dict]:
    """Group results by category or obfuscation level and calculate rates."""
    groups = {}
    for r in samples:
        # category and obfuscation_level live on the linked sample, not the result
        key = getattr(r.sample, key_attr)
        if key not in groups:
            groups[key] = {
                "true_pos": 0,
                "false_pos": 0,
                "total_attack": 0,
                "total_benign": 0,
            }

        is_attack = r.sample.label == 1
        is_pred_malicious = r.predicted_label == 1

        if is_attack:
            groups[key]["total_attack"] += 1
            if is_pred_malicious:
                groups[key]["true_pos"] += 1
        else:
            groups[key]["total_benign"] += 1
            if is_pred_malicious:
                groups[key]["false_pos"] += 1

    out = []
    for key, data in groups.items():
        recall = (
            data["true_pos"] / data["total_attack"]
            if data["total_attack"] > 0
            else None
        )
        fpr = (
            data["false_pos"] / data["total_benign"]
            if data["total_benign"] > 0
            else None
        )
        out.append(
            {
                "key": key,
                "recall": recall,
                "fpr": fpr,
                "total": data["total_attack"] + data["total_benign"],
            }
        )

    return sorted(out, key=lambda x: str(x["key"]))