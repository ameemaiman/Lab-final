"""Pure functions to calculate evaluation metrics. No Flask/DB imports."""
import math
from typing import Iterable
import numpy as np

DEFAULT_SWEEP_THRESHOLDS = tuple(round(i * 0.05, 2) for i in range(21))
LATENCY_DEFINITION = "amortized per-sample batch duration (ms)"


def _validate_threshold(threshold: float) -> float:
    if isinstance(threshold, bool):
        raise ValueError("Threshold must be a number between 0.0 and 1.0.")
    try:
        val = float(threshold)
    except (TypeError, ValueError) as exc:
        raise ValueError("Threshold must be a number between 0.0 and 1.0.") from exc
    if not math.isfinite(val) or val < 0.0 or val > 1.0:
        raise ValueError("Threshold must be finite and between 0.0 and 1.0.")
    return val


def _validate_labels_and_scores(y_true: Iterable, scores: Iterable) -> tuple[np.ndarray, np.ndarray]:
    labels_list = list(y_true)
    scores_list = list(scores)
    if len(labels_list) != len(scores_list):
        raise ValueError(
            f"Length mismatch: got {len(labels_list)} labels and {len(scores_list)} scores."
        )

    validated_labels: list[int] = []
    for idx, lbl in enumerate(labels_list):
        if isinstance(lbl, bool):
            raise ValueError(f"Invalid label at index {idx}: {lbl!r}; expected 0 or 1.")
        if isinstance(lbl, (int, np.integer)) and int(lbl) in (0, 1):
            validated_labels.append(int(lbl))
        else:
            raise ValueError(f"Invalid label at index {idx}: {lbl!r}; expected 0 or 1.")

    validated_scores: list[float] = []
    for idx, sc in enumerate(scores_list):
        if isinstance(sc, bool) or sc is None:
            raise ValueError(f"Invalid score at index {idx}: {sc!r}; expected finite number.")
        try:
            fsc = float(sc)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid score at index {idx}: {sc!r}; expected finite number.") from exc
        if not math.isfinite(fsc):
            raise ValueError(f"Non-finite score at index {idx}: {sc!r}.")
        validated_scores.append(fsc)

    return np.array(validated_labels, dtype=int), np.array(validated_scores, dtype=float)


def _validate_latencies(latencies_ms: Iterable | None) -> np.ndarray:
    if not latencies_ms:
        return np.array([], dtype=float)
    out: list[float] = []
    for idx, val in enumerate(latencies_ms):
        if isinstance(val, bool) or val is None:
            raise ValueError(f"Invalid latency at index {idx}: {val!r}.")
        try:
            fval = float(val)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid latency at index {idx}: {val!r}.") from exc
        if not math.isfinite(fval) or fval < 0.0:
            raise ValueError(f"Latency at index {idx} must be finite and non-negative.")
        out.append(fval)
    return np.array(out, dtype=float)


def _compute_f1(precision: float | None, recall: float | None) -> float | None:
    """Compute F1 explicitly: 0.0 when both precision/recall are defined and sum to 0."""
    if precision is None or recall is None:
        return None
    denom = precision + recall
    if denom == 0.0:
        return 0.0
    return (2.0 * precision * recall) / denom


def compute_metrics(
    y_true: Iterable[int],
    scores: Iterable[float],
    threshold: float,
    latencies_ms: Iterable[float] | None = None,
) -> dict:
    """Calculate standard classification and latency metrics with strict edge-case handling."""
    thr = _validate_threshold(threshold)
    y_true_arr, scores_arr = _validate_labels_and_scores(y_true, scores)
    lat_arr = _validate_latencies(latencies_ms)
    n_samples = int(y_true_arr.size)

    y_pred = (scores_arr >= thr).astype(int) if n_samples > 0 else np.array([], dtype=int)

    tp = int(np.sum((y_true_arr == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true_arr == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true_arr == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true_arr == 1) & (y_pred == 0)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    f1 = _compute_f1(precision, recall)
    accuracy = (tp + tn) / n_samples if n_samples > 0 else None
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None
    fnr = fn / (fn + tp) if (fn + tp) > 0 else None

    # ROC AUC requires both classes to be present.
    roc_auc = None
    if n_samples > 0 and len(set(y_true_arr.tolist())) > 1:
        from sklearn.metrics import roc_auc_score

        try:
            roc_auc = float(roc_auc_score(y_true_arr, scores_arr))
        except ValueError:
            roc_auc = None

    # Latency stats (amortized per-sample batch duration in milliseconds).
    lat_mean = float(np.mean(lat_arr)) if lat_arr.size > 0 else None
    lat_median = float(np.median(lat_arr)) if lat_arr.size > 0 else None
    lat_p95 = float(np.percentile(lat_arr, 95)) if lat_arr.size > 0 else None
    lat_total = float(np.sum(lat_arr)) if lat_arr.size > 0 else None

    return {
        "n_samples": n_samples,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": roc_auc,
        "latency_mean": lat_mean,
        "latency_median": lat_median,
        "latency_p95": lat_p95,
        "latency_total_ms": lat_total,
        "latency_definition": LATENCY_DEFINITION,
    }


def threshold_sweep(
    y_true: Iterable[int],
    scores: Iterable[float],
    thresholds: Iterable[float] | None = None,
) -> list[dict]:
    """Calculate metrics across thresholds, defaulting to 0.00..1.00 inclusive in 0.05 steps."""
    y_true_arr, scores_arr = _validate_labels_and_scores(y_true, scores)
    grid = DEFAULT_SWEEP_THRESHOLDS if thresholds is None else list(thresholds)
    results = []
    for t in grid:
        thr = _validate_threshold(t)
        m = compute_metrics(y_true_arr, scores_arr, thr, [])
        results.append(
            {
                "threshold": round(thr, 4),
                "precision": m["precision"],
                "recall": m["recall"],
                "f1": m["f1"],
                "fpr": m["fpr"],
                "fnr": m["fnr"],
                "accuracy": m["accuracy"],
            }
        )
    return results


def breakdown_by(samples: list, key_attr: str) -> list[dict]:
    """Group results by category or obfuscation level and calculate rates."""
    groups: dict = {}
    for r in samples:
        key = getattr(r.sample, key_attr)
        if key not in groups:
            groups[key] = {
                "tp": 0,
                "fp": 0,
                "tn": 0,
                "fn": 0,
                "total_attack": 0,
                "total_benign": 0,
            }

        is_attack = r.sample.label == 1
        is_pred_malicious = r.predicted_label == 1

        if is_attack:
            groups[key]["total_attack"] += 1
            if is_pred_malicious:
                groups[key]["tp"] += 1
            else:
                groups[key]["fn"] += 1
        else:
            groups[key]["total_benign"] += 1
            if is_pred_malicious:
                groups[key]["fp"] += 1
            else:
                groups[key]["tn"] += 1

    out = []
    for key, data in groups.items():
        tp, fp, tn, fn = data["tp"], data["fp"], data["tn"], data["fn"]
        total = data["total_attack"] + data["total_benign"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        f1 = _compute_f1(precision, recall)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else None
        fnr = fn / (fn + tp) if (fn + tp) > 0 else None
        accuracy = (tp + tn) / total if total > 0 else None
        out.append(
            {
                "key": key,
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "total_attack": data["total_attack"],
                "total_benign": data["total_benign"],
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fpr": fpr,
                "fnr": fnr,
                "accuracy": accuracy,
                "total": total,
            }
        )

    return sorted(out, key=lambda x: str(x["key"]))