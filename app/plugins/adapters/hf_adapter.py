"""Adapter for local Hugging Face sequence-classification transformers (e.g. DistilBERT)."""
import math
import os
import re

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from ..base import BaseAdapter, Prediction
from ..manifest import resolve_inside_package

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
_BENIGN_TOKENS = {
    "benign",
    "normal",
    "safe",
    "legit",
    "legitimate",
    "clean",
    "negative",
    "good",
    "ok",
}
_GENERIC_LABEL_RE = re.compile(r"^label_\d+$")


def _norm_label(raw: object) -> str:
    return re.sub(r"[\s\-]+", "_", str(raw).strip().lower())


def _normalize_id2label(raw_id2label: object) -> dict[int, str]:
    if not isinstance(raw_id2label, dict):
        return {}
    out: dict[int, str] = {}
    for k, v in raw_id2label.items():
        try:
            idx = int(k)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid id2label key {k!r}; expected integer class index.") from exc
        if idx < 0:
            raise ValueError(f"Invalid id2label key {k!r}; class index must be non-negative.")
        out[idx] = str(v).strip()
    return out


def _normalize_label2id(raw_label2id: object) -> dict[str, int]:
    if not isinstance(raw_label2id, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in raw_label2id.items():
        if isinstance(v, bool):
            raise ValueError(f"Invalid label2id value for {k!r}.")
        try:
            out[str(k).strip()] = int(v)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid label2id value {v!r} for label {k!r}.") from exc
    return out


def resolve_malicious_index(config, manifest: dict) -> tuple[int, str]:
    """Determine the malicious-class index from config id2label/label2id and manifest.

    Raises ValueError if the mapping is missing, ambiguous, or inconsistent.
    """
    num_labels = getattr(config, "num_labels", None)
    if isinstance(num_labels, bool) or not isinstance(num_labels, int) or num_labels < 1:
        raise ValueError(f"Invalid num_labels in model config: {num_labels!r}")

    id2label = _normalize_id2label(getattr(config, "id2label", None))
    label2id = _normalize_label2id(getattr(config, "label2id", None))

    # Cross-check id2label and label2id when both are present.
    if id2label and label2id:
        for lbl, idx in label2id.items():
            if idx in id2label and id2label[idx] != lbl:
                raise ValueError(
                    f"Inconsistent model config: label2id[{lbl!r}]={idx} conflicts with id2label[{idx}]={id2label[idx]!r}."
                )
        for idx, lbl in id2label.items():
            if lbl in label2id and label2id[lbl] != idx:
                raise ValueError(
                    f"Inconsistent model config: id2label[{idx}]={lbl!r} conflicts with label2id[{lbl!r}]={label2id[lbl]}."
                )

    if not id2label and label2id:
        id2label = {idx: lbl for lbl, idx in label2id.items()}

    if not id2label:
        raise ValueError("Model config is missing id2label and label2id mappings.")

    for idx in id2label:
        if not (0 <= idx < num_labels):
            raise ValueError(
                f"Model config id2label index {idx} is out of range for num_labels={num_labels}."
            )

    semantic_mal = [idx for idx, lbl in id2label.items() if _norm_label(lbl) in _MALICIOUS_TOKENS]
    semantic_ben = [idx for idx, lbl in id2label.items() if _norm_label(lbl) in _BENIGN_TOKENS]
    all_generic = all(_GENERIC_LABEL_RE.match(_norm_label(lbl)) for lbl in id2label.values())

    manifest_label = manifest.get("malicious_label")
    explicit_idx: int | None = None
    if manifest_label is not None:
        if isinstance(manifest_label, bool):
            raise ValueError("manifest malicious_label must not be a boolean.")
        if isinstance(manifest_label, int):
            if manifest_label not in id2label or not (0 <= manifest_label < num_labels):
                raise ValueError(
                    f"manifest malicious_label={manifest_label!r} is not valid for id2label={id2label}."
                )
            explicit_idx = manifest_label
        elif isinstance(manifest_label, str):
            norm_m = _norm_label(manifest_label)
            matches = [idx for idx, lbl in id2label.items() if _norm_label(lbl) == norm_m]
            if len(matches) != 1:
                raise ValueError(
                    f"manifest malicious_label={manifest_label!r} does not uniquely match id2label={id2label}."
                )
            explicit_idx = matches[0]
        else:
            raise ValueError(f"Unsupported manifest malicious_label type: {type(manifest_label).__name__}")

    if len(semantic_mal) == 1:
        resolved = semantic_mal[0]
        if explicit_idx is not None and explicit_idx != resolved:
            raise ValueError(
                f"Conflicting label mapping: model config marks index {resolved} ({id2label[resolved]!r}) "
                f"as malicious, but manifest specifies malicious_label={manifest_label!r} (index {explicit_idx})."
            )
        if num_labels == 2 and not semantic_ben and all_generic is False:
            # Ensure the other class isn't silently something ambiguous if we have only 1 known malicious label.
            other_idx = 1 - resolved
            if other_idx not in id2label:
                raise ValueError(f"Incomplete id2label mapping for binary model: {id2label}.")
        return resolved, id2label[resolved]

    if len(semantic_mal) > 1:
        raise ValueError(f"Ambiguous malicious labels in model config id2label={id2label}.")

    # No semantic malicious label detected (e.g. LABEL_0 / LABEL_1).
    if all_generic and explicit_idx is not None:
        return explicit_idx, id2label[explicit_idx]

    raise ValueError(
        f"Cannot unambiguously identify malicious class from model config id2label={id2label}. "
        "Provide explicit semantic labels in config.json or a matching malicious_label in manifest.yml."
    )


def _validate_threshold(threshold: float) -> float:
    if isinstance(threshold, bool):
        raise ValueError("threshold must be a finite number between 0 and 1.")
    t = float(threshold)
    if not math.isfinite(t) or not (0.0 <= t <= 1.0):
        raise ValueError("threshold must be a finite number between 0 and 1.")
    return t


class HFAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        self.device = "cuda" if torch.cuda.is_available() else "cpu"

        file_rel = manifest.get("file")
        if not file_rel:
            raise ValueError("Manifest missing 'file' key (model directory).")

        model_dir = resolve_inside_package(package_dir, file_rel)
        if not os.path.isdir(model_dir):
            raise FileNotFoundError(f"Model directory not found: {model_dir}")

        config_path = os.path.join(model_dir, "config.json")
        if not os.path.isfile(config_path):
            raise FileNotFoundError(f"Model config.json not found in {model_dir}")

        has_weights = any(
            os.path.isfile(os.path.join(model_dir, name))
            for name in ("model.safetensors", "pytorch_model.bin")
        )
        if not has_weights:
            raise FileNotFoundError(
                f"No supported model weights found in {model_dir} (expected model.safetensors or pytorch_model.bin)."
            )

        try:
            # trust_remote_code=False and local_files_only=True are strict security requirements.
            self.tokenizer = AutoTokenizer.from_pretrained(
                model_dir, local_files_only=True, trust_remote_code=False
            )
            self.model = AutoModelForSequenceClassification.from_pretrained(
                model_dir, local_files_only=True, trust_remote_code=False
            )
        except Exception as exc:
            raise RuntimeError(f"Failed to load Hugging Face model from {model_dir}: {exc}") from exc

        if self.tokenizer.pad_token is None:
            if self.tokenizer.eos_token is not None:
                self.tokenizer.pad_token = self.tokenizer.eos_token
            else:
                raise ValueError("Tokenizer has no pad_token or eos_token configured.")

        self.num_labels = int(getattr(self.model.config, "num_labels", 0))
        self.malicious_index, self.malicious_label_name = resolve_malicious_index(
            self.model.config, manifest
        )

        requested_max_len = manifest.get("max_length", 512)
        if isinstance(requested_max_len, bool) or not isinstance(requested_max_len, int) or requested_max_len <= 0:
            raise ValueError(f"Invalid max_length in manifest: {requested_max_len!r}")

        limits = [requested_max_len]
        max_pos = getattr(self.model.config, "max_position_embeddings", None)
        if isinstance(max_pos, int) and max_pos > 0:
            limits.append(max_pos)
        tok_max = getattr(self.tokenizer, "model_max_length", None)
        # Some tokenizers use sentinel values like 1e30 when unconstrained.
        if isinstance(tok_max, int) and 0 < tok_max <= 100_000:
            limits.append(tok_max)
        self.max_length = min(limits)

        self.model.to(self.device)
        self.model.eval()

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        t = _validate_threshold(threshold)
        if not texts:
            return []
        for item in texts:
            if not isinstance(item, str):
                raise TypeError("All inputs to predict_batch must be strings.")

        results: list[Prediction] = []
        for i in range(0, len(texts), 16):
            batch = texts[i : i + 16]
            encoded = self.tokenizer(
                batch,
                padding=True,
                truncation=True,
                max_length=self.max_length,
                return_attention_mask=True,
                return_tensors="pt",
            )
            if "input_ids" not in encoded or "attention_mask" not in encoded:
                raise RuntimeError("Tokenizer did not return input_ids and attention_mask.")
            inputs = {k: v.to(self.device) for k, v in encoded.items()}

            with torch.inference_mode():
                logits = self.model(**inputs).logits

            if logits.ndim != 2 or logits.shape[0] != len(batch) or logits.shape[1] != self.num_labels:
                raise RuntimeError(
                    f"Unexpected model logits shape {tuple(logits.shape)}; "
                    f"expected ({len(batch)}, {self.num_labels})."
                )
            if not torch.isfinite(logits).all():
                raise RuntimeError("Model produced non-finite logits (NaN or Inf).")

            if self.num_labels == 1:
                probs = torch.sigmoid(logits.squeeze(-1))
            else:
                # Convert logits to probabilities exactly once.
                probs = torch.softmax(logits, dim=-1)[:, self.malicious_index]

            for raw_score in probs.detach().cpu().tolist():
                score = float(raw_score)
                if not math.isfinite(score) or not (0.0 <= score <= 1.0):
                    raise RuntimeError(f"Model produced invalid probability score: {score!r}")
                label = 1 if score >= t else 0
                results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "hf_transformer",
            "notes": (
                f"device={self.device}, max_length={self.max_length}, "
                f"malicious_class={self.malicious_index}:{self.malicious_label_name}"
            ),
        }