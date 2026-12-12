"""Load and validate manifest.yml files."""

import os
from typing import Any

import yaml

ALLOWED_TYPES = {"builtin", "sklearn_pipeline", "hf_transformer", "onnx", "llm_prompt"}
# Find ALLOWED_KEYS and replace it with this:
ALLOWED_KEYS = {
    "name", "version", "type", "description", "file", "malicious_label",
    "threshold", "max_length", "sklearn_version", "trained_on", "rule",
    "backend", "base_url", "model_name", "system_prompt", "prompt_template",
    "temperature", "max_tokens", "timeout_seconds", "allow_remote", "test",
    "tokenizer_file", "input_names", "output_names", "backend_type"
}


class ManifestError(ValueError):
    """Raised when a manifest is invalid or dangerous."""


def load_manifest(package_dir: str) -> dict[str, Any]:
    """Read manifest.yml, validate it, and return a clean dict."""
    path = os.path.join(package_dir, "manifest.yml")
    if not os.path.isfile(path):
        raise ManifestError("manifest.yml not found in package directory.")

    with open(path, "r", encoding="utf-8") as f:
        try:
            data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            raise ManifestError(f"Invalid YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestError("Manifest must be a YAML mapping.")

    # Reject unknown keys.
    unknown = set(data.keys()) - ALLOWED_KEYS
    if unknown:
        raise ManifestError(f"Unknown manifest keys: {', '.join(unknown)}")

    # Validate type.
    if data.get("type") not in ALLOWED_TYPES:
        raise ManifestError(f"Unknown type: {data.get('type')}")

    # Validate threshold.
    threshold = data.get("threshold", 0.5)
    try:
        threshold = float(threshold)
    except (TypeError, ValueError) as exc:
        raise ManifestError("threshold must be a number between 0 and 1.") from exc
    if not (0.0 <= threshold <= 1.0):
        raise ManifestError("threshold must be between 0 and 1.")
    data["threshold"] = threshold

    # Resolve file path and ensure it stays inside package_dir.
    file_rel = data.get("file")
    if file_rel:
        abs_base = os.path.abspath(package_dir)
        abs_target = os.path.abspath(os.path.join(package_dir, file_rel))
        if not abs_target.startswith(abs_base + os.sep) and abs_target != abs_base:
            raise ManifestError("file must resolve inside the package directory.")
        # Symlink escape check.
        if os.path.islink(abs_target) and not os.path.realpath(abs_target).startswith(abs_base + os.sep):
            raise ManifestError("file must not be a symlink that leaves the package.")

    return data