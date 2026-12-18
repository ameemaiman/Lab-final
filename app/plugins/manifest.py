"""Load and validate manifest.yml files."""

import math
import os
from typing import Any

import yaml

ALLOWED_TYPES = {"builtin", "sklearn_pipeline", "hf_transformer", "onnx", "llm_prompt"}
ALLOWED_KEYS = {
    "name", "version", "type", "description", "file", "malicious_label",
    "threshold", "max_length", "sklearn_version", "trained_on", "rule",
    "backend", "base_url", "model_name", "system_prompt", "prompt_template",
    "temperature", "max_tokens", "timeout_seconds", "allow_remote", "test",
    "tokenizer_file", "input_names", "output_names", "backend_type"
}
FILE_REQUIRED_TYPES = {"sklearn_pipeline", "hf_transformer", "onnx"}


class ManifestError(ValueError):
    """Raised when a manifest is invalid or dangerous."""


def resolve_inside_package(package_dir: str, rel_path: str) -> str:
    """Resolve ``rel_path`` inside ``package_dir``, rejecting traversal and symlink escapes."""
    real_base = os.path.realpath(package_dir)
    if os.path.isabs(rel_path):
        raise ManifestError("file must be a relative path inside the package directory.")
    joined = os.path.join(real_base, rel_path)
    real_target = os.path.realpath(joined)
    if os.path.commonpath([real_base, real_target]) != real_base:
        raise ManifestError("file must resolve inside the package directory.")
    return real_target


def load_manifest(package_dir: str) -> dict[str, Any]:
    """Read manifest.yml, validate it, and return a clean dict."""
    if not os.path.isdir(package_dir):
        raise ManifestError("Package directory does not exist.")

    real_base = os.path.realpath(package_dir)
    path = os.path.join(package_dir, "manifest.yml")
    if not os.path.isfile(path):
        raise ManifestError("manifest.yml not found in package directory.")
    real_manifest = os.path.realpath(path)
    if os.path.commonpath([real_base, real_manifest]) != real_base:
        raise ManifestError("manifest.yml must not be a symlink escaping the package directory.")

    with open(real_manifest, "r", encoding="utf-8") as f:
        try:
            data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            raise ManifestError(f"Invalid YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestError("Manifest must be a YAML mapping.")

    # Reject unknown keys.
    unknown = set(data.keys()) - ALLOWED_KEYS
    if unknown:
        raise ManifestError(f"Unknown manifest keys: {', '.join(sorted(unknown))}")

    # Validate name and version.
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ManifestError("name must be a non-empty string.")
    version = data.get("version")
    if isinstance(version, bool) or version is None or not str(version).strip():
        raise ManifestError("version must be a non-empty string or integer.")

    # Validate type.
    m_type = data.get("type")
    if m_type not in ALLOWED_TYPES:
        raise ManifestError(f"Unknown type: {m_type}")

    # Validate threshold (finite float in [0.0, 1.0]; preserves 0.0).
    raw_threshold = data.get("threshold", 0.5)
    if isinstance(raw_threshold, bool):
        raise ManifestError("threshold must be a number between 0 and 1.")
    try:
        threshold = float(raw_threshold)
    except (TypeError, ValueError) as exc:
        raise ManifestError("threshold must be a number between 0 and 1.") from exc
    if not math.isfinite(threshold) or not (0.0 <= threshold <= 1.0):
        raise ManifestError("threshold must be a finite number between 0 and 1.")
    data["threshold"] = threshold

    # Validate max_length if supplied.
    if "max_length" in data and data["max_length"] is not None:
        max_len = data["max_length"]
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len <= 0:
            raise ManifestError("max_length must be a positive integer.")

    # Reject booleans for malicious_label (bool subclasses int in Python).
    if "malicious_label" in data and isinstance(data["malicious_label"], bool):
        raise ManifestError("malicious_label must not be a boolean.")

    # Validate file path containment for file-backed model types.
    file_rel = data.get("file")
    if m_type in FILE_REQUIRED_TYPES and not file_rel:
        raise ManifestError(f"Manifest type {m_type!r} requires a 'file' entry.")
    if file_rel is not None:
        if not isinstance(file_rel, str) or not file_rel.strip():
            raise ManifestError("file must be a non-empty relative path string.")
        resolve_inside_package(package_dir, file_rel)

    return data