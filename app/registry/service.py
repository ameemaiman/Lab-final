"""Business logic for the model registry."""
import json
import os
from hashlib import sha256

from flask import current_app
from sqlalchemy.exc import IntegrityError

from ..audit.service import log_event
from ..extensions import db
from ..models import RegisteredModel
from ..plugins.conformance import run_conformance_check
from ..plugins.loader import get_adapter
from ..plugins.manifest import load_manifest

_cache = {}


def _assert_no_escaping_symlinks(pkg_dir: str) -> None:
    """Reject symlinks inside pkg_dir whose target escapes pkg_dir."""
    real_base = os.path.realpath(pkg_dir)
    for root, dirs, files in os.walk(pkg_dir, followlinks=False):
        for entry in list(dirs) + list(files):
            full_path = os.path.join(root, entry)
            real_target = os.path.realpath(full_path)
            if os.path.commonpath([real_base, real_target]) != real_base:
                raise ValueError(f"Package contains a path escaping {pkg_dir}: {entry}")


def _compute_hashes(pkg_dir: str) -> dict[str, str]:
    if not os.path.isdir(pkg_dir):
        raise ValueError(f"Model package directory is missing on disk: {pkg_dir}")
    _assert_no_escaping_symlinks(pkg_dir)
    hashes = {}
    for root, _, files in os.walk(pkg_dir, followlinks=False):
        for f in sorted(files):
            full_path = os.path.join(root, f)
            rel = os.path.relpath(full_path, pkg_dir).replace("\\", "/")
            h = sha256()
            with open(full_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(4096), b""):
                    h.update(chunk)
            hashes[rel] = h.hexdigest()
    return hashes


def scan_store() -> list[dict]:
    """List valid package folders in model_store/ that are not registered yet."""
    store = current_app.config["MODEL_STORE_DIR"]
    if not os.path.exists(store):
        return []

    registered = {
        (m.name, str(m.version))
        for m in db.session.execute(db.select(RegisteredModel)).scalars()
    }
    unregistered = []

    for name in sorted(os.listdir(store)):
        name_dir = os.path.join(store, name)
        if not os.path.isdir(name_dir):
            continue
        for version in sorted(os.listdir(name_dir)):
            ver_dir = os.path.join(name_dir, version)
            if not os.path.isdir(ver_dir):
                continue
            try:
                resolved = resolve_store_package(store, os.path.join(name, version))
                _assert_no_escaping_symlinks(resolved)
                manifest = load_manifest(resolved)
            except Exception:
                # Skip invalid or escaping packages in the scan list.
                continue
            key = (str(manifest["name"]), str(manifest["version"]))
            if key not in registered:
                rel_path = os.path.relpath(resolved, os.path.realpath(store)).replace("\\", "/")
                unregistered.append(
                    {
                        "name": manifest["name"],
                        "version": str(manifest["version"]),
                        "path": rel_path,
                        "manifest": manifest,
                    }
                )
    return unregistered


def register(package_dir: str, user_id: int) -> RegisteredModel:
    """Validate manifest, symlink safety, and adapter conformance, then register as active."""
    if not os.path.isdir(package_dir):
        raise ValueError(f"Package directory not found: {package_dir}")
    _assert_no_escaping_symlinks(package_dir)
    manifest = load_manifest(package_dir)

    # Validate adapter compatibility and conformance BEFORE recording as active.
    adapter = get_adapter(manifest, package_dir)
    run_conformance_check(adapter, manifest["threshold"])

    hashes = _compute_hashes(package_dir)
    model = RegisteredModel(
        name=manifest["name"],
        version=str(manifest["version"]),
        type=manifest["type"],
        manifest_json=json.dumps(manifest),
        package_path=os.path.realpath(package_dir),
        file_hashes_json=json.dumps(hashes),
        threshold=manifest["threshold"],
        status="active",
        registered_by=user_id,
    )
    try:
        db.session.add(model)
        log_event(
            "model_registered",
            user_id=user_id,
            details={"name": model.name, "version": model.version},
        )
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ValueError(f"Model {model.name} v{model.version} is already registered.") from exc
    _cache[model.id] = ((model.package_path, model.file_hashes_json), adapter)
    return model


def validate_registered_model(model: RegisteredModel):
    """Verify integrity hashes and adapter conformance for a registered model."""
    if not os.path.isdir(model.package_path):
        raise ValueError("Model package directory is missing on disk.")
    current_hashes = _compute_hashes(model.package_path)
    stored_hashes = json.loads(model.file_hashes_json)
    if current_hashes != stored_hashes:
        raise ValueError("Model files have changed on disk since registration.")
    manifest = json.loads(model.manifest_json)
    adapter = get_adapter(manifest, model.package_path)
    run_conformance_check(adapter, model.threshold)
    return adapter


def get_loaded_adapter(model_id: int):
    """Load an adapter, verifying file hashes and symlink safety first. Caches in memory."""
    model = db.session.get(RegisteredModel, model_id)
    if not model or model.status != "active":
        raise ValueError("Model not found or disabled.")

    if not os.path.isdir(model.package_path):
        model.status = "disabled"
        _cache.pop(model_id, None)
        log_event(
            "model_disabled",
            user_id=None,
            details={"name": model.name, "reason": "missing_package"},
        )
        db.session.commit()
        raise ValueError("Model package directory is missing on disk.")

    # Verify hashes ALWAYS (before checking cache) to prevent tampered files from loading.
    try:
        current_hashes = _compute_hashes(model.package_path)
    except ValueError as exc:
        model.status = "disabled"
        _cache.pop(model_id, None)
        log_event(
            "model_disabled",
            user_id=None,
            details={"name": model.name, "reason": "invalid_package"},
        )
        db.session.commit()
        raise ValueError(f"Model package is invalid: {exc}") from exc

    stored_hashes = json.loads(model.file_hashes_json)
    if current_hashes != stored_hashes:
        model.status = "disabled"
        _cache.pop(model_id, None)
        log_event(
            "model_disabled",
            user_id=None,
            details={"name": model.name, "reason": "hash_mismatch"},
        )
        db.session.commit()
        raise ValueError("Model files have changed on disk since registration.")

    cache_sig = (model.package_path, model.file_hashes_json)
    cached = _cache.get(model_id)
    if isinstance(cached, tuple) and len(cached) == 2 and cached[0] == cache_sig:
        return cached[1]

    manifest = json.loads(model.manifest_json)
    adapter = get_adapter(manifest, model.package_path)
    _cache[model_id] = (cache_sig, adapter)
    return adapter


def resolve_store_package(store_dir: str, rel_or_abs_path: str) -> str:
    """Resolve a package path strictly inside store_dir, blocking traversal and symlink escapes."""
    real_base = os.path.realpath(store_dir)
    if os.path.isabs(rel_or_abs_path):
        raw_target = rel_or_abs_path
    else:
        raw_target = os.path.join(real_base, rel_or_abs_path)
    real_target = os.path.realpath(raw_target)
    if os.path.commonpath([real_base, real_target]) != real_base or real_target == real_base:
        raise ValueError("Package path must stay inside the model store.")
    if not os.path.isdir(real_target):
        raise ValueError(f"Package directory not found: {real_target}")
    return real_target