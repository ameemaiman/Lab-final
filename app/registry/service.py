"""Business logic for the model registry."""
import json
import os
from hashlib import sha256

from flask import current_app
from ..extensions import db
from ..models import RegisteredModel
from ..plugins.loader import get_adapter
from ..plugins.manifest import load_manifest
from ..audit.service import log_event

_cache = {}


def _compute_hashes(pkg_dir: str) -> dict[str, str]:
    hashes = {}
    for root, _, files in os.walk(pkg_dir):
        for f in files:
            full_path = os.path.join(root, f)
            rel = os.path.relpath(full_path, pkg_dir).replace("\\", "/")
            h = sha256()
            with open(full_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(4096), b""):
                    h.update(chunk)
            hashes[rel] = h.hexdigest()
    return hashes


def scan_store() -> list[dict]:
    """List package folders in model_store/ that are not registered yet."""
    store = current_app.config["MODEL_STORE_DIR"]
    if not os.path.exists(store):
        return []
    
    registered = {(m.name, m.version) for m in db.session.execute(db.select(RegisteredModel)).scalars()}
    unregistered = []
    
    for name in os.listdir(store):
        name_dir = os.path.join(store, name)
        if not os.path.isdir(name_dir): continue
        for version in os.listdir(name_dir):
            ver_dir = os.path.join(name_dir, version)
            if not os.path.isdir(ver_dir): continue
            if (name, version) not in registered:
                try:
                    manifest = load_manifest(ver_dir)
                    unregistered.append({"name": name, "version": version, "path": ver_dir, "manifest": manifest})
                except Exception as e:
                    # Skip invalid packages in the scan list, admin can't register them anyway
                    pass
    return unregistered


def register(package_dir: str, user_id: int) -> RegisteredModel:
    manifest = load_manifest(package_dir)
    hashes = _compute_hashes(package_dir)
    
    model = RegisteredModel(
        name=manifest["name"],
        version=str(manifest["version"]),
        type=manifest["type"],
        manifest_json=json.dumps(manifest),
        package_path=package_dir,
        file_hashes_json=json.dumps(hashes),
        threshold=manifest["threshold"],
        registered_by=user_id
    )
    db.session.add(model)
    log_event("model_registered", user_id=user_id, details={"name": model.name, "version": model.version})
    db.session.commit()
    return model


def get_loaded_adapter(model_id: int):
    """Load an adapter, verifying file hashes first. Caches in memory."""
    model = db.session.get(RegisteredModel, model_id)
    if not model or model.status != "active":
        raise ValueError("Model not found or disabled.")

    # Verify hashes ALWAYS (before checking cache) to prevent tampered files from loading
    current_hashes = _compute_hashes(model.package_path)
    stored_hashes = json.loads(model.file_hashes_json)
    if current_hashes != stored_hashes:
        model.status = "disabled"
        db.session.commit()
        log_event("model_disabled", user_id=None, details={"name": model.name, "reason": "hash_mismatch"})
        _cache.pop(model_id, None)  # Remove from cache if it was there
        raise ValueError("Model files have changed on disk since registration.")

    if model_id in _cache:
        return _cache[model_id]

    manifest = json.loads(model.manifest_json)
    adapter = get_adapter(manifest, model.package_path)
    _cache[model_id] = adapter
    return adapter
def resolve_store_package(store_dir: str, rel_path: str) -> str:
    """Resolve a package path from the store directory, preventing path traversal."""
    import os
    base = os.path.abspath(store_dir)
    target = os.path.abspath(os.path.join(store_dir, rel_path))
    if not target.startswith(base + os.sep) and target != base:
        raise ValueError(f"Package path {rel_path!r} escapes the model store.")
    if not os.path.isdir(target):
        raise ValueError(f"Package directory not found: {target}")
    return target