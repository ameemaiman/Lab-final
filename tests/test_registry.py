import json
import os
import pytest
from app.extensions import db as _db
from app.models import RegisteredModel
from app.registry.service import register, get_loaded_adapter
from app.plugins.manifest import ManifestError, load_manifest
from app.registry.service import register, get_loaded_adapter, _cache

@pytest.fixture
def temp_store(tmp_path, app):
    store = tmp_path / "model_store"
    pkg = store / "test_keyword" / "1"
    pkg.mkdir(parents=True)
    (pkg / "manifest.yml").write_text(
        "name: test_keyword\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n"
    )
    app.config["MODEL_STORE_DIR"] = str(store)
    return str(store)
@pytest.fixture(autouse=True)
def clear_adapter_cache():
    _cache.clear()

def test_manifest_validation(temp_store):
    bad_manifest = os.path.join(temp_store, "bad.yml")
    with open(bad_manifest, "w") as f:
        f.write("name: bad\nversion: 1\ntype: unknown_type\n")
    
    # Needs to be in a folder named manifest.yml
    bad_dir = os.path.join(temp_store, "badpkg")
    os.makedirs(bad_dir)
    os.rename(bad_manifest, os.path.join(bad_dir, "manifest.yml"))
    
    with pytest.raises(ManifestError):
        load_manifest(bad_dir)


def test_register_and_load(app, temp_store, make_user):
    user_id, _, _ = make_user("admin_test", "Password123456!")
    pkg_dir = os.path.join(temp_store, "test_keyword", "1")
    with app.app_context():
        reg = register(pkg_dir, user_id=user_id)
        assert reg.name == "test_keyword"
        
        adapter = get_loaded_adapter(reg.id)
        preds = adapter.predict_batch(["hello", "' OR 1=1 --"], 0.5)
        assert preds[0].score < 0.5
        assert preds[1].score > 0.5


def test_hash_mismatch_disables(app, temp_store, make_user):
    user_id, _, _ = make_user("admin_test2", "Password123456!")
    pkg_dir = os.path.join(temp_store, "test_keyword", "1")
    manifest_path = os.path.join(pkg_dir, "manifest.yml")
    
    with app.app_context():
        reg = register(pkg_dir, user_id=user_id)
        
        # Tamper with the file
        with open(manifest_path, "a") as f:
            f.write("\ndescription: tampered\n")
            
        with pytest.raises(ValueError, match="changed on disk"):
            get_loaded_adapter(reg.id)
            
        _db.session.refresh(reg)
        assert reg.status == "disabled"