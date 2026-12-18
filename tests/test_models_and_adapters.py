"""Phase 05 tests: DistilBERT/HF adapter, sklearn/ONNX/LLM/builtin adapters, registry security."""

import json
import math
import os
from unittest.mock import patch

import joblib
import numpy as np
import pytest
import requests
import torch
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from tokenizers import Tokenizer
from tokenizers.models import WordPiece
from tokenizers.pre_tokenizers import Whitespace
from transformers import (
    DistilBertConfig,
    DistilBertForSequenceClassification,
    PreTrainedTokenizerFast,
)

from app.extensions import db as _db
from app.live.gateway import handle_request
from app.live.service import set_setting
from app.models import AuditLog, RegisteredModel
from app.plugins.adapters.hf_adapter import HFAdapter, resolve_malicious_index
from app.plugins.adapters.llm_adapter import LLMAdapter
from app.plugins.adapters.onnx_adapter import OnnxAdapter
from app.plugins.adapters.sklearn_adapter import SklearnAdapter
from app.plugins.builtin import AllowAllAdapter, KeywordAdapter
from app.plugins.conformance import ConformanceError, run_conformance_check
from app.plugins.manifest import ManifestError, load_manifest
from app.registry.service import _cache, get_loaded_adapter, register, resolve_store_package, scan_store

PASSWORD = "Correct horse battery staple"


@pytest.fixture(autouse=True)
def _clear_adapter_cache():
    _cache.clear()


def _build_tiny_hf_pkg(
    pkg_dir,
    *,
    id2label=None,
    label2id=None,
    num_labels=2,
    malicious_label=None,
    max_length=32,
    bias_logits=None,
    write_weights=True,
    write_config=True,
):
    """Save a miniature offline DistilBERT + WordPiece tokenizer to pkg_dir."""
    pkg_dir.mkdir(parents=True, exist_ok=True)
    vocab = {
        "[PAD]": 0,
        "[UNK]": 1,
        "[CLS]": 2,
        "[SEP]": 3,
        "[MASK]": 4,
        "hello": 5,
        "world": 6,
        "select": 7,
        "or": 8,
        "1": 9,
        "a": 10,
    }
    tok_backend = Tokenizer(WordPiece(vocab=vocab, unk_token="[UNK]"))
    tok_backend.pre_tokenizer = Whitespace()
    tokenizer = PreTrainedTokenizerFast(
        tokenizer_object=tok_backend,
        pad_token="[PAD]",
        unk_token="[UNK]",
        cls_token="[CLS]",
        sep_token="[SEP]",
        mask_token="[MASK]",
        model_max_length=64,
    )
    tokenizer.save_pretrained(str(pkg_dir))

    cfg_kwargs = {
        "vocab_size": len(vocab),
        "dim": 32,
        "hidden_dim": 64,
        "n_layers": 1,
        "n_heads": 2,
        "max_position_embeddings": 64,
        "num_labels": num_labels,
    }
    if id2label is not None:
        cfg_kwargs["id2label"] = id2label
    if label2id is not None:
        cfg_kwargs["label2id"] = label2id
    cfg = DistilBertConfig(**cfg_kwargs)
    torch.manual_seed(0)
    model = DistilBertForSequenceClassification(cfg)
    if bias_logits is not None:
        with torch.no_grad():
            model.classifier.weight.zero_()
            model.classifier.bias.copy_(torch.tensor(bias_logits, dtype=torch.float32))
    model.save_pretrained(str(pkg_dir))

    if not write_weights:
        for fn in ("model.safetensors", "pytorch_model.bin"):
            p = pkg_dir / fn
            if p.exists():
                p.unlink()
    if not write_config:
        (pkg_dir / "config.json").unlink()

    manifest = {
        "name": "tiny_distilbert",
        "version": 1,
        "type": "hf_transformer",
        "file": ".",
        "threshold": 0.5,
        "max_length": max_length,
    }
    if malicious_label is not None:
        manifest["malicious_label"] = malicious_label
    (pkg_dir / "manifest.yml").write_text(
        "\n".join(f"{k}: {json.dumps(v)}" for k, v in manifest.items()) + "\n",
        encoding="utf-8",
    )
    return manifest


def test_hf_adapter_distilbert_load_cpu_softmax_and_batches(tmp_path):
    pkg = tmp_path / "tiny_db" / "1"
    # Class 0 = BENIGN, Class 1 = SQL_INJECTION; fixed bias logits [0.0, 2.0] => P(1) = sigmoid(2.0).
    manifest = _build_tiny_hf_pkg(
        pkg,
        id2label={0: "BENIGN", 1: "SQL_INJECTION"},
        label2id={"BENIGN": 0, "SQL_INJECTION": 1},
        malicious_label=1,
        max_length=128,  # exceeds config max_position_embeddings=64 -> must clamp safely!
        bias_logits=[0.0, 2.0],
    )
    loaded_manifest = load_manifest(str(pkg))
    adapter = HFAdapter()
    adapter.load(loaded_manifest, str(pkg))

    assert adapter.device in ("cpu", "cuda")
    assert adapter.malicious_index == 1
    assert adapter.max_length == 64  # clamped to model max_position_embeddings

    expected_prob = float(torch.softmax(torch.tensor([0.0, 2.0]), dim=-1)[1])
    single = adapter.predict("hello world", 0.5)
    assert math.isclose(single.score, expected_prob, rel_tol=1e-4, abs_tol=1e-4)
    assert single.label == 1

    # Batch including empty string and very long query (truncated safely).
    batch_inputs = ["", "select 1 or 1", "a " * 500]
    preds = adapter.predict_batch(batch_inputs, 0.95)
    assert len(preds) == 3
    for p in preds:
        assert math.isclose(p.score, expected_prob, rel_tol=1e-4, abs_tol=1e-4)
        assert p.label == 0  # expected_prob ~0.8808 < 0.95

    # Threshold 0.0 must classify everything >= 0.0 as malicious (label 1).
    preds_zero = adapter.predict_batch(["hello", ""], 0.0)
    assert all(p.label == 1 for p in preds_zero)
    assert adapter.predict_batch([], 0.5) == []

    # Conformance check passes.
    report = run_conformance_check(adapter, 0.5)
    assert "malicious_class=1:SQL_INJECTION" in report["info"]["notes"]


def test_hf_adapter_detects_inverted_label_mapping(tmp_path):
    pkg = tmp_path / "inv_db" / "1"
    # Class 0 = SQL_INJECTION, Class 1 = BENIGN — adapter MUST pick index 0, not assume index 1!
    _build_tiny_hf_pkg(
        pkg,
        id2label={0: "SQL_INJECTION", 1: "BENIGN"},
        label2id={"SQL_INJECTION": 0, "BENIGN": 1},
        malicious_label=None,
        bias_logits=[3.0, 0.0],
    )
    adapter = HFAdapter()
    adapter.load(load_manifest(str(pkg)), str(pkg))
    assert adapter.malicious_index == 0
    expected_p0 = float(torch.softmax(torch.tensor([3.0, 0.0]), dim=-1)[0])
    pred = adapter.predict("select 1", 0.5)
    assert math.isclose(pred.score, expected_p0, rel_tol=1e-4, abs_tol=1e-4)
    assert pred.label == 1


def test_hf_adapter_rejects_conflicting_ambiguous_missing_and_corrupted(tmp_path):
    # 1. Manifest malicious_label conflicts with semantic id2label.
    pkg_conflict = tmp_path / "conflict"
    _build_tiny_hf_pkg(
        pkg_conflict,
        id2label={0: "BENIGN", 1: "SQL_INJECTION"},
        label2id={"BENIGN": 0, "SQL_INJECTION": 1},
        malicious_label=0,
    )
    with pytest.raises(ValueError, match="Conflicting label mapping"):
        HFAdapter().load(load_manifest(str(pkg_conflict)), str(pkg_conflict))

    # 2. Ambiguous generic labels with no manifest malicious_label.
    pkg_generic = tmp_path / "generic"
    _build_tiny_hf_pkg(
        pkg_generic,
        id2label={0: "LABEL_0", 1: "LABEL_1"},
        label2id={"LABEL_0": 0, "LABEL_1": 1},
        malicious_label=None,
    )
    with pytest.raises(ValueError, match="Cannot unambiguously identify"):
        HFAdapter().load(load_manifest(str(pkg_generic)), str(pkg_generic))

    # 3. Direct resolve_malicious_index rejects duplicate malicious tokens & missing mapping.
    class _Cfg:
        def __init__(self, num_labels, id2label=None, label2id=None):
            self.num_labels = num_labels
            self.id2label = id2label
            self.label2id = label2id

    with pytest.raises(ValueError, match="missing id2label"):
        resolve_malicious_index(_Cfg(2, None, None), {})
    with pytest.raises(ValueError, match="Ambiguous"):
        resolve_malicious_index(_Cfg(2, {0: "SQLI", 1: "ATTACK"}), {})
    with pytest.raises(ValueError, match="Inconsistent"):
        resolve_malicious_index(_Cfg(2, {0: "BENIGN", 1: "SQLI"}, {"BENIGN": 1, "SQLI": 0}), {})

    # 4. Missing weights / missing config / corrupted weights.
    pkg_noweights = tmp_path / "noweights"
    _build_tiny_hf_pkg(
        pkg_noweights,
        id2label={0: "BENIGN", 1: "SQL_INJECTION"},
        write_weights=False,
    )
    with pytest.raises(FileNotFoundError, match="weights"):
        HFAdapter().load(load_manifest(str(pkg_noweights)), str(pkg_noweights))

    pkg_noconfig = tmp_path / "noconfig"
    _build_tiny_hf_pkg(
        pkg_noconfig,
        id2label={0: "BENIGN", 1: "SQL_INJECTION"},
        write_config=False,
    )
    with pytest.raises(FileNotFoundError, match="config.json"):
        HFAdapter().load(load_manifest(str(pkg_noconfig)), str(pkg_noconfig))

    pkg_corrupt = tmp_path / "corrupt"
    _build_tiny_hf_pkg(
        pkg_corrupt,
        id2label={0: "BENIGN", 1: "SQL_INJECTION"},
    )
    (pkg_corrupt / "model.safetensors").write_bytes(b"corrupted-not-safetensors")
    with pytest.raises(RuntimeError, match="Failed to load"):
        HFAdapter().load(load_manifest(str(pkg_corrupt)), str(pkg_corrupt))


def test_sklearn_adapter_class_mapping_and_rejects_uncalibrated(tmp_path):
    X = ["hello", "world", "' OR 1=1 --", "UNION SELECT", "good text", "bad' or 1=1"]
    y_str = ["benign", "benign", "sql_injection", "sql_injection", "benign", "sql_injection"]
    pipe = Pipeline([("tfidf", TfidfVectorizer()), ("clf", LogisticRegression())])
    pipe.fit(X, y_str)
    joblib.dump(pipe, tmp_path / "pipe.pkl")

    # Semantic string class auto-detection without explicit malicious_label.
    manifest = {"name": "sk", "version": 1, "type": "sklearn_pipeline", "file": "pipe.pkl", "threshold": 0.5}
    adapter = SklearnAdapter()
    adapter.load(manifest, str(tmp_path))
    assert adapter.malicious_class == "sql_injection"
    preds = adapter.predict_batch(["hello", "' OR 1=1 --"], 0.0)
    assert all(p.label == 1 for p in preds)

    # Rejects wrong malicious_label.
    bad_manifest = dict(manifest, malicious_label="nonexistent")
    with pytest.raises(ValueError, match="not found in model classes"):
        SklearnAdapter().load(bad_manifest, str(tmp_path))

    # Rejects LinearSVC (decision_function only, no predict_proba).
    svc = Pipeline([("tfidf", TfidfVectorizer()), ("clf", LinearSVC())])
    svc.fit(X, [0, 0, 1, 1, 0, 1])
    joblib.dump(svc, tmp_path / "svc.pkl")
    with pytest.raises(ValueError, match="predict_proba"):
        SklearnAdapter().load(
            {"name": "svc", "version": 1, "type": "sklearn_pipeline", "file": "svc.pkl", "threshold": 0.5, "malicious_label": 1},
            str(tmp_path),
        )

    # Rejects unsupported extension.
    (tmp_path / "bad.bin").write_bytes(b"123")
    with pytest.raises(ValueError, match="Unsupported sklearn model extension"):
        SklearnAdapter().load(
            {"name": "b", "version": 1, "type": "sklearn_pipeline", "file": "bad.bin", "threshold": 0.5, "malicious_label": 1},
            str(tmp_path),
        )


def test_onnx_rejected_and_llm_fails_closed(tmp_path):
    (tmp_path / "model.onnx").write_bytes(b"dummy")
    onnx = OnnxAdapter()
    with pytest.raises(NotImplementedError):
        onnx.load({"name": "ox", "version": 1, "type": "onnx", "file": "model.onnx", "threshold": 0.5}, str(tmp_path))
    with pytest.raises(NotImplementedError):
        onnx.predict_batch(["' OR 1=1 --"], 0.5)

    # LLM adapter refuses missing model_name and fails closed on network/parse errors.
    llm = LLMAdapter()
    with pytest.raises(ValueError, match="model_name"):
        llm.load({"name": "l", "version": 1, "type": "llm_prompt", "threshold": 0.5}, str(tmp_path))
    llm.load(
        {"name": "l", "version": 1, "type": "llm_prompt", "model_name": "test", "backend_type": "ollama", "threshold": 0.5},
        str(tmp_path),
    )
    with patch("app.plugins.adapters.llm_adapter.requests.post", side_effect=requests.Timeout("boom")):
        with pytest.raises(RuntimeError, match="LLM inference failed"):
            llm.predict_batch(["hello"], 0.5)
    with patch("app.plugins.adapters.llm_adapter.requests.post") as mock_post:
        mock_post.return_value.raise_for_status.return_value = None
        mock_post.return_value.json.return_value = {"response": "maybe"}
        with pytest.raises(RuntimeError, match="Unparseable"):
            llm.predict_batch(["hello"], 0.5)


def test_builtin_adapters_threshold_zero_and_validation():
    kw = KeywordAdapter()
    kw.load({"name": "kw", "version": 1, "type": "builtin", "rule": "keyword"}, ".")
    preds = kw.predict_batch(["hello", "' OR 1=1 --"], 0.0)
    assert [p.label for p in preds] == [1, 1]
    with pytest.raises(ValueError):
        kw.predict_batch(["hello"], 1.5)
    with pytest.raises(TypeError):
        kw.predict_batch([123], 0.5)  # type: ignore[list-item]

    aa = AllowAllAdapter()
    aa.load({"name": "aa", "version": 1, "type": "builtin", "rule": "allow_all"}, ".")
    assert aa.predict("hello", 0.5).label == 0
    assert aa.predict("hello", 0.0).label == 1


def test_manifest_and_symlink_and_traversal_security(tmp_path):
    store = tmp_path / "model_store"
    pkg = store / "m" / "1"
    pkg.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "model.pkl"
    secret_file.write_bytes(b"secret")

    # Traversal rejected.
    with pytest.raises(ValueError, match="inside the model store"):
        resolve_store_package(str(store), "../outside")
    with pytest.raises(ValueError, match="inside the model store"):
        resolve_store_package(str(store), str(outside))

    # Manifest validation rejects missing name, NaN threshold, bool malicious_label, and path escape.
    (pkg / "manifest.yml").write_text("version: 1\ntype: builtin\nrule: allow_all\n")
    with pytest.raises(ManifestError, match="name"):
        load_manifest(str(pkg))
    (pkg / "manifest.yml").write_text("name: m\nversion: 1\ntype: builtin\nrule: allow_all\nthreshold: .nan\n")
    with pytest.raises(ManifestError, match="threshold"):
        load_manifest(str(pkg))
    (pkg / "manifest.yml").write_text("name: m\nversion: 1\ntype: builtin\nrule: allow_all\nmalicious_label: true\n")
    with pytest.raises(ManifestError, match="malicious_label"):
        load_manifest(str(pkg))
    (pkg / "manifest.yml").write_text("name: m\nversion: 1\ntype: sklearn_pipeline\nfile: ../../outside/model.pkl\n")
    with pytest.raises(ManifestError, match="inside the package"):
        load_manifest(str(pkg))

    # Symlink escape check (skip gracefully only if OS refuses symlink creation without privilege).
    link_path = pkg / "link_out.pkl"
    try:
        os.symlink(str(secret_file), str(link_path))
    except OSError:
        pytest.skip("OS does not permit symlink creation in this environment.")
    (pkg / "manifest.yml").write_text("name: m\nversion: 1\ntype: sklearn_pipeline\nfile: link_out.pkl\n")
    with pytest.raises(ManifestError, match="inside the package"):
        load_manifest(str(pkg))


def test_registry_validation_scan_casing_enable_and_threshold_zero(
    app, client, make_user, login, totp_code, tmp_path
):
    admin_id, admin_pw, admin_secret = make_user("reg_admin", PASSWORD, role="admin", mfa=True)
    store = tmp_path / "store"
    app.config["MODEL_STORE_DIR"] = str(store)

    # Folder casing differs from manifest name ('MixedCase' vs 'mixedcase').
    kw_pkg = store / "MixedCase" / "1"
    kw_pkg.mkdir(parents=True)
    (kw_pkg / "manifest.yml").write_text(
        "name: mixedcase\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.0\n"
    )
    # Unsupported ONNX package must fail registration and never become active.
    ox_pkg = store / "ox" / "1"
    ox_pkg.mkdir(parents=True)
    (ox_pkg / "model.onnx").write_bytes(b"stub")
    (ox_pkg / "manifest.yml").write_text(
        "name: ox\nversion: 1\ntype: onnx\nfile: model.onnx\nthreshold: 0.5\n"
    )

    with app.app_context():
        model = register(str(kw_pkg), admin_id)
        assert model.threshold == 0.0
        # Must NOT appear as unregistered despite folder casing difference!
        names = [p["name"] for p in scan_store()]
        assert "mixedcase" not in names

        with pytest.raises(NotImplementedError):
            register(str(ox_pkg), admin_id)
        assert _db.session.execute(_db.select(RegisteredModel).filter_by(name="ox")).scalar_one_or_none() is None

        # Tamper with model files => get_loaded_adapter disables and raises; gateway fails closed.
        set_setting("live_model_id", str(model.id))
        set_setting("live_threshold", "0.0")
        set_setting("live_firewall_on", "true")
        _db.session.commit()

        # Threshold 0.0 on live gateway blocks benign score 0.05 (does not drop to 0.5!).
        res_zero = handle_request("search", {"q": "hello"}, admin_id)
        assert res_zero["verdict"] == "blocked"

        (kw_pkg / "manifest.yml").write_text(
            "name: mixedcase\nversion: 1\ntype: builtin\nrule: keyword\nthreshold: 0.5\n"
        )
        with pytest.raises(ValueError, match="changed on disk"):
            get_loaded_adapter(model.id)
        _db.session.refresh(model)
        assert model.status == "disabled"
        res_err = handle_request("search", {"q": "hello"}, admin_id)
        assert res_err["verdict"] == "error"
        model_id = model.id

    # Admin cannot re-enable a tampered model!
    login("reg_admin", admin_pw)
    client.post("/login/mfa", data={"code": totp_code(admin_secret)})
    r_en = client.post(f"/admin/models/{model_id}/enable", follow_redirects=True)
    assert r_en.status_code == 200
    assert b"Cannot enable" in r_en.data
    with app.app_context():
        assert _db.session.get(RegisteredModel, model_id).status == "disabled"

    # SettingsForm accepts threshold=0.0 cleanly (regression test for DataRequired bug).
    r_set = client.post(
        "/live/settings",
        data={"model_id": "0", "threshold": "0.0", "firewall_on": "y", "lab_enabled": "y"},
        follow_redirects=False,
    )
    assert r_set.status_code == 302
    with app.app_context():
        from app.live.service import get_setting
        assert float(get_setting("live_threshold")) == 0.0
