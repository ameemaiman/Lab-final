"""Load adapters based on the manifest type."""
from .base import BaseAdapter
from .builtin import AllowAllAdapter, KeywordAdapter
from .adapters.sklearn_adapter import SklearnAdapter
from .adapters.hf_adapter import HFAdapter
from .adapters.llm_adapter import LLMAdapter
from .adapters.onnx_adapter import OnnxAdapter

def get_adapter(manifest: dict, package_dir: str) -> BaseAdapter:
    m_type = manifest.get("type")
    adapter: BaseAdapter

    if m_type == "builtin":
        rule = manifest.get("rule")
        if rule == "keyword":
            adapter = KeywordAdapter()
        elif rule == "allow_all":
            adapter = AllowAllAdapter()
        else:
            raise ValueError(f"Unknown built-in rule: {rule}")
    elif m_type == "sklearn_pipeline":
        adapter = SklearnAdapter()
    elif m_type == "hf_transformer":
        adapter = HFAdapter()
    elif m_type == "llm_prompt":
        adapter = LLMAdapter()
    elif m_type == "onnx":
        adapter = OnnxAdapter()
    else:
        raise ValueError(f"Unknown manifest type: {m_type}")

    adapter.load(manifest, package_dir)
    return adapter