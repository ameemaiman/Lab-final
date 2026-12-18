"""Load adapters based on the manifest type."""
from .base import BaseAdapter
from .builtin import AllowAllAdapter, KeywordAdapter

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
        from .adapters.sklearn_adapter import SklearnAdapter
        adapter = SklearnAdapter()
    elif m_type == "hf_transformer":
        from .adapters.hf_adapter import HFAdapter
        adapter = HFAdapter()
    elif m_type == "llm_prompt":
        from .adapters.llm_adapter import LLMAdapter
        adapter = LLMAdapter()
    elif m_type == "onnx":
        from .adapters.onnx_adapter import OnnxAdapter
        adapter = OnnxAdapter()
    else:
        raise ValueError(f"Unknown manifest type: {m_type}")

    adapter.load(manifest, package_dir)
    return adapter