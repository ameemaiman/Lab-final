"""Load adapters based on the manifest type."""

from .base import BaseAdapter
from .builtin import AllowAllAdapter, KeywordAdapter


def get_adapter(manifest: dict, package_dir: str) -> BaseAdapter:
    """Instantiate and load the adapter for a manifest."""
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
    elif m_type in ("sklearn_pipeline", "hf_transformer", "onnx", "llm_prompt"):
        raise NotImplementedError("adapter arrives in Module 11")
    else:
        raise ValueError(f"Unknown manifest type: {m_type}")

    adapter.load(manifest, package_dir)
    return adapter