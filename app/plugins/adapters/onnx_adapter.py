"""Adapter stub for ONNX models — explicitly disabled until tokenizer/output mapping is implemented."""
from ..base import BaseAdapter, Prediction
from ..manifest import resolve_inside_package


class OnnxAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        file_rel = manifest.get("file")
        if not file_rel:
            raise ValueError("Manifest missing 'file' key.")
        resolve_inside_package(package_dir, file_rel)
        raise NotImplementedError(
            "ONNX adapter is not supported in this phase: model-specific tokenization "
            "and probability/label output mapping are not implemented."
        )

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        raise NotImplementedError(
            "ONNX adapter is not supported in this phase and will not return placeholder scores."
        )

    def info(self) -> dict:
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "onnx",
            "notes": "Unsupported in this phase",
        }