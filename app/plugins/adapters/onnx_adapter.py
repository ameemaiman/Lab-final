"""Adapter for ONNX models."""
import os
import numpy as np
import onnxruntime as ort
from ..base import BaseAdapter, Prediction

class OnnxAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        file_rel = manifest.get("file")
        if not file_rel:
            raise ValueError("Manifest missing 'file' key.")
            
        path = os.path.join(package_dir, file_rel)
        self.session = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        
        self.input_name = manifest.get("input_names", [self.session.get_inputs()[0].name])[0]
        self.output_name = manifest.get("output_names", [self.session.get_outputs()[0].name])[0]

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        results = []
        # This is a stub. Real ONNX NLP models require tokenization which varies.
        # For a simple numeric ONNX model:
        for text in texts:
            # Placeholder: Just returns 0.0 for now
            score = 0.0
            label = 1 if score >= threshold else 0
            results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        return {"name": self.manifest.get("name"), "version": self.manifest.get("version"), "type": "onnx", "notes": "ONNX Runtime"}