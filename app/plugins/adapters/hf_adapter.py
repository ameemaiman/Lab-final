"""Adapter for Hugging Face transformers."""
import os
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from ..base import BaseAdapter, Prediction

class HFAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        
        file_rel = manifest.get("file")
        if not file_rel:
            raise ValueError("Manifest missing 'file' key (folder name).")
            
        model_dir = os.path.join(package_dir, file_rel)
        
        # trust_remote_code=False is a security requirement
        self.tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True, trust_remote_code=False)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            model_dir, local_files_only=True, trust_remote_code=False
        )
        self.model.to(self.device)
        self.model.eval()

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        if not texts:
            return []
            
        max_len = self.manifest.get("max_length", 512)
        mal_idx = self.manifest.get("malicious_label", 1)
        
        results = []
        for i in range(0, len(texts), 16):
            batch = texts[i:i+16]
            inputs = self.tokenizer(
                batch, padding=True, truncation=True, max_length=max_len, return_tensors="pt"
            ).to(self.device)
            
            with torch.no_grad():
                logits = self.model(**inputs).logits
                probs = torch.softmax(logits, dim=-1)
                
            for p in probs:
                score = float(p[mal_idx].cpu())
                label = 1 if score >= threshold else 0
                results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        return {"name": self.manifest.get("name"), "version": self.manifest.get("version"), "type": "hf_transformer", "notes": f"Running on {self.device}"}