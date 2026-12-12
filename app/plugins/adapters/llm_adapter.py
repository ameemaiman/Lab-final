"""Adapter for LLM prompts (Ollama / OpenAI-compatible)."""
import re
import requests
from ..base import BaseAdapter, Prediction

class LLMAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        self.backend = manifest.get("backend_type", "ollama")
        self.base_url = manifest.get("base_url", "http://127.0.0.1:11434")
        self.model_name = manifest.get("model_name")
        self.prompt_template = manifest.get("prompt_template", "Is this SQL injection? Answer MALICIOUS or BENIGN.\n\nText: {input}")
        
        if not manifest.get("allow_remote") and not self.base_url.startswith("http://127.0.0.1") and not self.base_url.startswith("http://localhost"):
            raise ValueError("Remote URLs are refused unless allow_remote: true in manifest.")

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        results = []
        for text in texts:
            prompt = self.prompt_template.replace("{input}", text)
            try:
                if self.backend == "ollama":
                    r = requests.post(f"{self.base_url}/api/generate", json={
                        "model": self.model_name, "prompt": prompt, "stream": False, "options": {"temperature": 0}
                    }, timeout=10)
                    ans = r.json().get("response", "").strip()
                else:
                    # OpenAI compatible
                    r = requests.post(f"{self.base_url}/v1/chat/completions", json={
                        "model": self.model_name, "messages": [{"role": "user", "content": prompt}], "temperature": 0
                    }, timeout=10)
                    ans = r.json()["choices"][0]["message"]["content"].strip()
                
                # Parse answer
                if "MALICIOUS" in ans.upper():
                    score = 1.0
                elif "BENIGN" in ans.upper():
                    score = 0.0
                else:
                    score = 0.0 # Parse error defaults to benign
            except Exception:
                score = 0.0 # Timeout/failure defaults to benign
                
            label = 1 if score >= threshold else 0
            results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        return {"name": self.manifest.get("name"), "version": self.manifest.get("version"), "type": "llm_prompt", "notes": f"Backend: {self.backend}"}