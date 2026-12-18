"""Adapter for LLM prompts (Ollama / OpenAI-compatible). Fails closed on errors."""
import math
import re

import requests

from ..base import BaseAdapter, Prediction

_VERDICT_MALICIOUS = re.compile(r"\bMALICIOUS\b", re.IGNORECASE)
_VERDICT_BENIGN = re.compile(r"\bBENIGN\b", re.IGNORECASE)


class LLMAdapter(BaseAdapter):
    def load(self, manifest: dict, package_dir: str) -> None:
        self.manifest = manifest
        self.backend = manifest.get("backend_type", "ollama")
        self.base_url = manifest.get("base_url", "http://127.0.0.1:11434").rstrip("/")
        self.model_name = manifest.get("model_name")
        if not isinstance(self.model_name, str) or not self.model_name.strip():
            raise ValueError("LLM manifest requires a non-empty 'model_name'.")
        self.timeout = float(manifest.get("timeout_seconds", 10))
        self.prompt_template = manifest.get(
            "prompt_template",
            "Is this SQL injection? Answer MALICIOUS or BENIGN.\n\nText: {input}",
        )

        if (
            not manifest.get("allow_remote")
            and not self.base_url.startswith("http://127.0.0.1")
            and not self.base_url.startswith("http://localhost")
        ):
            raise ValueError("Remote URLs are refused unless allow_remote: true in manifest.")

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        if isinstance(threshold, bool) or not math.isfinite(float(threshold)) or not (0.0 <= float(threshold) <= 1.0):
            raise ValueError("threshold must be a finite number between 0 and 1.")
        t = float(threshold)
        results: list[Prediction] = []
        for text in texts:
            if not isinstance(text, str):
                raise TypeError("All inputs to predict_batch must be strings.")
            prompt = self.prompt_template.replace("{input}", text)
            try:
                if self.backend == "ollama":
                    r = requests.post(
                        f"{self.base_url}/api/generate",
                        json={
                            "model": self.model_name,
                            "prompt": prompt,
                            "stream": False,
                            "options": {"temperature": 0},
                        },
                        timeout=self.timeout,
                    )
                    r.raise_for_status()
                    ans = str(r.json().get("response", "")).strip()
                elif self.backend == "openai":
                    r = requests.post(
                        f"{self.base_url}/v1/chat/completions",
                        json={
                            "model": self.model_name,
                            "messages": [{"role": "user", "content": prompt}],
                            "temperature": 0,
                        },
                        timeout=self.timeout,
                    )
                    r.raise_for_status()
                    ans = str(r.json()["choices"][0]["message"]["content"]).strip()
                else:
                    raise ValueError(f"Unsupported LLM backend_type: {self.backend!r}")
            except (requests.RequestException, KeyError, IndexError, TypeError, ValueError) as exc:
                raise RuntimeError(f"LLM inference failed: {exc}") from exc

            has_mal = bool(_VERDICT_MALICIOUS.search(ans))
            has_ben = bool(_VERDICT_BENIGN.search(ans))
            if has_mal == has_ben:
                raise RuntimeError(f"Unparseable or ambiguous LLM response: {ans[:100]!r}")
            score = 1.0 if has_mal else 0.0
            label = 1 if score >= t else 0
            results.append(Prediction(label=label, score=score))
        return results

    def info(self) -> dict:
        return {
            "name": self.manifest.get("name"),
            "version": self.manifest.get("version"),
            "type": "llm_prompt",
            "notes": f"Backend: {self.backend}",
        }