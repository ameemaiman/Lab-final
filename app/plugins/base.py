"""The model plug-in contract."""

from dataclasses import dataclass


@dataclass
class Prediction:
    """A single prediction: label is 1 for malicious, 0 for benign."""
    label: int
    score: float


class BaseAdapter:
    """Every model type must implement this interface."""

    def load(self, manifest: dict, package_dir: str) -> None:
        """Load the model files from package_dir using manifest settings."""
        raise NotImplementedError

    def predict_batch(self, texts: list[str], threshold: float) -> list[Prediction]:
        """Return one Prediction per input string, in the same order."""
        raise NotImplementedError

    def predict(self, text: str, threshold: float) -> Prediction:
        """Convenience wrapper for a single string."""
        return self.predict_batch([text], threshold)[0]

    def info(self) -> dict:
        """Return name, type, version and notes for display."""
        raise NotImplementedError