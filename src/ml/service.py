"""Thread-safe, local model registry. Only this service writes its artifacts."""

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from uuid import uuid4

import joblib
import numpy as np
import sklearn

from src.common.contracts import FeatureWindow
from src.features.extractor import FEATURE_NAMES

from .explain import Explainer
from .model import ALGORITHMS
from .train import chronological_train, demo_features, demo_windows

__all__ = ["ModelService", "demo_features"]

MODEL_NAMES = {
    "isolation_forest": "Isolation Forest",
    "one_class_svm": "One-Class SVM",
    "ensemble": "IF + One-Class SVM Ensemble",
}


class ModelService:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._active_id = None
        self._result = None
        self._explainer = None
        marker = self.root / "active.json"
        if marker.exists():
            selected = json.loads(marker.read_text(encoding="utf-8"))["model_id"]
            self._load(selected)

    @staticmethod
    def _check_id(model_id):
        if not re.fullmatch(r"model_v[0-9T]+_[0-9a-f]{8}", model_id):
            raise ValueError("Invalid model identifier")

    def _atomic_json(self, path, content):
        temporary = path.with_suffix(f".{uuid4().hex}.tmp")
        try:
            temporary.write_text(
                json.dumps(content, indent=2, allow_nan=False), encoding="utf-8"
            )
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def list_models(self) -> list[dict]:
        with self._lock:
            result = []
            for path in sorted(self.root.glob("model_v*.json"), reverse=True):
                data = json.loads(path.read_text(encoding="utf-8"))
                data["state"] = (
                    "active"
                    if data["id"] == self._active_id
                    else data.get("state", "candidate")
                )
                if data["state"] == "active" and data["id"] != self._active_id:
                    data["state"] = "archived"
                result.append(data)
            return result

    def _load(self, model_id):
        self._check_id(model_id)
        metadata_path = self.root / f"{model_id}.json"
        artifact_path = self.root / f"{model_id}.joblib"
        if not metadata_path.is_file() or not artifact_path.is_file():
            raise ValueError("Model artifact not found")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if (
            metadata.get("feature_names") != list(FEATURE_NAMES)
            or metadata.get("profile") != "packet-v1"
        ):
            raise ValueError(
                "Model feature schema is incompatible with this application"
            )
        # Never accept uploaded joblib/pickle files. These are trusted, internally
        # produced artifacts in a server-controlled directory.
        result = joblib.load(artifact_path)
        self._result, self._active_id = result, model_id
        self._explainer = Explainer(result)
        return metadata

    def activate(self, model_id: str) -> dict:
        with self._lock:
            previous_id, previous_result, previous_explainer = (
                self._active_id,
                self._result,
                self._explainer,
            )
            metadata = self._load(model_id)
            try:
                self._atomic_json(self.root / "active.json", {"model_id": model_id})
            except Exception:
                self._active_id, self._result, self._explainer = (
                    previous_id,
                    previous_result,
                    previous_explainer,
                )
                raise
            metadata["state"] = "active"
            self._atomic_json(self.root / f"{model_id}.json", metadata)
            if previous_id and previous_id != model_id:
                previous_path = self.root / f"{previous_id}.json"
                previous_metadata = json.loads(
                    previous_path.read_text(encoding="utf-8")
                )
                previous_metadata["state"] = "archived"
                self._atomic_json(previous_path, previous_metadata)
            return metadata

    def train_demo(self, algorithm="isolation_forest") -> dict:
        return self.train(
            demo_windows(),
            algorithm,
            dataset="Seeded synthetic feature windows (demo only)",
        )

    def train(
        self,
        windows: list[FeatureWindow],
        algorithm="isolation_forest",
        *,
        optimize_trials=0,
        dataset="Administrator-labeled observed packet windows",
    ) -> dict:
        if algorithm not in ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        normalized = [
            w if isinstance(w, FeatureWindow) else FeatureWindow.model_validate(w)
            for w in windows
        ]
        result = chronological_train(normalized, algorithm, optimize_trials)
        now = datetime.now(UTC)
        model_id = f"model_v{now.strftime('%Y%m%dT%H%M%S%f')}_{uuid4().hex[:8]}"
        metadata = {
            "id": model_id,
            "name": MODEL_NAMES[algorithm],
            "algorithm": algorithm,
            "state": "candidate",
            "created_at": now.isoformat(),
            "feature_count": len(FEATURE_NAMES),
            "feature_names": list(FEATURE_NAMES),
            "profile": "packet-v1",
            "dataset": dataset,
            "sklearn_version": sklearn.__version__,
            "numpy_version": np.__version__,
            "score_semantics": "0..1 severity; not a probability; higher is more anomalous",
            **result.metrics,
        }
        with self._lock:
            target = self.root / f"{model_id}.joblib"
            temporary = self.root / f".{model_id}.tmp"
            try:
                joblib.dump(result, temporary, compress=3)
                os.replace(temporary, target)
                self._atomic_json(self.root / f"{model_id}.json", metadata)
            finally:
                temporary.unlink(missing_ok=True)
            if self._active_id is None and metadata.get("training_mode") == "demo":
                return self.activate(model_id)
        return metadata

    train_windows = train

    @staticmethod
    def _values(features):
        missing = []
        values = []
        for name in FEATURE_NAMES:
            try:
                value = float(features[name])
                if not np.isfinite(value) or value < 0:
                    raise ValueError("nonfinite or negative")
                if (
                    name
                    in {
                        "tcp_ratio",
                        "udp_ratio",
                        "icmpv6_ratio",
                        "syn_flag_ratio",
                        "icmpv6_type_128_129_ratio",
                        "ext_header_ratio",
                    }
                    and value > 1
                ):
                    raise ValueError("ratio outside [0,1]")
                values.append(value)
            except (KeyError, TypeError, ValueError):
                missing.append(name)
        return values, missing

    def score(self, features: dict) -> dict:
        return self.score_batch([features])[0]

    def score_batch(self, feature_rows: list[dict]) -> list[dict]:
        """One estimator call per batch; preserve input order and quality flags."""
        parsed = [self._values(features) for features in feature_rows]
        with self._lock:
            valid = [values for values, missing in parsed if not missing]
            if valid and self._result is None:
                raise RuntimeError(
                    "No active model. Train and activate a model before inference."
                )
            raw_scores = self._result.model.score_samples(valid) if valid else []
            scores = self._result.calibration.transform(raw_scores) if valid else []
            scored = iter(zip(raw_scores, scores))
            results = []
            for values, missing in parsed:
                if missing:
                    results.append(
                        {
                            "score": None,
                            "raw_score": None,
                            "model_id": self._active_id,
                            "features": [],
                            "complete": False,
                            "missing_features": missing,
                            "explanation_method": "unavailable",
                        }
                    )
                else:
                    raw_score, score = next(scored)
                    results.append(
                        {
                            "score": float(score),
                            "raw_score": float(raw_score),
                            "model_id": self._active_id,
                            "complete": True,
                            **self._explainer.top_features(values),
                        }
                    )
            return results
