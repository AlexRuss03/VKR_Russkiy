"""Local feature explanations with explicit method and output semantics."""

import importlib.util

import numpy as np

from src.features.extractor import FEATURE_NAMES


class Explainer:
    def __init__(self, result):
        self.result = result
        self.tree_explainer = None
        self._attempted = False
        self.unavailable_reason = None

    def top_features(self, values):
        X = np.asarray(values, dtype=float).reshape(1, -1)
        baseline = self.result.baseline
        scale = np.maximum(
            self.result.baseline_scale, np.maximum(np.abs(baseline) * 0.01, 0.01)
        )
        deviations = (X[0] - baseline) / scale
        contributions = np.abs(deviations)
        method = "baseline_deviation"
        explained_output = "absolute deviation from training median / robust scale; not causal attribution"
        if not self._attempted:
            self._attempted = True
            if (
                self.result.model.algorithm == "isolation_forest"
                and importlib.util.find_spec("shap") is not None
            ):
                try:
                    import shap

                    self.tree_explainer = shap.TreeExplainer(
                        self.result.model.estimator
                    )
                except Exception as exc:  # noqa: BLE001 - optional compiled SHAP failures must not disable inference
                    self.unavailable_reason = (
                        f"Tree SHAP unavailable ({type(exc).__name__})"
                    )
        if self.tree_explainer is not None:
            try:
                # IF's SHAP adapter explains average isolation path length. Negative
                # path-length contributions move toward shorter, anomalous paths.
                shap_values = np.asarray(
                    self.tree_explainer.shap_values(X, check_additivity=True)
                ).reshape(-1)
                if (
                    len(shap_values) != len(FEATURE_NAMES)
                    or not np.isfinite(shap_values).all()
                ):
                    raise ValueError("Unexpected SHAP output shape or nonfinite values")
                contributions = -shap_values
                method = "shap_tree_path_length"
                explained_output = "mean isolation path length; contribution sign reversed toward anomaly"
            except Exception as exc:  # noqa: BLE001 - SHAP runtime failures use a visibly labeled fallback
                self.unavailable_reason = (
                    f"Tree SHAP failed ({type(exc).__name__}); using baseline deviation"
                )
        indexes = np.argsort(-np.abs(contributions), kind="stable")[:3]
        top = [
            {
                "name": FEATURE_NAMES[int(i)],
                "value": float(X[0, i]),
                "baseline": float(baseline[i]),
                "direction": "high"
                if deviations[i] > 0.1
                else "low"
                if deviations[i] < -0.1
                else "typical",
                "contribution": float(contributions[i]),
            }
            for i in indexes
        ]
        return {
            "features": top,
            "explanation_method": method,
            "explained_output": explained_output,
            "explanation_note": self.unavailable_reason,
        }
