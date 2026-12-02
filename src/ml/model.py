"""Common normality-score interface for supported scikit-learn estimators."""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import RobustScaler
from sklearn.svm import OneClassSVM

ALGORITHMS = ("isolation_forest", "one_class_svm", "ensemble")


class AnomalyModel:
    """All score_samples values are higher for normal observations."""

    def __init__(self, algorithm="isolation_forest", seed=42, **parameters):
        if algorithm not in ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        self.algorithm = algorithm
        self.seed = seed
        self.parameters = parameters

    def fit(self, X):
        X = np.asarray(X, dtype=float)
        if self.algorithm == "isolation_forest":
            self.estimator = IsolationForest(
                n_estimators=self.parameters.get("n_estimators", 96),
                max_samples=self.parameters.get("max_samples", "auto"),
                contamination=self.parameters.get("contamination", "auto"),
                random_state=self.seed,
                n_jobs=1,
            ).fit(X)
        elif self.algorithm == "one_class_svm":
            self.estimator = make_pipeline(
                RobustScaler(),
                OneClassSVM(nu=self.parameters.get("nu", 0.02), gamma="scale"),
            ).fit(X)
        else:
            self.members = [
                AnomalyModel(name, self.seed).fit(X) for name in ALGORITHMS[:2]
            ]
            scores = np.column_stack([m.score_samples(X) for m in self.members])
            self.member_location = np.median(scores, axis=0)
            self.member_scale = np.maximum(np.std(scores, axis=0), 1e-8)
        self.raw_threshold = float(np.quantile(self.score_samples(X), 0.01))
        return self

    def score_samples(self, X):
        X = np.asarray(X, dtype=float)
        if self.algorithm == "ensemble":
            raw = np.column_stack([m.score_samples(X) for m in self.members])
            return np.mean((raw - self.member_location) / self.member_scale, axis=1)
        return self.estimator.score_samples(X)

    def predict(self, X):
        return np.where(self.score_samples(X) < self.raw_threshold, -1, 1)


class ScoreCalibration:
    """Monotone 0..1 severity mapping; 0.72 is the normal calibration 99th percentile.

    This is a score, not a probability of maliciousness. The upper tail uses
    a smooth exponential to retain ordering above the normal-data range.
    """

    def fit(self, raw_normal_scores):
        anomalous = -np.asarray(raw_normal_scores, dtype=float)
        self.lower = float(np.quantile(anomalous, 0.01))
        self.threshold = float(np.quantile(anomalous, 0.99))
        self.scale = max(self.threshold - self.lower, float(np.std(anomalous)), 1e-8)
        return self

    def transform(self, raw_scores):
        anomaly = -np.asarray(raw_scores, dtype=float)
        lower = 0.72 * np.clip(
            (anomaly - self.lower) / max(self.threshold - self.lower, 1e-8), 0, 1
        )
        upper = 0.72 + 0.28 * (
            1 - np.exp(-np.maximum(anomaly - self.threshold, 0) / self.scale)
        )
        return np.where(anomaly > self.threshold, upper, lower)
