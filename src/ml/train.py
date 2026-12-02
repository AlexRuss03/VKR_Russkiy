"""Chronological training and deterministic, honestly labeled synthetic evaluation."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
from sklearn.metrics import f1_score, precision_score, recall_score

from src.common.contracts import FeatureWindow
from src.features.extractor import FEATURE_NAMES

from .model import AnomalyModel, ScoreCalibration


def demo_features(attack: bool = False, seed: int = 0) -> dict[str, float]:
    """Generate synthetic feature vectors, not measurements from a real network.

    Counts and packet fractions are internally consistent. Multiple attack
    families vary rate, protocol concentration, prefix diversity and bursts.
    This convenient demonstration distribution is never claimed as live data.
    """
    rng = np.random.default_rng(seed)
    count = int(rng.lognormal(np.log(620), 0.20))
    n_sources = int(rng.integers(12, 35))
    prefixes = min(n_sources, int(rng.integers(4, 12)))
    ratios = rng.dirichlet([40, 16, 4])
    syn = float(rng.uniform(0.035, 0.14))
    ndp = int(rng.integers(0, 6))
    ext = float(rng.uniform(0.002, 0.03))
    fragments = int(rng.integers(0, 4))
    peak = float(rng.uniform(1.05, 1.35))
    cv = float(rng.uniform(0.7, 1.25))
    average_size = float(rng.uniform(550, 900))
    ports = int(rng.integers(8, 28))
    echo = float(rng.uniform(0.35, 0.80))
    if attack:
        family = seed % 4
        count = int(rng.integers(7000, 55000))
        n_sources = int(rng.integers(80, 500))
        prefixes = int(rng.integers(24, min(n_sources, 120)))
        peak = float(rng.uniform(2.2, 4.8))
        cv = float(rng.uniform(2.0, 5.5))
        average_size = float(rng.uniform(64, 180))
        if family == 0:
            ratios, syn, ports = np.array([0.97, 0.02, 0.01]), 0.95, 1
        elif family == 1:
            ratios, echo = np.array([0.01, 0.01, 0.98]), 0.98
        elif family == 2:
            ratios, ndp, echo = np.array([0.01, 0.01, 0.98]), int(count * 0.85), 0.02
        else:
            ratios, ext, fragments = (
                np.array([0.02, 0.97, 0.01]),
                0.85,
                int(count * 0.7),
            )
    flows = min(count, n_sources * int(rng.integers(1, 3)))
    values = [
        flows,
        count,
        count * average_size,
        average_size,
        float(rng.uniform(0.3, 3.5) if not attack else rng.uniform(0.01, 0.2)),
        n_sources,
        max(0.0, float(np.log2(prefixes) - rng.uniform(0, 0.4))),
        prefixes,
        *ratios,
        syn,
        ports,
        echo,
        ndp,
        ext,
        fragments,
        peak,
        cv,
    ]
    return dict(zip(FEATURE_NAMES, map(float, values), strict=True))


def demo_windows() -> list[FeatureWindow]:
    windows = []
    origin = datetime(2025, 1, 1, tzinfo=UTC)
    # 400 normal train, 160 normal calibration, 120 mixed validation, 120 mixed test.
    for index in range(800):
        attack = index >= 560 and index % 2 == 1
        start = origin + timedelta(seconds=5 * index)
        # Rotate all four attack families rather than binding family to label parity.
        seed = index * 1009 + (index // 2)
        windows.append(
            FeatureWindow(
                id=f"synthetic-{index}",
                start=start,
                end=start + timedelta(seconds=5),
                features=demo_features(attack, seed),
                label="attack" if attack else "normal",
                mode="demo",
            )
        )
    return windows


@dataclass
class TrainingResult:
    model: AnomalyModel
    calibration: ScoreCalibration
    baseline: np.ndarray
    baseline_scale: np.ndarray
    background: np.ndarray
    metrics: dict[str, Any]


def _matrix(windows):
    return np.asarray(
        [[w.features[name] for name in FEATURE_NAMES] for w in windows], dtype=float
    )


def _metrics(model, calibration, windows):
    if not windows:
        return {
            "f1": None,
            "precision": None,
            "recall": None,
            "fpr": None,
            "windows": 0,
        }
    actual = np.asarray([w.label == "attack" for w in windows])
    predicted = calibration.transform(model.score_samples(_matrix(windows))) > 0.72
    normal = ~actual
    mixed = bool(actual.any() and normal.any())
    return {
        "f1": float(f1_score(actual, predicted, zero_division=0)) if mixed else None,
        "precision": float(precision_score(actual, predicted, zero_division=0))
        if mixed
        else None,
        "recall": float(recall_score(actual, predicted, zero_division=0))
        if actual.any()
        else None,
        "fpr": float(np.mean(predicted[normal])) if normal.any() else None,
        "windows": len(windows),
        "normal_windows": int(normal.sum()),
        "attack_windows": int(actual.sum()),
    }


def chronological_train(
    windows: list[FeatureWindow], algorithm="isolation_forest", optimize_trials=0
) -> TrainingResult:
    """Split by time, fit only known normal data; never treat unlabeled data as normal.

    A 50/20/15/15 chronological split leaves the final test partition untouched.
    Calibration uses only known normal windows. Unknown labels are excluded.
    Optional Optuna tuning uses mixed validation only and is absent from startup.
    """
    if len(windows) < 80:
        raise ValueError("Training requires at least 80 complete, labeled windows")
    ordered = sorted(windows, key=lambda w: w.start)
    profiles = {w.profile for w in ordered}
    if profiles != {"packet-v1"}:
        raise ValueError("Training requires the packet-v1 telemetry profile")
    if len({w.start for w in ordered}) != len(ordered):
        raise ValueError(
            "Use one sensor/interface per training run; duplicate window timestamps are ambiguous"
        )
    if len({(w.sensor, w.interface) for w in ordered}) != 1:
        raise ValueError("Training must use one sensor/interface scope")
    if len({w.mode for w in ordered}) != 1:
        raise ValueError("Training must not mix demo and live windows")
    for window in ordered:
        if not window.complete or any(
            window.features.get(n) is None for n in FEATURE_NAMES
        ):
            raise ValueError("Training cannot include incomplete feature windows")
        if not np.isfinite([window.features[n] for n in FEATURE_NAMES]).all():
            raise ValueError("Training features must be finite")
    a, b, c = (
        int(len(ordered) * 0.50),
        int(len(ordered) * 0.70),
        int(len(ordered) * 0.85),
    )
    train = [w for w in ordered[:a] if w.label == "normal"]
    calibration_windows = [w for w in ordered[a:b] if w.label == "normal"]
    validation = [w for w in ordered[b:c] if w.label in ("normal", "attack")]
    test = [w for w in ordered[c:] if w.label in ("normal", "attack")]
    if len(train) < 30 or len(calibration_windows) < 10:
        raise ValueError(
            "Need at least 30 confirmed-normal training and 10 normal calibration windows"
        )
    X, Xcal = _matrix(train), _matrix(calibration_windows)
    parameters = {}
    tuning = "disabled"
    if optimize_trials:
        if algorithm != "isolation_forest":
            raise ValueError("Optuna tuning currently supports Isolation Forest only")
        if {w.label for w in validation} != {"normal", "attack"}:
            raise ValueError(
                "F1 optimization requires independently labeled mixed validation windows"
            )
        try:
            import optuna
        except ImportError as exc:
            raise RuntimeError(
                "Install the research extra to enable Optuna tuning"
            ) from exc

        def objective(trial):
            params = {
                "n_estimators": trial.suggest_int("n_estimators", 64, 192, step=32),
                "max_samples": trial.suggest_categorical("max_samples", [64, 128, 256]),
            }
            candidate = AnomalyModel(algorithm, **params).fit(X)
            calibrator = ScoreCalibration().fit(candidate.score_samples(Xcal))
            return _metrics(candidate, calibrator, validation)["f1"]

        study = optuna.create_study(
            direction="maximize", sampler=optuna.samplers.TPESampler(seed=42)
        )
        study.optimize(objective, n_trials=int(optimize_trials))
        parameters = study.best_params
        tuning = f"Optuna {int(optimize_trials)} trials on validation F1"
    model = AnomalyModel(algorithm, **parameters).fit(X)
    calibration = ScoreCalibration().fit(model.score_samples(Xcal))
    median = np.median(X, axis=0)
    robust_scale = np.maximum(
        np.quantile(X, 0.75, axis=0) - np.quantile(X, 0.25, axis=0), 1e-8
    )
    metrics = {
        **_metrics(model, calibration, test),
        "validation": _metrics(model, calibration, validation),
        "training_windows": len(train),
        "calibration_windows": len(calibration_windows),
        "training_start": train[0].start.isoformat(),
        "training_end": train[-1].end.isoformat(),
        "test_start": ordered[c].start.isoformat(),
        "test_end": ordered[-1].end.isoformat(),
        "threshold": 0.72,
        "target_fpr": 0.01,
        "tuning": tuning,
        "seed": 42,
        "training_mode": str(ordered[0].mode),
        "sensor": ordered[0].sensor,
        "interface": ordered[0].interface,
        "evaluation_note": "Metrics measure only the labeled held-out chronological test partition.",
    }
    return TrainingResult(
        model, calibration, median, robust_scale, X[:100].copy(), metrics
    )
