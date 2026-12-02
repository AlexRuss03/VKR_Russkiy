"""Drift signals request review/candidate training; they never promote a model."""

import math
from collections import deque
from datetime import UTC, datetime

import numpy as np


class DriftMonitor:
    def __init__(self, cooldown_seconds=3600):
        self.cooldown_seconds = max(3600, cooldown_seconds)
        self.last_trained_at = None
        self.samples = deque(maxlen=200)
        try:
            from river.drift import ADWIN

            self.detector = ADWIN()
            self.method = "ADWIN"
        except ImportError:
            self.detector = None
            self.method = "rolling_mean_shift"

    def mark_retrained(self, timestamp=None):
        self.last_trained_at = timestamp or datetime.now(UTC)

    def update(self, score, timestamp=None):
        now = timestamp or datetime.now(UTC)
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("Drift scores must be finite and between zero and one")
        if self.detector is not None:
            self.detector.update(score)
            detected = bool(self.detector.drift_detected)
        else:
            self.samples.append(score)
            detected = False
            if len(self.samples) == self.samples.maxlen:
                values = np.asarray(self.samples)
                before, after = values[:100], values[100:]
                error = float(np.sqrt(np.var(before) / 100 + np.var(after) / 100))
                detected = abs(float(np.mean(after) - np.mean(before))) > max(
                    0.12, 4 * error
                )
        cooldown_elapsed = (
            self.last_trained_at is None
            or (now - self.last_trained_at).total_seconds() >= self.cooldown_seconds
        )
        return {
            "drift_detected": detected,
            "retraining_eligible": detected and cooldown_elapsed,
            "method": self.method,
            "requires_curated_normal_data": True,
            "auto_promote": False,
        }
