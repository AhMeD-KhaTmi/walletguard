"""Offline chat candidate with separate spending and connection inputs."""

from dataclasses import dataclass
import numpy as np
from sklearn.ensemble import IsolationForest

from ml.conditional_spending import _inputs

MODEL_FEATURES = ("reservation_pressure", "accepted_connection_pressure")
TRANSFORM = "joint-spending-transport-v1"


def _channels(values):
    _, current, prior, _, accepts = values.T
    return np.column_stack((current, current + prior, accepts))


@dataclass(frozen=True)
class JointSpendingScorer:
    forest: IsolationForest
    scales: dict[int, np.ndarray]
    floors: dict[int, np.ndarray]
    spending_ceiling: float
    threshold: float

    @staticmethod
    def _pressure(values, scales):
        normalized = _channels(values) / np.array([scales[int(step)] for step in values[:, 0]])
        return np.column_stack((normalized[:, :2].max(axis=1), normalized[:, 2]))

    @classmethod
    def _coordinates(cls, values, scales, floors, *, mask_kernel=False):
        pressure = cls._pressure(values, scales)
        floor = np.array([floors[int(step)] for step in values[:, 0]])
        coordinates = np.log1p(np.maximum(pressure, floor))
        if mask_kernel:
            coordinates[:, 1] = np.log1p(floor[:, 1])
        return coordinates

    @classmethod
    def fit(cls, fitting, calibration):
        """Fit a joint forest on benign rows and calibrate on disjoint runs."""
        rows = [*fitting, *calibration]
        if any(row.get("label") != "benign" for row in rows):
            raise ValueError("fitting and calibration require benign labels")
        ids = [row.get("request_id") for row in rows]
        fit_runs = {row.get("run_id") for row in fitting}
        calibration_runs = {row.get("run_id") for row in calibration}
        if (not all(ids) or len(ids) != len(set(ids)) or fit_runs & calibration_runs
                or not all(fit_runs | calibration_runs)):
            raise ValueError("fitting and calibration identities overlap or are incomplete")

        fit_values = _inputs(fitting)
        calibration_values = _inputs(calibration)
        steps = {int(step) for step in fit_values[:, 0]}
        if steps != set(calibration_values[:, 0]):
            raise ValueError("agent-step groups must be present in fitting and calibration")
        scales = {}
        floors = {}
        for step in steps:
            selected = fit_values[fit_values[:, 0] == step]
            scales[step] = np.maximum(1, np.percentile(_channels(selected), 95, axis=0))
            floors[step] = np.median(cls._pressure(selected, scales), axis=0)
        fitted = cls._coordinates(fit_values, scales, floors)
        if (np.ptp(fitted, axis=0) == 0).any():
            raise ValueError("fitting requires variation on both model inputs")

        forest = IsolationForest(n_estimators=100, random_state=42, n_jobs=1)
        forest.fit(fitted)
        spending_ceiling = float(fitted[:, 0].max())
        calibrated = cls._coordinates(calibration_values, scales, floors)
        threshold = float(np.percentile(cls._score(forest, calibrated, spending_ceiling), 0.5))
        return cls(forest, scales, floors, spending_ceiling, threshold)

    @staticmethod
    def _score(forest, coordinates, spending_ceiling):
        # Trees saturate beyond their fitted splits. Extend only the spending
        # tail, so no hand-written kernel penalty can satisfy the ablation.
        spending_tail = np.maximum(0, coordinates[:, 0] - spending_ceiling)
        return forest.score_samples(coordinates) - spending_tail

    def score_many(self, rows, *, mask_kernel=False):
        if not rows:
            return np.empty(0)
        values = _inputs(rows)
        if not set(values[:, 0]) <= self.scales.keys():
            raise ValueError("unknown agent-step group")
        coordinates = self._coordinates(values, self.scales, self.floors, mask_kernel=mask_kernel)
        return self._score(self.forest, coordinates, self.spending_ceiling)
