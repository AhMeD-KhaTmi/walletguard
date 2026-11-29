"""Offline chat scorer with a directional IsolationForest on measured features."""

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from scripts.augmented_data import fresh
from waf.features import FEATURE_VERSION

INPUTS = (
    "agent_steps",
    "task_token_budget",
    "prior_requested_tokens_60s",
    "req_10s",
    "ebpf_conn_rate_10s",
)


def _inputs(rows):
    if not rows or any(row.get("route") != "/chat"
                       or str(row.get("feature_version")) != str(FEATURE_VERSION)
                       or not fresh(row) for row in rows):
        raise ValueError("expected measured chat rows with fresh sensor input")
    values = np.array([[row[name] for name in INPUTS] for row in rows], dtype=float)
    if (not np.isfinite(values).all() or (values < 0).any()
            or (values[:, 0] < 1).any() or not np.equal(values, np.floor(values)).all()):
        raise ValueError("expected nonnegative counts and positive whole agent steps")
    return values


def _channels(values):
    _, current, prior, requests, accepts = values.T
    return np.column_stack((current, current + prior, requests, np.maximum(accepts - requests, 0)))


@dataclass(frozen=True)
class ConditionalSpendingScorer:
    forest: IsolationForest
    scales: dict[int, np.ndarray]
    support: np.ndarray
    directional_scores: np.ndarray
    threshold: float

    @staticmethod
    def _intensity(values, scales, *, mask_kernel=False):
        channels = _channels(values)
        normalized = channels / np.array([scales[int(step)] for step in values[:, 0]])
        spending = normalized[:, :2].max(axis=1)
        if mask_kernel:
            return spending
        http_excess = np.maximum(normalized[:, 2] - 1, 0)
        corroborated = np.minimum(http_excess, normalized[:, 3])
        return np.maximum(spending, corroborated)

    @classmethod
    def fit(cls, fitting, calibration):
        """Fit on benign chat observations and calibrate on different run groups."""
        if any(row.get("label") != "benign" for row in (*fitting, *calibration)):
            raise ValueError("fitting and calibration require benign labels")
        requests = [row["request_id"] for row in (*fitting, *calibration)]
        if (not all(requests) or not all(row.get("run_id") for row in (*fitting, *calibration))
                or len(set(requests)) != len(requests)
                or {row["run_id"] for row in fitting} & {row["run_id"] for row in calibration}):
            raise ValueError("fitting and calibration identities overlap or are incomplete")
        fit_values, calibration_values = _inputs(fitting), _inputs(calibration)
        if set(fit_values[:, 0]) != set(calibration_values[:, 0]):
            raise ValueError("agent-step groups must be present in fitting and calibration")
        channels = _channels(fit_values)
        scales = {int(step): np.maximum(1, np.percentile(channels[fit_values[:, 0] == step], 95, axis=0))
                  for step in np.unique(fit_values[:, 0])}
        fitted = np.log1p(cls._intensity(fit_values, scales))
        # Save the observed support as an ordered lookup so more pressure cannot
        # reverse the anomaly direction or plateau beyond the observations.
        forest = IsolationForest(n_estimators=100, random_state=42, n_jobs=1)
        forest.fit(fitted.reshape(-1, 1))
        lower = float(np.median(fitted))
        support = np.unique(np.append(fitted[fitted >= lower], lower))
        scores = np.minimum.accumulate(forest.score_samples(support.reshape(-1, 1)))
        calibration_intensity = np.log1p(cls._intensity(calibration_values, scales))
        threshold = float(np.percentile(cls._score(calibration_intensity, support, scores), .5))
        return cls(forest, scales, support, scores, threshold)

    @staticmethod
    def _score(intensity, support, scores):
        within = np.interp(intensity, support, scores, left=0)
        return within - np.maximum(0, intensity - support[-1])

    def score_many(self, rows, *, mask_kernel=False):
        if not rows:
            return np.empty(0)
        values = _inputs(rows)
        if not set(values[:, 0]) <= self.scales.keys():
            raise ValueError("unknown agent-step group")
        intensity = np.log1p(self._intensity(values, self.scales, mask_kernel=mask_kernel))
        return self._score(intensity, self.support, self.directional_scores)
