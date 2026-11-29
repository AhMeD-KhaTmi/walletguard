import numpy as np
import pytest

from ml.conditional_spending import ConditionalSpendingScorer
from waf.features import FEATURE_VERSION, FEATURES_EBPF


def observation(run, index, *, steps=2, cost=100, prior=0, accepts=1, requests=1):
    return {
        **dict.fromkeys(FEATURES_EBPF, 0),
        "request_id": f"{run}-{index}", "run_id": run, "label": "benign",
        "route": "/chat", "feature_version": FEATURE_VERSION, "sensor_status": "fresh",
        "sensor_ip_age_ms": 50, "sensor_host_age_ms": 50, "agent_steps": steps,
        "task_token_budget": cost, "prior_requested_tokens_60s": prior,
        "req_10s": requests, "ebpf_conn_rate_10s": accepts,
        "ebpf_ip_available": 1, "ebpf_host_available": 1,
    }


def split(run):
    return [observation(run, index, cost=100 + 10 * index, prior=10 * index)
            for index in range(12)]


def test_prior_and_current_reservations_preserve_anomaly_direction():
    model = ConditionalSpendingScorer.fit(split("fit"), split("calibration"))
    for field in ("task_token_budget", "prior_requested_tokens_60s"):
        probe = observation("probe", 0)
        scores = model.score_many([{**probe, field: value}
                                    for value in (100, 200, 400, 800, 1600)])
        assert (np.diff(scores) <= 0).all()
        assert scores[-1] < scores[-2] < model.threshold


def test_connection_measurement_requires_http_corroboration():
    model = ConditionalSpendingScorer.fit(split("fit"), split("calibration"))
    rows = [observation("probe", 0, accepts=25, requests=1),
            observation("probe", 1, accepts=25, requests=10),
            observation("probe", 2, accepts=10, requests=10)]
    scores = model.score_many(rows)
    masked = model.score_many(rows, mask_kernel=True)
    assert scores[0] == masked[0]
    assert scores[1] < masked[1]
    assert scores[2] == masked[2]


def test_rejects_overlapping_groups_and_unknown_context():
    fitting, calibration = split("fit"), split("calibration")
    with pytest.raises(ValueError, match="overlap"):
        ConditionalSpendingScorer.fit(fitting, fitting)
    with pytest.raises(ValueError, match="agent-step groups"):
        ConditionalSpendingScorer.fit(fitting, [{**row, "agent_steps": 3} for row in calibration])
    model = ConditionalSpendingScorer.fit(fitting, calibration)
    with pytest.raises(ValueError, match="unknown agent-step"):
        model.score_many([observation("probe", 0, steps=3)])
    with pytest.raises(ValueError, match="fresh"):
        model.score_many([{**observation("probe", 0), "sensor_status": "unavailable"}])
