import joblib
import numpy as np
import pytest

from ml.joint_spending import JointSpendingScorer
from test_conditional_spending import observation


def benign_rows(run):
    return [
        observation(run, index, cost=100 + index % 10 * 10, accepts=index // 10)
        for index in range(100)
    ]


def test_joint_forest_learns_connection_input_and_ablation_preserves_spending(tmp_path):
    model = JointSpendingScorer.fit(benign_rows("fit"), benign_rows("cal"))
    model_file = tmp_path / "model.joblib"
    joblib.dump(model, model_file)
    model = joblib.load(model_file)
    assert model.forest.n_features_in_ == 2

    rows = [observation("probe", n, cost=160, accepts=n) for n in range(10)]
    scores = model.score_many(rows)
    masked = model.score_many(rows, mask_kernel=True)
    assert np.unique(masked).size == 1
    assert scores[0] == masked[0]
    assert np.any(scores[5:] != masked[5:])

    expensive = [observation("probe", n, cost=cost, accepts=0)
                 for n, cost in enumerate((1000, 2000))]
    assert model.score_many(expensive, mask_kernel=True)[1] < model.threshold
    assert np.all(np.diff(model.score_many(expensive, mask_kernel=True)) < 0)


def test_joint_fit_rejects_inert_transport_and_overlapping_splits():
    fitting = benign_rows("fit")
    calibration = benign_rows("cal")
    with pytest.raises(ValueError, match="variation on both"):
        JointSpendingScorer.fit([{**row, "ebpf_conn_rate_10s": 0} for row in fitting],
                                calibration)
    with pytest.raises(ValueError, match="overlap"):
        JointSpendingScorer.fit(fitting, fitting)


def test_joint_score_requires_fresh_sensor_and_supported_step():
    model = JointSpendingScorer.fit(benign_rows("fit"), benign_rows("cal"))
    row = observation("probe", 0)
    for mask in (False, True):
        with pytest.raises(ValueError, match="fresh"):
            model.score_many([{**row, "sensor_status": "unavailable"}], mask_kernel=mask)
    with pytest.raises(ValueError, match="unknown agent-step"):
        model.score_many([{**row, "agent_steps": 3}])
