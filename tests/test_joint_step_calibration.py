import joblib
import numpy as np
import pytest

from ml.joint_step_calibration import MIN_ONE_STEP_ROWS, OneStepCalibratedScorer


class ScoreFixture:
    threshold = -0.5

    def score_many(self, rows, *, mask_kernel=False):
        key = "masked" if mask_kernel else "score"
        return np.array([row[key] for row in rows])


def test_only_one_step_flags_change_and_mask_uses_the_same_cutoff(tmp_path):
    base = ScoreFixture()
    model = OneStepCalibratedScorer(base, -0.7)
    artifact = tmp_path / "model.joblib"
    joblib.dump(model, artifact)
    model = joblib.load(artifact)
    rows = [
        {"agent_steps": 1, "score": -0.6, "masked": -0.8},
        {"agent_steps": 1, "score": -0.7, "masked": -0.7},
        {"agent_steps": 3, "score": -0.6, "masked": -0.8},
        {"agent_steps": 5, "score": -0.5, "masked": -0.5},
        {"agent_steps": 8, "score": -0.4, "masked": -0.4},
    ]
    assert (model.score_many(rows) < model.threshold).tolist() == [False, False, True, False, False]
    assert (model.score_many(rows, mask_kernel=True) < model.threshold).tolist() == [
        True, False, True, False, False,
    ]


def test_calibration_uses_only_benign_one_step_rows_and_cannot_raise_the_cutoff():
    base = ScoreFixture()
    rows = [
        {"agent_steps": 1, "label": "benign", "request_id": str(i), "score": -0.8}
        for i in range(MIN_ONE_STEP_ROWS)
    ]
    assert OneStepCalibratedScorer.calibrate(base, rows).one_step_threshold == -0.8
    modified = [{**row, "score": -0.4} for row in rows]
    modified.append({"agent_steps": 3, "label": "benign", "request_id": "other", "score": -9})
    assert OneStepCalibratedScorer.calibrate(base, modified).one_step_threshold == base.threshold
    with pytest.raises(ValueError, match="at least"):
        OneStepCalibratedScorer.calibrate(base, rows[:-1])
    with pytest.raises(ValueError, match="unique"):
        OneStepCalibratedScorer.calibrate(base, [*rows, rows[0]])
    with pytest.raises(ValueError, match="benign"):
        OneStepCalibratedScorer.calibrate(base, [*rows, {**rows[0], "label": "attack"}])
