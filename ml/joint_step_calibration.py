"""Use a separate one-step cutoff with the frozen joint detector."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

import numpy as np

if TYPE_CHECKING:
    from ml.joint_spending import JointSpendingScorer

CALIBRATION_PERCENTILE = 0.5
MIN_ONE_STEP_ROWS = 200


@dataclass(frozen=True)
class OneStepCalibratedScorer:
    base: JointSpendingScorer
    one_step_threshold: float
    threshold: ClassVar[float] = 0.0

    @classmethod
    def calibrate(cls, base, rows):
        if any(row.get("label") != "benign" for row in rows):
            raise ValueError("one-step calibration requires benign rows")
        request_ids = [row.get("request_id") for row in rows]
        if not all(request_ids) or len(request_ids) != len(set(request_ids)):
            raise ValueError("calibration request IDs must be present and unique")
        one_step = [row for row in rows if float(row["agent_steps"]) == 1]
        if len(one_step) < MIN_ONE_STEP_ROWS:
            raise ValueError(f"calibration requires at least {MIN_ONE_STEP_ROWS} one-step rows")
        scores = base.score_many(one_step)
        if not np.isfinite(scores).all():
            raise ValueError("calibration scores must be finite")
        cutoff = min(base.threshold, float(np.percentile(scores, CALIBRATION_PERCENTILE)))
        return cls(base, cutoff)

    def score_many(self, rows, *, mask_kernel=False):
        scores = self.base.score_many(rows, mask_kernel=mask_kernel)
        cutoffs = np.array([
            self.one_step_threshold if float(row["agent_steps"]) == 1 else self.base.threshold
            for row in rows
        ])
        return scores - cutoffs
