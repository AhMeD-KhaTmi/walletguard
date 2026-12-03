"""Observe the frozen joint-step-v1 scorer without affecting WAF decisions."""

import hashlib
import io
import json
import math
from pathlib import Path

from scripts.augmented_data import fresh
from waf.scoring_queue import ScoringQueue

MODEL_MANIFEST_SHA256 = "f9a2fe9bbdc540354be965da32d63ed9157892ecb0a25269da0f574997b36b28"


def verified_bytes(path, expected_hash):
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected_hash:
        raise ValueError(f"shadow detector hash mismatch for {path.name}")
    return content


class ShadowDetector:
    def __init__(self, candidate, c3, config):
        options = dict(batch_size=config.scoring_batch_size, wait_ms=config.scoring_batch_wait_ms,
                       capacity=config.scoring_queue_capacity)
        self.candidate = ScoringQueue(candidate, **options)
        self.c3 = ScoringQueue(c3, **options)

    @classmethod
    def load(cls, manifest_path, config):
        import joblib
        import numpy
        import sklearn

        from ml.joint_step_calibration import OneStepCalibratedScorer
        from waf.scoring import Scorer

        path = Path(manifest_path)
        manifest = json.loads(verified_bytes(path, MODEL_MANIFEST_SHA256))
        versions = manifest["software"]
        if (versions["numpy"], versions["scikit-learn"]) != (numpy.__version__, sklearn.__version__):
            raise ValueError("shadow detector NumPy or scikit-learn version mismatch")
        artifact = verified_bytes(path.with_name(manifest["model_file"]), manifest["model_sha256"])
        baseline_path = Path(config.model_path)
        verified_bytes(baseline_path, manifest["c3_sha256"])
        candidate = joblib.load(io.BytesIO(artifact))
        if (not isinstance(candidate, OneStepCalibratedScorer)
                or candidate.threshold != manifest["threshold"]
                or candidate.one_step_threshold != manifest["one_step_threshold"]):
            raise ValueError("shadow detector type or cutoff differs from the freeze")
        return cls(candidate, Scorer(baseline_path), config)

    def _fallback_reason(self, row):
        if row.get("route") != "/chat":
            return "non_chat"
        if row.get("body_truncated") or not row.get("reservation_history_available"):
            return "chat_context_unavailable"
        if row.get("agent_steps") not in self.candidate.scorer.base.scales:
            return "unsupported_agent_steps"
        if not fresh(row):
            return "sensor_unavailable"
        return ""

    @staticmethod
    async def _fields(queue, row, source, reason):
        score = await queue.score(row)
        if not math.isfinite(score):
            raise ValueError("non-finite shadow score")
        return {"shadow_model": source, "shadow_fallback_reason": reason,
                "shadow_score": score, "shadow_flag": int(score < queue.scorer.threshold)}

    async def observe(self, row):
        reason = self._fallback_reason(row)
        if not reason:
            try:
                return await self._fields(self.candidate, row, "joint-step-v1", "")
            except (ValueError, KeyError, TypeError, OverflowError, RuntimeError):
                reason = "candidate_score_unavailable"
        try:
            return await self._fields(self.c3, row, "c3", reason)
        except (ValueError, KeyError, TypeError, OverflowError, RuntimeError):
            return {"shadow_model": "unavailable", "shadow_fallback_reason": reason}

    async def close(self):
        await self.candidate.close()
        await self.c3.close()
