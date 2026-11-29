"""Offline policy prototype. Not a trained augmented IF or runtime C4 loader."""

from dataclasses import dataclass
import math

from scripts.augmented_data import fresh


@dataclass(frozen=True)
class PolicyDecision:
    base_score: float
    base_threshold: float
    base_anomaly: bool
    kernel_anomaly: bool
    anomaly: bool
    sensor_detail: str


class CorroboratedPolicy:
    """Preserve base scores; extra kernel evidence cannot clear a base anomaly.

    Thresholds are prospective policy choices, not fitted on opened captures.
    There is intentionally no ban or Redis mutation in this offline prototype.
    """
    def __init__(self, base, *, connections_10s=100, requests_10s=20):
        if any(type(x) is not int or x<1 for x in (connections_10s,requests_10s)):
            raise ValueError('pressure bounds must be positive integers')
        self.base=base
        self.connections_10s=connections_10s
        self.requests_10s=requests_10s

    def score_many(self, rows):
        scores=self.base.score_many(rows)
        result=[]
        for row,score in zip(rows,scores):
            if not math.isfinite(float(score)):raise ValueError('nonfinite base score')
            ready=fresh(row)
            kernel=bool(ready and float(row['ebpf_conn_rate_10s'])>self.connections_10s
                        and float(row['req_10s'])>self.requests_10s)
            base=bool(score<self.base.threshold)
            result.append(PolicyDecision(float(score),float(self.base.threshold),base,kernel,
                                         base or kernel,'fresh' if ready else 'base_fallback'))
        return result
