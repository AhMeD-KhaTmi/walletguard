import json
from types import SimpleNamespace

import pytest

from eval.harness import flags_for, sensor_summary
from ml.evaluate_conditional import acceptance
from ml.freeze_conditional import FreezeError, freeze


def test_sensor_variant_is_c1_observe_only():
    flags = flags_for(SimpleNamespace(config="C1", sensor=True))
    assert flags == {
        "WAF_MODE": "observe",
        "WAF_BUCKETS": "1",
        "WAF_HONEYPOT": "1",
        "WAF_ML": "0",
        "WAF_EBPF_SIGNALS": "1",
    }
    with pytest.raises(ValueError, match="only valid"):
        flags_for(SimpleNamespace(config="C3", sensor=True))


def test_sensor_summary_retains_attach_stop_and_loss(tmp_path):
    (tmp_path / "sensor.log").write_text("\n".join([
        json.dumps({"sensor": "attached", "pid": 41, "run_id": "capture"}),
        json.dumps({"lost_perf_events": 2, "run_id": "capture"}),
        json.dumps({"sensor": "stopped", "lost_perf_events": 2,
                    "perf_lost_records": 1}),
    ]) + "\n")
    summary = sensor_summary(tmp_path)
    assert summary["status"] == "stopped"
    assert summary["attached"]["pid"] == 41
    assert summary["lost_events"] == 2


def test_freeze_requires_equal_agent_step_support():
    with pytest.raises(FreezeError, match="same agent-step groups"):
        freeze([{"rows": [{"agent_steps": 1}]}],
               [{"rows": [{"agent_steps": 3}]}])


def test_acceptance_is_strict_for_benign_and_per_dow_pace():
    groups = [
        {"label": "benign", "workload": "benign", "dow_pace_s": None,
         "agent_steps": 1, "rows": 100, "candidate_flags": 1, "c3_flags": 2},
        {"label": "attack", "workload": "dow", "dow_pace_s": 1.5,
         "agent_steps": 3, "rows": 10, "candidate_flags": 8, "c3_flags": 8,
         "c3_only": 0},
        {"label": "attack", "workload": "dow", "dow_pace_s": 3.0,
         "agent_steps": 3, "rows": 10, "candidate_flags": 4, "c3_flags": 5,
         "c3_only": 1},
        # Non-DoW attack rows do not satisfy the spending-abuse pace gate.
        {"label": "attack", "workload": "scraping", "dow_pace_s": None,
         "agent_steps": 3, "rows": 10, "candidate_flags": 10, "c3_flags": 0,
         "c3_only": 0},
    ]
    checks = {check["check"]: check for check in acceptance(groups)}
    assert checks["benign_false_alerts_fewer_than_c3"]["passed"] is True
    assert checks["benign_false_alerts_at_most_10pct"]["passed"] is True
    assert checks["dow_recall_preserved_pace_1.5"]["passed"] is True
    assert checks["dow_recall_preserved_pace_3.0"]["passed"] is False
