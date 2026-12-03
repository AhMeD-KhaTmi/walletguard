"""Verify the benign Ubuntu shadow-scoring run against its saved evidence."""

import argparse
import json
import math
from pathlib import Path

from eval.compute_metrics import read_attempts
from ml.evaluate_conditional import load_test_run, read_jsonl
from ml.reservation_history import reservation_history
from waf.config import Config
from waf.shadow_detector import ShadowDetector


def check(run_dir, shadow):
    run = load_test_run(run_dir.parent, run_dir.name)
    if run["workload"] != "benign":
        raise ValueError("shadow smoke requires the benign journey")
    health = json.loads((run_dir / "health.json").read_text())
    controls = health["controls"]
    if (health["waf_mode"] != "observe" or any(controls.values())
            or not health["sensor"]["collection_enabled"]):
        raise ValueError("expected sensor-backed observe mode with enforcement disabled")
    features = read_jsonl(run_dir / "features.jsonl")
    history = reservation_history(features)
    by_id = {row["request_id"]: row for row in features}
    measured = [row for row in read_attempts(run_dir) if row["phase"] == "measured"]
    if not measured or any(row["outcome"] != "success" for row in measured):
        raise ValueError("benign client outcomes must be complete and successful")
    rows = [by_id[attempt["request_id"]] for attempt in measured]
    for attempt, row in zip(measured, rows, strict=True):
        if (attempt["route"], attempt["ip"]) != (row["route"], row["ip"]):
            raise ValueError("client and shadow telemetry identity differs")
        for key in ("agent_steps", "reservation_history_available", "body_truncated"):
            if key in row:
                row[key] = int(row[key])

    # The harness clears the feature stream after warm-up. The worker retains
    # its causal state, so compare offline history after that window expires.
    full_archive_ms = min(int(row["ts_ms"]) for row in features) + 60_000
    count = {"joint_step_rows": 0, "nonchat_c3_rows": 0, "chat_context_fallback_rows": 0,
             "history_parity_rows": 0, "decision_mismatches": 0}
    for row in rows:
        reason = shadow._fallback_reason(row)
        scorer = shadow.candidate.scorer if not reason else shadow.c3.scorer
        expected_model = "joint-step-v1" if not reason else "c3"
        score = float(scorer.score_many([row])[0])
        if (row.get("shadow_model") != expected_model
                or row.get("shadow_fallback_reason") != reason
                or not math.isclose(float(row["shadow_score"]), score, abs_tol=1e-9)
                or int(row["shadow_flag"]) != int(score < scorer.threshold)):
            count["decision_mismatches"] += 1
        if not reason:
            count["joint_step_rows"] += 1
        elif reason == "non_chat":
            count["nonchat_c3_rows"] += 1
        else:
            count["chat_context_fallback_rows"] += 1
        if (row["route"] == "/chat" and int(row["ts_ms"]) >= full_archive_ms
                and row.get("reservation_history_available")):
            count["history_parity_rows"] += 1
            if (int(row["prior_requested_tokens_60s"])
                    != history[row["request_id"]]["prior_requested_tokens_60s"]):
                raise ValueError("live and offline reservation history differ")
    passed = (count["decision_mismatches"] == 0 and count["joint_step_rows"] > 0
              and count["nonchat_c3_rows"] > 0 and count["history_parity_rows"] > 0)
    return {**count, "run_id": run_dir.name, "observe_mode": True, "enforcement_enabled": False,
            "measured_benign_requests": len(measured), "shadow_smoke_passed": passed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("model_manifest", type=Path)
    args = parser.parse_args()
    output = args.run / "shadow-smoke-report.json"
    if output.exists():
        raise ValueError("shadow smoke report already exists")
    report = check(args.run, ShadowDetector.load(args.model_manifest, Config()))
    with output.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(json.dumps(report, indent=2))
    print(f"REPORT {output}")
    return 0 if report["shadow_smoke_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
