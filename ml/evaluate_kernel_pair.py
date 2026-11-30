"""Evaluate a predeclared real-sensor TCP diagnostic without fitting or retuning.

The two C1 captures contain the same HTTP journey. One reuses connections;
the other makes three extra real TCP connects before each chat. A flag change
under masking on a matched churn row is a candidate kernel contribution, not
an enforcement or C4 acceptance claim.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from statistics import mean

from eval.compute_metrics import read_attempts
from ml.evaluate_conditional import (C3_DEFAULT, ROOT, Scorer, load_test_run,
                                     sha256_file, verify_frozen)


def score_run(model, c3, run_dir: Path, run_id: str, style: str) -> tuple[dict, dict]:
    run = load_test_run(run_dir.parent, run_id)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("journey") != "kernel-pair-v1"
            or manifest.get("journey_connection_style") != style
            or manifest.get("kernel_probes", {}).get("status") != "ok"):
        raise ValueError(f"{run_id}: wrong or invalid controlled journey")
    attempts = {a["request_id"]: a for a in read_attempts(run_dir)
                if a.get("phase") == "measured" and a.get("route") == "/chat"}
    rows = run["rows"]
    normal = model.score_many(rows)
    masked = model.score_many(rows, mask_kernel=True)
    baseline = c3.score_many(rows)
    keyed: dict[tuple, dict] = {}
    for row, score, without, c3_score in zip(rows, normal, masked, baseline):
        attempt = attempts[row["request_id"]]
        key = (row["ip"], int(attempt["user_index"]))
        keyed.setdefault(key, []).append({
            "request_id": row["request_id"],
            "started_ms": int(attempt["started_ms"]),
            "context": (int(row["agent_steps"]), int(row["task_token_budget"]),
                        int(row["prior_requested_tokens_60s"]), int(row["req_10s"])),
            "kernel_connections_10s": int(row["ebpf_conn_rate_10s"]),
            "score": float(score), "masked_score": float(without),
            "c3_score": float(c3_score),
            "flag": bool(score < model.threshold),
            "masked_flag": bool(without < model.threshold),
            "c3_flag": bool(c3_score < c3.threshold),
        })
    output = {}
    for key, values in keyed.items():
        values.sort(key=lambda row: (row["started_ms"], row["request_id"]))
        for index, value in enumerate(values):
            output[(*key, index)] = value
    changed = [value for value in output.values()
               if value["flag"] != value["masked_flag"]]
    deltas = [value["score"] - value["masked_score"] for value in output.values()]
    summary = {
        "run_id": run_id, "style": style, "rows": len(output),
        "join_quality": run["quality"],
        "kernel_probes": manifest["kernel_probes"],
        "candidate_flags": sum(value["flag"] for value in output.values()),
        "masked_flags": sum(value["masked_flag"] for value in output.values()),
        "c3_flags": sum(value["c3_flag"] for value in output.values()),
        "changed_flag_count": len(changed),
        "changed_score_count": sum(delta < -1e-12 for delta in deltas),
        "mean_score_delta_all_rows": mean(deltas) if deltas else None,
        "mean_connections_10s": (
            mean(value["kernel_connections_10s"] for value in output.values())
            if output else None),
        "changed_request_ids": [value["request_id"] for value in changed],
    }
    return output, summary


def compare_context(control: dict, churn: dict) -> dict:
    control_keys, churn_keys = set(control), set(churn)
    common = control_keys & churn_keys
    mismatched = [key for key in sorted(common)
                  if control[key]["context"] != churn[key]["context"]]
    return {
        "matched_rows": len(common),
        "unpaired_control_rows": len(control_keys - churn_keys),
        "unpaired_churn_rows": len(churn_keys - control_keys),
        "different_http_or_reservation_context_rows": len(mismatched),
        "controlled": (control_keys == churn_keys and not mismatched
                       and bool(common)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--control", default="conditional-kernel-keepalive-r1")
    parser.add_argument("--churn", default="conditional-kernel-churn-r1")
    parser.add_argument("--model", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.json")
    parser.add_argument("--c3-model", type=Path, default=C3_DEFAULT)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--allow-revision-mismatch", action="store_true")
    args = parser.parse_args()
    if args.out.exists():
        raise ValueError(f"refusing to overwrite {args.out}")
    frozen = verify_frozen(args.model.resolve(), args.manifest.resolve(),
                           args.allow_revision_mismatch)
    c3 = Scorer(args.c3_model.resolve())
    runs_dir = args.runs.resolve()
    control, control_summary = score_run(
        frozen["model"], c3, runs_dir / args.control, args.control, "keepalive")
    churn, churn_summary = score_run(
        frozen["model"], c3, runs_dir / args.churn, args.churn, "churn")
    pairing = compare_context(control, churn)
    report = {
        "schema": "p20-conditional-kernel-pair",
        "schema_version": 1,
        "model_sha256": frozen["manifest"]["model_sha256"],
        "frozen_revision": frozen["manifest"]["code_revision"],
        "scoring_revision": frozen["revision"],
        "revision_mismatch_explicit": args.allow_revision_mismatch,
        "c3_sha256": sha256_file(args.c3_model.resolve()),
        "control": control_summary,
        "churn": churn_summary,
        "pairing": pairing,
        "qualifying_flag_flip_observed": (
            pairing["controlled"]
            and churn_summary["changed_flag_count"] > 0
            and control_summary["changed_flag_count"] == 0),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}; controlled={pairing['controlled']}, "
          f"churn flag flips={churn_summary['changed_flag_count']}, "
          f"control flag flips={control_summary['changed_flag_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
