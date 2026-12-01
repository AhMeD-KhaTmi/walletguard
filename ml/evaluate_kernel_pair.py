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
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval.compute_metrics import read_attempts
from ml.evaluate_conditional import (C3_DEFAULT, ROOT, Scorer, load_test_run,
                                     sha256_file, verify_frozen)


def score_run(model, c3, run_dir: Path, run_id: str, style: str,
              journey: str = "kernel-pair-v1") -> tuple[dict, dict]:
    run = load_test_run(run_dir.parent, run_id)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("journey") != journey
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
    first_by_source = {}
    for (ip, _, _), value in output.items():
        first_by_source[ip] = min(first_by_source.get(ip, value["started_ms"]),
                                  value["started_ms"])
    for (ip, _, _), value in output.items():
        value["relative_ms"] = value["started_ms"] - first_by_source[ip]
        value["relative_window_10s"] = value["relative_ms"] // 10000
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
        "changed_score_count": sum(abs(delta) > 1e-12 for delta in deltas),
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
    # Per-source, aligned relative windows are diagnostic, not interchangeable
    # with a global mean that could be driven by a different client IP.
    windows = {}
    for key in sorted(common):
        base, probe = control[key], churn[key]
        if "relative_window_10s" not in base or "relative_window_10s" not in probe:
            continue
        if base["relative_window_10s"] != probe["relative_window_10s"]:
            continue
        bucket = windows.setdefault((key[0], base["relative_window_10s"]), {
            "ip": key[0], "relative_window_10s": base["relative_window_10s"],
            "rows": 0, "control_connections_10s": 0, "churn_connections_10s": 0,
        })
        bucket["rows"] += 1
        bucket["control_connections_10s"] += base["kernel_connections_10s"]
        bucket["churn_connections_10s"] += probe["kernel_connections_10s"]
    per_source_windows = list(windows.values())
    for window in per_source_windows:
        count = window["rows"]
        for name in ("control_connections_10s", "churn_connections_10s"):
            window[name] = window[name] / count if count else None
    shifted = [key for key in common
               if control[key].get("relative_window_10s")
               != churn[key].get("relative_window_10s")]
    uplift_on_changed = [key for key in common
                         if churn[key].get("flag") != churn[key].get("masked_flag")
                         and churn[key].get("kernel_connections_10s", 0)
                         > control[key].get("kernel_connections_10s", 0)]
    return {
        "matched_rows": len(common),
        "unpaired_control_rows": len(control_keys - churn_keys),
        "unpaired_churn_rows": len(churn_keys - control_keys),
        "different_http_or_reservation_context_rows": len(mismatched),
        "different_relative_10s_window_rows": len(shifted),
        "per_source_relative_10s_windows": per_source_windows,
        "churn_mask_flag_changes_with_measured_connection_uplift": len(uplift_on_changed),
        "controlled": (control_keys == churn_keys and not mismatched
                       and not shifted and bool(common)),
    }


def verify_v3_capture(args, frozen: dict) -> str:
    """Bind v3 scoring to the completed, predeclared cohort and its capture revision."""
    from scripts import collect_conditional_v2d_extra as collector

    group = "kernel-v3"
    collector.validate_matrix(group)
    root = collector.OUTPUT_ROOTS[group]
    jobs = collector.expected_runs(group)
    revision = frozen["revision"]
    metadata = frozen["manifest"]
    if (args.runs.resolve() != (root / "runs").resolve()
            or (args.control, args.churn) != tuple(job["run_id"] for job in jobs)
            or metadata["model_sha256"] != collector.FROZEN_MODEL_SHA256
            or args.manifest.resolve() != args.model.resolve().with_suffix(".json")):
        raise ValueError("use the declared v3 runs and exact frozen v2d artifact")
    from ml.evaluate_conditional_v2 import C3_SHA256, require_model_at_capture

    if sha256_file(args.c3_model.resolve()) != C3_SHA256:
        raise ValueError("C3 comparison artifact changed")
    freeze_revision = metadata["code_revision"]["commit"]
    collector.require_capture_revision(revision, freeze_revision, args.allow_revision_mismatch)
    commit = revision["commit"]
    require_model_at_capture(commit, args.model.resolve())
    plan = json.loads((root / "plan.json").read_text(encoding="utf-8"))
    if (plan.get("capture_revision") != commit or plan.get("freeze_revision") != freeze_revision
            or plan.get("jobs") != jobs or plan.get("journey_sha256") != collector.KERNEL_V3_SHA256
            or plan.get("frozen_model_sha256") != metadata["model_sha256"]):
        raise ValueError("v3 capture plan or revision differs from scoring checkout")
    index_path = root / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if len(index) != len(jobs):
        raise ValueError("v3 capture index is incomplete")
    for job, entry in zip(jobs, index, strict=True):
        run_id = job["run_id"]
        run_dir = root / "runs" / run_id
        manifest_path = run_dir / "manifest.json"
        if (any(entry.get(key) != value for key, value in job.items())
                or entry.get("manifest_sha256") != sha256_file(manifest_path)
                or entry.get("features_sha256") != sha256_file(run_dir / "features.jsonl")
                or entry.get("driver_log_sha256") != sha256_file(root / f"{run_id}.log")):
            raise ValueError(f"{run_id}: capture evidence differs from v3 index")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        collector.validate_run(manifest, job, commit, root)
    return sha256_file(index_path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--control", default="conditional-kernel-keepalive-r1")
    parser.add_argument("--churn", default="conditional-kernel-churn-r1")
    parser.add_argument("--model", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.json")
    parser.add_argument("--journey", default="kernel-pair-v1",
                        choices=["kernel-pair-v1", "kernel-pair-v2", "kernel-pair-v3"],
                        help="declared controlled journey id for both arms")
    parser.add_argument("--c3-model", type=Path, default=C3_DEFAULT)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--allow-revision-mismatch", action="store_true")
    args = parser.parse_args()
    if args.out.exists():
        raise ValueError(f"refusing to overwrite {args.out}")
    frozen = verify_frozen(args.model.resolve(), args.manifest.resolve(),
                           args.allow_revision_mismatch)
    index_sha256 = verify_v3_capture(args, frozen) if args.journey == "kernel-pair-v3" else None
    c3 = Scorer(args.c3_model.resolve())
    runs_dir = args.runs.resolve()
    control, control_summary = score_run(
        frozen["model"], c3, runs_dir / args.control, args.control, "keepalive",
        journey=args.journey)
    churn, churn_summary = score_run(
        frozen["model"], c3, runs_dir / args.churn, args.churn, "churn",
        journey=args.journey)
    pairing = compare_context(control, churn)
    report = {
        "schema": "p20-conditional-kernel-pair",
        "schema_version": 1,
        "journey": args.journey,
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
            and pairing["churn_mask_flag_changes_with_measured_connection_uplift"] > 0
            and control_summary["changed_flag_count"] == 0),
    }
    if index_sha256 is not None:
        report["capture_index_sha256"] = index_sha256
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}; controlled={pairing['controlled']}, "
           f"churn flag flips={churn_summary['changed_flag_count']}, "
           f"control flag flips={control_summary['changed_flag_count']}")
    if index_sha256 is not None:
        print(f"qualifying_flag_flip_observed={report['qualifying_flag_flip_observed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
