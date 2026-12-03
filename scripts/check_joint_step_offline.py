"""Score existing WalletGuard evidence offline. This script generates no traffic."""

import argparse
import json
from pathlib import Path

import numpy as np

from eval.compute_metrics import read_attempts
from ml.evaluate_conditional import (
    C3_DEFAULT, ROOT, Scorer, acceptance, load_test_run, read_jsonl, sha256_file, summarize,
    verify_frozen,
)
from ml.evaluate_conditional_v2 import C3_SHA256, require_model_at_capture
from ml.evaluate_followup_fallback import load_fallback_run
from waf.features import FEATURES_BASE

REVISION = "d5c695d2691caf670f64263c52283805b11afd7e"
MODEL_SHA256 = "10e6d6c7191c919153d961c617a32392fe51732d6aabfeebb2e7bf5bfb16305a"
MANIFEST_SHA256 = "f9a2fe9bbdc540354be965da32d63ed9157892ecb0a25269da0f574997b36b28"
MODEL = ROOT / "ml/artifacts/model_conditional_joint_step_v1.joblib"
MANIFEST = MODEL.with_suffix(".json")
PACES = {0.5, 1.0, 2.0}
FALLBACK_WORKLOADS = {"credential_stuffing", "scraping"}


def nonchat_flags(candidate, c3, rows):
    """Evaluate the route selection rule independently of WAF enforcement."""
    if any(not row.get("route") or row["route"] == "/chat" for row in rows):
        raise ValueError("the non-chat cohort must have known non-chat routes")
    return route_flags(candidate, c3, rows)


def route_flags(candidate, c3, rows):
    chat = np.array([row["route"] == "/chat" for row in rows], dtype=bool)
    flags = np.empty(len(rows), dtype=bool)
    for mask, scorer in ((chat, candidate), (~chat, c3)):
        if mask.any():
            selected = [row for row, use in zip(rows, mask, strict=True) if use]
            flags[mask] = scorer.score_many(selected) < scorer.threshold
    return flags


def fixture_check(c3):
    class ChatOnly:
        def score_many(self, rows):
            raise AssertionError("a non-chat row reached the chat model")

    rows = [{**dict.fromkeys(FEATURES_BASE, 0), "route": route, flag: 1,
             "req_10s": recent, "req_60s": 6 * recent}
            for route, flag in (("/login", "is_login"), ("/products", "is_products"))
            for recent in (1, 20, 200)]
    actual = nonchat_flags(ChatOnly(), c3, rows)
    expected = c3.score_many(rows) < c3.threshold
    if not np.array_equal(actual, expected):
        raise ValueError("fixture decisions differ from C3")
    return {"fixture_rows": len(rows), "c3_flagged_rows": int(np.count_nonzero(expected)),
            "decision_mismatches": 0}


def verify_candidate():
    require_model_at_capture(REVISION, MODEL)
    if sha256_file(MODEL) != MODEL_SHA256 or sha256_file(MANIFEST) != MANIFEST_SHA256:
        raise ValueError("the model or manifest differs from the frozen checkpoint")
    return verify_frozen(MODEL, MANIFEST, allow_revision_mismatch=True)["model"]


def inventory():
    relevant = []
    for path in sorted((ROOT / "eval/runs").glob("**/manifest.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if ((data.get("code_revision") or {}).get("commit") == REVISION
                and data.get("workload") in (FALLBACK_WORKLOADS | {"dow"})):
            relevant.append({"path": str(path.relative_to(ROOT)), "run_id": data.get("run_id"),
                             "workload": data["workload"], "pace": data.get("dow_pace_s"),
                             "valid": data.get("invalid") is False})
    return relevant


def recorded_benign_routing(candidate, c3):
    """Check available non-chat rows from the archived benign capture."""
    root = ROOT / "eval/runs/augmented-joint-step-v1-test"
    index = root / "index.json"
    if not index.is_file():
        return None
    report = []
    for entry in json.loads(index.read_text(encoding="utf-8")):
        run_dir = root / "runs" / entry["run_id"]
        manifest_path = run_dir / "manifest.json"
        features_path = run_dir / "features.jsonl"
        if (sha256_file(manifest_path) != entry["manifest_sha256"]
                or sha256_file(features_path) != entry["features_sha256"]):
            raise ValueError(f"{run_dir.name}: the archived evidence has changed")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (manifest.get("workload") != "benign" or manifest.get("invalid") is not False
                or (manifest.get("code_revision") or {}).get("commit") != REVISION):
            raise ValueError(f"{run_dir.name}: unexpected archived run")
        attempts = [
            row for row in read_attempts(run_dir)
            if row.get("phase") == "measured" and row.get("route") != "/chat"
        ]
        if not attempts:
            continue
        features = read_jsonl(features_path)
        by_id = {row["request_id"]: row for row in features}
        if len(by_id) != len(features):
            raise ValueError(f"{run_dir.name}: duplicate feature IDs")
        matched = [(row, by_id[row["request_id"]]) for row in attempts if row["request_id"] in by_id]
        if any((a["route"], a["ip"]) != (f["route"], f["ip"]) for a, f in matched):
            raise ValueError(f"{run_dir.name}: mismatched non-chat join")
        rows = [features for _, features in matched]
        actual = nonchat_flags(candidate, c3, rows)
        expected = c3.score_many(rows) < c3.threshold
        report.append({"run_id": run_dir.name, "nonchat_attempts": len(attempts),
                       "joined": len(rows), "mismatches": int(np.count_nonzero(actual != expected))})
    return report


def declared_runs(path):
    """Read only prospectively declared run IDs and bind each to its manifest."""
    plan = json.loads(path.read_text(encoding="utf-8"))
    if (plan.get("capture_revision") != REVISION or plan.get("frozen_model_sha256") != MODEL_SHA256
            or plan.get("approval_before_capture") is not True):
        raise ValueError("use the approved independent plan for this frozen checkpoint")
    runs = []
    for entry in plan["runs"]:
        run_dir = (ROOT / entry["path"]).resolve(strict=True)
        if not run_dir.is_relative_to((ROOT / "eval/runs").resolve()):
            raise ValueError("run directories must be under eval/runs")
        manifest_path = run_dir / "manifest.json"
        if sha256_file(manifest_path) != entry["manifest_sha256"]:
            raise ValueError(f"{run_dir.name}: capture manifest hash differs")
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        source = data.get("code_revision") or {}
        if (source.get("commit") != REVISION or source.get("dirty") is not False
                or data.get("run_id") != run_dir.name or entry["run_id"] != run_dir.name
                or data.get("workload") != entry["workload"]
                or data.get("dow_pace_s") != entry.get("dow_pace_s")):
            raise ValueError(f"{run_dir.name}: undeclared capture or wrong revision")
        runs.append((run_dir, data))
    ids = {path.name for path, _ in runs}
    workloads = {data["workload"] for _, data in runs}
    paces = [data["dow_pace_s"] for _, data in runs if data["workload"] == "dow"]
    if (len(ids) != len(runs) or workloads != FALLBACK_WORKLOADS | {"dow"}
            or len(paces) != 3 or set(paces) != PACES):
        raise ValueError("expected three distinct spending paces and both non-chat workloads")
    return runs


def replay(c3, plan):
    candidate = verify_candidate()
    runs = declared_runs(plan)
    records, coverage, fallback = [], [], []
    for path, manifest in runs:
        workload = manifest["workload"]
        if workload == "dow":
            run = load_test_run(path.parent, path.name)
            rows = run["rows"]
            coverage.append({"run_id": path.name, "pace": run["dow_pace_s"],
                             "rows": len(rows), "join_quality": run["quality"]})
            records.extend(
                {"run": run, "row": row, "candidate": score < candidate.threshold,
                 "masked": masked < candidate.threshold, "c3": baseline < c3.threshold}
                for row, score, masked, baseline in zip(
                    rows, candidate.score_many(rows), candidate.score_many(rows, mask_kernel=True),
                    c3.score_many(rows), strict=True)
            )
        else:
            rows, _, quality = load_fallback_run(path.parent, path.name, workload)
            actual = nonchat_flags(candidate, c3, rows)
            expected = c3.score_many(rows) < c3.threshold
            fallback.append({"run_id": path.name, "workload": workload,
                             "fallback_rows": len(rows), "c3_flags": int(np.count_nonzero(expected)),
                             "mismatches": int(np.count_nonzero(actual != expected)),
                             "join_quality": quality})
    groups = summarize(records)
    spending = [check for check in acceptance(groups) if not check["check"].startswith("benign_")]
    return {"model_sha256": MODEL_SHA256, "manifest_sha256": MANIFEST_SHA256,
            "c3_sha256": C3_SHA256, "capture_revision": REVISION,
            "evidence_plan_sha256": sha256_file(plan),
            "spending_groups": groups, "spending_checks": spending, "spending_coverage": coverage,
            "spending_passed": all(check["passed"] for check in spending),
            "fallback": fallback, "fallback_passed": all(row["mismatches"] == 0 for row in fallback)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fixtures", action="store_true")
    mode.add_argument("--inventory", action="store_true")
    mode.add_argument("--replay-plan", type=Path)
    args = parser.parse_args()
    if sha256_file(C3_DEFAULT) != C3_SHA256:
        raise ValueError("C3 baseline hash differs from the pinned artifact")
    c3 = Scorer(C3_DEFAULT)
    if args.inventory:
        candidate = verify_candidate()
        report = {"checkpoint_verified": True, "candidate_manifests": inventory(),
                  "fixture_check": fixture_check(c3),
                  "recorded_benign_nonchat_parity": recorded_benign_routing(candidate, c3)}
    elif args.fixtures:
        report = {"c3_sha256": C3_SHA256, "synthetic_routing_check": fixture_check(c3)}
    else:
        report = replay(c3, args.replay_plan)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
