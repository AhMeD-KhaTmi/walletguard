"""Collect and score fresh benign telemetry for the one-step threshold experiment."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import joblib

from eval.manifest import git_revision
from ml.evaluate_conditional import (
    C3_DEFAULT, Scorer, acceptance, load_test_run, sha256_file, summarize, verify_frozen,
)
from ml.evaluate_conditional_v2 import C3_SHA256, require_model_at_capture, validate_test_manifest
from ml.evaluate_kernel_pair import compare_context, score_run
from ml.freeze_conditional import dependency_versions
from ml.freeze_conditional_v2 import JOINT_ARTIFACT, ROOT, STEPS
from ml.joint_step_calibration import CALIBRATION_PERCENTILE, OneStepCalibratedScorer
from scripts.collect_conditional_followup import validate_capture
from scripts.collect_conditional_v2_benign import JOURNEY_HASHES
from scripts.collect_conditional_v2d_extra import (
    KERNEL_V3, KERNEL_V3_SCRIPT, KERNEL_V3_SHA256, REDIS_URL,
    expected_runs, harness_command, validate_common, validate_run,
)

PARENT_COMMIT = "e649fdb1548d55a7bbf0f97bd3f1f92d22fa7bd6"
PARENT_SHA256 = "9c6a04351fdd6a7a4828c15460430ada00351284a929d10a6337bf8fb13ba026"
PARENT_MANIFEST_SHA256 = "a561ea783c6029a7c1442f8185f1de5ca2a3abe1600b77a10e8822594c94a7de"
ARTIFACT = ROOT / "ml/artifacts/model_conditional_joint_step_v1.joblib"
MANIFEST = ARTIFACT.with_suffix(".json")
CAL = ROOT / "eval/runs/augmented-joint-step-v1-cal"
TEST = ROOT / "eval/runs/augmented-joint-step-v1-test"
KERNEL = ROOT / "eval/runs/augmented-joint-step-v1-kernel"


def benign_jobs(role, journey, seed_base, count):
    name = journey.removesuffix("-v1")
    return [
        {"run_id": f"augjointstep1-{role}-{name}-r{i}", "seed": seed_base + i,
         "workload": "benign", "journey": journey, "repetition": i, "users": 10,
         "seconds": 120, "journey_cadence": 2.5, "style": None, "timeout_s": 25.0}
        for i in range(1, count + 1)
    ]


def write_json(path, report):
    with path.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")


def collect(out, jobs, revision, provenance):
    if out.exists() or not all(job["workload"] == "benign" for job in jobs):
        raise ValueError("expected an unused capture path and benign jobs")
    args = SimpleNamespace(python=sys.executable, sensor_python="python3", redis_url=REDIS_URL)
    for job in jobs:
        subprocess.run(harness_command(job, args, out) + ["--dry-run"], cwd=ROOT,
                       stdout=subprocess.DEVNULL, check=True)
    out.mkdir(parents=True, exist_ok=False)
    write_json(out / "plan.json", {**provenance, "capture_revision": revision, "jobs": jobs})
    index = []
    for job in jobs:
        run_id = job["run_id"]
        print(f"START {run_id}", flush=True)
        with (out / f"{run_id}.log").open("x", encoding="utf-8") as log:
            subprocess.run(harness_command(job, args, out), cwd=ROOT, check=True,
                           stdout=log, stderr=subprocess.STDOUT,
                           env={**os.environ, "WAF_TELEMETRY_LIMIT": "100000"})
        run_dir = out / "runs" / run_id
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        if job["journey"] == KERNEL_V3:
            validate_run(manifest, job, revision, out)
        else:
            validate_common(manifest, job, revision)
            validate_test_manifest(manifest, (run_id, job["seed"], "benign", job["journey"], None))
            if manifest.get("journey_script_sha256") != JOURNEY_HASHES[job["journey"]]:
                raise ValueError(f"{run_id}: benign journey changed")
        if (manifest.get("users"), manifest.get("duration_requested"),
                manifest.get("client_timeout_s")) != (job["users"], f"{job['seconds']}s", job["timeout_s"]):
            raise ValueError(f"{run_id}: capture settings differed")
        index.append(validate_capture(out, job, revision))
        pending = out / "index.pending"
        write_json(pending, index)
        pending.replace(out / "index.json")
        print(f"VALID {run_id}", flush=True)


def calibrate(revision, parent, provenance):
    if any(path.exists() for path in (ARTIFACT, MANIFEST, CAL, TEST, KERNEL)):
        raise ValueError("a calibration output or holdout path already exists")
    jobs = benign_jobs("cal", "varied-v1", 9510, 4)
    collect(CAL, jobs, revision["commit"], provenance)
    runs = [load_test_run(CAL / "runs", job["run_id"]) for job in jobs]
    rows = [row for run in runs for row in run["rows"]]
    model = OneStepCalibratedScorer.calibrate(parent["model"], rows)
    if model.one_step_threshold >= model.base.threshold:
        print("NO THRESHOLD CHANGE: retained calibration evidence; held-out captures unopened")
        return
    with ARTIFACT.open("xb") as handle:
        joblib.dump(model, handle)
    metadata = parent["manifest"]
    write_json(MANIFEST, {
        **provenance, "schema": "p20-conditional-model", "schema_version": 3,
        "model_sha256": sha256_file(ARTIFACT), "model_file": ARTIFACT.name,
        "inputs": metadata["inputs"], "input_order": metadata["input_order"],
        "feature_version": metadata["feature_version"], "threshold": model.threshold,
        "one_step_threshold": model.one_step_threshold, "original_threshold": model.base.threshold,
        "calibration_percentile": CALIBRATION_PERCENTILE,
        "calibration_runs": [job["run_id"] for job in jobs],
        "one_step_calibration_rows": sum(int(row["agent_steps"]) == 1 for row in rows),
        "dataset_sha256": sha256_file(CAL / "index.json"), "code_revision": revision,
        "software": dependency_versions(),
    })
    print(f"FROZEN {ARTIFACT.name} sha256={sha256_file(ARTIFACT)} "
          f"one_step_threshold={model.one_step_threshold}", flush=True)


def benign_report(model, c3, jobs):
    by_journey = {}
    per_run = []
    for job in jobs:
        run = load_test_run(TEST / "runs", job["run_id"])
        rows = run["rows"]
        records = [
            {"run": run, "row": row, "candidate": score < model.threshold,
             "masked": masked < model.threshold, "c3": baseline < c3.threshold}
            for row, score, masked, baseline in zip(
                rows, model.score_many(rows), model.score_many(rows, mask_kernel=True),
                c3.score_many(rows), strict=True)
        ]
        by_journey.setdefault(job["journey"], []).extend(records)
        per_run.append({"run_id": job["run_id"], "join_quality": run["quality"],
                        "groups": summarize(records)})
    varied = summarize(by_journey["varied-v1"])
    if {group["agent_steps"] for group in varied} != STEPS:
        raise ValueError("varied benign holdout did not cover all declared step groups")
    checks = [check for check in acceptance(varied) if check["check"].startswith("benign_")]
    return {"runs": per_run, "varied_groups": varied,
            "fixed_groups": summarize(by_journey["fixed-v1"]),
            "checks": checks, "benign_checks_passed": all(check["passed"] for check in checks)}


def holdout(revision, provenance):
    require_model_at_capture(revision, ARTIFACT)
    frozen = verify_frozen(ARTIFACT, MANIFEST, allow_revision_mismatch=True)
    metadata = frozen["manifest"]
    if any(metadata.get(key) != value for key, value in provenance.items()):
        raise ValueError("calibration source or comparison artifact changed")
    calibration_revision = metadata["code_revision"]["commit"]
    parent_revision = subprocess.check_output(
        ["git", "rev-parse", f"{revision}^"], cwd=ROOT, text=True).strip()
    changed = subprocess.check_output(
        ["git", "diff", "--name-only", calibration_revision, revision], cwd=ROOT, text=True)
    if (parent_revision != calibration_revision
            or set(changed.splitlines()) != {
                ARTIFACT.relative_to(ROOT).as_posix(), MANIFEST.relative_to(ROOT).as_posix(),
            }
            or metadata["dataset_sha256"] != sha256_file(CAL / "index.json")):
        raise ValueError("expected the model-only checkpoint directly after calibration")
    provenance = {**provenance, "model_sha256": metadata["model_sha256"],
                  "model_manifest_sha256": sha256_file(MANIFEST), "capture_revision": revision}
    model, c3 = frozen["model"], Scorer(C3_DEFAULT)
    jobs = benign_jobs("test", "fixed-v1", 9520, 3) + benign_jobs("test", "varied-v1", 9530, 3)
    collect(TEST, jobs, revision, provenance)
    report = benign_report(model, c3, jobs)
    write_json(TEST / "diagnostic-report.json", {**provenance, **report})
    one_step = next(group for group in report["varied_groups"] if group["agent_steps"] == 1)
    print(f"one_step_varied_flags={one_step['candidate_flags']}/{one_step['rows']}")
    print(f"benign_checks_passed={report['benign_checks_passed']}", flush=True)
    if not report["benign_checks_passed"]:
        print("STOP: benign gate failed; kernel holdout unopened")
        return
    jobs = [
        {**job, "run_id": f"augjointstep1-test-kernel-{job['style']}-v3-r1", "seed": 9541}
        for job in expected_runs("kernel-v3")
    ]
    collect(KERNEL, jobs, revision, provenance)
    (control, control_report), (churn, churn_report) = [
        score_run(model, c3, KERNEL / "runs" / job["run_id"], job["run_id"],
                  job["style"], journey=KERNEL_V3)
        for job in jobs
    ]
    pair = compare_context(control, churn)
    passed = (pair["controlled"] and control_report["changed_flag_count"] == 0
              and pair["churn_mask_flag_changes_with_measured_connection_uplift"] > 0)
    write_json(KERNEL / "diagnostic-report.json", {
        **provenance, "control": control_report, "churn": churn_report, "pairing": pair,
        "qualifying_flag_flip_observed": passed,
    })
    print(f"qualifying_flag_flip_observed={passed}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("calibrate", "holdout"))
    phase = parser.parse_args().phase
    revision = git_revision(ROOT)
    if Path.cwd() != ROOT or revision.get("dirty") is not False:
        raise ValueError("use a clean committed experiment checkout")
    paths = {
        JOINT_ARTIFACT: PARENT_SHA256, JOINT_ARTIFACT.with_suffix(".json"): PARENT_MANIFEST_SHA256,
        C3_DEFAULT: C3_SHA256, KERNEL_V3_SCRIPT: KERNEL_V3_SHA256,
        **{ROOT / "locust" / f"{name.removesuffix('-v1')}_journey.py": digest
           for name, digest in JOURNEY_HASHES.items()},
    }
    if any(sha256_file(path) != digest for path, digest in paths.items()):
        raise ValueError("the parent checkpoint, comparator or journey inputs changed")
    require_model_at_capture(PARENT_COMMIT, JOINT_ARTIFACT)
    provenance = {
        "parent_commit": PARENT_COMMIT, "parent_model_sha256": PARENT_SHA256,
        "parent_manifest_sha256": PARENT_MANIFEST_SHA256, "c3_sha256": C3_SHA256,
        "runner_sha256": sha256_file(Path(__file__)),
        "calibrator_sha256": sha256_file(ROOT / "ml/joint_step_calibration.py"),
    }
    if phase == "calibrate":
        parent = verify_frozen(JOINT_ARTIFACT, JOINT_ARTIFACT.with_suffix(".json"), True)
        calibrate(revision, parent, provenance)
    else:
        if TEST.exists() or KERNEL.exists():
            raise ValueError("holdout already started; preserve the existing evidence")
        holdout(revision["commit"], provenance)


if __name__ == "__main__":
    main()
