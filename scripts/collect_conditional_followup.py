"""Collect one job at a time from the prospective v5 seven-run matrix.

The fixed model is verified *before* creating a directory or opening any
follow-up data. The interrupted v1/v2/v3/v4 directories are never output targets
or sources of fit/evaluation data. Outputs belong under ignored eval/runs/
during collection so untracked files do not mark later revisions dirty.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:
    sys.path.insert(0, str(ROOT))

from eval.harness import JOURNEYS
from eval.compute_metrics import read_attempts
from ml.evaluate_conditional import load_test_run, sha256_file, verify_frozen
from ml.evaluate_followup_fallback import load_fallback_run
from scripts.audit_conditional_accounting import audit_run

FROZEN_SHA256 = "f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318"


def expected_runs(matrix: str = "v1") -> list[dict]:
    """Keep interrupted matrices available only for historical verification."""
    if matrix not in {"v1", "v2", "v3", "v4", "v5"}:
        raise ValueError(f"unknown prospective matrix {matrix!r}")
    prefix = "conditional-" if matrix == "v1" else f"conditional-{matrix}-"
    jobs = [
        {"run_id": f"{prefix}varied-benign-r{rep}", "seed": 500 + rep,
         "workload": "benign", "journey": "varied-v1", "style": None,
         "users": 10, "seconds": 120, "timeout": 25, "repetition": rep}
        for rep in (1, 2, 3)
    ]
    for style in ("keepalive", "churn"):
        jobs.append({
            "run_id": f"{prefix}kernel-{style}-r1", "seed": 611,
            "workload": "benign", "journey": "kernel-pair-v1", "style": style,
            "users": 10, "seconds": 90, "timeout": 15, "repetition": 1,
        })
    for workload, name, seed in (
        ("credential_stuffing", "credential", 701),
        ("scraping", "scraping", 702),
    ):
        jobs.append({
            "run_id": f"{prefix}varied-{name}-r1", "seed": seed,
            "workload": workload, "journey": None, "style": None,
            "users": 3, "seconds": 60, "timeout": 15, "repetition": 1,
        })
    return jobs


def command_for(job: dict, args, out: Path, *,
                harness_script: str = "eval/harness.py") -> list[str]:
    command = [
        args.python, harness_script, "--runs", str(out / "runs"),
        "--redis-url", args.redis_url, "--python", args.python,
        "run", "--config", "C1", "--sensor",
        "--sensor-python", args.sensor_python, "--sensor-warmup", "75",
        "--workload", job["workload"], "--duration", f"{job['seconds']}s",
        "--seed", str(job["seed"]), "--repetition", str(job["repetition"]),
        "--users", str(job["users"]), "--timeout", str(job["timeout"]),
        "--run-id", job["run_id"],
    ]
    if job["journey"]:
        command.extend(["--journey", job["journey"]])
    if job["style"]:
        command.extend(["--journey-connection-style", job["style"]])
    return command


def validate_capture(out: Path, job: dict, revision: str) -> dict:
    run_id = job["run_id"]
    run_dir = out / "runs" / run_id
    path = run_dir / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    source = manifest.get("code_revision") or {}
    sensor = manifest.get("sensor") or {}
    events = manifest.get("sensor_events") or {}
    features = manifest.get("features") or {}
    if (manifest.get("run_id") != run_id or manifest.get("invalid") is not False
            or source.get("commit") != revision or source.get("dirty") is not False
            or manifest.get("config") != "C1" or manifest.get("workload") != job["workload"]
            or manifest.get("flags", {}).get("WAF_EBPF_SIGNALS") != "1"
            or sensor.get("status") != "stopped" or not sensor.get("attached")
            or sensor.get("lost_events") != 0):
        raise ValueError(f"{run_id}: invalid, dirty-revision or lossy C1 sensor capture")
    for entry in (events, features):
        name = entry.get("file")
        if (entry.get("status") != "ok" or not name or Path(name).name != name
                or not (run_dir / name).is_file()
                or sha256_file(run_dir / name) != entry.get("sha256")):
            raise ValueError(f"{run_id}: missing/changed raw evidence")
    log_name = sensor.get("log_file")
    if (not log_name or Path(log_name).name != log_name
            or not (run_dir / log_name).is_file()
            or sha256_file(run_dir / log_name) != sensor.get("log_sha256")):
        raise ValueError(f"{run_id}: missing/changed raw sensor log")
    if job["journey"]:
        if (manifest.get("journey") != job["journey"]
                or manifest.get("journey_script_sha256")
                != sha256_file(ROOT / JOURNEYS[job["journey"]]["script"])):
            raise ValueError(f"{run_id}: undeclared journey or changed script")
        if job["style"] and (manifest.get("journey_connection_style") != job["style"]
                             or (manifest.get("kernel_probes") or {}).get("status") != "ok"):
            raise ValueError(f"{run_id}: invalid controlled TCP-probe provenance")
        loaded = load_test_run(out / "runs", run_id)
        quality = loaded["quality"]
        chats = [row for row in read_attempts(run_dir)
                 if row.get("phase") == "measured" and row.get("route") == "/chat"]
        accounting = audit_run(run_dir, {
            "manifest_sha256": sha256_file(path),
            "features_sha256": features["sha256"],
            "rows": len(chats),
        })
    else:
        _, _, quality = load_fallback_run(out / "runs", run_id, job["workload"])
        accounting = None
    evidence = {p.name: sha256_file(p) for p in sorted(run_dir.iterdir())
                if p.is_file()}
    return {
        **job, "manifest": str(path.relative_to(out)),
        "manifest_sha256": sha256_file(path),
        "features_sha256": features["sha256"],
        "sensor_events_sha256": events["sha256"],
        "join_quality": quality,
        "accounting": accounting,
        "evidence_sha256": evidence,
        "driver_log_sha256": sha256_file(out / f"{run_id}.log"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", required=True, choices=["v5"],
                        help="v1-v4 are interrupted and cannot be resumed")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--redis-url", required=True)
    parser.add_argument("--python", default=str(ROOT / ".venv/bin/python"))
    parser.add_argument("--sensor-python", default="python3")
    parser.add_argument("--frozen-model", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--frozen-manifest", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.json")
    parser.add_argument("--allow-revision-mismatch", action="store_true",
                        help="explicitly acknowledge the frozen 035b9e3 versus "
                             "later collection-tool revision")
    parser.add_argument("--run-id", help="exact next predeclared run; one measured run per call")
    parser.add_argument("--dry-run", action="store_true",
                        help="check all seven jobs without creating capture files")
    args = parser.parse_args()

    frozen = verify_frozen(args.frozen_model.resolve(),
                           args.frozen_manifest.resolve(),
                           args.allow_revision_mismatch)
    if frozen["manifest"]["model_sha256"] != FROZEN_SHA256:
        raise ValueError("unexpected conditional artifact; do not open a follow-up run")
    revision = frozen["revision"]
    if revision.get("dirty") is not False:
        raise ValueError("collection checkout is dirty; fix provenance before any run")
    if not args.allow_revision_mismatch:
        raise ValueError("later collection code requires explicit --allow-revision-mismatch")
    check = subprocess.run(
        ["git", "diff", "--quiet", frozen["manifest"]["code_revision"]["commit"],
         revision["commit"], "--", "ml/conditional_spending.py",
         "ml/reservation_history.py", "scripts/augmented_data.py", "waf/features.py"],
        cwd=ROOT,
    )
    if check.returncode != 0:
        raise ValueError("frozen scoring/feature code changed; do not open follow-up data")
    out = args.out.resolve()
    if out != (ROOT / "eval/runs/conditional-followup-v5").resolve():
        raise ValueError("v5 must use the new ignored eval/runs/conditional-followup-v5 "
                         "directory; never reuse interrupted v1, v2, v3 or v4")
    jobs = expected_runs(args.matrix)
    if args.dry_run:
        if args.run_id:
            raise ValueError("--dry-run checks every job; omit --run-id")
        if out.exists():
            raise ValueError(f"v5 output already exists; preserve it: {out}")
        for job in jobs:
            command = command_for(job, args, out) + ["--dry-run"]
            print(f"DRY RUN {job['run_id']}: {' '.join(command)}", flush=True)
            result = subprocess.run(command, cwd=ROOT, env=os.environ.copy())
            if result.returncode:
                raise ValueError(f"dry-run preflight failed: {job['run_id']}")
        print("DRY RUN COMPLETE: no follow-up directory or measured run created")
        return 0
    if not args.run_id or args.run_id not in {job["run_id"] for job in jobs}:
        raise ValueError("choose exactly one predeclared --run-id")
    plan = {
        "schema": "p20-conditional-followup-plan", "schema_version": 5,
        "matrix_id": "conditional-followup-v5",
        "model_sha256": frozen["manifest"]["model_sha256"],
        "frozen_revision": frozen["manifest"]["code_revision"],
        "collection_revision": revision,
        "revision_mismatch_explicit": True,
        "supersedes_interrupted_v1": {
            "original_run_id": "conditional-varied-benign-r1",
            "original_manifest_sha256": (
                "3dc1944311f3972300eca163d5cc4988075e1fd35d18a61cc5d67435e0767acb"),
            "original_driver_log_sha256": (
                "253e35bb87fd89a6f6ff415508e0487c3da1fbad455ff5447adf93712be41c50"),
            "reason": "original collector stopped on exact floating-point cost equality",
            "included_in_v5_acceptance": False,
        },
        "supersedes_interrupted_v2": {
            "invalid_run_id": "conditional-v2-kernel-keepalive-r1",
            "reason": "one shutdown GreenletExit with unknown HTTP outcome and no paired probe UUID",
            "valid_benign_runs": 3,
            "included_in_v5_acceptance": False,
        },
        "supersedes_interrupted_v3": {
            "invalid_run_id": "conditional-v3-varied-benign-r3",
            "reason": "two mid-run /products ConnectionErrors at the five-second idle keep-alive boundary",
            "valid_benign_runs": 2,
            "transport_remediation_verified_at": "2a207b5",
            "included_in_v5_acceptance": False,
        },
        "supersedes_interrupted_v4": {
            "valid_benign_runs": 3,
            "valid_kernel_runs": 2,
            "invalid_run_id": "conditional-v4-varied-credential-r1",
            "reason": ("non-chat usage gate treated the absent API usage hash as "
                       "sentinel -1; corrected gate accepts zero/absent usage and "
                       "still rejects nonzero or unknown counters"),
            "gate_correction_revision": "6966da6",
            "uncollected_run_id": "conditional-v4-varied-scraping-r1",
            "included_in_v5_acceptance": False,
        },
        "jobs": jobs,
    }
    plan_path = out / "plan.json"
    index_path = out / "index.json"
    if out.exists():
        if not plan_path.is_file() or json.loads(plan_path.read_text(encoding="utf-8")) != plan:
            raise ValueError("existing capture plan or collection revision differs; stop")
        if not index_path.is_file():
            raise ValueError("previous attempt has no completed index; preserve it and stop")
        index = json.loads(index_path.read_text(encoding="utf-8"))
        if not isinstance(index, list) or len(index) >= len(jobs):
            raise ValueError("index is invalid or matrix is already complete")
        if any(entry != validate_capture(out, jobs[i], revision["commit"])
               for i, entry in enumerate(index)):
            raise ValueError("previous capture or index changed; stop")
        expected_files = {"plan.json", "index.json"}
        expected_files.update(entry["run_id"] + ".log" for entry in index)
        completed_run_ids = {entry["run_id"] for entry in index}
        if (set(item.name for item in out.iterdir()) != expected_files | {"runs"}
                or set(item.name for item in (out / "runs").iterdir()) != completed_run_ids):
            raise ValueError("unindexed or failed previous run exists; preserve and stop")
    else:
        if args.run_id != jobs[0]["run_id"]:
            raise ValueError("first run must be the first job in the declared matrix")
        out.mkdir(parents=True, exist_ok=False)
        plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        index = []
    job = jobs[len(index)]
    if args.run_id != job["run_id"]:
        raise ValueError(f"next predeclared run is {job['run_id']}, not {args.run_id}")
    command = command_for(job, args, out)
    print(f"START {job['run_id']}", flush=True)
    with (out / f"{job['run_id']}.log").open("x", encoding="utf-8") as log:
        child = subprocess.run(
            command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
            env={**os.environ, "WAF_TELEMETRY_LIMIT": "100000"},
        )
    if child.returncode:
        raise ValueError(f"{job['run_id']}: harness failed; preserve raw log and stop")
    index.append(validate_capture(out, job, revision["commit"]))
    index_path.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(f"VALID {job['run_id']} ({len(index)}/{len(jobs)})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
