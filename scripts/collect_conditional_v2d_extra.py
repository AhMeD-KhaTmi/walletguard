"""Collect the two remaining v2d job-1 gates: kernel pair v2 and C3 fallback.

Kernel attribution and non-chat fallback are separate from the nine-run online
matrix and cannot be scored as augmented chat recall. Each group has its own
output root, so neither can overwrite the fit/calibration evidence or the
recorded independent test root.

The exact frozen v2d artifact is verified before the output directory exists.
Run as root on the lab VM because the harness owns the namespaces and BCC
sensor. ``--dry-run`` validates the plan without creating any capture file.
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

from eval.compute_metrics import read_attempts
from eval.harness import JOURNEYS
from eval.manifest import git_revision
from ml.evaluate_conditional import load_test_run, read_jsonl, sha256_file, verify_frozen
from ml.evaluate_conditional_v2 import require_model_at_capture
from ml.evaluate_followup_fallback import load_fallback_run
from scripts.audit_conditional_accounting import audit_run
from scripts.supervised_harness import DRIVER, LIFECYCLE, STOP_TIMEOUT_S, WRAPPER

CAMPAIGN = "v2d"
REDIS_URL = "redis://127.0.0.1:6379/0"
SENSOR_PERF_PAGES = 64
SENSOR_WARMUP_S = 75
SCORER_FILES = ("ml/conditional_spending.py", "ml/reservation_history.py",
                "scripts/augmented_data.py", "waf/features.py")
FROZEN_MODEL_SHA256 = "6364ce45f30b375c90eb1dc03b2641f97be54d5a1b35e6c7270f2253b84f97ce"
KERNEL_JOURNEY = "kernel-pair-v2"
KERNEL_SCRIPT = ROOT / "locust/kernel_pair_v2_journey.py"
KERNEL_V3 = "kernel-pair-v3"
KERNEL_V3_SCRIPT = ROOT / "locust/kernel_pair_v3_journey.py"
KERNEL_V3_SHA256 = "84f9e38916d8500fd1e4185213f2fb99c876dfac55e63827e1b6141b869e44bc"
KERNEL_V3_SOURCES = {f"10.20.0.{suffix}" for suffix in range(11, 16)}
KERNEL_V3_CHATS = 32
OUTPUT_ROOTS = {
    "kernel": ROOT / "eval/runs/augmented-v2d-kernel",
    "kernel-v3": ROOT / "eval/runs/augmented-v2d-kernel-v3",
    "fallback": ROOT / "eval/runs/augmented-v2d-fallback",
}


def expected_runs(group: str) -> list[dict]:
    """Exact predeclared matrix; IDs and seeds are never reused."""
    if group == "kernel":
        return [
            {"group": "kernel", "run_id": f"aug2d-test-kernel-{style}-v2-r1",
             "workload": "benign", "seed": 1801, "repetition": 1, "users": 10,
             "seconds": 90, "journey": KERNEL_JOURNEY, "journey_cadence": 2.5,
             "style": style, "dow_pace_s": None, "timeout_s": 15.0}
            for style in ("keepalive", "churn")
        ]
    if group == "kernel-v3":
        return [
            {"group": group, "run_id": f"aug2d-test-kernel-{style}-v3-r1",
             "workload": "benign", "seed": 1821, "repetition": 1, "users": 5,
             "seconds": 90, "journey": KERNEL_V3, "journey_cadence": 2.5,
             "style": style, "dow_pace_s": None, "timeout_s": 15.0}
            for style in ("keepalive", "churn")
        ]
    if group == "fallback":
        return [
            {"group": "fallback", "run_id": "aug2d-test-credential-r1",
             "workload": "credential_stuffing", "seed": 1811, "repetition": 1,
             "users": 3, "seconds": 60, "journey": None, "journey_cadence": None,
             "style": None, "dow_pace_s": None, "timeout_s": 15.0},
            {"group": "fallback", "run_id": "aug2d-test-scraping-r1",
             "workload": "scraping", "seed": 1812, "repetition": 1,
             "users": 3, "seconds": 60, "journey": None, "journey_cadence": None,
             "style": None, "dow_pace_s": None, "timeout_s": 15.0},
        ]
    raise ValueError(f"unknown group {group!r}")


def validate_matrix(group: str) -> None:
    jobs = expected_runs(group)
    journey = jobs[0]["journey"]
    if journey:
        script = KERNEL_V3_SCRIPT if journey == KERNEL_V3 else KERNEL_SCRIPT
        if (JOURNEYS.get(journey, {}).get("script") != script.relative_to(ROOT).as_posix()
                or not script.is_file()):
            raise ValueError(f"{journey}: missing or incorrectly registered journey script")
        if journey == KERNEL_V3 and sha256_file(script) != KERNEL_V3_SHA256:
            raise ValueError("kernel-pair-v3 journey hash differs from the declaration")
    if len({job["run_id"] for job in jobs}) != len(jobs):
        raise ValueError("duplicate run id in the declared matrix")
    # The matched kernel arms deliberately share one seed; the style is part of
    # the identity, so (seed, style) must be unique rather than seed alone.
    if len({(job["seed"], job["style"]) for job in jobs}) != len(jobs):
        raise ValueError("duplicate seed/style in the declared matrix")


def harness_command(job: dict, args, out: Path) -> list[str]:
    command = [
        args.python, "scripts/supervised_harness.py",
        "--runs", str(out / "runs"), "--redis-url", args.redis_url,
        "--python", args.python,
        "run", "--config", "C1", "--sensor",
        "--sensor-python", args.sensor_python,
        "--sensor-warmup", str(SENSOR_WARMUP_S),
        "--sensor-perf-pages", str(SENSOR_PERF_PAGES),
        "--workload", job["workload"],
        "--duration", f"{job['seconds']}s",
        "--seed", str(job["seed"]),
        "--repetition", str(job["repetition"]),
        "--users", str(job["users"]),
        "--timeout", str(job["timeout_s"]),
        "--run-id", job["run_id"],
    ]
    if job["journey"]:
        command.extend(["--journey", job["journey"],
                        "--journey-cadence", str(job["journey_cadence"])])
    if job["style"]:
        command.extend(["--journey-connection-style", job["style"]])
    return command


def validate_common(manifest: dict, job: dict, revision: str) -> None:
    run_id = job["run_id"]
    sensor = manifest.get("sensor") or {}
    attached = sensor.get("attached") or {}
    stopped = sensor.get("stopped") or {}
    if (manifest.get("run_id") != run_id
            or manifest.get("seed") != job["seed"]
            or manifest.get("workload") != job["workload"]
            or manifest.get("journey") != job["journey"]
            or manifest.get("repetition") != job["repetition"]
            or manifest.get("invalid") is not False
            or manifest.get("invalid_reasons") not in (None, [])
            or (manifest.get("code_revision") or {}).get("commit") != revision
            or (manifest.get("code_revision") or {}).get("dirty") is not False):
        raise ValueError(f"{run_id}: capture identity, settings or revision differ")
    if (sensor.get("status") != "stopped"
            or attached.get("capture_armed_after_perf_setup") is not True
            or attached.get("perf_page_cnt") != SENSOR_PERF_PAGES
            or manifest.get("sensor_warmup_s") != SENSOR_WARMUP_S
            or int(stopped.get("lost_perf_events") or 0) != 0
            or int(stopped.get("perf_lost_records") or 0) != 0
            or int(sensor.get("lost_events") or 0) != 0):
        raise ValueError(f"{run_id}: sensor provenance or loss counters differ")
    if (manifest.get("worker_lifecycle") != LIFECYCLE
            or manifest.get("worker_stop_timeout_s") != STOP_TIMEOUT_S
            or manifest.get("worker_driver_sha256") != sha256_file(DRIVER)
            or manifest.get("worker_wrapper_sha256") != sha256_file(WRAPPER)):
        raise ValueError(f"{run_id}: supervised worker lifecycle is missing")


def validate_run(manifest: dict, job: dict, revision: str, out: Path) -> None:
    run_id = job["run_id"]
    validate_common(manifest, job, revision)
    if job["journey"]:
        v3 = job["journey"] == KERNEL_V3
        script = KERNEL_V3_SCRIPT if v3 else KERNEL_SCRIPT
        if (manifest.get("journey_connection_style") != job["style"]
                or manifest.get("journey_script_sha256") != sha256_file(script)
                or manifest.get("journey_extra_tcp_connections_per_chat")
                != (3 if job["style"] == "churn" else 0)
                or (manifest.get("kernel_probes") or {}).get("status") != "ok"):
            raise ValueError(f"{run_id}: controlled TCP-probe provenance differs")
        run = load_test_run(out / "runs", run_id)
        if not run["quality"]["passed"]:
            raise ValueError(f"{run_id}: join quality failed: {run['quality']}")
        if v3:
            if (manifest.get("users"), manifest.get("duration_requested"),
                    manifest.get("client_timeout_s")) != (
                    job["users"], f"{job['seconds']}s", job["timeout_s"]):
                raise ValueError(f"{run_id}: v3 user count, duration or timeout differs")
            validate_v3_evidence(out / "runs" / run_id, manifest, run["rows"])
        return
    load_fallback_run(out / "runs", run_id, job["workload"])
    measured = [row for row in read_attempts(out / "runs" / run_id)
                if row.get("phase") == "measured"]
    if not measured or any(row.get("route") == "/chat" for row in measured):
        raise ValueError(f"{run_id}: missing non-chat observations or unexpected chat")


def validate_v3_evidence(run_dir: Path, manifest: dict, rows: list[dict]) -> None:
    probes = [row for item in manifest["kernel_probes"]["files"]
              for row in read_jsonl(run_dir / item["file"])]
    expected = {(ip, 0, index) for ip in KERNEL_V3_SOURCES
                for index in range(1, KERNEL_V3_CHATS + 1)}
    actual = {(row["ip"], row["user_index"], row["chat_index"]) for row in probes}
    if (actual != expected or len(probes) != len(expected)
            or len(rows) != len(expected)
            or {row["request_id"] for row in probes} != {row["request_id"] for row in rows}):
        raise ValueError(f"{run_dir.name}: expected 32 fresh, joined chats per declared source")
    stopped = manifest["sensor"]["stopped"]
    if any(stopped.get(field) != 0 for field in ("lost_perf_events", "perf_lost_records")):
        raise ValueError(f"{run_dir.name}: missing or nonzero sensor loss counters")
    audit_run(run_dir, {
        "rows": len(expected), "manifest_sha256": sha256_file(run_dir / "manifest.json"),
        "features_sha256": manifest["features"]["sha256"],
    })


def require_capture_revision(revision: dict, freeze_revision: str,
                             allow_mismatch: bool) -> None:
    current = revision.get("commit")
    if revision.get("dirty") is not False or not current:
        raise ValueError("capture requires a clean committed checkout")
    if current != freeze_revision:
        if not allow_mismatch:
            raise ValueError(
                "capture is not at the freeze commit; pass "
                "--allow-revision-mismatch only after review")
        check = subprocess.run(
            ["git", "diff", "--quiet", freeze_revision, current, "--",
             *SCORER_FILES], cwd=ROOT)
        if check.returncode:
            raise ValueError("scorer inputs changed between freeze and capture")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--confirm", action="store_true",
                      help="collect the declared group")
    parser.add_argument("--group", required=True, choices=tuple(OUTPUT_ROOTS))
    parser.add_argument("--redis-url", required=True, choices=[REDIS_URL])
    parser.add_argument("--python", default=str(ROOT / ".venv/bin/python"))
    parser.add_argument("--sensor-python", default="python3")
    parser.add_argument("--allow-revision-mismatch", action="store_true")
    parser.add_argument("--model", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v2d.joblib")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()

    validate_matrix(args.group)
    model = args.model.resolve()
    manifest_path = (args.manifest or model.with_suffix(".json")).resolve()
    frozen = verify_frozen(model, manifest_path, args.allow_revision_mismatch)
    if frozen["manifest"].get("model_sha256") != FROZEN_MODEL_SHA256:
        raise ValueError("unexpected conditional artifact; refusing to open new evidence")
    out = OUTPUT_ROOTS[args.group].resolve()
    plan = {
        "schema": "p20-conditional-v2d-extra-plan", "schema_version": 1,
        "campaign": CAMPAIGN, "group": args.group,
        "frozen_model_sha256": frozen["manifest"]["model_sha256"],
        "frozen_dataset_sha256": frozen["manifest"]["dataset_sha256"],
        "freeze_revision": frozen["manifest"]["code_revision"]["commit"],
        "jobs": expected_runs(args.group),
    }
    if args.group == "kernel-v3":
        revision = frozen["revision"]
        require_capture_revision(revision, plan["freeze_revision"],
                                 args.allow_revision_mismatch)
        if manifest_path != model.with_suffix(".json"):
            raise ValueError("kernel-v3 requires the committed companion manifest")
        require_model_at_capture(revision["commit"], model)
        if out.exists():
            raise ValueError(f"{args.group} output already exists; preserve it")
        plan["capture_revision"] = revision["commit"]
        plan["journey_sha256"] = KERNEL_V3_SHA256
        plan["expected_chats_per_source"] = KERNEL_V3_CHATS
        plan["sources"] = sorted(KERNEL_V3_SOURCES)
        if args.dry_run:
            for job in plan["jobs"]:
                subprocess.run(harness_command(job, args, out) + ["--dry-run"],
                               cwd=ROOT, check=True)
    if args.dry_run:
        print(json.dumps(plan, indent=2, sort_keys=True))
        print(f"DRY RUN: verified frozen artifact and {args.group} matrix; "
              "no directory or traffic")
        return 0

    revision = git_revision(ROOT)
    require_capture_revision(revision, plan["freeze_revision"],
                             args.allow_revision_mismatch)
    if out.exists():
        raise ValueError(f"{args.group} output already exists; preserve it")
    out.mkdir(parents=True, exist_ok=False)
    plan["capture_revision"] = revision["commit"]
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n",
                                   encoding="utf-8")
    index = []
    for job in plan["jobs"]:
        print(f"START {job['run_id']}", flush=True)
        command = harness_command(job, args, out)
        with (out / f"{job['run_id']}.log").open("x", encoding="utf-8") as log:
            child = subprocess.run(
                command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                env={**os.environ, "WAF_TELEMETRY_LIMIT": "100000"})
        run_dir = out / "runs" / job["run_id"]
        path = run_dir / "manifest.json"
        if child.returncode or not path.is_file():
            raise ValueError(f"invalid {job['run_id']}; preserve the log and stop")
        manifest = json.loads(path.read_text(encoding="utf-8"))
        try:
            validate_run(manifest, job, revision["commit"], out)
        except ValueError:
            print(f"STOP: {job['run_id']} failed validation", file=sys.stderr)
            raise
        index.append({
            **job,
            "manifest_sha256": sha256_file(path),
            "features_sha256": sha256_file(run_dir / "features.jsonl"),
            "driver_log_sha256": sha256_file(out / f"{job['run_id']}.log"),
        })
        pending = out / "index.pending"
        pending.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
        pending.replace(out / "index.json")
        print(f"VALID {job['run_id']} ({len(index)}/{len(plan['jobs'])})",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
