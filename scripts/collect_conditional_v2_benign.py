"""Preflight or collect a declared benign augmented-detector fit/calibration run."""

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

from eval.manifest import git_revision
from ml.freeze_conditional_v2 import (CAMPAIGNS, SUPERVISED_CAMPAIGNS,
                                      campaign_settings, load_group)
from ml.freeze_conditional import sha256_file
from scripts.collect_conditional_followup import command_for
from scripts.supervised_harness import DRIVER, LIFECYCLE, STOP_TIMEOUT_S, WRAPPER

JOURNEY_HASHES = {
    "fixed-v1": "c7b81ba73fff55e84c8d575c9af114bb7a6fc151d40484d38a40b512348370ac",
    "varied-v1": "20eed68e6faee7ad07a2b92f556ad05ef656509ceba4dc0570eb7889b559f458",
}
REDIS_URL = "redis://127.0.0.1:6379/0"
SENSOR_PERF_PAGES = 64


def jobs(campaign: str = "v2") -> list[dict]:
    return [
        {"run_id": run_id, "seed": seed, "journey": journey, "style": None,
         "workload": "benign", "users": 10, "seconds": 120, "timeout": 25,
         "repetition": int(run_id[-1]), "role": role}
        for role, entries in campaign_settings(campaign)[2].items()
        for run_id, seed, journey in entries
    ]


def audit(out: Path, job: dict, revision: str, *, campaign: str = "v2") -> dict:
    run_id = job["run_id"]
    group = load_group(out / "runs", run_id, job["seed"], job["journey"])
    manifest = group["manifest"]
    attached = manifest["sensor"]["attached"]
    if campaign in SUPERVISED_CAMPAIGNS and attached.get(
            "capture_armed_after_perf_setup") is not True:
        raise ValueError(f"{run_id}: sensor arming evidence is missing")
    if campaign in SUPERVISED_CAMPAIGNS and (
            manifest.get("worker_lifecycle") != LIFECYCLE
            or manifest.get("worker_stop_timeout_s") != STOP_TIMEOUT_S
            or manifest.get("worker_driver_sha256")
            != sha256_file(DRIVER)):
        raise ValueError(f"{run_id}: supervised worker lifecycle is missing")
    if campaign in SUPERVISED_CAMPAIGNS and manifest.get(
            "worker_wrapper_sha256") != sha256_file(WRAPPER):
        raise ValueError(f"{run_id}: supervised worker wrapper is missing")
    if (manifest.get("code_revision", {}).get("commit") != revision
            or manifest.get("code_revision", {}).get("dirty") is not False
            or manifest.get("readiness") != "ok"
            or manifest.get("users") != job["users"]
            or manifest.get("duration_requested") != f"{job['seconds']}s"
            or manifest.get("client_timeout_s") != job["timeout"]
            or manifest.get("repetition") != job["repetition"]
            or manifest.get("sensor_warmup_s") != 75
            or attached.get("perf_page_cnt") != SENSOR_PERF_PAGES
            or (job["journey"] == "fixed-v1"
                and manifest.get("journey_cadence_s") != 2.5)):
        raise ValueError(f"{run_id}: capture settings or revision differ from the plan")
    return {
        "run_id": run_id,
        "evidence_sha256": group["evidence_sha256"],
        "driver_log_sha256": sha256_file(out / f"{run_id}.log"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", choices=CAMPAIGNS, default="v2")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--run-id")
    parser.add_argument("--redis-url", required=True, choices=[REDIS_URL],
                        help="confirm that the dedicated VM DB0 is safe for this harness")
    args = parser.parse_args()
    matrix = jobs(args.campaign)
    if args.run_id is not None and args.run_id not in {job["run_id"] for job in matrix}:
        parser.error("--run-id must belong to the selected benign campaign")
    run_root, artifact, _ = campaign_settings(args.campaign)
    args.python = str(ROOT / ".venv/bin/python")
    args.sensor_python = "python3"
    sensor_options = ["--sensor-perf-pages", str(SENSOR_PERF_PAGES)]
    harness_script = ("scripts/supervised_harness.py"
                      if args.campaign in SUPERVISED_CAMPAIGNS else "eval/harness.py")

    revision = git_revision(ROOT)
    if revision.get("dirty") is not False or not revision.get("commit"):
        raise ValueError("collection requires a clean committed checkout")
    for journey, digest in JOURNEY_HASHES.items():
        script = ROOT / "locust" / f"{journey.removesuffix('-v1')}_journey.py"
        if sha256_file(script) != digest:
            raise ValueError(f"{journey}: journey hash differs from the declaration")
    if artifact.exists() or artifact.with_suffix(".json").exists():
        raise ValueError("a freeze already started for this campaign; preserve the existing files")

    out = run_root.parent
    plan = {"revision": revision["commit"], "journey_sha256": JOURNEY_HASHES,
            "redis_url": args.redis_url, "jobs": matrix}
    if args.campaign != "v2":
        plan.update(campaign=f"augmented-{args.campaign}", sensor_perf_pages=SENSOR_PERF_PAGES)
    if args.campaign in SUPERVISED_CAMPAIGNS:
        plan["capture_armed_after_perf_setup"] = True
    if args.dry_run:
        if out.exists():
            raise ValueError("campaign path already exists; preserve it")
        for job in matrix:
            print(f"PREFLIGHT {job['run_id']}", flush=True)
            subprocess.run(command_for(job, args, out,
                                       harness_script=harness_script)
                           + sensor_options + ["--dry-run"],
                           cwd=ROOT, check=True)
        print("DRY RUN COMPLETE: 10/10 benign jobs; no measured traffic")
        return 0

    plan_path = out / "plan.json"
    index_path = out / "index.json"
    if out.exists():
        if json.loads(plan_path.read_text(encoding="utf-8")) != plan:
            raise ValueError("existing collection plan differs; preserve and stop")
        index = json.loads(index_path.read_text(encoding="utf-8"))
        if not isinstance(index, list) or len(index) >= len(matrix):
            raise ValueError("index is invalid or collection already complete")
        ids = {job["run_id"] for job in matrix[:len(index)]}
        expected = {"plan.json", "index.json", "runs"} | {f"{key}.log" for key in ids}
        if ({path.name for path in out.iterdir()} != expected
                or {path.name for path in run_root.iterdir()} != ids):
            raise ValueError("unindexed or missing evidence; preserve and stop")
        if any(entry != audit(out, job, plan["revision"], campaign=args.campaign)
               for entry, job in zip(index, matrix)):
            raise ValueError("previous capture evidence changed; preserve and stop")
    else:
        if args.run_id != matrix[0]["run_id"]:
            raise ValueError(f"the first declared job is {matrix[0]['run_id']}")
        out.mkdir(parents=True, exist_ok=False)
        plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        run_root.mkdir()
        index = []
        index_path.write_text("[]\n", encoding="utf-8")

    job = matrix[len(index)]
    if args.run_id != job["run_id"]:
        raise ValueError(f"the next declared job is {job['run_id']}")
    with (out / f"{args.run_id}.log").open("x", encoding="utf-8") as log:
        subprocess.run(command_for(job, args, out,
                                   harness_script=harness_script) + sensor_options,
                       cwd=ROOT,
                       stdout=log, stderr=subprocess.STDOUT, check=True,
                       env={**os.environ, "WAF_TELEMETRY_LIMIT": "100000"})
    index.append(audit(out, job, plan["revision"], campaign=args.campaign))
    pending_index = index_path.with_suffix(".pending")
    with pending_index.open("x", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2)
        handle.write("\n")
    pending_index.replace(index_path)
    print(f"VALID {args.run_id} ({len(index)}/{len(matrix)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
