"""Collect only the predeclared sensor-backed independent detector groups.

This is a one-way gate: it verifies the already-frozen artifact *before* creating
the output directory or starting any held-out traffic. It never fits, calibrates,
or changes a threshold. The resulting run directories are consumed directly by
``python3 -m ml.evaluate_conditional``.

Run as root on the lab VM because the harness owns the namespaces and BCC sensor:

    sudo .venv/bin/python scripts/collect_model_test.py \
      --out eval/captures/conditional-test-v1 \
      --redis-url redis://127.0.0.1:6379/0 \
      --frozen-manifest ml/artifacts/model_conditional_v1.json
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

from ml.evaluate_conditional import verify_frozen


def expected_runs() -> list[dict]:
    """Frozen test matrix: three legitimate runs and three DoW paces."""
    jobs = []
    for rep in (1, 2, 3):
        jobs.append({
            "run_id": f"conditional-test-benign-r{rep}",
            "workload": "benign", "seed": 300 + rep, "repetition": rep,
            "users": 10, "seconds": 120, "journey": "fixed-v1",
            "dow_pace_s": None, "timeout_s": 25.0,
        })
    for index, pace in enumerate((0.5, 1.0, 2.0), start=1):
        jobs.append({
            "run_id": f"conditional-test-dow-pace-{str(pace).replace('.', '_')}",
            "workload": "dow", "seed": 400 + index, "repetition": 1,
            "users": 3, "seconds": 60, "journey": None,
            "dow_pace_s": pace, "timeout_s": 15.0,
        })
    return jobs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--redis-url", required=True)
    parser.add_argument("--python", default=str(ROOT / ".venv/bin/python"),
                        help="application/Locust virtualenv interpreter")
    parser.add_argument("--sensor-python", default="python3",
                        help="system interpreter that provides BCC")
    parser.add_argument("--frozen-model", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--frozen-manifest", type=Path, required=True)
    args = parser.parse_args()

    model = args.frozen_model.resolve()
    frozen_manifest = args.frozen_manifest.resolve()
    # Crucially, this happens before `out.mkdir`: failed freeze validation opens
    # no held-out run and leaves no ambiguous partial campaign directory.
    frozen = verify_frozen(model, frozen_manifest, allow_revision_mismatch=False)

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    plan = {
        "schema": "p20-conditional-test-plan",
        "schema_version": 1,
        "frozen_model_sha256": frozen["manifest"]["model_sha256"],
        "frozen_dataset_sha256": frozen["manifest"]["dataset_sha256"],
        "jobs": expected_runs(),
    }
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n",
                                   encoding="utf-8")
    index = []
    for job in plan["jobs"]:
        command = [
            args.python, "eval/harness.py",
            "--runs", str(out / "runs"),
            "--redis-url", args.redis_url,
            "--python", args.python,
            "run", "--config", "C1", "--sensor",
            "--sensor-python", args.sensor_python,
            "--sensor-warmup", "75",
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
                            "--journey-cadence", "2.5"])
        if job["dow_pace_s"] is not None:
            command.extend(["--dow-pace", str(job["dow_pace_s"]),
                            "--profile", "undercap"])
        print(f"START {job['run_id']}", flush=True)
        with (out / f"{job['run_id']}.log").open("w", encoding="utf-8") as log:
            child = subprocess.run(
                command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                env={**os.environ, "WAF_TELEMETRY_LIMIT": "100000"},
            )
        path = out / "runs" / job["run_id"] / "manifest.json"
        manifest = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if child.returncode or manifest.get("invalid") is not False:
            raise ValueError(
                f"invalid held-out capture {job['run_id']}; preserve its log and "
                "resolve readiness without changing the frozen model")
        if ((manifest.get("sensor") or {}).get("status") != "stopped"
                or (manifest.get("sensor") or {}).get("lost_events") != 0):
            raise ValueError(f"invalid sensor provenance for {job['run_id']}")
        index.append({**job, "manifest": str(path.relative_to(out)),
                      "features_sha256": manifest["features"]["sha256"]})
        (out / "index.json").write_text(json.dumps(index, indent=2) + "\n",
                                        encoding="utf-8")
        print(f"VALID {job['run_id']} ({len(index)}/{len(plan['jobs'])})",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
