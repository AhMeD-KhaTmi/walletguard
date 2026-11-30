"""Read-only re-verification of an indexed conditional follow-up campaign.

Recomputes every indexed manifest, feature, sensor-event, driver-log and
archived-file hash, and re-runs the join/accounting gates against the
revision recorded in ``plan.json``. It never starts traffic, scores a model
or writes inside the campaign directory.

    python scripts/verify_followup_capture.py \
      --out eval/runs/conditional-followup-v5 --matrix v5 \
      --report eval/results/conditional-v5-verification.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:
    sys.path.insert(0, str(ROOT))

from scripts.collect_conditional_followup import expected_runs, validate_capture


def verify(out: Path, matrix: str) -> dict:
    plan_path = out / "plan.json"
    index_path = out / "index.json"
    if not plan_path.is_file() or not index_path.is_file():
        raise ValueError("campaign is missing plan.json or index.json")
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    jobs = expected_runs(matrix)
    if plan.get("matrix_id") != f"conditional-followup-{matrix}":
        raise ValueError("plan matrix_id does not match --matrix")
    if plan.get("jobs") != jobs:
        raise ValueError("plan jobs differ from the declared matrix")
    revision = (plan.get("collection_revision") or {}).get("commit")
    if not revision:
        raise ValueError("plan lacks a collection revision")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(index, list) or len(index) > len(jobs):
        raise ValueError("index is not a valid prefix of the declared matrix")
    verified = []
    for position, entry in enumerate(index):
        job = jobs[position]
        if entry.get("run_id") != job["run_id"]:
            raise ValueError(f"index position {position} is not {job['run_id']}")
        recomputed = validate_capture(out, job, revision)
        if recomputed != entry:
            raise ValueError(f"{job['run_id']}: index entry differs from recomputation")
        verified.append({
            "run_id": job["run_id"],
            "manifest_sha256": entry["manifest_sha256"],
            "features_sha256": entry["features_sha256"],
            "sensor_events_sha256": entry["sensor_events_sha256"],
            "driver_log_sha256": entry["driver_log_sha256"],
            "join_quality": entry["join_quality"],
            "accounting": entry["accounting"],
            "evidence_files": len(entry["evidence_sha256"]),
        })
    return {
        "schema": "p20-conditional-followup-verification",
        "schema_version": 1,
        "matrix_id": plan["matrix_id"],
        "collection_revision": revision,
        "model_sha256": plan.get("model_sha256"),
        "runs_verified": len(verified),
        "runs_expected": len(jobs),
        "complete": len(verified) == len(jobs),
        "runs": verified,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--matrix", required=True,
                        choices=["v1", "v2", "v3", "v4", "v5"])
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists():
        raise ValueError(f"refusing to overwrite {args.report}")
    report = verify(args.out.resolve(), args.matrix)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    print(f"VERIFY-OK {report['runs_verified']}/{report['runs_expected']} "
          f"{report['matrix_id']}: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
