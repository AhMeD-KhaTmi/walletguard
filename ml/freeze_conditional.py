"""Freeze the conditional-spending prototype on fresh real-sensor C1 runs.

The prototype in :mod:`ml.conditional_spending` is fitted in memory by the handoff
notebook. That is not enough for an independent evaluation: the model, its input
order, threshold, seed, training-data hash, code revision and dependency versions
must be fixed *before* any held-out data is opened.

This script is deliberately narrow. It reads only the run directories named on the
command line, refuses anything that is not a valid sensor-backed C1 capture, and
never looks at evaluation/test runs. The frozen artifact and manifest are written
together; :mod:`ml.evaluate_conditional` refuses to score unless the artifact hash
still matches the manifest.

    python3 -m ml.freeze_conditional --runs eval/runs \
        --fit benign-c1-fit-r1 benign-c1-fit-r2 \
        --calibration benign-c1-cal-r1 benign-c1-cal-r2 \
        --out ml/artifacts/model_conditional_v1.joblib
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:  # support `python3 ml/freeze_conditional.py`
    sys.path.insert(0, str(ROOT))

from eval.compute_metrics import read_attempts  # noqa: E402
from eval import manifest as manifest_mod  # noqa: E402
from ml.conditional_spending import INPUTS, ConditionalSpendingScorer  # noqa: E402
from ml.reservation_history import join_reservation_history  # noqa: E402
from scripts.augmented_data import join_rows  # noqa: E402
from waf.features import FEATURE_VERSION  # noqa: E402

SCHEMA = "p20-conditional-model"
SCHEMA_VERSION = 1
REQUIRED_FLAGS = {"WAF_MODE": "observe", "WAF_ML": "0", "WAF_EBPF_SIGNALS": "1"}


class FreezeError(ValueError):
    """The requested runs cannot produce an honest frozen artifact."""


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_jsonl(path: pathlib.Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def load_run(runs_dir: pathlib.Path, run_id: str) -> dict:
    run_dir = runs_dir / run_id
    manifest_path = run_dir / "manifest.json"
    features_path = run_dir / "features.jsonl"
    if not manifest_path.is_file():
        raise FreezeError(f"{run_id}: missing manifest.json")
    if not features_path.is_file() or features_path.stat().st_size == 0:
        raise FreezeError(f"{run_id}: missing or empty features.jsonl")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("invalid") is not False:
        raise FreezeError(f"{run_id}: manifest is not a valid run")
    if manifest.get("config") != "C1":
        raise FreezeError(f"{run_id}: expected a C1 capture, got {manifest.get('config')!r}")
    flags = manifest.get("flags") or {}
    for key, expected in REQUIRED_FLAGS.items():
        if flags.get(key) != expected:
            raise FreezeError(f"{run_id}: {key}={flags.get(key)!r}, expected {expected!r}")
    sensor = manifest.get("sensor") or {}
    if sensor.get("status") != "stopped" or not sensor.get("attached"):
        raise FreezeError(f"{run_id}: sensor was not attached and cleanly stopped")
    if int(sensor.get("lost_events") or 0) != 0:
        raise FreezeError(f"{run_id}: sensor reported lost events; the capture is not honest")
    sensor_events = manifest.get("sensor_events") or {}
    sensor_events_path = run_dir / str(sensor_events.get("file") or "")
    if (sensor_events.get("status") != "ok" or not sensor_events_path.is_file()
            or sha256_file(sensor_events_path) != sensor_events.get("sha256")):
        raise FreezeError(f"{run_id}: measured sensor-event archive is missing or changed")
    feature_evidence = manifest.get("features") or {}
    if (feature_evidence.get("status") != "ok"
            or sha256_file(features_path) != feature_evidence.get("sha256")):
        raise FreezeError(f"{run_id}: feature archive hash does not match its manifest")
    if manifest.get("workload") != "benign":
        raise FreezeError(f"{run_id}: fitting data must come from benign traffic")
    journey = manifest.get("journey") or manifest.get("extra", {}).get("journey")
    if journey != "fixed-v1":
        raise FreezeError(f"{run_id}: expected the fixed-v1 journey, got {journey!r}")
    if manifest.get("journey_agent_steps") != [1, 3, 5, 8]:
        raise FreezeError(
            f"{run_id}: journey step groups are {manifest.get('journey_agent_steps')!r}, "
            "expected [1, 3, 5, 8]")

    features = read_jsonl(features_path)
    attempts = read_attempts(run_dir)
    job = {"split": "fit", "run_id": run_id, "workload": manifest["workload"]}
    joined, quality = join_rows(attempts, features, job, run_id)
    if not quality["passed"]:
        raise FreezeError(f"{run_id}: join coverage below the 98% gate: {quality}")
    rows = [row for row in join_reservation_history(joined, features)
            if row["route"] == "/chat"]
    if not rows:
        raise FreezeError(f"{run_id}: no measured chat rows survived the sensor gate")
    steps = sorted({int(row["agent_steps"]) for row in rows})
    return {
        "run_id": run_id,
        "workload": manifest["workload"],
        "rows": rows,
        "quality": quality,
        "agent_steps": steps,
        "features_sha256": sha256_file(features_path),
        "manifest_sha256": sha256_file(manifest_path),
        "manifest": manifest,
    }


def dataset_digest(groups: list[dict]) -> str:
    digest = hashlib.sha256()
    for group in sorted(groups, key=lambda item: item["run_id"]):
        digest.update(f"{group['run_id']}:{group['features_sha256']}:"
                      f"{group['manifest_sha256']}\n".encode())
    return digest.hexdigest()


def dependency_versions() -> dict:
    import joblib
    import numpy
    import pandas
    import sklearn

    return {
        "python": sys.version.split()[0],
        "scikit-learn": sklearn.__version__,
        "numpy": numpy.__version__,
        "pandas": pandas.__version__,
        "joblib": joblib.__version__,
    }


def freeze(fit_groups: list[dict], calibration_groups: list[dict]) -> tuple[dict, dict]:
    fitting = [row for group in fit_groups for row in group["rows"]]
    calibration = [row for group in calibration_groups for row in group["rows"]]
    fit_steps = {int(row["agent_steps"]) for row in fitting}
    calibration_steps = {int(row["agent_steps"]) for row in calibration}
    if fit_steps != calibration_steps:
        raise FreezeError(
            "fitting and calibration must cover the same agent-step groups "
            f"(fit={sorted(fit_steps)}, calibration={sorted(calibration_steps)})")
    if len(fitting) < 30 or len(calibration) < 30:
        raise FreezeError("need at least 30 chat rows per split to fit and calibrate")
    model = ConditionalSpendingScorer.fit(fitting, calibration)
    details = {
        "fit": [{"run_id": group["run_id"], "rows": len(group["rows"]),
                 "agent_steps": group["agent_steps"],
                 "features_sha256": group["features_sha256"],
                 "manifest_sha256": group["manifest_sha256"],
                 "join_quality": group["quality"]} for group in fit_groups],
        "calibration": [{"run_id": group["run_id"], "rows": len(group["rows"]),
                         "agent_steps": group["agent_steps"],
                         "features_sha256": group["features_sha256"],
                         "manifest_sha256": group["manifest_sha256"],
                         "join_quality": group["quality"]} for group in calibration_groups],
    }
    return model, details


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", default="eval/runs")
    parser.add_argument("--fit", nargs="+", required=True)
    parser.add_argument("--calibration", nargs="+", required=True)
    parser.add_argument("--out", type=pathlib.Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--manifest-out", type=pathlib.Path, default=None)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    runs_dir = pathlib.Path(args.runs)
    if not runs_dir.is_absolute():
        runs_dir = ROOT / runs_dir
    out = args.out if args.out.is_absolute() else ROOT / args.out
    manifest_out = (args.manifest_out if args.manifest_out
                    else out.with_suffix(".json"))
    if not manifest_out.is_absolute():
        manifest_out = ROOT / manifest_out
    if out.exists() and not args.overwrite:
        raise FreezeError(f"refusing to overwrite frozen artifact: {out}")
    overlap = set(args.fit) & set(args.calibration)
    if overlap:
        raise FreezeError(f"fit and calibration runs overlap: {sorted(overlap)}")

    fit_groups = [load_run(runs_dir, run_id) for run_id in args.fit]
    calibration_groups = [load_run(runs_dir, run_id) for run_id in args.calibration]
    all_groups = [*fit_groups, *calibration_groups]
    revisions = {(group["manifest"].get("code_revision") or {}).get("commit")
                 for group in all_groups}
    dirty = [(group["run_id"], (group["manifest"].get("code_revision") or {}).get("dirty"))
             for group in all_groups]
    current_revision = manifest_mod.git_revision(ROOT)
    if None in revisions or len(revisions) != 1:
        raise FreezeError(f"capture runs do not share one recorded code revision: {revisions}")
    journey_sha = sha256_file(ROOT / "locust/fixed_journey.py")
    mismatched = [group["run_id"] for group in all_groups
                  if group["manifest"].get("journey_script_sha256") != journey_sha]
    if mismatched:
        raise FreezeError(
            "journey script changed since these captures; refusing to mix definitions: "
            f"{mismatched}")
    cadences = {group["manifest"].get("journey_cadence_s") for group in all_groups}
    if None in cadences or len(cadences) != 1:
        raise FreezeError(f"capture runs do not share one journey cadence: {cadences}")
    if any(value for _, value in dirty):
        raise FreezeError(f"capture run recorded a dirty tree: {dirty}")
    if current_revision.get("dirty") or current_revision.get("commit") not in revisions:
        raise FreezeError(
            "freeze must run from the same clean revision that produced every capture")
    model, details = freeze(fit_groups, calibration_groups)

    out.parent.mkdir(parents=True, exist_ok=True)
    import joblib

    joblib.dump(model, out)
    artifact_sha = sha256_file(out)
    reloaded = joblib.load(out)
    if (reloaded.threshold != model.threshold
            or list(reloaded.scales) != list(model.scales)
            or len(reloaded.support) != len(model.support)):
        raise FreezeError("round-tripped artifact does not match the fitted model")

    created = manifest_mod.utc_now()
    manifest = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "created_utc": created,
        "model_file": out.name,
        "model_sha256": artifact_sha,
        "inputs": list(INPUTS),
        "input_order": list(INPUTS),
        "threshold": model.threshold,
        "calibration_percentile": 0.5,
        "estimator": {"type": "IsolationForest", "n_estimators": 100,
                      "random_state": 42, "n_jobs": 1, "transform": "directional-log1p"},
        "seed": 42,
        "feature_version": FEATURE_VERSION,
        "flags": dict(REQUIRED_FLAGS),
        "journey": "fixed-v1",
        "journey_script_sha256": journey_sha,
        "journey_cadence_s": sorted(cadences)[0],
        "runs": details,
        "dataset_sha256": dataset_digest(all_groups),
        "rows": {"fit": sum(len(group["rows"]) for group in fit_groups),
                 "calibration": sum(len(group["rows"]) for group in calibration_groups)},
        "agent_steps": sorted({int(row["agent_steps"])
                               for group in fit_groups for row in group["rows"]}),
        "code_revision": current_revision,
        "software": dependency_versions(),
        "environment": manifest_mod.environment(),
        "notes": ["frozen before any independent evaluation data was opened"],
    }
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")
    print(json.dumps({"frozen": str(out), "manifest": str(manifest_out),
                      "model_sha256": artifact_sha, "threshold": model.threshold,
                      "rows": manifest["rows"], "agent_steps": manifest["agent_steps"],
                      "created_utc": created}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except FreezeError as exc:
        print(f"freeze refused: {exc}", file=sys.stderr)
        raise SystemExit(1)
