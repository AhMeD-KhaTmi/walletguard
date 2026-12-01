"""Score a frozen conditional model and C3 on identical held-out C1 rows.

The frozen artifact is opened only after :mod:`ml.freeze_conditional` has written
it. This script refuses to run when the artifact hash, input order, feature
version, code revision or scikit-learn version no longer match the manifest: a
score produced under a different environment is not the frozen model's score.

The comparison is deliberately offline and row-matched. Both detectors see the
same measured ``/chat`` observations from the same real-sensor C1 captures, so
the only difference is the model and threshold:

* benign captures: candidate vs C3 false alerts on legitimate chat;
* paced Denial-of-Wallet captures: candidate vs C3 detection at each pace;
* a kernel-mask ablation shows what the connection channel contributes.

    python3 -m ml.evaluate_conditional --runs eval/runs \
        --run benign-test-r1 dow-pace-2-r1 dow-pace-5-r1 \
        --out eval/results/conditional-eval.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:
    sys.path.insert(0, str(ROOT))

from eval.compute_metrics import read_attempts  # noqa: E402
from eval import manifest as manifest_mod  # noqa: E402
from ml.conditional_spending import INPUTS  # noqa: E402
from ml.reservation_history import join_reservation_history  # noqa: E402
from scripts.augmented_data import join_rows  # noqa: E402
from waf.features import FEATURE_VERSION  # noqa: E402
from waf.scoring import Scorer  # noqa: E402

SCHEMA = "p20-conditional-evaluation"
SCHEMA_VERSION = 1
C3_DEFAULT = ROOT / "ml/artifacts/model_base_volume_v1.joblib"
BENIGN_JOURNEYS = {
    "fixed-v1": ROOT / "locust/fixed_journey.py",
    "varied-v1": ROOT / "locust/varied_journey.py",
    "kernel-pair-v1": ROOT / "locust/kernel_pair_journey.py",
    "kernel-pair-v2": ROOT / "locust/kernel_pair_v2_journey.py",
    "kernel-pair-v3": ROOT / "locust/kernel_pair_v3_journey.py",
}


class EvaluationError(ValueError):
    """The frozen model or the held-out data cannot be used honestly."""


def sha256_file(path: pathlib.Path) -> str:
    import hashlib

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


def verify_frozen(model_path: pathlib.Path, manifest_path: pathlib.Path,
                  allow_revision_mismatch: bool) -> dict:
    import joblib
    import numpy
    import sklearn

    if not manifest_path.is_file():
        raise EvaluationError(f"frozen manifest missing: {manifest_path}")
    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("schema") != "p20-conditional-model":
        raise EvaluationError("manifest is not a frozen conditional model")
    if not model_path.is_file():
        raise EvaluationError(f"frozen artifact missing: {model_path}")
    if sha256_file(model_path) != frozen.get("model_sha256"):
        raise EvaluationError("frozen artifact hash does not match the manifest")
    if frozen.get("inputs") != list(INPUTS) or frozen.get("input_order") != list(INPUTS):
        raise EvaluationError("frozen input order differs from this code")
    if frozen.get("feature_version") != FEATURE_VERSION:
        raise EvaluationError("frozen feature version differs from this code")
    versions = frozen.get("software") or {}
    if versions.get("scikit-learn") != sklearn.__version__:
        raise EvaluationError(
            "scikit-learn version mismatch; scoring would not reproduce the freeze")
    if versions.get("numpy") != numpy.__version__:
        raise EvaluationError("numpy version mismatch; scoring would not reproduce the freeze")
    revision = frozen.get("code_revision") or {}
    current = manifest_mod.git_revision(ROOT)
    if not allow_revision_mismatch and current.get("commit") != revision.get("commit"):
        raise EvaluationError(
            "code revision is not the frozen revision; check out the frozen commit "
            "or pass --allow-revision-mismatch and record the deviation")
    model = joblib.load(model_path)
    if model.threshold != frozen.get("threshold"):
        raise EvaluationError("artifact threshold differs from the manifest")
    return {"manifest": frozen, "model": model, "revision": current}


def load_test_run(runs_dir: pathlib.Path, run_id: str) -> dict:
    run_dir = runs_dir / run_id
    manifest_path = run_dir / "manifest.json"
    features_path = run_dir / "features.jsonl"
    if not manifest_path.is_file():
        raise EvaluationError(f"{run_id}: missing manifest.json")
    if not features_path.is_file() or features_path.stat().st_size == 0:
        raise EvaluationError(f"{run_id}: missing or empty features.jsonl")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("invalid") is not False:
        raise EvaluationError(f"{run_id}: manifest is not a valid run")
    if manifest.get("config") != "C1":
        raise EvaluationError(f"{run_id}: held-out rows must come from a C1 capture")
    flags = manifest.get("flags") or {}
    if (flags.get("WAF_MODE") != "observe" or flags.get("WAF_ML") != "0"
            or flags.get("WAF_EBPF_SIGNALS") != "1"):
        raise EvaluationError(f"{run_id}: not the sensor-backed C1 variant")
    sensor = manifest.get("sensor") or {}
    if sensor.get("status") != "stopped" or not sensor.get("attached"):
        raise EvaluationError(f"{run_id}: sensor was not attached and cleanly stopped")
    if int(sensor.get("lost_events") or 0) != 0:
        raise EvaluationError(f"{run_id}: sensor reported lost events")
    sensor_events = manifest.get("sensor_events") or {}
    sensor_events_path = run_dir / str(sensor_events.get("file") or "")
    if (sensor_events.get("status") != "ok" or not sensor_events_path.is_file()
            or sha256_file(sensor_events_path) != sensor_events.get("sha256")):
        raise EvaluationError(f"{run_id}: measured sensor-event archive is missing or changed")
    feature_evidence = manifest.get("features") or {}
    if (feature_evidence.get("status") != "ok"
            or sha256_file(features_path) != feature_evidence.get("sha256")):
        raise EvaluationError(f"{run_id}: feature archive hash does not match its manifest")

    features = read_jsonl(features_path)
    if manifest["workload"] == "benign":
        journey = manifest.get("journey")
        if journey not in BENIGN_JOURNEYS:
            raise EvaluationError(f"{run_id}: undeclared benign held-out journey {journey!r}")
        journey_sha = sha256_file(BENIGN_JOURNEYS[journey])
        if manifest.get("journey_script_sha256") != journey_sha:
            raise EvaluationError(f"{run_id}: journey script changed since the capture")
        if journey.startswith("kernel-pair-"):
            probes = manifest.get("kernel_probes") or {}
            if probes.get("status") != "ok" or not probes.get("files"):
                raise EvaluationError(f"{run_id}: kernel probe archive not verified")
            for item in probes["files"]:
                name = item.get("file")
                if (not isinstance(name, str) or pathlib.Path(name).name != name
                        or not (run_dir / name).is_file()
                        or sha256_file(run_dir / name) != item.get("sha256")):
                    raise EvaluationError(f"{run_id}: kernel probe archive changed")
    attempts = read_attempts(run_dir)
    job = {"split": "test", "run_id": run_id, "workload": manifest["workload"]}
    joined, quality = join_rows(attempts, features, job, run_id)
    if not quality["passed"]:
        raise EvaluationError(f"{run_id}: join coverage below the 98% gate: {quality}")
    rows = [row for row in join_reservation_history(joined, features)
            if row["route"] == "/chat"]
    if not rows:
        raise EvaluationError(f"{run_id}: no measured chat rows survived the sensor gate")
    return {
        "run_id": run_id,
        "workload": manifest["workload"],
        "label": "benign" if manifest["workload"] == "benign" else "attack",
        "dow_pace_s": manifest.get("dow_pace_s"),
        "rows": rows,
        "quality": quality,
    }


def flags_for(model, rows, *, mask_kernel=False) -> list[bool]:
    scores = model.score_many(rows, mask_kernel=mask_kernel)
    return [bool(score < model.threshold) for score in scores]


def group_key(run: dict, row: dict) -> tuple:
    return (run["workload"], run["dow_pace_s"], int(row["agent_steps"]))


def summarize(records: list[dict]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for record in records:
        key = group_key(record["run"], record["row"])
        group = groups.setdefault(key, {
            "workload": key[0], "dow_pace_s": key[1], "agent_steps": key[2],
            "label": record["run"]["label"], "rows": 0,
            "candidate_flags": 0, "c3_flags": 0, "masked_flags": 0,
            "c3_only": 0, "candidate_only": 0, "runs": set(),
        })
        group["rows"] += 1
        group["runs"].add(record["run"]["run_id"])
        group["candidate_flags"] += int(record["candidate"])
        group["c3_flags"] += int(record["c3"])
        group["masked_flags"] += int(record["masked"])
        if record["c3"] and not record["candidate"]:
            group["c3_only"] += 1
        if record["candidate"] and not record["c3"]:
            group["candidate_only"] += 1
    output = []
    for group in groups.values():
        group["runs"] = sorted(group["runs"])
        group["candidate_rate"] = group["candidate_flags"] / group["rows"]
        group["c3_rate"] = group["c3_flags"] / group["rows"]
        group["masked_rate"] = group["masked_flags"] / group["rows"]
        group["rate_name"] = ("false_alert_rate" if group["label"] == "benign"
                              else "recall")
        output.append(group)
    return sorted(output, key=lambda item: (item["workload"], item["dow_pace_s"] or 0,
                                            item["agent_steps"]))


def timed(model, rows, *, mask_kernel: bool | None = None) -> float:
    """Median wall time in milliseconds per row over three runs."""
    samples = []
    for _ in range(3):
        start = time.perf_counter()
        if mask_kernel is None:
            model.score_many(rows)
        else:
            model.score_many(rows, mask_kernel=mask_kernel)
        samples.append((time.perf_counter() - start) * 1000 / max(1, len(rows)))
    samples.sort()
    return samples[1]


def acceptance(groups: list[dict]) -> list[dict]:
    checks = []
    benign = [group for group in groups if group["label"] == "benign"]
    attacks = [group for group in groups if group["label"] == "attack"]
    if benign:
        candidate = sum(group["candidate_flags"] for group in benign)
        c3 = sum(group["c3_flags"] for group in benign)
        rows = sum(group["rows"] for group in benign)
        candidate_rate = candidate / rows
        c3_rate = c3 / rows
        checks.append({
            "check": "benign_false_alerts_fewer_than_c3",
            "candidate_flags": candidate, "c3_flags": c3,
            "candidate_rate": candidate_rate, "c3_rate": c3_rate,
            "passed": candidate < c3,
        })
        checks.append({
            "check": "benign_false_alerts_at_most_10pct",
            "candidate_flags": candidate, "rows": rows,
            "candidate_rate": candidate_rate,
            "passed": candidate_rate <= 0.10,
        })
        for group in benign:
            group_rate = group["candidate_flags"] / group["rows"]
            checks.append({
                "check": f"benign_false_alerts_at_most_10pct_steps_{group['agent_steps']}",
                "candidate_flags": group["candidate_flags"], "rows": group["rows"],
                "candidate_rate": group_rate,
                "passed": group_rate <= 0.10,
            })
        checks.append({
            "check": "benign_rate_within_one_point_of_c3",
            "candidate_rate": candidate_rate, "c3_rate": c3_rate,
            "passed": candidate_rate <= c3_rate + 0.01,
        })
    else:
        checks.append({"check": "benign_false_alerts_fewer_than_c3",
                       "passed": False, "detail": "no benign test group"})
    if attacks:
        candidate = sum(group["candidate_flags"] for group in attacks)
        c3 = sum(group["c3_flags"] for group in attacks)
        rows = sum(group["rows"] for group in attacks)
        checks.append({
            "check": "aggregate_threat_recall_within_one_point_of_c3",
            "candidate_recall": candidate / rows, "c3_recall": c3 / rows,
            "passed": candidate / rows >= c3 / rows - 0.01,
        })
    dow = [group for group in attacks if group["workload"] == "dow"]
    paces = sorted({group["dow_pace_s"] for group in dow},
                   key=lambda pace: (pace is None, pace))
    for pace in paces:
        selected = [group for group in dow if group["dow_pace_s"] == pace]
        candidate = sum(group["candidate_flags"] for group in selected)
        c3 = sum(group["c3_flags"] for group in selected)
        c3_only = sum(group["c3_only"] for group in selected)
        checks.append({
            "check": f"dow_recall_preserved_pace_{pace}",
            "dow_pace_s": pace, "candidate_flags": candidate, "c3_flags": c3,
            "c3_only": c3_only,
            "passed": candidate >= c3 and candidate > 0 and c3_only == 0,
        })
    if not paces:
        checks.append({"check": "dow_recall_preserved", "passed": False,
                       "detail": "no attack test group"})
    return checks


def aggregate_metrics(records: list[dict]) -> dict:
    """Aggregate recall/precision over the frozen test set; counts, not guesses."""
    benign = [record for record in records if record["run"]["label"] == "benign"]
    attack = [record for record in records if record["run"]["label"] == "attack"]
    result = {}
    for name, flag in (("candidate", "candidate"), ("c3", "c3"), ("masked", "masked")):
        true_positive = sum(int(record[flag]) for record in attack)
        false_positive = sum(int(record[flag]) for record in benign)
        false_negative = len(attack) - true_positive
        result[name] = {
            "attack_rows": len(attack), "benign_rows": len(benign),
            "true_positive": true_positive, "false_positive": false_positive,
            "false_negative": false_negative,
            "recall": true_positive / len(attack) if attack else None,
            "false_alert_rate": false_positive / len(benign) if benign else None,
            "precision": (true_positive / (true_positive + false_positive)
                          if true_positive + false_positive else None),
        }
    changed = [record for record in records if record["candidate"] != record["masked"]]
    deltas = [record["candidate_score"] - record["masked_score"] for record in changed]
    result["kernel_contribution"] = {
        "rows": len(records),
        "rows_whose_flag_changed_when_masked": len(changed),
        "mean_score_delta_on_changed_rows": (sum(deltas) / len(deltas)
                                             if deltas else None),
        "changed_attack_flags": sum(1 for record in changed
                                    if record["run"]["label"] == "attack"),
        "changed_benign_flags": sum(1 for record in changed
                                    if record["run"]["label"] == "benign"),
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", default="eval/runs")
    parser.add_argument("--run", nargs="+", required=True,
                        help="held-out run IDs, opened only after the freeze")
    parser.add_argument("--model", type=pathlib.Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--manifest", type=pathlib.Path, default=None)
    parser.add_argument("--c3-model", type=pathlib.Path, default=C3_DEFAULT)
    parser.add_argument("--out", type=pathlib.Path,
                        default=ROOT / "eval/results/conditional-eval.json")
    parser.add_argument("--allow-revision-mismatch", action="store_true")
    args = parser.parse_args()

    runs_dir = pathlib.Path(args.runs)
    if not runs_dir.is_absolute():
        runs_dir = ROOT / runs_dir
    model_path = args.model if args.model.is_absolute() else ROOT / args.model
    manifest_path = (args.manifest if args.manifest
                     else model_path.with_suffix(".json"))
    if not manifest_path.is_absolute():
        manifest_path = ROOT / manifest_path
    c3_path = args.c3_model if args.c3_model.is_absolute() else ROOT / args.c3_model

    frozen = verify_frozen(model_path, manifest_path, args.allow_revision_mismatch)
    candidate = frozen["model"]
    c3 = Scorer(c3_path)
    runs = [load_test_run(runs_dir, run_id) for run_id in args.run]

    records = []
    for run in runs:
        rows = run["rows"]
        candidate_scores = candidate.score_many(rows)
        c3_scores = c3.score_many(rows)
        masked_scores = candidate.score_many(rows, mask_kernel=True)
        for row, candidate_score, c3_score, masked_score in zip(
                rows, candidate_scores, c3_scores, masked_scores):
            records.append({
                "run": run, "row": row,
                "candidate": bool(candidate_score < candidate.threshold),
                "c3": bool(c3_score < c3.threshold),
                "masked": bool(masked_score < candidate.threshold),
                "candidate_score": float(candidate_score),
                "c3_score": float(c3_score),
                "masked_score": float(masked_score),
            })

    groups = summarize(records)
    checks = acceptance(groups)
    report = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "created_utc": manifest_mod.utc_now(),
        "frozen": {
            "model": str(model_path.relative_to(ROOT)) if model_path.is_relative_to(ROOT)
                     else str(model_path),
            "model_sha256": frozen["manifest"]["model_sha256"],
            "threshold": candidate.threshold,
            "inputs": list(INPUTS),
            "dataset_sha256": frozen["manifest"]["dataset_sha256"],
            "code_revision": frozen["manifest"].get("code_revision"),
            "software": frozen["manifest"].get("software"),
        },
        "c3": {"model": str(c3_path.relative_to(ROOT)) if c3_path.is_relative_to(ROOT)
                       else str(c3_path),
               "threshold": c3.threshold,
               "model_sha256": sha256_file(c3_path)},
        "runs": [{"run_id": run["run_id"], "workload": run["workload"],
                  "label": run["label"], "dow_pace_s": run["dow_pace_s"],
                  "rows": len(run["rows"]), "join_quality": run["quality"]}
                 for run in runs],
        "groups": groups,
        "aggregate": aggregate_metrics(records),
        "disagreements": {
            "c3_only": [{"run_id": record["run"]["run_id"],
                         "request_id": record["row"]["request_id"],
                         "workload": record["run"]["workload"],
                         "dow_pace_s": record["run"]["dow_pace_s"]}
                        for record in records
                        if record["c3"] and not record["candidate"]],
            "candidate_only": [{"run_id": record["run"]["run_id"],
                                "request_id": record["row"]["request_id"],
                                "workload": record["run"]["workload"],
                                "dow_pace_s": record["run"]["dow_pace_s"]}
                               for record in records
                               if record["candidate"] and not record["c3"]],
        },
        "overhead_ms_per_row": {
            "candidate": timed(candidate, [record["row"] for record in records],
                               mask_kernel=False),
            "c3": timed(c3, [record["row"] for record in records]),
        },
        "acceptance": checks,
        "passed": all(check["passed"] for check in checks),
    }
    out = args.out if args.out.is_absolute() else ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"wrote {out}")
    for group in groups:
        print(f"  {group['workload']:<20} pace={str(group['dow_pace_s']):>4} "
              f"steps={group['agent_steps']:<2} rows={group['rows']:<4} "
              f"candidate={group['candidate_flags']:<4} c3={group['c3_flags']:<4} "
              f"masked={group['masked_flags']:<4} c3_only={group['c3_only']}")
    for check in checks:
        print(f"  {'PASS' if check['passed'] else 'FAIL'} {check['check']}"
              + (f" (candidate={check.get('candidate_flags')} "
                 f"c3={check.get('c3_flags')})" if "candidate_flags" in check else ""))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvaluationError as exc:
        print(f"evaluation refused: {exc}", file=sys.stderr)
        raise SystemExit(1)
