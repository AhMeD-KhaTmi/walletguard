"""Freeze one prospectively declared diverse-benign augmented candidate.

Only the exact fit/calibration roles for the selected campaign are eligible.
Never mix campaigns or use a held-out capture for fitting or calibration.
This module does not change the historical v1 freezer or scorer.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:
    sys.path.insert(0, str(ROOT))

from eval import manifest as manifest_mod
from ml.conditional_spending import INPUTS, ConditionalSpendingScorer
from ml.evaluate_conditional import BENIGN_JOURNEYS, load_test_run
from ml.freeze_conditional import dataset_digest, dependency_versions, sha256_file
from ml.joint_spending import MODEL_FEATURES, TRANSFORM, JointSpendingScorer
from scripts.audit_conditional_accounting import audit_run
from waf.features import FEATURE_VERSION

RUNS_ROOT = ROOT / "eval/runs/augmented-v2/runs"
ARTIFACT = ROOT / "ml/artifacts/model_conditional_v2.joblib"
STEPS = {1, 3, 5, 8}
SPLITS = {
    "fit": (
        ("aug2-fit-fixed-r1", 1701, "fixed-v1"),
        ("aug2-fit-fixed-r2", 1702, "fixed-v1"),
        ("aug2-fit-fixed-r3", 1703, "fixed-v1"),
        ("aug2-fit-varied-r1", 1711, "varied-v1"),
        ("aug2-fit-varied-r2", 1712, "varied-v1"),
        ("aug2-fit-varied-r3", 1713, "varied-v1"),
    ),
    "calibration": (
        ("aug2-cal-fixed-r1", 1721, "fixed-v1"),
        ("aug2-cal-fixed-r2", 1722, "fixed-v1"),
        ("aug2-cal-varied-r1", 1731, "varied-v1"),
        ("aug2-cal-varied-r2", 1732, "varied-v1"),
    ),
}
REPLACEMENT_RUNS_ROOT = ROOT / "eval/runs/augmented-v2b/runs"
REPLACEMENT_ARTIFACT = ROOT / "ml/artifacts/model_conditional_v2b.joblib"
ARMED_RUNS_ROOT = ROOT / "eval/runs/augmented-v2c/runs"
ARMED_ARTIFACT = ROOT / "ml/artifacts/model_conditional_v2c.joblib"
RECOVERED_RUNS_ROOT = ROOT / "eval/runs/augmented-v2d/runs"
RECOVERED_ARTIFACT = ROOT / "ml/artifacts/model_conditional_v2d.joblib"
JOINT_CAMPAIGN = "joint-v1"
JOINT_RUNS = ROOT / "eval/runs/augmented-joint-v1"
JOINT_ARTIFACT = ROOT / "ml/artifacts/model_conditional_joint_v1.joblib"
JOINT_HELD_OUT = tuple(JOINT_RUNS.with_name(f"{JOINT_RUNS.name}-{role}")
                       for role in ("test", "kernel", "fallback"))
HISTORICAL_CAMPAIGNS = ("v2", "v2b", "v2c", "v2d")
CAMPAIGNS = (*HISTORICAL_CAMPAIGNS, JOINT_CAMPAIGN)
SUPERVISED_CAMPAIGNS = frozenset({"v2c", "v2d", JOINT_CAMPAIGN})
CAMPAIGN_SPLITS = {
    campaign: {
        role: tuple((run_id.replace("aug2-", f"aug{campaign[1:]}-", 1), seed, journey)
                    for run_id, seed, journey in entries)
        for role, entries in SPLITS.items()
    }
    for campaign in HISTORICAL_CAMPAIGNS
}
CAMPAIGN_SPLITS[JOINT_CAMPAIGN] = {
    role: tuple((run_id.replace("aug2-", "augjoint1-", 1), seed + 7700, journey)
                for run_id, seed, journey in entries)
    for role, entries in SPLITS.items()
}


def campaign_settings(campaign: str) -> tuple[Path, Path, dict]:
    if campaign == "v2":
        return RUNS_ROOT, ARTIFACT, SPLITS
    if campaign == "v2b":
        return REPLACEMENT_RUNS_ROOT, REPLACEMENT_ARTIFACT, CAMPAIGN_SPLITS[campaign]
    if campaign == "v2c":
        return ARMED_RUNS_ROOT, ARMED_ARTIFACT, CAMPAIGN_SPLITS[campaign]
    if campaign == "v2d":
        return RECOVERED_RUNS_ROOT, RECOVERED_ARTIFACT, CAMPAIGN_SPLITS[campaign]
    if campaign == JOINT_CAMPAIGN:
        return JOINT_RUNS / "runs", JOINT_ARTIFACT, CAMPAIGN_SPLITS[campaign]
    raise ValueError(f"unknown benign campaign {campaign!r}")


class FreezeV2Error(ValueError):
    """The proposed freeze is not eligible or would overwrite evidence."""


def validate_splits(groups: dict[str, list[dict]], *, campaign: str = "v2") -> None:
    """Reject missing roles, reused UUIDs, wrong steps or mixed revisions."""
    splits = campaign_settings(campaign)[2]
    if set(groups) != set(splits):
        raise FreezeV2Error("expected exactly the fit and calibration roles")
    seen = set()
    revisions = set()
    for role, expected in splits.items():
        selected = groups[role]
        if [g["run_id"] for g in selected] != [run_id for run_id, _, _ in expected]:
            raise FreezeV2Error(f"{role}: wrong run IDs or order")
        steps = set()
        for group in selected:
            revision = group["manifest"].get("code_revision") or {}
            if revision.get("dirty") is not False or not revision.get("commit"):
                raise FreezeV2Error(f"{group['run_id']}: dirty or unknown capture revision")
            revisions.add(revision["commit"])
            for row in group["rows"]:
                request_id = row.get("request_id")
                if (not request_id or request_id in seen
                        or row.get("run_id") != group["run_id"]
                        or row.get("label") != "benign"):
                    raise FreezeV2Error(f"{group['run_id']}: invalid/reused measured UUID")
                seen.add(request_id)
                steps.add(int(row["agent_steps"]))
        if steps != STEPS or sum(len(g["rows"]) for g in selected) < 30:
            raise FreezeV2Error(f"{role}: expected all supported steps and >=30 chat rows")
    if len(revisions) != 1:
        raise FreezeV2Error("fit and calibration captures have different revisions")


def load_group(runs: Path, run_id: str, seed: int, journey: str) -> dict:
    """Check identity, joins, accounting and hashes before returning chat rows."""
    path = runs / run_id
    manifest_path = path / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (manifest.get("run_id") != run_id or manifest.get("seed") != seed
            or manifest.get("workload") != "benign"
            or manifest.get("journey") != journey
            or manifest.get("invalid_reasons") not in (None, [])
            or journey not in BENIGN_JOURNEYS
            or manifest.get("journey_script_sha256")
            != sha256_file(BENIGN_JOURNEYS[journey])):
        raise FreezeV2Error(f"{run_id}: undeclared identity, seed or journey hash")
    run = load_test_run(runs, run_id)
    rows = run["rows"]
    if any(row.get("run_id") != run_id or row.get("label") != "benign"
           for row in rows):
        raise FreezeV2Error(f"{run_id}: invalid measured chat label or run ID")
    features_path = path / "features.jsonl"
    manifest_hash = sha256_file(manifest_path)
    features_hash = sha256_file(features_path)
    accounting = audit_run(path, {
        "manifest_sha256": manifest_hash,
        "features_sha256": features_hash,
        "rows": len(rows),
    })
    evidence = {file.name: sha256_file(file) for file in sorted(path.iterdir())
                if file.is_file()}
    if not evidence:
        raise FreezeV2Error(f"{run_id}: empty evidence")
    return {
        "run_id": run_id, "rows": rows, "manifest": manifest,
        "manifest_sha256": manifest_hash, "features_sha256": features_hash,
        "quality": run["quality"], "accounting": accounting,
        "evidence_sha256": evidence,
    }


def load_splits(runs: Path, *, campaign: str = "v2") -> dict[str, list[dict]]:
    run_root, _, splits = campaign_settings(campaign)
    if runs.resolve() != run_root.resolve():
        raise FreezeV2Error(f"{campaign} freeze requires the new augmented-{campaign} run root")
    if campaign == JOINT_CAMPAIGN and any(path.exists() for path in JOINT_HELD_OUT):
        raise FreezeV2Error("independent capture path already exists; freeze must precede testing")
    # Even *presence* of test data makes a prospective freeze too late.
    observed = {path.name for path in runs.iterdir()}
    if any(name.startswith(("aug2-test-", "aug2b-test-", "aug2c-test-", "aug2d-test-"))
           for name in observed):
        raise FreezeV2Error("test data already exists; freeze must precede testing")
    expected = {run_id for entries in splits.values() for run_id, _, _ in entries}
    if observed != expected or any(not (runs / name).is_dir() for name in expected):
        raise FreezeV2Error("run root must contain exactly the declared fit/calibration IDs")
    index_path = runs.parent / "index.json"
    if not index_path.is_file():
        raise FreezeV2Error("fit/calibration capture index is missing")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    ordered_ids = [run_id for entries in splits.values() for run_id, _, _ in entries]
    if (not isinstance(index, list) or any(not isinstance(item, dict) for item in index)
            or [item.get("run_id") for item in index] != ordered_ids):
        raise FreezeV2Error("fit/calibration capture index is incomplete or out of order")
    groups = {
        role: [load_group(runs, *entry) for entry in entries]
        for role, entries in splits.items()
    }
    validate_splits(groups, campaign=campaign)
    for entry, group in zip(index, (g for split in groups.values() for g in split),
                            strict=True):
        driver_log = runs.parent / f"{group['run_id']}.log"
        if (entry.get("evidence_sha256") != group["evidence_sha256"]
                or not driver_log.is_file()
                or entry.get("driver_log_sha256") != sha256_file(driver_log)):
            raise FreezeV2Error(f"{group['run_id']}: indexed evidence changed")
        if campaign in SUPERVISED_CAMPAIGNS:
            manifest = group["manifest"]
            if (manifest["sensor"]["attached"].get(
                    "capture_armed_after_perf_setup") is not True):
                raise FreezeV2Error(f"{group['run_id']}: sensor arming evidence is missing")
            if (manifest.get("worker_lifecycle") != "supervised_deadline_v1"
                    or manifest.get("worker_stop_timeout_s") != 5
                    or manifest.get("worker_driver_sha256") != sha256_file(
                        ROOT / "scripts/locust_deadline_driver.py")
                    or manifest.get("worker_wrapper_sha256") != sha256_file(
                        ROOT / "scripts/supervised_harness.py")):
                raise FreezeV2Error(
                    f"{group['run_id']}: supervised worker lifecycle is missing")
    return groups


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", choices=CAMPAIGNS, default="v2")
    parser.add_argument("--runs", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    run_root, artifact, _ = campaign_settings(args.campaign)
    runs = (args.runs or run_root).resolve()
    out = (args.out or artifact).resolve()
    manifest_out = out.with_suffix(".json")
    if out != artifact.resolve() or out.exists() or manifest_out.exists():
        raise FreezeV2Error("campaign artifact path is fixed and must not already exist")
    groups = load_splits(runs, campaign=args.campaign)
    revision = manifest_mod.git_revision(ROOT)
    if (revision.get("dirty") is not False
            or revision.get("commit")
            != groups["fit"][0]["manifest"]["code_revision"]["commit"]):
        raise FreezeV2Error("freeze requires the clean capture revision")
    fitting = [row for group in groups["fit"] for row in group["rows"]]
    calibration = [row for group in groups["calibration"] for row in group["rows"]]
    scorer = JointSpendingScorer if args.campaign == JOINT_CAMPAIGN else ConditionalSpendingScorer
    model = scorer.fit(fitting, calibration)

    # No test archive has been opened. This artifact and manifest must be
    # committed before any independent test run is collected.
    import joblib

    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out)
    if joblib.load(out).threshold != model.threshold:
        raise FreezeV2Error("round-tripped artifact threshold changed")
    all_groups = [*groups["fit"], *groups["calibration"]]
    report = {
        "schema": "p20-conditional-model", "schema_version": 2,
        "model_file": out.name, "model_sha256": sha256_file(out),
        "inputs": list(INPUTS), "input_order": list(INPUTS),
        "feature_version": FEATURE_VERSION, "threshold": model.threshold,
        "calibration_percentile": 0.5,
        "estimator": {"type": "IsolationForest", "n_estimators": 100,
                      "random_state": 42, "n_jobs": 1,
                      "transform": "directional-log1p"},
        "seed": 42, "agent_steps": sorted(STEPS),
        "runs": {
            role: [{
                "run_id": group["run_id"],
                "journey": group["manifest"]["journey"],
                "journey_script_sha256": group["manifest"]["journey_script_sha256"],
                "rows": len(group["rows"]),
                "manifest_sha256": group["manifest_sha256"],
                "features_sha256": group["features_sha256"],
                "join_quality": group["quality"],
                "accounting": group["accounting"],
                "evidence_sha256": group["evidence_sha256"],
            } for group in selected]
            for role, selected in groups.items()
        },
        "dataset_sha256": dataset_digest(all_groups),
        "code_revision": revision, "software": dependency_versions(),
        "environment": manifest_mod.environment(),
        "created_utc": manifest_mod.utc_now(),
        "notes": ["prospective diverse-benign fit; no independent test data opened"],
    }
    if args.campaign != "v2":
        report["campaign"] = f"augmented-{args.campaign}"
    if args.campaign == JOINT_CAMPAIGN:
        report["estimator"].update(transform=TRANSFORM, features=list(MODEL_FEATURES))
        report["scorer_source_sha256"] = sha256_file(ROOT / "ml/joint_spending.py")
        report["transform_parameters"] = {
            "scales_by_step": {step: scale.tolist() for step, scale in model.scales.items()},
            "floors_by_step": {step: floor.tolist() for step, floor in model.floors.items()},
            "log_spending_ceiling": model.spending_ceiling,
            "kernel_mask": "benign-fitting median normalized accepts per step",
        }
    manifest_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")
    print(f"FROZEN {out} sha256={report['model_sha256']} threshold={model.threshold}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
