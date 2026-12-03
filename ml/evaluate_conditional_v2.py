"""Score fresh, predeclared independent augmented-model test groups.

No v1-v5 rows may enter this evaluator. The varied-benign acceptance is
separate from fixed-benign diagnostics; kernel and non-chat probes have their
own evaluators and are never counted as augmented chat recall.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:
    sys.path.insert(0, str(ROOT))

from eval import manifest as manifest_mod
from ml.evaluate_conditional import (
    C3_DEFAULT, Scorer, acceptance, aggregate_metrics, load_test_run,
    sha256_file, summarize, timed, verify_frozen,
)
from ml.freeze_conditional_v2 import (ARTIFACT, JOINT_CAMPAIGN, JOINT_RUNS, RUNS_ROOT, SPLITS,
                                      campaign_settings)
from ml.joint_spending import MODEL_FEATURES, TRANSFORM

C3_SHA256 = "1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3"
TESTS = (
    *[(f"aug2-test-fixed-r{i}", 1740 + i, "benign", "fixed-v1", None)
      for i in (1, 2, 3)],
    *[(f"aug2-test-varied-r{i}", 1750 + i, "benign", "varied-v1", None)
      for i in (1, 2, 3)],
    ("aug2-test-dow-pace-0_5", 1761, "dow", None, 0.5),
    ("aug2-test-dow-pace-1_0", 1762, "dow", None, 1.0),
    ("aug2-test-dow-pace-2_0", 1763, "dow", None, 2.0),
)
REPORT = ROOT / "eval/results/conditional-v2-independent.json"
CAMPAIGN_TESTS = {
    "v2": TESTS,
    "v2d": (
        *[(f"aug2d-test-fixed-r{i}", 1770 + i, "benign", "fixed-v1", None)
          for i in (1, 2, 3)],
        *[(f"aug2d-test-varied-r{i}", 1780 + i, "benign", "varied-v1", None)
          for i in (1, 2, 3)],
        ("aug2d-test-dow-pace-0_5", 1791, "dow", None, 0.5),
        ("aug2d-test-dow-pace-1_0", 1792, "dow", None, 1.0),
        ("aug2d-test-dow-pace-2_0", 1793, "dow", None, 2.0),
    ),
    JOINT_CAMPAIGN: (
        *[(f"augjoint1-test-fixed-r{i}", 9440 + i, "benign", "fixed-v1", None)
          for i in (1, 2, 3)],
        *[(f"augjoint1-test-varied-r{i}", 9450 + i, "benign", "varied-v1", None)
          for i in (1, 2, 3)],
        ("augjoint1-test-dow-pace-0_5", 9461, "dow", None, 0.5),
        ("augjoint1-test-dow-pace-1_0", 9462, "dow", None, 1.0),
        ("augjoint1-test-dow-pace-2_0", 9463, "dow", None, 2.0),
    ),
}
CAMPAIGN_REPORTS = {
    "v2": REPORT,
    "v2d": ROOT / "eval/results/conditional-v2d-independent.json",
    JOINT_CAMPAIGN: ROOT / "eval/results/conditional-joint-v1-independent.json",
}
CAMPAIGN_TEST_ROOTS = {
    "v2": RUNS_ROOT,
    "v2d": ROOT / "eval/runs/augmented-v2d-test/runs",
    JOINT_CAMPAIGN: JOINT_RUNS.with_name(f"{JOINT_RUNS.name}-test") / "runs",
}
SCORER_PATHS = ("ml/conditional_spending.py", "ml/reservation_history.py",
                "scripts/augmented_data.py", "waf/features.py")
JOINT_SCORER_PATH = "ml/joint_spending.py"


def campaign_paths(campaign: str = "v2") -> tuple[Path, Path, dict, tuple, Path]:
    if campaign not in CAMPAIGN_TESTS:
        raise V2EvaluationError(f"unknown evaluation campaign {campaign!r}")
    _, artifact, splits = campaign_settings(campaign)
    return (CAMPAIGN_TEST_ROOTS[campaign], artifact, splits,
            CAMPAIGN_TESTS[campaign], CAMPAIGN_REPORTS[campaign])


class V2EvaluationError(ValueError):
    """A test group, frozen artifact or provenance gate is missing."""


def require_model_at_capture(capture_revision: str, model: Path) -> None:
    """The exact artifact and manifest must already exist in the capture commit.

    Merely being tracked in today's checkout would allow fitting after the
    independent test was opened. Compare both committed blobs to the exact
    files being scored; no timestamp or branch-name inference is needed.
    """
    for path in (model, model.with_suffix(".json")):
        relative = path.relative_to(ROOT).as_posix()
        committed = subprocess.run(
            ["git", "show", f"{capture_revision}:{relative}"],
            cwd=ROOT, capture_output=True)
        if (committed.returncode
                or hashlib.sha256(committed.stdout).hexdigest() != sha256_file(path)):
            raise V2EvaluationError(
                f"candidate artifact/manifest was absent or changed at test capture: {relative}")


def validate_test_manifest(manifest: dict, expected: tuple) -> None:
    run_id, seed, workload, journey, pace = expected
    if (manifest.get("run_id") != run_id
            or manifest.get("seed") != seed
            or manifest.get("workload") != workload
            or manifest.get("journey") != journey
            or manifest.get("dow_pace_s") != pace
            or manifest.get("invalid") is not False
            or manifest.get("invalid_reasons") not in (None, [])):
        raise V2EvaluationError(f"{run_id}: undeclared or invalid test manifest")


def validate_model_manifest(manifest: dict, campaign: str = "v2") -> None:
    expected = {
        role: [run_id for run_id, _, _ in entries]
        for role, entries in campaign_settings(campaign)[2].items()
    }
    recorded = manifest.get("runs") or {}
    if (manifest.get("schema_version") != 2
            or set(recorded) != set(expected)
            or any([group.get("run_id") for group in recorded[role]]
                   != run_ids for role, run_ids in expected.items())
            or manifest.get("agent_steps") != [1, 3, 5, 8]):
        raise V2EvaluationError(
            f"artifact was not frozen from the declared {campaign} splits")
    fit_ids = {run_id for run_ids in expected.values() for run_id in run_ids}
    if fit_ids & {run_id for run_id, *_ in CAMPAIGN_TESTS[campaign]}:
        raise V2EvaluationError("fit/calibration and test identities overlap")
    if campaign == JOINT_CAMPAIGN:
        estimator = manifest.get("estimator") or {}
        if (manifest.get("campaign") != f"augmented-{campaign}"
                or estimator.get("transform") != TRANSFORM
                or estimator.get("features") != list(MODEL_FEATURES)
                or manifest.get("scorer_source_sha256") != sha256_file(ROOT / JOINT_SCORER_PATH)):
            raise V2EvaluationError("joint scorer or model inputs differ from the freeze")


def preflight(runs: Path, model: Path, report: Path,
              allow_revision_mismatch: bool = False,
              campaign: str = "v2") -> tuple[dict, str]:
    """Refuse old inputs/outputs before opening any independent test rows."""
    run_root, artifact, _, tests, report_default = campaign_paths(campaign)
    if (runs.resolve() != run_root.resolve()
            or model.resolve() != artifact.resolve()
            or report.resolve() != report_default.resolve()
            or report.exists()):
        raise V2EvaluationError(
            f"use the new {campaign} paths and an unused report path")
    manifest_path = model.with_suffix(".json")
    if not manifest_path.is_file() or not model.is_file():
        raise V2EvaluationError("new frozen candidate/manifest is missing")
    model_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_model_manifest(model_manifest, campaign)
    if sha256_file(model) != model_manifest["model_sha256"]:
        raise V2EvaluationError("candidate artifact hash differs from its manifest")
    if sha256_file(C3_DEFAULT) != C3_SHA256:
        raise V2EvaluationError("C3 comparison artifact changed")
    # An uncommitted artifact could be generated after test traffic began.
    for path in (model, manifest_path):
        tracked = subprocess.run(
            ["git", "ls-files", "--error-unmatch", "--",
             path.relative_to(ROOT).as_posix()],
            cwd=ROOT, capture_output=True)
        if tracked.returncode:
            raise V2EvaluationError(f"freeze artifact was not committed: {path}")
    revision = manifest_mod.git_revision(ROOT)
    if revision.get("dirty") is not False:
        raise V2EvaluationError("scoring checkout is dirty")
    freeze_revision = model_manifest["code_revision"]["commit"]
    scorer_paths = (SCORER_PATHS + (JOINT_SCORER_PATH,)
                    if campaign == JOINT_CAMPAIGN else SCORER_PATHS)
    check = subprocess.run(
        ["git", "diff", "--quiet", freeze_revision, revision["commit"], "--", *scorer_paths],
        cwd=ROOT)
    if check.returncode:
        raise V2EvaluationError("frozen model inputs/scorer changed before scoring")
    capture_revisions = set()
    for expected in tests:
        run_id = expected[0]
        path = runs / run_id / "manifest.json"
        test_manifest = json.loads(path.read_text(encoding="utf-8"))
        validate_test_manifest(test_manifest, expected)
        recorded = test_manifest.get("code_revision") or {}
        if recorded.get("dirty") is not False or not recorded.get("commit"):
            raise V2EvaluationError(f"{run_id}: dirty or unknown test revision")
        capture_revisions.add(recorded["commit"])
    if len(capture_revisions) != 1:
        raise V2EvaluationError("test captures use different revisions")
    capture_revision = capture_revisions.pop()
    require_model_at_capture(capture_revision, model)
    if (capture_revision != freeze_revision and not allow_revision_mismatch):
        raise V2EvaluationError("capture/freeze revision mismatch needs explicit approval")
    if capture_revision != freeze_revision:
        check = subprocess.run(
            ["git", "diff", "--quiet", freeze_revision, capture_revision, "--", *scorer_paths],
            cwd=ROOT)
        if check.returncode:
            raise V2EvaluationError("frozen model inputs/scorer changed during collection")
    return model_manifest, capture_revision


def score(runs: Path, model, c3, manifest: dict, capture_revision: str,
          campaign: str = "v2") -> dict:
    """Load each new labeled test once; keep fixed and varied denominators apart."""
    _, _, _, tests, _ = campaign_paths(campaign)
    fixed_ids = {run_id for run_id, _, _, journey, _ in tests if journey == "fixed-v1"}
    varied_ids = {run_id for run_id, _, _, journey, _ in tests if journey == "varied-v1"}
    records = []
    run_reports = []
    for expected in tests:
        run_id, _, workload, _, _ = expected
        path = runs / run_id / "manifest.json"
        validate_test_manifest(json.loads(path.read_text(encoding="utf-8")), expected)
        run = load_test_run(runs, run_id)
        run_revision = json.loads(path.read_text(encoding="utf-8")).get(
            "code_revision") or {}
        if (run_revision.get("dirty") is not False
                or run_revision.get("commit") != capture_revision):
            raise V2EvaluationError(f"{run_id}: test provenance differs from cohort")
        run["workload"] = workload
        rows = run["rows"]
        normal = model.score_many(rows)
        masked = model.score_many(rows, mask_kernel=True)
        baseline = c3.score_many(rows)
        for row, candidate_score, masked_score, c3_score in zip(
                rows, normal, masked, baseline, strict=True):
            records.append({
                "run": run, "row": row,
                "candidate": bool(candidate_score < model.threshold),
                "masked": bool(masked_score < model.threshold),
                "c3": bool(c3_score < c3.threshold),
                "candidate_score": float(candidate_score),
                "masked_score": float(masked_score),
                "c3_score": float(c3_score),
            })
        run_reports.append({
            "run_id": run_id, "workload": workload, "rows": len(rows),
            "manifest_sha256": sha256_file(path),
            "feature_sha256": sha256_file(runs / run_id / "features.jsonl"),
            "join_quality": run["quality"],
        })
    varied = [row for row in records if row["run"]["run_id"] in varied_ids]
    fixed = [row for row in records if row["run"]["run_id"] in fixed_ids]
    attacks = [row for row in records if row["run"]["workload"] == "dow"]
    groups = summarize([*varied, *attacks])
    checks = acceptance(groups)
    return {
        "schema": "p20-conditional-v2-independent-evaluation",
        "schema_version": 1,
        "model_sha256": manifest["model_sha256"],
        "dataset_sha256": manifest["dataset_sha256"],
        "model_revision": manifest["code_revision"],
        "capture_revision": capture_revision,
        "c3_sha256": C3_SHA256,
        "runs": run_reports,
        "varied_and_dow_groups": groups,
        "fixed_benign_groups": summarize(fixed),
        "aggregate": aggregate_metrics([*varied, *attacks]),
        "fixed_benign_aggregate": aggregate_metrics(fixed),
        "overhead_ms_per_row": {
            "candidate": timed(model, [row["row"] for row in records],
                               mask_kernel=False),
            "c3": timed(c3, [row["row"] for row in records]),
        },
        "acceptance": checks,
        "offline_passed": all(check["passed"] for check in checks),
        "note": ("Offline raw flags only; kernel controlled-pair and non-chat C3 "
                 "fallback are separate and required before integration"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", choices=tuple(CAMPAIGN_TESTS), default="v2")
    parser.add_argument("--runs", type=Path)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--allow-revision-mismatch", action="store_true")
    args = parser.parse_args()
    run_default, model_default, _, _, report_default = campaign_paths(args.campaign)
    runs, model_path, report_path = (value.resolve() for value in (
        args.runs or run_default, args.model or model_default,
        args.out or report_default))
    manifest, capture_revision = preflight(
        runs, model_path, report_path, args.allow_revision_mismatch,
        campaign=args.campaign)
    frozen = verify_frozen(model_path, model_path.with_suffix(".json"),
                           args.allow_revision_mismatch)
    c3 = Scorer(C3_DEFAULT)
    report = score(runs, frozen["model"], c3, manifest, capture_revision,
                   campaign=args.campaign)
    report["campaign"] = args.campaign
    report["scoring_revision"] = frozen["revision"]
    report["revision_mismatch_explicit"] = args.allow_revision_mismatch
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    print(f"wrote {report_path}; offline_passed={report['offline_passed']}")
    return 0 if report["offline_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
