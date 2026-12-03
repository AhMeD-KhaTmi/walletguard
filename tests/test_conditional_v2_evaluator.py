"""Synthetic evaluator tests: never use historical or independent rows."""

import json
from types import SimpleNamespace

import pytest

from ml import evaluate_conditional_v2 as evaluate
from ml.freeze_conditional_v2 import SPLITS


def model_manifest():
    return {
        "schema_version": 2, "agent_steps": [1, 3, 5, 8],
        "model_sha256": "synthetic",
        "dataset_sha256": "synthetic",
        "code_revision": {"commit": "capture"},
        "runs": {
            role: [{"run_id": run_id} for run_id, _, _ in entries]
            for role, entries in SPLITS.items()
        },
    }


def test_model_requires_exact_new_split_ids():
    manifest = model_manifest()
    evaluate.validate_model_manifest(manifest)
    manifest["runs"]["fit"][0]["run_id"] = "conditional-v5-varied-benign-r1"
    with pytest.raises(evaluate.V2EvaluationError, match="declared v2 splits"):
        evaluate.validate_model_manifest(manifest)


def test_v2d_binding_requires_v2d_splits_and_separate_roots(tmp_path):
    from ml.freeze_conditional_v2 import campaign_settings
    splits = campaign_settings("v2d")[2]
    manifest = {
        "schema_version": 2, "agent_steps": [1, 3, 5, 8],
        "runs": {role: [{"run_id": run_id} for run_id, _, _ in entries]
                 for role, entries in splits.items()},
    }
    evaluate.validate_model_manifest(manifest, "v2d")
    with pytest.raises(evaluate.V2EvaluationError, match="declared v2d splits"):
        evaluate.validate_model_manifest(model_manifest(), "v2d")
    run_root, artifact, _, tests, report = evaluate.campaign_paths("v2d")
    assert tests == evaluate.CAMPAIGN_TESTS["v2d"]
    assert all(run_id.startswith("aug2d-test-") for run_id, *_ in tests)
    assert run_root.as_posix().endswith("augmented-v2d-test/runs")
    assert artifact.name == "model_conditional_v2d.joblib"
    assert report.name == "conditional-v2d-independent.json"
    with pytest.raises(evaluate.V2EvaluationError, match="new v2d paths"):
        evaluate.preflight(tmp_path / "wrong", artifact, report, campaign="v2d")


def test_joint_manifest_binds_the_new_scorer_and_independent_groups():
    campaign = evaluate.JOINT_CAMPAIGN
    _, artifact, splits, tests, report = evaluate.campaign_paths(campaign)
    manifest = model_manifest()
    manifest.update(
        campaign=f"augmented-{campaign}",
        runs={role: [{"run_id": run_id} for run_id, _, _ in entries]
              for role, entries in splits.items()},
        estimator={"transform": evaluate.TRANSFORM, "features": list(evaluate.MODEL_FEATURES)},
        scorer_source_sha256=evaluate.sha256_file(evaluate.ROOT / evaluate.JOINT_SCORER_PATH),
    )
    evaluate.validate_model_manifest(manifest, campaign)
    assert len(tests) == 9 and all(test[0].startswith("augjoint1-test-") for test in tests)
    assert {test[1] for test in tests}.isdisjoint(
        seed for groups in splits.values() for _, seed, _ in groups)
    assert artifact.name == "model_conditional_joint_v1.joblib"
    assert report.name == "conditional-joint-v1-independent.json"
    manifest["scorer_source_sha256"] = "changed"
    with pytest.raises(evaluate.V2EvaluationError, match="joint scorer or model inputs"):
        evaluate.validate_model_manifest(manifest, campaign)


def test_test_run_requires_exact_new_identity_and_pace():
    expected = evaluate.TESTS[-1]
    run_id, seed, workload, journey, pace = expected
    valid = {
        "run_id": run_id, "seed": seed, "workload": workload,
        "journey": journey, "dow_pace_s": pace, "invalid": False,
        "invalid_reasons": [],
    }
    evaluate.validate_test_manifest(valid, expected)
    for changed in ({"seed": 701}, {"dow_pace_s": 1.0},
                    {"invalid": True}, {"run_id": "conditional-v5-dow"}):
        with pytest.raises(evaluate.V2EvaluationError, match="undeclared"):
            evaluate.validate_test_manifest({**valid, **changed}, expected)


def test_preflight_refuses_old_runs_before_opening_any_rows(tmp_path):
    old = tmp_path / "conditional-followup-v5" / "runs"
    old.mkdir(parents=True)
    with pytest.raises(evaluate.V2EvaluationError, match="new v2 paths"):
        evaluate.preflight(old, evaluate.ARTIFACT, evaluate.REPORT)


def test_model_must_precede_capture_with_identical_committed_bytes(
        tmp_path, monkeypatch):
    root = tmp_path / "repo"
    model = root / "ml/artifacts/model_conditional_v2.joblib"
    model.parent.mkdir(parents=True)
    model.write_bytes(b"synthetic model")
    manifest = model.with_suffix(".json")
    manifest.write_bytes(b'{"test": "synthetic"}')
    monkeypatch.setattr(evaluate, "ROOT", root)

    committed = {
        "ml/artifacts/model_conditional_v2.joblib": model.read_bytes(),
        "ml/artifacts/model_conditional_v2.json": manifest.read_bytes(),
    }

    def git_show(command, **kwargs):
        assert command[:2] == ["git", "show"]
        assert command[2].startswith("capture:")
        path = command[2].split(":", 1)[1]
        return SimpleNamespace(returncode=int(path not in committed),
                               stdout=committed.get(path, b""))

    monkeypatch.setattr(evaluate.subprocess, "run", git_show)
    evaluate.require_model_at_capture("capture", model)
    committed["ml/artifacts/model_conditional_v2.joblib"] = b"older model"
    with pytest.raises(evaluate.V2EvaluationError, match="absent or changed"):
        evaluate.require_model_at_capture("capture", model)
    committed.pop("ml/artifacts/model_conditional_v2.joblib")
    with pytest.raises(evaluate.V2EvaluationError, match="absent or changed"):
        evaluate.require_model_at_capture("capture", model)


def test_fixed_benign_does_not_hide_varied_acceptance(
        tmp_path, monkeypatch):
    class Scorer:
        threshold = -0.5

        def __init__(self, field):
            self.field = field

        def score_many(self, rows, *, mask_kernel=False):
            return [-1 if row[self.field] else 0 for row in rows]

    monkeypatch.setattr(evaluate, "load_test_run",
                        lambda root, run_id: {
                            "run_id": run_id,
                            "label": ("benign" if "dow" not in run_id else "attack"),
                            "workload": ("benign" if "dow" not in run_id else "dow"),
                            "dow_pace_s": next(
                                e[4] for e in evaluate.TESTS if e[0] == run_id),
                            "quality": {"passed": True},
                            "rows": [
                                {
                                    "request_id": f"{run_id}-{i}",
                                    "agent_steps": (1, 3, 5, 8)[i % 4],
                                    "candidate": run_id.startswith(
                                        ("aug2-test-fixed-", "aug2-test-dow-")),
                                    "baseline": run_id.startswith(
                                        ("aug2-test-varied-", "aug2-test-dow-")),
                                }
                                for i in range(8)
                            ],
                        })
    monkeypatch.setattr(evaluate, "timed", lambda *a, **kw: 0.0)
    root = tmp_path / "runs"
    for run_id, seed, workload, journey, pace in evaluate.TESTS:
        path = root / run_id
        path.mkdir(parents=True)
        (path / "manifest.json").write_text(json.dumps({
            "run_id": run_id, "seed": seed, "workload": workload,
            "journey": journey, "dow_pace_s": pace,
            "invalid": False, "code_revision": {
                "commit": "capture", "dirty": False},
        }))
        (path / "features.jsonl").write_text("{}\n")

    report = evaluate.score(
        root, Scorer("candidate"), Scorer("baseline"),
        model_manifest(), "capture")
    assert report["offline_passed"] is True
    assert all(c["passed"] for c in report["acceptance"])
    assert sum(g["candidate_flags"] for g in report["fixed_benign_groups"]) == 24
    assert sum(g["candidate_flags"] for g in report["varied_and_dow_groups"]
               if g["label"] == "benign") == 0
