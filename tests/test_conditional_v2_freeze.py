"""Synthetic guard tests only; these fixtures are never model-training data."""

import copy
import json
import subprocess

import pytest

from ml import freeze_conditional_v2 as freeze
from scripts import collect_conditional_v2_benign as collect


def groups():
    result = {}
    for role, entries in freeze.SPLITS.items():
        selected = []
        for run_id, _, _ in entries:
            selected.append({
                "run_id": run_id,
                "manifest": {"code_revision": {"commit": "capture", "dirty": False}},
                "rows": [
                    {"request_id": f"{run_id}-{index}", "run_id": run_id,
                     "label": "benign", "agent_steps": (1, 3, 5, 8)[index % 4]}
                    for index in range(8)
                ],
            })
        result[role] = selected
    return result


def test_only_exact_new_disjoint_roles_are_eligible():
    eligible = groups()
    freeze.validate_splits(eligible)
    for role in ("fit", "calibration"):
        broken = copy.deepcopy(eligible)
        broken[role][0]["run_id"] = "conditional-v5-varied-benign-r1"
        with pytest.raises(freeze.FreezeV2Error, match="wrong run IDs"):
            freeze.validate_splits(broken)


def test_rejects_reused_uuid_and_misattributed_rows():
    broken = groups()
    broken["calibration"][0]["rows"][0]["request_id"] = (
        broken["fit"][0]["rows"][0]["request_id"])
    with pytest.raises(freeze.FreezeV2Error, match="invalid/reused"):
        freeze.validate_splits(broken)
    broken = groups()
    broken["fit"][0]["rows"][0]["run_id"] = "another-run"
    with pytest.raises(freeze.FreezeV2Error, match="invalid/reused"):
        freeze.validate_splits(broken)


def test_rejects_missing_steps_dirty_capture_and_revision_mixing():
    broken = groups()
    for group in broken["calibration"]:
        for row in group["rows"]:
            if row["agent_steps"] == 8:
                row["agent_steps"] = 5
    with pytest.raises(freeze.FreezeV2Error, match="supported steps"):
        freeze.validate_splits(broken)

    broken = groups()
    broken["fit"][0]["manifest"]["code_revision"]["dirty"] = True
    with pytest.raises(freeze.FreezeV2Error, match="dirty"):
        freeze.validate_splits(broken)

    broken = groups()
    broken["calibration"][0]["manifest"]["code_revision"]["commit"] = "different"
    with pytest.raises(freeze.FreezeV2Error, match="different revisions"):
        freeze.validate_splits(broken)


def test_freeze_refuses_opened_test_directory_before_loading_fit(
        tmp_path, monkeypatch):
    root = tmp_path / "augmented-v2" / "runs"
    root.mkdir(parents=True)
    monkeypatch.setattr(freeze, "RUNS_ROOT", root)
    monkeypatch.setattr(freeze, "load_group",
                        lambda *args: pytest.fail("fit data must not be opened"))
    (root / "aug2-test-varied-r1").mkdir()
    with pytest.raises(freeze.FreezeV2Error, match="test data already exists"):
        freeze.load_splits(root)


def test_joint_campaign_uses_fresh_groups_and_refuses_held_out_data(tmp_path, monkeypatch):
    campaign = freeze.JOINT_CAMPAIGN
    historical = {job["seed"] for old in freeze.HISTORICAL_CAMPAIGNS
                  for job in collect.jobs(old)}
    jobs = collect.jobs(campaign)
    assert len(jobs) == len({job["seed"] for job in jobs}) == 10
    assert not historical.intersection(job["seed"] for job in jobs)
    assert campaign in freeze.SUPERVISED_CAMPAIGNS

    campaign_root = tmp_path / "augmented-joint-v1"
    held_out = tmp_path / "augmented-joint-v1-kernel"
    held_out.mkdir()
    monkeypatch.setattr(freeze, "JOINT_RUNS", campaign_root)
    monkeypatch.setattr(freeze, "JOINT_HELD_OUT", (held_out,))
    monkeypatch.setattr(freeze, "load_group",
                        lambda *args: pytest.fail("fit data must not be opened"))
    with pytest.raises(freeze.FreezeV2Error, match="independent capture path already exists"):
        freeze.load_splits(campaign_root / "runs", campaign=campaign)


def test_freeze_refuses_wrong_root_without_loading_any_data(
        tmp_path, monkeypatch):
    root = tmp_path / "augmented-v2" / "runs"
    root.mkdir(parents=True)
    monkeypatch.setattr(freeze, "RUNS_ROOT", root)
    monkeypatch.setattr(freeze, "load_group",
                        lambda *args: pytest.fail("wrong root must not be opened"))
    other = tmp_path / "old-v5"
    other.mkdir()
    with pytest.raises(freeze.FreezeV2Error, match="new augmented-v2 run root"):
        freeze.load_splits(other)


def test_freeze_rejects_unexpected_run_before_loading_fit(tmp_path, monkeypatch):
    root = tmp_path / "augmented-v2" / "runs"
    root.mkdir(parents=True)
    monkeypatch.setattr(freeze, "RUNS_ROOT", root)
    monkeypatch.setattr(freeze, "load_group",
                        lambda *args: pytest.fail("unexpected root must not be read"))
    for entries in freeze.SPLITS.values():
        for run_id, _, _ in entries:
            (root / run_id).mkdir()
    (root / "conditional-v5-varied-benign-r1").mkdir()
    with pytest.raises(freeze.FreezeV2Error, match="exactly the declared"):
        freeze.load_splits(root)


def test_loader_rejects_wrong_seed_before_opening_features(
        tmp_path, monkeypatch):
    run_id = freeze.SPLITS["fit"][0][0]
    root = tmp_path / "runs"
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_id, "seed": 9999, "workload": "benign",
        "journey": "fixed-v1", "invalid_reasons": [],
    }))
    monkeypatch.setattr(freeze, "load_test_run",
                        lambda *args: pytest.fail("wrong seed must not open rows"))
    with pytest.raises(freeze.FreezeV2Error, match="undeclared identity"):
        freeze.load_group(root, run_id, 1701, "fixed-v1")


def test_freeze_refuses_changed_indexed_evidence(tmp_path, monkeypatch):
    root = tmp_path / "augmented-v2" / "runs"
    root.mkdir(parents=True)
    monkeypatch.setattr(freeze, "RUNS_ROOT", root)
    captured = {}
    index = []
    for group in (group for split in groups().values() for group in split):
        run_id = group["run_id"]
        (root / run_id).mkdir()
        log = root.parent / f"{run_id}.log"
        log.write_text("synthetic\n", encoding="utf-8")
        group["evidence_sha256"] = {"features.jsonl": "unchanged"}
        captured[run_id] = group
        index.append({"run_id": run_id, "evidence_sha256": group["evidence_sha256"],
                      "driver_log_sha256": freeze.sha256_file(log)})
    (root.parent / "index.json").write_text(json.dumps(index), encoding="utf-8")
    monkeypatch.setattr(freeze, "load_group", lambda runs, run_id, *_: captured[run_id])
    freeze.load_splits(root)
    (root.parent / f"{index[-1]['run_id']}.log").write_text("changed\n", encoding="utf-8")
    with pytest.raises(freeze.FreezeV2Error, match="indexed evidence changed"):
        freeze.load_splits(root)


@pytest.mark.parametrize("campaign,root_constant,artifact_constant", [
    ("v2", "RUNS_ROOT", "ARTIFACT"),
    ("v2b", "REPLACEMENT_RUNS_ROOT", "REPLACEMENT_ARTIFACT"),
    ("v2c", "ARMED_RUNS_ROOT", "ARMED_ARTIFACT"),
    ("v2d", "RECOVERED_RUNS_ROOT", "RECOVERED_ARTIFACT"),
])
def test_benign_collector_dry_runs_then_preserves_a_failed_attempt(
        tmp_path, monkeypatch, campaign, root_constant, artifact_constant):
    out = tmp_path / f"augmented-{campaign}"
    monkeypatch.setattr(freeze, root_constant, out / "runs")
    monkeypatch.setattr(freeze, artifact_constant, out / "model.joblib")
    monkeypatch.setattr(collect, "git_revision",
                        lambda _: {"commit": "capture", "dirty": False})
    calls = []

    def harness(command, **kwargs):
        calls.append(command)
        if "--dry-run" not in command:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(collect.subprocess, "run", harness)
    args = ["collector", "--campaign", campaign, "--redis-url", collect.REDIS_URL]
    monkeypatch.setattr("sys.argv", [*args, "--dry-run"])
    assert collect.main() == 0
    assert not out.exists()
    assert len(calls) == 10
    assert all("--dry-run" in command and "benign" in command for command in calls)
    assert all(command[command.index("--sensor-perf-pages") + 1] == "64"
               for command in calls)

    run_id = collect.jobs(campaign)[0]["run_id"]
    monkeypatch.setattr("sys.argv", [*args, "--run-id", run_id])
    with pytest.raises(subprocess.CalledProcessError):
        collect.main()
    assert (out / f"{run_id}.log").is_file()
    with pytest.raises(ValueError, match="unindexed"):
        collect.main()
    assert len(calls) == 11


@pytest.mark.parametrize("campaign,prefix", [
    ("v2b", "aug2b"), ("v2c", "aug2c"), ("v2d", "aug2d"),
])
def test_replacement_keeps_settings_and_cannot_freeze_original_runs(campaign, prefix):
    original, replacement = collect.jobs(), collect.jobs(campaign)
    assert replacement == [
        {**job, "run_id": job["run_id"].replace("aug2-", f"{prefix}-", 1)}
        for job in original
    ]
    with pytest.raises(freeze.FreezeV2Error, match=f"augmented-{campaign} run root"):
        freeze.load_splits(freeze.RUNS_ROOT, campaign=campaign)
    with pytest.raises(freeze.FreezeV2Error, match="wrong run IDs"):
        freeze.validate_splits(groups(), campaign=campaign)


@pytest.mark.parametrize("campaign", ["v2c", "v2d"])
def test_armed_campaign_requires_sensor_startup_evidence(tmp_path, monkeypatch, campaign):
    monkeypatch.setattr(collect, "load_group", lambda *args: {
        "manifest": {"sensor": {"attached": {"perf_page_cnt": 64}}},
    })
    with pytest.raises(ValueError, match="sensor arming evidence is missing"):
        collect.audit(tmp_path, collect.jobs(campaign)[0], "capture", campaign=campaign)


@pytest.mark.parametrize("campaign", ["v2c", "v2d"])
def test_armed_campaign_requires_supervised_lifecycle(tmp_path, monkeypatch, campaign):
    monkeypatch.setattr(collect, "load_group", lambda *args: {
        "manifest": {"sensor": {"attached": {
            "perf_page_cnt": 64, "capture_armed_after_perf_setup": True}}},
    })
    with pytest.raises(ValueError, match="supervised worker lifecycle is missing"):
        collect.audit(tmp_path, collect.jobs(campaign)[0], "capture", campaign=campaign)
