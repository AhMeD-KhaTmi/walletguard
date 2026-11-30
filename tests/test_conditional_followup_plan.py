import ast
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import collect_conditional_followup as collector
from scripts import verify_followup_capture as verifier
from eval.harness import JOURNEYS, kernel_probe_summary, workload_metadata
from ml.evaluate_conditional import BENIGN_JOURNEYS, sha256_file
from ml.evaluate_followup_fallback import check_nonchat_usage, load_fallback_run
from ml.evaluate_kernel_pair import compare_context
from scripts.collect_conditional_followup import command_for, expected_runs


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("script", (
    "ml/evaluate_kernel_pair.py",
    "ml/evaluate_followup_fallback.py",
))
def test_scoring_entry_points_run_as_scripts(script):
    # The declared commands invoke these files directly, not as modules.
    result = subprocess.run(
        [sys.executable, script, "--help"], cwd=ROOT,
        capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def varied_plan():
    tree = ast.parse((ROOT / "locust/varied_journey.py").read_text(encoding="utf-8"))
    assignment = next(node for node in tree.body
                      if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "PLAN"
                              for target in node.targets))
    return ast.literal_eval(assignment.value)


def test_varied_journey_has_frozen_step_support_and_both_connection_styles():
    plan = varied_plan()
    assert {step for action, step, _, _, _ in plan if action == "chat"} == {1, 3, 5, 8}
    assert {style for _, _, _, _, style in plan} == {"keepalive", "close"}
    assert {gap for _, _, _, gap, _ in plan} == {0.5, 2.5, 5.0}
    assert {output for action, _, output, _, _ in plan if action == "chat"} == {
        64, 192, 320, 480, 768, 1024}
    assert any(action == "browse" for action, *_ in plan)


def test_varied_journey_retires_only_five_second_idle_pool():
    script = ROOT / "locust/varied_journey.py"
    spec = importlib.util.spec_from_file_location("p20_varied_journey_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    class Session:
        closed = 0

        def close(self):
            self.closed += 1

    session = Session()
    for gap in (0.5, 2.5):
        assert module.retire_idle_pool(session, gap) is False
    assert session.closed == 0
    assert module.retire_idle_pool(session, 5.0) is True
    assert session.closed == 1
    # Both browse and chat task branches must close after their completed
    # attempt, never retry an unknown request or drop it from the log.
    tree = ast.parse(script.read_text(encoding="utf-8"))
    journey = next(node for cls in tree.body if isinstance(cls, ast.ClassDef)
                   and cls.name == "VariedJourneyUser"
                   for node in cls.body if isinstance(node, ast.FunctionDef)
                   and node.name == "journey")
    calls = [node for node in ast.walk(journey) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name)
             and node.func.id == "retire_idle_pool"]
    assert len(calls) == 2


def test_idle_pool_smoke_never_imports_locust():
    # Locust's import-time gevent monkey patch recurses on Python 3.12 once
    # requests/ssl are loaded. The smoke must compile the exact retirement
    # function from source instead of importing the journey module.
    script = ROOT / "scripts/smoke_varied_idle_pool.py"
    source = script.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "locust" not in imported
    assert "gevent" not in imported
    assert "IDLE_POOL_RETIRE_S" in source
    assert "retire_idle_pool" in source


def test_manifest_and_evaluator_bind_the_declared_varied_script():
    args = SimpleNamespace(workload="benign", profile="undercap", dow_pace=0,
                           journey="varied-v1", journey_cadence=2.5, sensor=True,
                           sensor_warmup=75)
    metadata = workload_metadata(args)
    script = ROOT / JOURNEYS["varied-v1"]["script"]
    assert script == BENIGN_JOURNEYS["varied-v1"]
    assert metadata["journey"] == "varied-v1"
    assert metadata["journey_script_sha256"] == sha256_file(script)
    assert metadata["journey_agent_steps"] == [1, 3, 5, 8]
    assert metadata["journey_wait_s"] == [0.5, 2.5, 5.0]
    assert metadata["journey_connection_styles"] == ["keepalive", "close"]
    assert metadata["journey_idle_pool_retire_s"] == 5.0
    assert metadata["journey_cadence_s"] is None


def test_frozen_fit_journey_definition_is_not_replaced():
    assert JOURNEYS["fixed-v1"]["script"] == "locust/fixed_journey.py"
    assert BENIGN_JOURNEYS["fixed-v1"] == ROOT / "locust/fixed_journey.py"


def test_pair_metadata_and_real_tcp_probe_archive(tmp_path):
    pair_ast = ast.parse((ROOT / "locust/kernel_pair_journey.py").read_text())
    constants = {target.id: ast.literal_eval(node.value)
                 for node in pair_ast.body if isinstance(node, ast.Assign)
                 for target in node.targets if isinstance(target, ast.Name)
                 and target.id in {"WAIT_S", "STEPS", "MAX_OUTPUT", "EXTRA_CONNECTIONS",
                                   "TAIL_DRAIN_S"}}
    assert constants == {"WAIT_S": 0.5, "STEPS": 3, "MAX_OUTPUT": 64,
                         "EXTRA_CONNECTIONS": 3, "TAIL_DRAIN_S": 18.0}
    journey = next(node for node in pair_ast.body if isinstance(node, ast.ClassDef)
                   and node.name == "KernelPairUser")
    task = next(node for node in journey.body if isinstance(node, ast.FunctionDef)
                and node.name == "journey")
    assert isinstance(task.body[0], ast.If)  # no probe before the cutoff check
    args = SimpleNamespace(workload="benign", profile="undercap", dow_pace=0,
                           journey="kernel-pair-v1", journey_cadence=2.5,
                           journey_connection_style="churn")
    metadata = workload_metadata(args)
    assert metadata["journey_connection_style"] == "churn"
    assert metadata["journey_extra_tcp_connections_per_chat"] == 3
    assert metadata["journey_tail_drain_s"] == 18.0
    assert metadata["journey_script_sha256"] == sha256_file(
        BENIGN_JOURNEYS["kernel-pair-v1"])
    attempt = {"request_id": "chat-1", "run_id": "pair", "ip": "10.20.0.11",
               "user_index": 0, "phase": "measured", "route": "/chat",
               "outcome": "success"}
    (tmp_path / "attempts-benign-1.jsonl").write_text(json.dumps(attempt) + "\n")
    probe = {"request_id": "chat-1", "run_id": "pair", "ip": "10.20.0.11",
             "user_index": 0, "style": "churn", "attempted": 3,
             "accepted": 3, "error": None}
    probe_file = tmp_path / "kernel-probes-10.20.0.11-1-user0.jsonl"
    probe_file.write_text(json.dumps(probe) + "\n")
    summary = kernel_probe_summary(tmp_path, "pair", "churn", users=1)
    assert summary["status"] == "ok"
    assert (summary["rows"], summary["attempted"], summary["accepted"]) == (1, 3, 3)
    assert len(summary["files"][0]["sha256"]) == 64

    probe["accepted"] = 2
    probe_file.write_text(json.dumps(probe) + "\n")
    assert kernel_probe_summary(tmp_path, "pair", "churn", users=1)["status"] == "invalid"
    assert kernel_probe_summary(tmp_path, "pair", "churn", users=2)["status"] == "invalid"


def test_pair_refuses_unmatched_http_or_reservation_context():
    key = ("10.20.0.11", 0, 0)
    control = {key: {"context": (3, 240, 0, 12)}}
    churn = {key: {"context": (3, 240, 0, 12)}}
    assert compare_context(control, churn)["controlled"] is True
    churn[key]["context"] = (3, 240, 100, 12)
    assert compare_context(control, churn)["controlled"] is False
    assert compare_context(control, churn)["different_http_or_reservation_context_rows"] == 1
    assert compare_context(control, {})["unpaired_control_rows"] == 1


def test_pair_reports_source_window_uplift_only_for_aligned_rows():
    key = ("10.20.0.11", 0, 0)
    base = {"context": (3, 240, 0, 12), "relative_window_10s": 0,
            "kernel_connections_10s": 1, "flag": False, "masked_flag": False}
    probe = {**base, "kernel_connections_10s": 4, "flag": True}
    report = compare_context({key: base}, {key: probe})
    assert report["controlled"]
    assert report["churn_mask_flag_changes_with_measured_connection_uplift"] == 1
    assert report["per_source_relative_10s_windows"] == [{
        "ip": key[0], "relative_window_10s": 0, "rows": 1,
        "control_connections_10s": 1.0, "churn_connections_10s": 4.0}]
    probe["relative_window_10s"] = 1
    assert not compare_context({key: base}, {key: probe})["controlled"]


def test_prospective_collector_has_exact_seven_run_matrix_and_no_enforcement(tmp_path):
    historical = expected_runs("v1")
    assert historical[0]["run_id"] == "conditional-varied-benign-r1"
    interrupted = expected_runs("v2")
    assert interrupted[3]["run_id"] == "conditional-v2-kernel-keepalive-r1"
    transport = expected_runs("v3")
    assert transport[2]["run_id"] == "conditional-v3-varied-benign-r3"
    usage_gate = expected_runs("v4")
    assert usage_gate[5]["run_id"] == "conditional-v4-varied-credential-r1"
    jobs = expected_runs("v5")
    assert [(j["run_id"], j["seed"]) for j in jobs] == [
        ("conditional-v5-varied-benign-r1", 501),
        ("conditional-v5-varied-benign-r2", 502),
        ("conditional-v5-varied-benign-r3", 503),
        ("conditional-v5-kernel-keepalive-r1", 611),
        ("conditional-v5-kernel-churn-r1", 611),
        ("conditional-v5-varied-credential-r1", 701),
        ("conditional-v5-varied-scraping-r1", 702),
    ]
    assert [j["seed"] for j in jobs] == [j["seed"] for j in historical] == [
        j["seed"] for j in interrupted] == [j["seed"] for j in transport] == [
        j["seed"] for j in usage_gate]
    with pytest.raises(ValueError, match="unknown prospective matrix"):
        expected_runs("unplanned")
    args = SimpleNamespace(python="python3", redis_url="redis://127.0.0.1:6379/0",
                           sensor_python="python3")
    for job in jobs:
        cmd = command_for(job, args, tmp_path)
        assert cmd[cmd.index("--config") + 1] == "C1"
        assert "--sensor" in cmd and cmd[cmd.index("--sensor-warmup") + 1] == "75"
        assert cmd[cmd.index("--run-id") + 1] == job["run_id"]
        assert cmd[cmd.index("--users") + 1] == str(job["users"])
        assert cmd[cmd.index("--duration") + 1] == f"{job['seconds']}s"
        assert ("--journey-connection-style" in cmd) == bool(job["style"])
        assert "--dry-run" not in cmd


def test_fallback_refuses_a_non_sensor_capture_without_scoring(tmp_path):
    run_dir = tmp_path / "conditional-varied-scraping-r1"
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_dir.name, "invalid": False, "config": "C1",
        "workload": "scraping",
        "flags": {"WAF_MODE": "observe", "WAF_ML": "0", "WAF_EBPF_SIGNALS": "1"},
        "sensor": {"status": "no_stop_record", "attached": None, "lost_events": 0},
    }))
    with pytest.raises(ValueError, match="sensor"):
        load_fallback_run(tmp_path, run_dir.name, "scraping")


def test_nonchat_usage_accepts_absent_api_record_as_zero():
    # hgetall returns {} when no chat was charged, so absence means zero.
    check_nonchat_usage(
        {"after": {}, "mock_before": {"calls": 9}, "mock_after": {"calls": 9}},
        "run")
    check_nonchat_usage(
        {"after": {"requests": "0", "tokens_in": "0", "tokens_out": "0",
                   "cost_usd": "0.0"},
         "mock_before": {"calls": 0}, "mock_after": {"calls": 0}},
        "run")


@pytest.mark.parametrize("usage", (
    {"after": {"requests": "1"}, "mock_before": {"calls": 9},
     "mock_after": {"calls": 9}},
    {"after": {"tokens_out": "3"}, "mock_before": {"calls": 9},
     "mock_after": {"calls": 9}},
    {"after": {"cost_usd": "0.001"}, "mock_before": {"calls": 9},
     "mock_after": {"calls": 9}},
    {"after": {}, "mock_before": {"calls": 9}, "mock_after": {"calls": 8}},
    {"after": {}, "mock_before": {}, "mock_after": {}},
    {"after": None, "mock_before": {"calls": 9}, "mock_after": {"calls": 9}},
    {"after": {"requests": "x"}, "mock_before": {"calls": 9},
     "mock_after": {"calls": 9}},
))
def test_nonchat_usage_rejects_any_actual_or_unknown_use(usage):
    with pytest.raises(ValueError, match="non-chat API/mock usage accounting failed"):
        check_nonchat_usage(usage, "run")


def test_verifier_recomputes_every_indexed_entry(tmp_path, monkeypatch):
    jobs = expected_runs("v5")
    out = tmp_path / "campaign"
    out.mkdir()
    (out / "plan.json").write_text(json.dumps({
        "matrix_id": "conditional-followup-v5",
        "collection_revision": {"commit": "collected"},
        "model_sha256": "model",
        "jobs": jobs,
    }))
    entry = {
        "run_id": jobs[0]["run_id"], "manifest_sha256": "a",
        "features_sha256": "b", "sensor_events_sha256": "c",
        "driver_log_sha256": "d", "join_quality": {}, "accounting": None,
        "evidence_sha256": {"file": "e"},
    }
    (out / "index.json").write_text(json.dumps([entry]))
    monkeypatch.setattr(verifier, "validate_capture",
                        lambda o, j, r: dict(entry))
    report = verifier.verify(out, "v5")
    assert (report["runs_verified"], report["runs_expected"]) == (1, 7)
    assert report["complete"] is False
    assert report["runs"][0]["evidence_files"] == 1

    monkeypatch.setattr(verifier, "validate_capture",
                        lambda o, j, r: {**entry, "manifest_sha256": "changed"})
    with pytest.raises(ValueError, match="differs from recomputation"):
        verifier.verify(out, "v5")


def test_verifier_rejects_wrong_matrix_bad_index_and_missing_revision(tmp_path):
    jobs = expected_runs("v5")
    out = tmp_path / "campaign"
    out.mkdir()
    base = {"matrix_id": "conditional-followup-v5",
            "collection_revision": {"commit": "collected"}, "jobs": jobs}
    (out / "plan.json").write_text(json.dumps(base))
    (out / "index.json").write_text(json.dumps([]))
    with pytest.raises(ValueError, match="does not match"):
        verifier.verify(out, "v4")
    (out / "plan.json").write_text(json.dumps({**base, "jobs": jobs[:3]}))
    with pytest.raises(ValueError, match="differ from the declared matrix"):
        verifier.verify(out, "v5")
    (out / "plan.json").write_text(json.dumps(
        {**base, "collection_revision": {}}))
    with pytest.raises(ValueError, match="collection revision"):
        verifier.verify(out, "v5")
    (out / "plan.json").write_text(json.dumps(base))
    (out / "index.json").write_text(json.dumps([{"run_id": jobs[1]["run_id"]}]))
    with pytest.raises(ValueError, match="position 0"):
        verifier.verify(out, "v5")


def test_collector_main_dry_runs_all_jobs_without_creating_evidence(
        tmp_path, monkeypatch):
    frozen = {
        "manifest": {
            "model_sha256": collector.FROZEN_SHA256,
            "code_revision": {"commit": "freeze"},
        },
        "revision": {"commit": "collection", "dirty": False},
    }
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(collector, "ROOT", tmp_path)
    monkeypatch.setattr(collector, "verify_frozen", lambda *a: frozen)
    monkeypatch.setattr(collector.subprocess, "run", fake_run)
    out = tmp_path / "eval/runs/conditional-followup-v5"
    monkeypatch.setattr("sys.argv", [
        "collector", "--matrix", "v5", "--out", str(out),
        "--redis-url", "redis://127.0.0.1:6379/0",
        "--allow-revision-mismatch", "--dry-run",
    ])
    assert collector.main() == 0
    assert len(calls) == 8  # frozen-code diff check + seven harness preflights
    assert all("--dry-run" in command for command in calls[1:])
    assert [command[command.index("--run-id") + 1] for command in calls[1:]] == [
        job["run_id"] for job in expected_runs("v5")]
    assert not out.exists()


def test_collector_existing_plan_requires_next_job_not_overwrite(
        tmp_path, monkeypatch):
    frozen = {
        "manifest": {
            "model_sha256": collector.FROZEN_SHA256,
            "code_revision": {"commit": "freeze"},
        },
        "revision": {"commit": "collection", "dirty": False},
    }
    monkeypatch.setattr(collector, "ROOT", tmp_path)
    monkeypatch.setattr(collector, "verify_frozen", lambda *a: frozen)
    monkeypatch.setattr(
        collector.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0))
    out = tmp_path / "eval/runs/conditional-followup-v5"
    (out / "runs").mkdir(parents=True)
    (out / "plan.json").write_text(json.dumps({
        "schema": "p20-conditional-followup-plan", "schema_version": 5,
        "matrix_id": "conditional-followup-v5",
        "model_sha256": collector.FROZEN_SHA256,
        "frozen_revision": frozen["manifest"]["code_revision"],
        "collection_revision": frozen["revision"],
        "revision_mismatch_explicit": True,
        "supersedes_interrupted_v1": {
            "original_run_id": "conditional-varied-benign-r1",
            "original_manifest_sha256": (
                "3dc1944311f3972300eca163d5cc4988075e1fd35d18a61cc5d67435e0767acb"),
            "original_driver_log_sha256": (
                "253e35bb87fd89a6f6ff415508e0487c3da1fbad455ff5447adf93712be41c50"),
            "reason": "original collector stopped on exact floating-point cost equality",
            "included_in_v5_acceptance": False,
        },
        "supersedes_interrupted_v2": {
            "invalid_run_id": "conditional-v2-kernel-keepalive-r1",
            "reason": "one shutdown GreenletExit with unknown HTTP outcome and no paired probe UUID",
            "valid_benign_runs": 3,
            "included_in_v5_acceptance": False,
        },
        "supersedes_interrupted_v3": {
            "invalid_run_id": "conditional-v3-varied-benign-r3",
            "reason": "two mid-run /products ConnectionErrors at the five-second idle keep-alive boundary",
            "valid_benign_runs": 2,
            "transport_remediation_verified_at": "2a207b5",
            "included_in_v5_acceptance": False,
        },
        "supersedes_interrupted_v4": {
            "valid_benign_runs": 3,
            "valid_kernel_runs": 2,
            "invalid_run_id": "conditional-v4-varied-credential-r1",
            "reason": ("non-chat usage gate treated the absent API usage hash as "
                       "sentinel -1; corrected gate accepts zero/absent usage and "
                       "still rejects nonzero or unknown counters"),
            "gate_correction_revision": "6966da6",
            "uncollected_run_id": "conditional-v4-varied-scraping-r1",
            "included_in_v5_acceptance": False,
        },
        "jobs": expected_runs("v5"),
    }))
    (out / "index.json").write_text("[]")
    monkeypatch.setattr("sys.argv", [
        "collector", "--matrix", "v5", "--out", str(out), "--redis-url",
        "redis://127.0.0.1:6379/0", "--allow-revision-mismatch",
        "--run-id", "conditional-v5-varied-benign-r2",
    ])
    with pytest.raises(ValueError, match="next predeclared run"):
        collector.main()
    assert not (out / "conditional-v5-varied-benign-r2.log").exists()


@pytest.mark.parametrize("old_version", ("v1", "v2", "v3", "v4"))
def test_v5_collector_refuses_interrupted_paths(tmp_path, monkeypatch, old_version):
    frozen = {
        "manifest": {"model_sha256": collector.FROZEN_SHA256,
                     "code_revision": {"commit": "freeze"}},
        "revision": {"commit": "collection", "dirty": False},
    }
    monkeypatch.setattr(collector, "ROOT", tmp_path)
    monkeypatch.setattr(collector, "verify_frozen", lambda *a: frozen)
    monkeypatch.setattr(
        collector.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0))
    old = tmp_path / f"eval/runs/conditional-followup-{old_version}"
    monkeypatch.setattr("sys.argv", [
        "collector", "--matrix", "v5", "--out", str(old),
        "--redis-url", "redis://127.0.0.1:6379/0",
        "--allow-revision-mismatch", "--dry-run",
    ])
    with pytest.raises(ValueError, match="never reuse interrupted v1, v2, v3 or v4"):
        collector.main()
