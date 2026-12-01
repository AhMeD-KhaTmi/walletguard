"""Synthetic guard tests for the v2d independent test collector."""

from types import SimpleNamespace

import pytest

from ml.evaluate_conditional import sha256_file
from scripts import collect_conditional_v2d_tests as collect
from scripts.supervised_harness import DRIVER, LIFECYCLE, STOP_TIMEOUT_S, WRAPPER


def args():
    return SimpleNamespace(
        python="/venv/bin/python", redis_url=collect.REDIS_URL,
        sensor_python="python3")


def manifest(job):
    return {
        "run_id": job["run_id"], "seed": job["seed"],
        "workload": job["workload"], "journey": job["journey"],
        "dow_pace_s": job["dow_pace_s"], "repetition": job["repetition"],
        "invalid": False, "invalid_reasons": [],
        "code_revision": {"commit": "capture", "dirty": False},
        "sensor": {
            "status": "stopped",
            "attached": {"capture_armed_after_perf_setup": True,
                         "perf_page_cnt": 64},
            "stopped": {"lost_perf_events": 0, "perf_lost_records": 0},
        },
        "sensor_warmup_s": 75,
        "worker_lifecycle": LIFECYCLE,
        "worker_stop_timeout_s": STOP_TIMEOUT_S,
        "worker_driver_sha256": sha256_file(DRIVER),
        "worker_wrapper_sha256": sha256_file(WRAPPER),
    }


def test_matrix_matches_the_evaluator_declaration():
    collect.validate_matrix()
    ids = [job["run_id"] for job in collect.expected_runs()]
    assert ids == [
        "aug2d-test-fixed-r1", "aug2d-test-fixed-r2", "aug2d-test-fixed-r3",
        "aug2d-test-varied-r1", "aug2d-test-varied-r2", "aug2d-test-varied-r3",
        "aug2d-test-dow-pace-0_5", "aug2d-test-dow-pace-1_0",
        "aug2d-test-dow-pace-2_0",
    ]


def test_benign_command_uses_supervised_harness_and_sensor_settings(tmp_path):
    job = collect.expected_runs()[0]
    command = collect.harness_command(job, args(), tmp_path)
    assert command[1] == "scripts/supervised_harness.py"
    assert command[command.index("--sensor-perf-pages") + 1] == "64"
    assert command[command.index("--sensor-warmup") + 1] == "75"
    assert command[command.index("--journey") + 1] == "fixed-v1"


def test_dow_command_is_paced_and_undercap(tmp_path):
    job = collect.expected_runs()[-1]
    command = collect.harness_command(job, args(), tmp_path)
    assert "--journey" not in command
    assert command[command.index("--dow-pace") + 1] == "2.0"
    assert command[command.index("--profile") + 1] == "undercap"


def test_run_requires_arming_lifecycle_and_zero_loss():
    job = collect.expected_runs()[0]
    collect.validate_run(manifest(job), job, "capture")
    for change in (
        {"worker_lifecycle": None},
        {"worker_wrapper_sha256": "changed"},
        {"sensor_warmup_s": 74},
    ):
        with pytest.raises(ValueError):
            collect.validate_run({**manifest(job), **change}, job, "capture")
    lost = manifest(job)
    lost["sensor"]["stopped"]["lost_perf_events"] = 1
    with pytest.raises(ValueError, match="sensor provenance"):
        collect.validate_run(lost, job, "capture")
    unarmed = manifest(job)
    unarmed["sensor"]["attached"]["capture_armed_after_perf_setup"] = False
    with pytest.raises(ValueError, match="sensor provenance"):
        collect.validate_run(unarmed, job, "capture")


def test_capture_revision_requires_clean_and_reviewed_mismatch(monkeypatch):
    with pytest.raises(ValueError, match="clean committed"):
        collect.require_capture_revision(
            {"commit": "capture", "dirty": True}, "freeze", False)
    with pytest.raises(ValueError, match="not at the freeze commit"):
        collect.require_capture_revision(
            {"commit": "capture", "dirty": False}, "freeze", False)
    monkeypatch.setattr(collect.subprocess, "run",
                        lambda *a, **kw: SimpleNamespace(returncode=0))
    collect.require_capture_revision(
        {"commit": "capture", "dirty": False}, "freeze", True)
    monkeypatch.setattr(collect.subprocess, "run",
                        lambda *a, **kw: SimpleNamespace(returncode=1))
    with pytest.raises(ValueError, match="scorer inputs changed"):
        collect.require_capture_revision(
            {"commit": "capture", "dirty": False}, "freeze", True)
