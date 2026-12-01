import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval.harness import JOURNEYS, KERNEL_PAIR_JOURNEYS, workload_metadata
from ml.evaluate_conditional import BENIGN_JOURNEYS, sha256_file
from scripts import collect_conditional_v2d_extra as extra

ROOT = Path(__file__).resolve().parents[1]


def test_kernel_pair_v2_is_registered_and_preserves_v1_bytes():
    assert "kernel-pair-v2" in KERNEL_PAIR_JOURNEYS
    assert JOURNEYS["kernel-pair-v2"] == {
        "script": "locust/kernel_pair_v2_journey.py",
        "steps": [3], "outputs": [64], "wait_s": [2.0],
        "connection_styles": ["keepalive", "churn"], "tail_drain_s": 18.0,
    }
    # The failed v1 campaign keeps its own script and declared constants.
    assert BENIGN_JOURNEYS["kernel-pair-v1"] == ROOT / "locust/kernel_pair_journey.py"
    assert sha256_file(BENIGN_JOURNEYS["kernel-pair-v1"]) == sha256_file(
        ROOT / "locust/kernel_pair_journey.py")


def test_kernel_pair_v2_declares_an_absolute_schedule_and_identical_headers():
    source = (ROOT / "locust/kernel_pair_v2_journey.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    constants = {target.id: ast.literal_eval(node.value)
                 for node in tree.body if isinstance(node, ast.Assign)
                 for target in node.targets if isinstance(target, ast.Name)
                 and target.id in {"PERIOD_S", "PROBE_LEAD_S", "STEPS",
                                   "MAX_OUTPUT", "EXTRA_CONNECTIONS", "TAIL_DRAIN_S"}}
    assert constants == {"PERIOD_S": 2.0, "PROBE_LEAD_S": 0.15, "STEPS": 3,
                         "MAX_OUTPUT": 64, "EXTRA_CONNECTIONS": 3,
                         "TAIL_DRAIN_S": 18.0}
    assert "Connection" not in source
    journey = next(node for node in tree.body if isinstance(node, ast.ClassDef)
                   and node.name == "KernelPairV2User")
    wait = next(node for node in journey.body if isinstance(node, ast.FunctionDef)
                and node.name == "wait_time")
    # The next chat is selected from an absolute target, not a free-running wait.
    assert "next_target" in ast.unparse(wait)
    task = next(node for node in journey.body if isinstance(node, ast.FunctionDef)
                and node.name == "journey")
    assert isinstance(task.body[0], ast.If)  # no probe before the cutoff check
    text = ast.unparse(task)
    assert text.index("create_connection") < text.index("self.client.post")
    assert "self.next_target = target + PERIOD_S" in text


def test_kernel_pair_v2_metadata_records_style_without_changing_http():
    args = SimpleNamespace(workload="benign", profile="undercap", dow_pace=0,
                           journey="kernel-pair-v2", journey_cadence=2.5,
                           journey_connection_style="churn")
    metadata = workload_metadata(args)
    assert metadata["journey"] == "kernel-pair-v2"
    assert metadata["journey_connection_style"] == "churn"
    assert metadata["journey_extra_tcp_connections_per_chat"] == 3
    assert metadata["journey_tail_drain_s"] == 18.0
    assert metadata["journey_script_sha256"] == sha256_file(
        BENIGN_JOURNEYS["kernel-pair-v2"])
    args.journey_connection_style = "keepalive"
    assert workload_metadata(args)["journey_extra_tcp_connections_per_chat"] == 0


def test_extra_matrix_is_exact_and_uses_fresh_ids():
    kernel = extra.expected_runs("kernel")
    assert [(job["run_id"], job["seed"], job["style"]) for job in kernel] == [
        ("aug2d-test-kernel-keepalive-v2-r1", 1801, "keepalive"),
        ("aug2d-test-kernel-churn-v2-r1", 1801, "churn"),
    ]
    assert all(job["journey"] == "kernel-pair-v2" and job["users"] == 10
               and job["seconds"] == 90 and job["timeout_s"] == 15.0
               for job in kernel)
    fallback = extra.expected_runs("fallback")
    assert [(job["run_id"], job["seed"], job["workload"]) for job in fallback] == [
        ("aug2d-test-credential-r1", 1811, "credential_stuffing"),
        ("aug2d-test-scraping-r1", 1812, "scraping"),
    ]
    assert all(job["journey"] is None and job["users"] == 3
               and job["seconds"] == 60 and job["timeout_s"] == 15.0
               for job in fallback)


def test_kernel_v3_declares_one_user_per_source_with_shared_seed():
    extra.validate_matrix("kernel-v3")
    jobs = extra.expected_runs("kernel-v3")
    assert [(job["run_id"], job["seed"], job["users"]) for job in jobs] == [
        ("aug2d-test-kernel-keepalive-v3-r1", 1821, 5),
        ("aug2d-test-kernel-churn-v3-r1", 1821, 5),
    ]
    source = ast.parse(extra.KERNEL_V3_SCRIPT.read_text(encoding="utf-8"))
    constants = {node.targets[0].id: node.value.value for node in source.body
                 if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)}
    assert (constants["CHAT_COUNT"], constants["PERIOD_S"]) == (32, 2.2)


def test_kernel_v3_rejects_missing_chat_even_if_all_other_joins_pass(tmp_path):
    probes = [
        {"ip": ip, "user_index": 0, "chat_index": index, "request_id": f"{ip}:{index}"}
        for ip in sorted(extra.KERNEL_V3_SOURCES) for index in range(1, 33)
    ]
    archive = tmp_path / "probes.jsonl"
    archive.write_text("".join(json.dumps(row) + "\n" for row in probes), encoding="utf-8")
    manifest = {"kernel_probes": {"files": [{"file": archive.name}]}}
    with pytest.raises(ValueError, match="32 fresh, joined chats"):
        extra.validate_v3_evidence(tmp_path, manifest, probes[:-1])


def test_extra_collector_commands_keep_the_sensor_and_declared_journey(tmp_path):
    args = SimpleNamespace(python="python3", redis_url=extra.REDIS_URL,
                           sensor_python="python3")
    kernel = extra.harness_command(extra.expected_runs("kernel")[1], args, tmp_path)
    assert kernel[kernel.index("--config") + 1] == "C1"
    assert "--sensor" in kernel
    assert kernel[kernel.index("--sensor-warmup") + 1] == "75"
    assert kernel[kernel.index("--journey") + 1] == "kernel-pair-v2"
    assert kernel[kernel.index("--journey-connection-style") + 1] == "churn"
    assert "--journey-cadence" in kernel
    fallback = extra.harness_command(extra.expected_runs("fallback")[0], args, tmp_path)
    assert "--journey" not in fallback
    assert "--journey-connection-style" not in fallback
    assert fallback[fallback.index("--workload") + 1] == "credential_stuffing"


def _manifest(job, revision="rev"):
    return {
        "run_id": job["run_id"], "seed": job["seed"], "workload": job["workload"],
        "journey": job["journey"], "repetition": job["repetition"],
        "invalid": False, "invalid_reasons": [],
        "code_revision": {"commit": revision, "dirty": False},
        "sensor": {"status": "stopped", "attached": {
            "capture_armed_after_perf_setup": True,
            "perf_page_cnt": extra.SENSOR_PERF_PAGES}, "stopped": {
            "lost_perf_events": 0, "perf_lost_records": 0}, "lost_events": 0},
        "sensor_warmup_s": extra.SENSOR_WARMUP_S,
        "worker_lifecycle": extra.LIFECYCLE,
        "worker_stop_timeout_s": extra.STOP_TIMEOUT_S,
        "worker_driver_sha256": sha256_file(extra.DRIVER),
        "worker_wrapper_sha256": sha256_file(extra.WRAPPER),
    }


def test_extra_common_validation_rejects_unprovenanced_or_lossy_capture():
    job = extra.expected_runs("kernel")[0]
    manifest = _manifest(job)
    extra.validate_common(manifest, job, "rev")
    manifest["worker_lifecycle"] = "default"
    with pytest.raises(ValueError, match="supervised worker lifecycle"):
        extra.validate_common(manifest, job, "rev")
    manifest = _manifest(job)
    manifest["sensor"]["stopped"]["lost_perf_events"] = 1
    with pytest.raises(ValueError, match="sensor provenance"):
        extra.validate_common(manifest, job, "rev")
    manifest = _manifest(job)
    manifest["code_revision"]["dirty"] = True
    with pytest.raises(ValueError, match="identity"):
        extra.validate_common(manifest, job, "rev")


def test_extra_collector_dry_run_writes_nothing(tmp_path, monkeypatch):
    frozen = {"manifest": {
        "model_sha256": extra.FROZEN_MODEL_SHA256,
        "dataset_sha256": "dataset",
        "code_revision": {"commit": "freeze"}},
        "revision": {"commit": "capture", "dirty": False}}
    monkeypatch.setattr(extra, "verify_frozen", lambda *args: frozen)
    out = tmp_path / "kernel"
    monkeypatch.setitem(extra.OUTPUT_ROOTS, "kernel", out)
    monkeypatch.setattr("sys.argv", [
        "collector", "--group", "kernel", "--dry-run", "--redis-url", extra.REDIS_URL])
    assert extra.main() == 0
    assert not out.exists()


def test_extra_collector_refuses_existing_or_dirty_output(tmp_path, monkeypatch):
    frozen = {"manifest": {
        "model_sha256": extra.FROZEN_MODEL_SHA256,
        "dataset_sha256": "dataset",
        "code_revision": {"commit": "rev"}},
        "revision": {"commit": "rev", "dirty": False}}
    monkeypatch.setattr(extra, "verify_frozen", lambda *args: frozen)
    monkeypatch.setattr(extra, "git_revision",
                        lambda root: {"commit": "rev", "dirty": False})
    out = tmp_path / "kernel"
    monkeypatch.setitem(extra.OUTPUT_ROOTS, "kernel", out)
    out.mkdir()
    monkeypatch.setattr("sys.argv", [
        "collector", "--group", "kernel", "--confirm", "--redis-url", extra.REDIS_URL])
    with pytest.raises(ValueError, match="already exists"):
        extra.main()

    out2 = tmp_path / "kernel-dirty"
    monkeypatch.setitem(extra.OUTPUT_ROOTS, "kernel", out2)
    dirty = {"manifest": {"model_sha256": extra.FROZEN_MODEL_SHA256,
                          "dataset_sha256": "dataset",
                          "code_revision": {"commit": "rev"}},
             "revision": {"commit": "rev", "dirty": True}}
    monkeypatch.setattr(extra, "verify_frozen", lambda *args: dirty)
    monkeypatch.setattr(extra, "git_revision",
                        lambda root: {"commit": "rev", "dirty": True})
    with pytest.raises(ValueError, match="clean committed checkout"):
        extra.main()
