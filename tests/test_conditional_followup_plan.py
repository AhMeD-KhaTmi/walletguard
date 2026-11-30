import ast
import json
from pathlib import Path
from types import SimpleNamespace

from eval.harness import JOURNEYS, kernel_probe_summary, workload_metadata
from ml.evaluate_conditional import BENIGN_JOURNEYS, sha256_file
from ml.evaluate_kernel_pair import compare_context


ROOT = Path(__file__).resolve().parents[1]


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
    assert metadata["journey_cadence_s"] is None


def test_frozen_fit_journey_definition_is_not_replaced():
    assert JOURNEYS["fixed-v1"]["script"] == "locust/fixed_journey.py"
    assert BENIGN_JOURNEYS["fixed-v1"] == ROOT / "locust/fixed_journey.py"


def test_pair_metadata_and_real_tcp_probe_archive(tmp_path):
    pair_ast = ast.parse((ROOT / "locust/kernel_pair_journey.py").read_text())
    constants = {target.id: ast.literal_eval(node.value)
                 for node in pair_ast.body if isinstance(node, ast.Assign)
                 for target in node.targets if isinstance(target, ast.Name)
                 and target.id in {"WAIT_S", "STEPS", "MAX_OUTPUT", "EXTRA_CONNECTIONS"}}
    assert constants == {"WAIT_S": 0.5, "STEPS": 3, "MAX_OUTPUT": 64,
                         "EXTRA_CONNECTIONS": 3}
    args = SimpleNamespace(workload="benign", profile="undercap", dow_pace=0,
                           journey="kernel-pair-v1", journey_cadence=2.5,
                           journey_connection_style="churn")
    metadata = workload_metadata(args)
    assert metadata["journey_connection_style"] == "churn"
    assert metadata["journey_extra_tcp_connections_per_chat"] == 3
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
