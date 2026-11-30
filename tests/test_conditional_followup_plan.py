import ast
from pathlib import Path
from types import SimpleNamespace

from eval.harness import JOURNEYS, workload_metadata
from ml.evaluate_conditional import BENIGN_JOURNEYS, sha256_file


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
