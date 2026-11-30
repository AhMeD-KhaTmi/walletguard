import json

import pytest

from scripts.audit_conditional_accounting import audit_run, digest


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value) + "\n")


def sample(tmp_path):
    run = tmp_path / "fit-r1"
    run.mkdir()
    for name in ("api.log", "mock.log", "sensor.log", "sensor-events.jsonl"):
        write(run / name, "captured\n")
    write(run / "features.jsonl", {"request_id": "chat-1", "route": "/chat"})
    write(run / "attempts-benign.jsonl", {
        "request_id": "chat-1", "run_id": run.name,
        "route": "/chat", "phase": "measured", "outcome": "success",
        "agent_steps": 3, "tokens_in": 12, "tokens_out": 24,
        "cost_usd": 0.00036,
    })
    write(run / "decisions.jsonl", {
        "request_id": "chat-1", "mode": "observe", "llm_tokens_charged": "36",
    })
    write(run / "usage.json", {
        "after": {"requests": "1", "agent_steps": "3", "tokens_in": "12",
                  "tokens_out": "24", "cost_usd": "0.00036"},
        "mock_before": {"calls": 4, "tokens_in": 10, "tokens_out": 20,
                        "cost_usd": 0.0002},
        "mock_after": {"calls": 7, "tokens_in": 22, "tokens_out": 44,
                       "cost_usd": 0.00056},
    })
    write(run / "manifest.json", {
        "run_id": run.name, "invalid": False, "config": "C1",
        "flags": {"WAF_MODE": "observe", "WAF_ML": "0",
                  "WAF_EBPF_SIGNALS": "1"},
        "sensor": {"attached": {"sensor": "attached"}, "status": "stopped",
                   "lost_events": 0, "log_file": "sensor.log",
                   "log_sha256": digest(run / "sensor.log")},
        "sensor_events": {"file": "sensor-events.jsonl",
                          "sha256": digest(run / "sensor-events.jsonl")},
    })
    frozen = {
        "manifest_sha256": digest(run / "manifest.json"),
        "features_sha256": digest(run / "features.jsonl"),
        "rows": 1,
    }
    return run, frozen


def test_audit_cross_checks_api_mock_attempts_and_decisions(tmp_path):
    run, frozen = sample(tmp_path)
    result = audit_run(run, frozen)
    assert (result["measured_chat"], result["mock_calls"],
            result["tokens_in"], result["tokens_out"]) == (1, 3, 12, 24)
    assert result["feature_join"] == result["decision_join"] == 1
    assert result["files_sha256"]["sensor.log"] == digest(run / "sensor.log")


def test_audit_refuses_accounting_or_provenance_mismatch(tmp_path):
    run, frozen = sample(tmp_path)
    usage = json.loads((run / "usage.json").read_text())
    usage["mock_after"]["tokens_out"] += 1
    write(run / "usage.json", usage)
    with pytest.raises(ValueError, match="tokens_out totals differ"):
        audit_run(run, frozen)

    write(run / "usage.json", {**usage, "mock_after": {
        **usage["mock_after"], "tokens_out": 44}})
    write(run / "sensor.log", "changed\n")
    with pytest.raises(ValueError, match="sensor.log hash mismatch"):
        audit_run(run, frozen)


def test_audit_preserves_tiny_float_ledger_delta_without_hiding_it(tmp_path):
    run, frozen = sample(tmp_path)
    usage = json.loads((run / "usage.json").read_text())
    usage["after"]["cost_usd"] = "0.00036000000000001"
    write(run / "usage.json", usage)
    result = audit_run(run, frozen)
    assert result["client_cost_usd"] == "0.00036"
    assert result["api_minus_client_usd"] == "1E-17"
    assert result["cost_tolerance_usd"] == "1E-7"


def test_audit_rejects_a_real_cost_discrepancy(tmp_path):
    run, frozen = sample(tmp_path)
    usage = json.loads((run / "usage.json").read_text())
    usage["after"]["cost_usd"] = "0.000361"
    write(run / "usage.json", usage)
    with pytest.raises(ValueError, match="API and attempt costs differ beyond tolerance"):
        audit_run(run, frozen)
