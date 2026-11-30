"""Audit archived C1 accounting without refitting a model.

Run after copying the original usage/decision/API/mock/sensor logs into each
archived fit/calibration directory. The model and threshold are never opened
or modified. A failed invariant exits nonzero rather than publishing a report.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path


REQUIRED = (
    "manifest.json", "features.jsonl", "sensor-events.jsonl",
    "usage.json", "decisions.jsonl", "api.log", "mock.log", "sensor.log",
)
COUNTS = ("tokens_in", "tokens_out")
COST_TOLERANCE = Decimal("0.0000001")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            value.update(block)
    return value.hexdigest()


def rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def require(condition: bool, description: str) -> None:
    if not condition:
        raise ValueError(description)


def audit_run(path: Path, frozen: dict) -> dict:
    run_id = path.name
    for name in REQUIRED:
        require((path / name).is_file(), f"{run_id}: missing {name}")
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    require(manifest.get("run_id") == run_id and manifest.get("invalid") is False,
            f"{run_id}: invalid or mismatched manifest")
    require(manifest.get("config") == "C1"
            and manifest.get("flags", {}).get("WAF_MODE") == "observe"
            and manifest.get("flags", {}).get("WAF_ML") == "0"
            and manifest.get("flags", {}).get("WAF_EBPF_SIGNALS") == "1",
            f"{run_id}: not the sensor-backed C1 capture")
    sensor = manifest["sensor"]
    require(sensor.get("attached") and sensor.get("status") == "stopped"
            and sensor.get("lost_events") == 0,
            f"{run_id}: sensor not cleanly attached/stopped")
    for filename, expected in (
        ("manifest.json", frozen["manifest_sha256"]),
        ("features.jsonl", frozen["features_sha256"]),
        (manifest["sensor_events"]["file"], manifest["sensor_events"]["sha256"]),
        (sensor["log_file"], sensor["log_sha256"]),
    ):
        require(digest(path / filename) == expected,
                f"{run_id}: {filename} hash mismatch")

    attempts = [attempt for file in sorted(path.glob("attempts-*.jsonl"))
                for attempt in rows(file)]
    measured = [a for a in attempts if a["phase"] == "measured"]
    chats = [a for a in measured if a["route"] == "/chat"]
    require(len(chats) == frozen["rows"] and
            all(a["outcome"] == "success" and a["run_id"] == run_id for a in measured),
            f"{run_id}: wrong count, unsuccessful or misattributed attempts")
    measured_ids = {a["request_id"] for a in measured}
    require(len(measured_ids) == len(measured), f"{run_id}: duplicate request UUID")
    features = rows(path / "features.jsonl")
    feature_ids = {a["request_id"] for a in features}
    decisions = rows(path / "decisions.jsonl")
    decision_ids = {a["request_id"] for a in decisions}
    require(len(feature_ids) == len(features) and measured_ids <= feature_ids,
            f"{run_id}: feature UUID join missing or duplicated")
    require(len(decision_ids) == len(decisions) and measured_ids <= decision_ids,
            f"{run_id}: decision UUID join missing or duplicated")
    decision_by_id = {a["request_id"]: a for a in decisions}
    require(all(decision_by_id[a["request_id"]]["mode"] == "observe" for a in measured),
            f"{run_id}: measured decision was not observe-only")

    usage = json.loads((path / "usage.json").read_text(encoding="utf-8"))
    api = usage["after"]
    before, after = usage["mock_before"], usage["mock_after"]
    require(int(api["requests"]) == len(chats),
            f"{run_id}: API chat request count differs from attempts")
    require(int(api["agent_steps"]) == sum(int(a["agent_steps"]) for a in chats)
            == int(after["calls"]) - int(before["calls"]),
            f"{run_id}: API/attempt/mock call totals differ")
    for name in COUNTS:
        require(int(api[name]) == sum(int(a[name]) for a in chats)
                == int(after[name]) - int(before[name]),
                f"{run_id}: API/attempt/mock {name} totals differ")
    charged = sum(int(decision_by_id[a["request_id"]]["llm_tokens_charged"])
                  for a in chats)
    require(charged == int(api["tokens_in"]) + int(api["tokens_out"]),
            f"{run_id}: WAF charged tokens differ from API usage")
    cost = Decimal(str(api["cost_usd"]))
    client_cost = sum((Decimal(str(a["cost_usd"])) for a in chats), Decimal(0))
    mock_cost = Decimal(str(after["cost_usd"])) - Decimal(str(before["cost_usd"]))
    # Redis HINCRBYFLOAT and the mock's Python float accumulator serialize
    # different decimal representations of the same micro-USD amount. Keep
    # exact integer token/call/UUID checks above, but compare USD aggregates
    # using the existing 0.1-micro-USD API/mock tolerance; preserve the deltas.
    require(abs(cost - client_cost) <= COST_TOLERANCE,
            f"{run_id}: API and attempt costs differ beyond tolerance")
    require(abs(cost - mock_cost) <= COST_TOLERANCE,
            f"{run_id}: API and mock costs differ")
    return {
        "run_id": run_id,
        "measured_attempts": len(measured),
        "measured_chat": len(chats),
        "feature_join": len(measured_ids),
        "decision_join": len(measured_ids),
        "mock_calls": int(after["calls"]) - int(before["calls"]),
        "tokens_in": int(api["tokens_in"]),
        "tokens_out": int(api["tokens_out"]),
        "cost_usd": str(cost),
        "client_cost_usd": str(client_cost),
        "mock_cost_delta_usd": str(mock_cost),
        "api_minus_client_usd": str(cost - client_cost),
        "api_minus_mock_usd": str(cost - mock_cost),
        "cost_tolerance_usd": str(COST_TOLERANCE),
        "files_sha256": {name: digest(path / name) for name in REQUIRED},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--frozen-manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    frozen = json.loads(args.frozen_manifest.read_text(encoding="utf-8"))
    require(frozen.get("schema") == "p20-conditional-model",
            "not a conditional frozen manifest")
    groups = [*frozen["runs"]["fit"], *frozen["runs"]["calibration"]]
    report = {
        "schema": "p20-conditional-accounting-audit",
        "schema_version": 1,
        "frozen_model_sha256": frozen["model_sha256"],
        "frozen_dataset_sha256": frozen["dataset_sha256"],
        "runs": [audit_run(args.runs / group["run_id"], group) for group in groups],
    }
    require(not args.out.exists(), f"refusing to overwrite {args.out}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"ACCOUNTING-OK {len(groups)} run(s): {args.out}")


if __name__ == "__main__":
    main()
