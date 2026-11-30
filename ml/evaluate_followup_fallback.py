"""Audit C3 fallback on independently labeled non-chat C1+sensor attacks.

The frozen conditional scorer supports only measured, fresh /chat context.
Credential stuffing and scraping therefore use the *same* pinned C3 scorer
for candidate fallback and baseline; do not count these as augmented-forest
detections or infer enforcement effectiveness from C1 observe-mode flags.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval.compute_metrics import read_attempts
from ml.evaluate_conditional import (C3_DEFAULT, ROOT, Scorer, read_jsonl,
                                     sha256_file, verify_frozen)
from scripts.augmented_data import fresh
from waf.features import FEATURE_VERSION


def check_nonchat_usage(usage: dict, run_id: str) -> None:
    """Require zero API chat usage and unchanged mock calls for a non-chat run.

    ``GET /_metrics/usage`` returns ``{}`` when no chat request has ever been
    charged, because the Redis hash is absent (``tests/test_baseline.py``
    asserts this). An empty mapping therefore means zero usage. An unreachable
    endpoint is recorded as ``null`` by the harness and still fails here, as
    does any nonzero counter or changed mock call count.
    """
    after = usage.get("after")
    mock_before = usage.get("mock_before")
    mock_after = usage.get("mock_after")
    if not (isinstance(after, dict) and isinstance(mock_before, dict)
            and isinstance(mock_after, dict)):
        raise ValueError(f"{run_id}: non-chat API/mock usage accounting failed")
    try:
        requests = int(after.get("requests", 0) or 0)
        tokens_in = int(after.get("tokens_in", 0) or 0)
        tokens_out = int(after.get("tokens_out", 0) or 0)
        cost = float(after.get("cost_usd", 0) or 0)
        calls_before = int(mock_before.get("calls", -1))
        calls_after = int(mock_after.get("calls", -2))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{run_id}: non-chat API/mock usage accounting failed") from exc
    if requests or tokens_in or tokens_out or cost or calls_before != calls_after:
        raise ValueError(f"{run_id}: non-chat API/mock usage accounting failed")


def load_fallback_run(root: Path, run_id: str, expected_workload: str) -> tuple[list[dict], list[dict], dict]:
    path = root / run_id
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("run_id") != run_id or manifest.get("invalid") is not False
            or manifest.get("config") != "C1"
            or manifest.get("workload") != expected_workload
            or manifest.get("flags", {}).get("WAF_MODE") != "observe"
            or manifest.get("flags", {}).get("WAF_ML") != "0"
            or manifest.get("flags", {}).get("WAF_EBPF_SIGNALS") != "1"):
        raise ValueError(f"{run_id}: invalid C1 sensor-backed {expected_workload} capture")
    sensor = manifest.get("sensor") or {}
    if (not sensor.get("attached") or sensor.get("status") != "stopped"
            or sensor.get("lost_events") != 0):
        raise ValueError(f"{run_id}: missing/lossy real sensor")
    log_name = sensor.get("log_file")
    if (not log_name or Path(log_name).name != log_name
            or not (path / log_name).is_file()
            or sha256_file(path / log_name) != sensor.get("log_sha256")):
        raise ValueError(f"{run_id}: missing/changed raw sensor log")
    for item in (manifest.get("features") or {}, manifest.get("sensor_events") or {}):
        name = item.get("file")
        if (item.get("status") != "ok" or not name
                or Path(name).name != name or not (path / name).is_file()
                or sha256_file(path / name) != item.get("sha256")):
            raise ValueError(f"{run_id}: missing/changed feature or sensor archive")
    attempts = read_attempts(path)
    if not attempts or any(a.get("run_id") != run_id
                           or a.get("outcome") in {"unknown", "timeout", "error"}
                           or a.get("unresolved") for a in attempts):
        raise ValueError(f"{run_id}: missing or unknown client attempts")
    measured = [a for a in attempts if a.get("phase") == "measured"]
    if not measured or any(a.get("route") == "/chat" for a in measured):
        raise ValueError(f"{run_id}: missing non-chat observations or unexpected chat")
    ids = [a.get("request_id") for a in measured]
    if not all(ids) or len(set(ids)) != len(ids):
        raise ValueError(f"{run_id}: missing/duplicate client request UUID")
    features = read_jsonl(path / manifest["features"]["file"])
    by_id = {row.get("request_id"): row for row in features}
    if None in by_id or len(by_id) != len(features):
        raise ValueError(f"{run_id}: missing/duplicate feature UUID")
    if any((row.get("run_id") != run_id
            or str(row.get("feature_version")) != str(FEATURE_VERSION))
           for row in features):
        raise ValueError(f"{run_id}: feature version/run mismatch")
    matched = [(a, by_id[a["request_id"]]) for a in measured
               if a["request_id"] in by_id]
    if len(matched) / len(measured) < .98:
        raise ValueError(f"{run_id}: measured request-ID coverage below 98%")
    if any(a.get("ip") != row.get("ip") or a.get("route") != row.get("route")
           for a, row in matched):
        raise ValueError(f"{run_id}: source/route join mismatch")
    if sum(fresh(row) for _, row in matched) / len(measured) < .98:
        raise ValueError(f"{run_id}: fresh sensor join coverage below 98%")
    decision_path = path / "decisions.jsonl"
    usage_path = path / "usage.json"
    if not decision_path.is_file() or not usage_path.is_file():
        raise ValueError(f"{run_id}: missing decision or API/mock usage archive")
    decisions = read_jsonl(decision_path)
    decision_ids = [d.get("request_id") for d in decisions]
    if (len(set(decision_ids)) != len(decision_ids)
            or not set(ids) <= set(decision_ids)
            or any(d.get("mode") != "observe" for d in decisions)):
        raise ValueError(f"{run_id}: incomplete/duplicate/non-observe WAF decisions")
    usage = json.loads(usage_path.read_text(encoding="utf-8"))
    check_nonchat_usage(usage, run_id)
    return [row for _, row in matched], measured, {
        "matched": len(matched), "measured": len(measured),
        "missing": len(measured) - len(matched),
        "fresh_sensor_rows": sum(fresh(row) for _, row in matched),
        "unavailable_sensor_rows": sum(not fresh(row) for _, row in matched),
        "outcomes": {outcome: sum(a.get("outcome") == outcome for a in measured)
                     for outcome in sorted({a.get("outcome") for a in measured})},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--credential", default="conditional-varied-credential-r1")
    parser.add_argument("--scraping", default="conditional-varied-scraping-r1")
    parser.add_argument("--model", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.joblib")
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "ml/artifacts/model_conditional_v1.json")
    parser.add_argument("--c3-model", type=Path, default=C3_DEFAULT)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--allow-revision-mismatch", action="store_true")
    args = parser.parse_args()
    if args.out.exists():
        raise ValueError(f"refusing to overwrite {args.out}")
    frozen = verify_frozen(args.model.resolve(), args.manifest.resolve(),
                           args.allow_revision_mismatch)
    c3 = Scorer(args.c3_model.resolve())
    groups = []
    for run_id, workload in ((args.credential, "credential_stuffing"),
                             (args.scraping, "scraping")):
        features, measured, quality = load_fallback_run(
            args.runs.resolve(), run_id, workload)
        scores = c3.score_many(features)
        flags = sum(float(score) < c3.threshold for score in scores)
        objective = [row for row in measured if row.get("objective") is True]
        groups.append({
            "run_id": run_id, "workload": workload,
            "label": "attack", "conditional_chat_rows": 0,
            "fallback_reason": "non_chat_route",
            "fallback_to_c3_rows": len(features),
            "candidate_raw_flags_via_c3": flags,
            "c3_raw_flags": flags,
            "raw_flag_rate": flags / len(features),
            "objective_attempts": len(objective),
            "objective_successes": sum(a["outcome"] == "success" for a in objective),
            "join_quality": quality,
        })
    report = {
        "schema": "p20-conditional-nonchat-fallback",
        "schema_version": 1,
        "frozen_model_sha256": frozen["manifest"]["model_sha256"],
        "frozen_revision": frozen["manifest"]["code_revision"],
        "scoring_revision": frozen["revision"],
        "revision_mismatch_explicit": args.allow_revision_mismatch,
        "c3_model_sha256": sha256_file(args.c3_model.resolve()),
        "groups": groups,
        "note": "C1 raw flags only; no enforcement-FPR or augmented-chat detection claim",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}; non-chat fallback groups={len(groups)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
