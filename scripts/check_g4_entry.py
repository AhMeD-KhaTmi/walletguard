"""Check joint-step-v1's archived qualification evidence before starting G4."""

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval/results"
PREFIX = "conditional-joint-step-v1"
CHECKPOINT = "d5c695d2691caf670f64263c52283805b11afd7e"
PACE_CHECKS = {f"dow_recall_preserved_pace_{pace}" for pace in (0.5, 1.0, 2.0)}
SPENDING_CHECKS = PACE_CHECKS | {"aggregate_threat_recall_within_one_point_of_c3"}
BENIGN_CHECKS = {
    "benign_false_alerts_fewer_than_c3",
    "benign_false_alerts_at_most_10pct",
    "benign_rate_within_one_point_of_c3",
    *(f"benign_false_alerts_at_most_10pct_steps_{step}" for step in (1, 3, 5, 8)),
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checks_pass(rows, expected):
    return (len(rows) == len(expected) and {row["check"] for row in rows} == expected
            and all(row["passed"] is True for row in rows))


def check_remaining(report):
    spending = report.get("spending_checks", [])
    coverage = report.get("spending_coverage", [])
    spending_passed = (
        report.get("spending_passed") is True
        and checks_pass(spending, SPENDING_CHECKS)
        and len(coverage) == 3 and {run["pace"] for run in coverage} == {0.5, 1.0, 2.0}
        and len({run["run_id"] for run in coverage}) == 3
        and all(run["rows"] > 0 and run["join_quality"]["passed"] is True for run in coverage)
        and all(row["c3_only"] == 0 and row["candidate_flags"] >= row["c3_flags"]
                and row["candidate_flags"] > 0
                for row in spending if row["check"] in PACE_CHECKS)
    )
    fallback = report.get("fallback", [])
    fallback_passed = (
        report.get("fallback_passed") is True and len(fallback) == 2
        and {group["workload"] for group in fallback} == {"credential_stuffing", "scraping"}
        and len({group["run_id"] for group in fallback}) == 2
        and all(group["fallback_rows"] > 0 and group["mismatches"] == 0 for group in fallback)
    )
    return {"independent_spending": spending_passed, "independent_fallback": fallback_passed}


def assess(remaining_path=None):
    manifest_path = RESULTS / f"{PREFIX}-manifest.json"
    manifest = read_json(manifest_path)
    identity = {"capture_revision": CHECKPOINT, "model_sha256": manifest["model_sha256"],
                "c3_sha256": manifest["c3_sha256"]}
    manifest_sha = digest(manifest_path)
    benign = read_json(RESULTS / f"{PREFIX}-benign.json")
    kernel = read_json(RESULTS / f"{PREFIX}-kernel.json")
    for report in (benign, kernel):
        if (any(report.get(key) != value for key, value in identity.items())
                or report.get("model_manifest_sha256") != manifest_sha):
            raise ValueError("archived report does not match the frozen checkpoint")
    c3 = ROOT / "ml/artifacts/model_base_volume_v1.joblib"
    if digest(c3) != identity["c3_sha256"]:
        raise ValueError("the local C3 baseline differs from the frozen comparator")
    pair = kernel["pairing"]
    gates = {
        "independent_benign": (benign["benign_checks_passed"] is True
                               and checks_pass(benign["checks"], BENIGN_CHECKS)),
        "kernel_attribution": (
            kernel["qualifying_flag_flip_observed"] is True and pair["controlled"] is True
            and pair["matched_rows"] > 0
            and pair["churn_mask_flag_changes_with_measured_connection_uplift"] > 0
            and kernel["control"]["changed_flag_count"] == 0
        ),
        "independent_spending": None,
        "independent_fallback": None,
    }
    if remaining_path is not None:
        remaining = read_json(remaining_path)
        if (any(remaining.get(key) != value for key, value in identity.items())
                or remaining.get("manifest_sha256") != manifest_sha
                or not remaining.get("evidence_plan_sha256")):
            raise ValueError("remaining workload report has different or incomplete provenance")
        gates.update(check_remaining(remaining))
    return {**identity, "manifest_sha256": manifest_sha,
            "qualification_gates": {name: {True: "passed", False: "failed", None: "missing"}[value]
                                    for name, value in gates.items()},
            "ready_to_start_g4": all(value is True for value in gates.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remaining-report", type=Path)
    result = assess(parser.parse_args().remaining_report)
    print(json.dumps(result, indent=2))
    return 0 if result["ready_to_start_g4"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
