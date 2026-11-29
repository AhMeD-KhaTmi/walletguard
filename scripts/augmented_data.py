"""Prospective groups and strict request-ID joins for real-sensor C1 captures."""

import math

from waf.features import FEATURE_VERSION, FEATURES_EBPF


CSV_COLUMNS = FEATURES_EBPF + ["sensor_status", "sensor_ip_age_ms", "sensor_host_age_ms",
    "feature_version", "run_id", "planned_run_id", "request_id", "ip", "route", "label", "workload"]


def fresh(row):
    try:
        return (row["sensor_status"] == "fresh"
                and float(row["ebpf_ip_available"]) == float(row["ebpf_host_available"]) == 1
                and 0 <= int(row["sensor_ip_age_ms"]) <= 3000
                and 0 <= int(row["sensor_host_age_ms"]) <= 5000
                and all(math.isfinite(float(row[name])) and float(row[name]) >= 0
                        for name in FEATURES_EBPF)
                and all(float(row[name]).is_integer() and float(row[name]) <= 2**53 - 1
                        for name in ("ebpf_conn_rate_10s", "ebpf_egress_bytes_60s")))
    except (KeyError, ValueError, TypeError, OverflowError):
        return False


def join_rows(attempts, features, job, actual_run_id):
    if not attempts or any(a.get("outcome") in {"unknown", "error", "timeout"}
                           or a.get("unresolved") for a in attempts):
        raise ValueError("missing attempts or unresolved/unknown/error/timeout outcome")
    if job["split"] != "test" and any(a.get("outcome") != "success" for a in attempts):
        raise ValueError("fitting/calibration benign traffic must succeed")
    attempt_ids = [a.get("attempt_id") for a in attempts]
    if any(not key for key in attempt_ids) or len(set(attempt_ids)) != len(attempt_ids):
        raise ValueError("missing/duplicate attempt identity")
    if any(a.get("run_id") != actual_run_id for a in attempts):
        raise ValueError("attempt run identity mismatch")
    eligible = [a for a in attempts if a.get("phase") == "measured"]
    ids = [a.get("request_id") for a in eligible]
    present = [key for key in ids if key]
    if len(set(present)) != len(present):
        raise ValueError("duplicate client request IDs")
    by_id = {}
    for row in features:
        key = row.get("request_id")
        if not key or key in by_id:
            raise ValueError("missing/duplicate feature request ID")
        if row.get("run_id") != actual_run_id or str(row.get("feature_version")) != str(FEATURE_VERSION):
            raise ValueError("feature run/version mismatch")
        by_id[key] = row
    joined, excluded = [], []
    for attempt in eligible:
        row = by_id.get(attempt.get("request_id"))
        reason = "missing_feature" if row is None else "unavailable_sensor" if not fresh(row) else None
        if row is not None and (row.get("ip") != attempt.get("ip")
                                or row.get("route") != attempt.get("route")):
            raise ValueError("source/route identity mismatch")
        if reason:
            excluded.append({"attempt_id": attempt["attempt_id"], "request_id": attempt.get("request_id"),
                             "reason": reason})
            continue
        joined.append({**{key: row[key] for key in FEATURES_EBPF},
                       **{key: row[key] for key in ("sensor_status", "sensor_ip_age_ms", "sensor_host_age_ms",
                                                   "feature_version", "run_id", "request_id", "ip", "route")},
                       "planned_run_id": job["run_id"], "workload": job["workload"],
                       "label": "benign" if job["workload"] == "benign" else "attack"})
    coverage = len(joined) / len(eligible) if eligible else 0
    request_coverage = sum(key in by_id for key in present) / len(eligible) if eligible else 0
    quality = dict(attempts=len(attempts), eligible=len(eligible), joined=len(joined),
                   request_id_coverage=request_coverage, fresh_coverage=coverage,
                   excluded=excluded, unknowns=0,
                   passed=request_coverage >= .98 and coverage >= .98)
    return joined, quality
