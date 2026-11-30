# Member A handoff for the augmented detector

Start with the [replacement protocol](CONDITIONAL_SPENDING_PROTOCOL.md), then
read [C4 readiness](C4_READINESS_DECISION.md) and the
[master plan](MASTER_PLAN.md#6-ml-and-sensor-data-protocol). This branch brings
together the observe-mode sensor bridge, the kernel files and the offline chat
scorer. The current trained C3 artifact is the comparison baseline.

For measurement, use a dedicated Redis instance with bridge schema version 2.
Start the mock and one API worker with `WAF_MODE=observe WAF_ML=0
WAF_EBPF_SIGNALS=1`, then attach `ebpf/sensor.py` to the worker's host PID
with the same Redis URL and run ID. Allow a complete sensor window before
the measured requests. Export `p20:stream:waf_features` before resetting
the lab. Check the raw request UUIDs, sensor ages and API/mock usage before
assigning any row to a split.

| Owner | Remaining work | Evidence to return |
|---|---|---|
| A | Declare fresh fixed benign fitting and calibration journeys. Capture them in C1 with the real sensor and keep run groups separate. | Run IDs and roles, raw feature events, feature exports, request joins, coverage and accounting, with file hashes. |
| A | Train and calibrate the offline prototype in `ml/conditional_spending.py`, or propose a revised design before examining held-out data. | Artifact and manifest with input order, sensor freshness, threshold, split hashes, code revision and dependency versions. |
| A and B | Review the frozen model on independent labeled observations and new varied benign data. | Matched C3 and candidate counts per workload, false flags, spending-abuse recall by pace, kernel masking and scoring overhead. |
| A and B | Qualify the accepted artifact and complete the final G5 comparison. | Joint IT-1 through IT-6 evidence, matched C0–C4 results, slides, rehearsals and backup recording. |

## Independent v5 evidence (2026-12-01)

The final v5 cohort is complete and verified: seven indexed C1+sensor runs,
`VERIFY-OK 7/7`, with every hash, join and accounting gate recomputed
read-only. It does **not** support candidate acceptance:

- Varied benign: 1,061/1,095 candidate flags (96.89%) versus 585/1,095 C3
  (53.42%); all benign checks fail. Kernel masking changed 0/1,095 flags.
- Kernel pair: control 0 candidate flags and 0 changes; churn 1,265/1,335
  candidate flags and 1,265 mask flips with measured connection uplift, but
  `controlled: false` (798 context mismatches, 8 relative-window shifts,
  2 unpaired control rows), so the qualifying flag change is **not met**.
- Non-chat C3 fallback: credential 5,265/5,301 flags (99.32%), objective
  514/5,301; scraping 8,017/8,053 flags (99.55%), objective 8,053/8,053.
  These are C3 raw observe-mode flags, not augmented detections.

Full counts and provenance are in
[`CONDITIONAL_V5_RESULTS.md`](CONDITIONAL_V5_RESULTS.md) and
`eval/results/conditional-v5-*.json`. There is no retuning, no v6 and no C4
enablement. Exact-candidate integration, IT-1 through IT-6, matched C0-C4/G5
and C4 acceptance remain joint work.

The replacement is an offline prototype. Its fitting API is
`ConditionalSpendingScorer.fit(fitting, calibration)`, with one dictionary per
measured chat request. Reconstruct `prior_requested_tokens_60s` with
`ml.reservation_history.join_reservation_history` from raw observations in
the matching run. Verify versions, source identity, fresh sensor data and
disjoint splits before fitting. Test with the exact frozen artifact after the
fit. The previously opened history results and 200-request fixed-journey
evaluation document earlier behavior and are reserved as historical evidence.

Run the focused scorer and history checks from the repository root.

```bash
.venv/bin/python -m pytest tests/test_conditional_spending.py tests/test_reservation_history.py -q
```

Return your work on a topic branch or PR and include the commit, evidence
locations and the status of each acceptance gate. Ordinary C4 requires the
trained detector and the joint acceptance evidence.
