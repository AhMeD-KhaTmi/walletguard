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
