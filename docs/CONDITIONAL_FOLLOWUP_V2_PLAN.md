# Prospective v2 conditional-detector follow-up (2026-11-30)

**Declared before any v2 capture.** This is a new seven-run cohort, not a
continuation or repair of the interrupted v1 collection. Preserve all of
`eval/runs/conditional-followup-v1/` byte-for-byte, including its failed
collector log, unindexed `conditional-varied-benign-r1` capture and manifest.
Do not score that capture for v2 acceptance. The original exact-cost collector
gate failed; the separate post-capture audit at `06113df` found an API/client
USD difference of `-9.1E-16`, while client-header and exact token-derived
costs both equal `23.018430`. This is an accounting-rule correction, **not**
evidence of detector performance; no v1 candidate or C3 scores were opened.
The original manifest SHA-256 is
`3dc1944311f3972300eca163d5cc4988075e1fd35d18a61cc5d67435e0767acb`
and driver-log SHA-256 is
`253e35bb87fd89a6f6ff415508e0487c3da1fbad455ff5447adf93712be41c50`.

## Frozen inputs and single predeclared rule correction

- Keep `ml/artifacts/model_conditional_v1.joblib` unchanged at SHA-256
  `f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
  freeze revision `035b9e3`, threshold `-0.6372209587535035`. Keep the
  pinned C3 comparison artifact SHA-256
  `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.
  No refit, threshold search, changed model input, or use of opened v1 score data.
- Preserve the **same** committed `varied-v1` and `kernel-pair-v1` scripts,
  HTTP inputs, seeds, paces, account/source mappings, durations, freshness
  rules, 98% join gates, and acceptance/stop conditions in
  `CONDITIONAL_FOLLOWUP_PLAN.md`. Repeating the predeclared seeds is a
  deliberate no-selection choice, not an attempt to optimize traffic from
  the failed capture. The only protocol correction is that the API/client
  *decimal cost aggregates* use the already established `1E-7` USD
  API/mock tolerance. Exact request UUID, call, integer token and WAF-charge
  checks remain exact; report both cost deltas. This rule is committed and
  unit-tested **before** any v2 traffic.
- Run from the clean post-correction feature-branch checkout, recording its
  later collection revision explicitly. Collection uses C1 observe mode
  with real sensor, ML off, XDP detached, 75-second sensor warm-up and
  five benign namespaces/two disjoint-account users per source. Never
  enable C4 on this offline evidence.

## Immutable v2 matrix

Output root: **`eval/runs/conditional-followup-v2/`** (new and ignored).
Only `--matrix v2` is executable by the collector. It rejects the v1 path,
starts one job per invocation, checks each indexed archive again before the
next job, and stops without replacing a failed run.

| Run ID | Seed | Workload / journey | Users / measured window |
|---|---:|---|---|
| `conditional-v2-varied-benign-r1` | 501 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v2-varied-benign-r2` | 502 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v2-varied-benign-r3` | 503 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v2-kernel-keepalive-r1` | 611 | benign diagnostic / `kernel-pair-v1`, keep-alive | 10 / 90 s |
| `conditional-v2-kernel-churn-r1` | 611 | controlled probe / `kernel-pair-v1`, churn | 10 / 90 s |
| `conditional-v2-varied-credential-r1` | 701 | credential stuffing, C3 fallback only | 3 / 60 s |
| `conditional-v2-varied-scraping-r1` | 702 | scraping, C3 fallback only | 3 / 60 s |

## Gate and reporting

Before opening v2, run focused VM tests including the corrected accounting
auditor, verify the synthetic credential dataset, and dry-run **all seven**
jobs with the v2 output absent. Do not use DB15 for measured runs or flush
it. Confirm Redis DB0 is dedicated and idle before the collector resets
runtime keys. After each one-job invocation, require `VALID` and inspect
its index, accounting, provenance, freshness and hashes before issuing the
next; stop and preserve files on any failure. Do not rerun a failed ID.
Raw client/feature/sensor/decision/API/mock logs and the v1 interrupted
directory remain separate and intact.

Evaluate only the unchanged frozen model on v2's declared varied benign
cohort, paired real kernel diagnostic and non-chat C3 fallback; use the old
six-run DoW result only as explicitly labeled historical evidence. Report
failures without retuning. This matrix cannot establish enforcement FPR,
benign autobans, exact-candidate integration, IT-1–IT-6 or C4 acceptance.
Those remain for joint review with Member B and matched C0–C4/G5 work.
