# Conditional v5 independent results (2026-12-01)

**Status: collection and scoring are complete. The frozen candidate fails the
varied-benign gate, the kernel pair is not qualifying under the predeclared
control rule, and the non-chat fallback is a separate C3-only result. No
retuning was performed, no v6 is declared and C4 remains disabled.**

## Provenance

- Collection revision: `82cd003`; seven indexed C1+sensor runs under
  `eval/runs/conditional-followup-v5/`.
- Read-only verification: `eval/results/conditional-v5-verification.json`
  reports `VERIFY-OK 7/7`, `runs_expected: 7`, `complete: true`. Every indexed
  manifest, feature, sensor-event, driver-log and archived-file hash, join and
  accounting gate was recomputed against the plan's collection revision.
- Scoring entry-point correction: `5a025f8`. It only inserts the repository
  root into `sys.path` so `python ml/evaluate_kernel_pair.py` and
  `python ml/evaluate_followup_fallback.py` run as declared. It changes no
  model, feature, threshold, journey, seed or exclusion. The benign and
  verification reports were produced at `82cd003`; the kernel and fallback
  reports at `5a025f8`.
- Frozen candidate: `ml/artifacts/model_conditional_v1.joblib`, SHA-256
  `f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
  frozen revision `035b9e3`, threshold `-0.6372209587535035`.
- C3 comparison artifact SHA-256
  `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.
- All seven v5 jobs reported `VALID (1/7)` through `VALID (7/7)`; no v5 job
  was retried and no failed run ID was reused.

## Varied benign versus C3

Three independent varied-v1 benign runs, 1,095 measured chat rows.

| Agent steps | Rows | Candidate flags | Candidate rate | C3 flags | C3 rate |
|---:|---:|---:|---:|---:|---:|
| 1 | 285 | 270 | 94.74% | 0 | 0.00% |
| 3 | 270 | 261 | 96.67% | 45 | 16.67% |
| 5 | 270 | 260 | 96.30% | 270 | 100.00% |
| 8 | 270 | 270 | 100.00% | 270 | 100.00% |
| **Total** | **1,095** | **1,061** | **96.89%** | **585** | **53.42%** |

All seven benign checks fail:

| Check | Result |
|---|---|
| `benign_false_alerts_fewer_than_c3` | FAIL: 1,061 candidate vs 585 C3 |
| `benign_false_alerts_at_most_10pct` | FAIL: 96.89% |
| `benign_false_alerts_at_most_10pct_steps_1` | FAIL: 94.74% |
| `benign_false_alerts_at_most_10pct_steps_3` | FAIL: 96.67% |
| `benign_false_alerts_at_most_10pct_steps_5` | FAIL: 96.30% |
| `benign_false_alerts_at_most_10pct_steps_8` | FAIL: 100.00% |
| `benign_rate_within_one_point_of_c3` | FAIL: 96.89% vs 53.42% |
| `dow_recall_preserved` | Not applicable: this benign-only invocation has no attack group |

The overall `passed: false` is therefore not an artifact of the intentionally
absent DoW group: the benign checks themselves fail. Kernel masking changed
**0 of 1,095** benign flags, so these false flags come from the spending and
reservation-history inputs, not from the connection channel. This is a real
gate failure on the independent varied benign cohort, not a sensor, join,
provenance or accounting failure.

## Controlled kernel pair

| Arm | Rows | Candidate flags | Masked flags | C3 flags | Changed flags | Mean connections/10s |
|---|---:|---:|---:|---:|---:|---:|
| Keep-alive control | 1,337 | 0 | 0 | 1,287 | 0 | 0.260 |
| Churn | 1,335 | 1,265 | 0 | 1,285 | 1,265 | 133.657 |

Pairing result:

- matched rows: 1,335;
- unpaired control rows: 2; unpaired churn rows: 0;
- different HTTP/reservation context rows: 798;
- different relative 10-second window rows: 8;
- churn mask-flag changes with measured connection uplift: 1,265;
- control flag changes: 0;
- `controlled: false`;
- `qualifying_flag_flip_observed: false`.

The churn arm shows a large mask-dependent signal: 1,265 flag changes, 1,275
changed scores, mean score delta `-1.4755`, and mean connection rate `133.657`
versus `0.260` in the control. The control has no candidate flags and no flag
changes. However, the predeclared qualification rule also requires a
controlled pairing, and 798 context mismatches, 8 relative-window shifts and
2 unpaired control rows fail that gate. The result is therefore **not a
qualifying flag change**. No re-pairing, threshold search or post-hoc
relaxation was performed.

## Non-chat C3 fallback

| Run | Workload | Rows | C3 raw flags | Raw flag rate | Objective successes / attempts | Join |
|---|---|---:|---:|---:|---:|---|
| `conditional-v5-varied-credential-r1` | credential stuffing | 5,301 | 5,265 | 99.32% | 514 / 5,301 (9.70%) | 5,301 / 5,301, fresh 5,301 |
| `conditional-v5-varied-scraping-r1` | scraping | 8,053 | 8,017 | 99.55% | 8,053 / 8,053 (100.00%) | 8,053 / 8,053, fresh 8,053 |

Both runs have zero missing joins, zero unavailable sensor rows and zero
sensor loss. These are **C3 raw flags on C1 observe-mode rows**, not
conditional-forest detections, enforcement false-positive rates or
enforcement-mode attack success rates. The credential run's measured outcomes
were 4,787 failures and 514 successes; the scraping run recorded 8,053
successes.

## Consequence

- Task 2 collection is complete: seven valid, indexed, independently verified
  C1+sensor runs.
- Task 3 audit and scoring is complete for the declared reports.
- The frozen candidate is **not acceptable** for the varied benign gate.
- The real kernel pair is **not qualifying** under the predeclared control
  rule, despite a strong diagnostic churn signal.
- Non-chat credential and scraping results remain separate C3 fallback
  evidence.
- There is no v6 and no retry-until-pass. Exact-candidate integration,
  IT-1 through IT-6, matched C0-C4/G5 and C4 acceptance remain joint work with
  Member B.
