# Joint detector one-step threshold experiment

Declared and approved on December 3, 2026 before fresh data capture. The
parent checkpoint is `e649fdb1548d55a7bbf0f97bd3f1f92d22fa7bd6`. The
[parent result](PROJECT_JOURNAL.md#2026-12-03--joint-v1-reports-verified-and-retained)
passed kernel attribution and failed one-step benign acceptance.

## One candidate

Reuse the exact frozen joint-v1 forest. Preserve the score transformation,
feature inputs and higher-step cutoffs. On fresh varied benign traffic with
the existing mix of connection reuse and reconnects, calculate the lower
0.5th percentile of one-step scores. Use the lower of that cutoff and the
parent cutoff. Require at least 200 fresh one-step rows and unique request IDs.
Apply the same step-specific cutoff in the normal and kernel-masked branches.

The prior fitting and calibration data remain bound to the parent artifact.
Previously opened holdouts supply the motivation for this experiment. Their
rows are excluded from this calibration and independent validation.

## Capture order

| Role | Fresh run IDs | Seeds |
|---|---|---|
| Varied benign calibration | `augjointstep1-cal-varied-r1` through `r4` | 9511–9514 |
| Fixed benign holdout | `augjointstep1-test-fixed-r1` through `r3` | 9521–9523 |
| Varied benign holdout | `augjointstep1-test-varied-r1` through `r3` | 9531–9533 |
| Matched kernel holdout | `augjointstep1-test-kernel-keepalive-v3-r1` and `augjointstep1-test-kernel-churn-v3-r1` | 9541 shared |

Use the existing supervised C1 collection, real sensor, matching routine and
audit gates. Bind the calibration index, scorer source and parent hashes to the
new artifact and manifest. Commit both before opening any holdout. If the
one-step cutoff is identical, record that outcome and stop before held-out
capture.

Use the fixed benign runs as diagnostics and the varied benign runs for the
original acceptance criteria, including the 10% limit on each step group.
Stop on a failed benign gate. On a pass, run the two kernel arms and require
matched context and windows, measured connection uplift on flag-changing
rows, and zero control flag changes. Preserve all attempted captures. No
threshold updates follow an opened holdout. A pass on both checks advances
the candidate to the remaining independent qualification checks.
