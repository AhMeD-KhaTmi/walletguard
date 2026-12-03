# Prospective joint spending and transport detector

Prepared 2026-12-02. This candidate is offline. Live capture requires approval
of this declaration and a ready Ubuntu VM with a dedicated Redis instance.

## Hypothesis

The frozen v2d model passed independent benign and Denial-of-Wallet checks.
The controlled v3 kernel pair matched all 160 rows per arm and measured mean
connections per 10 seconds of 0.125 and 12.5375. Kernel masking changed zero
scores and flags. The old scalar transform required transport pressure to
outweigh spending and capped it by HTTP excess. The new hypothesis gives a
single IsolationForest both coordinates, so the forest can learn from measured
accepted connections even at comparable HTTP and spending activity.

- Within each configured agent step group, scale whole-task and prior-plus-current
  reservations and accepted connections in the trailing 10 seconds by their
  benign fitting p95, floored at 1.
- The spending coordinate is the larger normalized reservation measure. The
  transport coordinate is normalized accepted connections. The existing feature
  validation still checks HTTP context and real sensor freshness.
- Floor each coordinate at its normalized benign fitting median for that step
  group, then apply `log1p`. Require fitting variation in both transformed inputs.
  Fit 100 trees with seed 42 and one scoring worker. The spending tail retains
  a unit penalty per log unit beyond fitting support. The transport contribution
  comes from the forest score.
- Calibrate the strict lower 0.5th percentile threshold on separate benign
  captures. In the paired ablation, hold spending and HTTP context fixed and
  replace the model's transport coordinate with its already-frozen benign
  median. The unmasked score always uses fresh measured telemetry.

## Benign capture and freeze

Use the existing fixed and varied benign journeys. The varied journey already
includes a mix of normal connection reuse and close/reconnect behavior. Reuse
the supervised C1 collection lifecycle, source and accounting audits, and
sensor arming checks from the successful v2d collector. Provide one clean
capture revision. Ten users, 120 measured seconds, a 25-second client timeout,
and a 75-second sensor warm-up are fixed.

| Role | Run IDs | Seeds |
|---|---|---|
| Fit, fixed | `augjoint1-fit-fixed-r1` through `r3` | 9401–9403 |
| Fit, varied | `augjoint1-fit-varied-r1` through `r3` | 9411–9413 |
| Calibrate, fixed | `augjoint1-cal-fixed-r1` and `r2` | 9421–9422 |
| Calibrate, varied | `augjoint1-cal-varied-r1` and `r2` | 9431–9432 |

The collector and freezer use campaign `joint-v1`. Raw benign data belongs
under `eval/runs/augmented-joint-v1/`. A successful freeze writes the new
`ml/artifacts/model_conditional_joint_v1.joblib` and its JSON manifest.
Keep all previous artifacts and opened groups in their existing roles.
Preserve an incomplete or failed capture and its logs for review.

Before independent capture, freeze the scorer, artifact, manifest, code and
data provenance, and bind the detailed capture manifests to the declarations
below. Use distinct `augmented-joint-v1-test`, `augmented-joint-v1-kernel`, and
`augmented-joint-v1-fallback` roots under `eval/runs/`. The freezer rejects
those roots if they already exist. Pin C3 to `model_base_volume_v1.joblib` at SHA-256
`1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.

## Independent acceptance

Carry forward the [existing acceptance criteria](MEMBER_B_POST_V5_MODEL_PROTOCOL.md#frozen-independent-acceptance).
The existing independent evaluator supports `joint-v1` for the fixed benign
cohort (seeds 9441–9443), varied benign cohort (9451–9453), and established
three-pace DoW comparison (9461–9463). Keep the paired kernel and non-chat
fallback reports separate. Reuse the already validated fixed-count comparison
design with run IDs `augjoint1-test-kernel-keepalive-v3-r1` and
`augjoint1-test-kernel-churn-v3-r1`, and a new shared seed, 9471. Require measured source-specific
uplift, complete context/window matching, a mask-dependent churn flag change
and zero control flag changes. Report the score deltas as well as flag counts.
Synthetic unit tests check the implementation only.

A passing model moves to the [exact-stack IT-1–IT-6 checks](MASTER_PLAN.md#8-integration-acceptance-tests).
Independent C4 enforcement must show zero benign autobans and at most 1%
enforcement false positives before ordinary C4 is enabled.
