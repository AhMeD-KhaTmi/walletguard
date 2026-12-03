# C4 readiness decision — 2026-11-27

## G4 entry review — 2026-12-03

The frozen `joint-step-v1` candidate at `d5c695d` passed independent benign
and kernel attribution checks. The offline fallback diagnostic also matched
C3 on all 1,155 joined benign non-chat requests. The VM inventory found no
eligible captures for the remaining independent spending-abuse and non-chat
workload checks at this checkpoint. Ordinary C4 stays disabled and G4 is
pending those two results.
[Benign report](../eval/results/conditional-joint-step-v1-benign.json) ·
[Kernel report](../eval/results/conditional-joint-step-v1-kernel.json) ·
[Routing inventory](../eval/results/conditional-joint-step-v1-routing-inventory.json)

Run `python scripts/check_g4_entry.py` to check the archived pass reports
and see the two missing evidence items. When the held-out replay report is
available, pass it with `--remaining-report`. The checker links the results
to the frozen checkpoint and exact C3 artifact. A passing entry review clears
the model prerequisite for IT-1–IT-6. Ordinary C4 requires acceptance of the
integrated stack after those tests.

The present qualification runtime loads the older compound policy.
`joint-step-v1` needs the causal `prior_requested_tokens_60s` feature. The
opt-in `WAF_OBSERVE_RESERVATION_HISTORY=1` collects this field for chat in
sensor-backed C1 with ML off. It uses the same timestamp as the feature
event, excludes requests at that exact timestamp, and expires observations
at 60 seconds. The single-worker history is bounded by `max_events`. During
warm-up, after a disruptive clock change, or when capacity has dropped
in-window history, the feature is unavailable and the observation records
`reservation_history_available=0`.

The optional `WAF_SHADOW_MODEL_MANIFEST` points to the frozen joint-step-v1
JSON manifest next to its model file. With reservation history enabled, the
C1 scorer checks the manifest, candidate and C3 hashes at startup. It scores
fresh supported chat with joint-step-v1 and selects pinned C3 for non-chat
or unavailable context. The feature stream records `shadow_model`,
`shadow_fallback_reason`, `shadow_score` and `shadow_flag`. Shadow flags
are observational and do not enter the strike or enforcement decision.

The [Ubuntu observe smoke](../eval/results/joint-step-v1-ubuntu-observe-smoke.json)
loaded the exact artifacts and real eBPF sensor. It verified 85 augmented
chat scores, 65 non-chat C3 scores and 15 reservation histories with zero
mismatches. Live unavailable-chat fallback and enforcement backend checks
still need evidence. Record the actual attach mode during joint testing.
[Current runtime](../waf/qualification.py) ·
[Observe-mode history](../waf/reservation_history.py) ·
[Observe-mode routing](../waf/shadow_detector.py) ·
[Offline feature derivation](../ml/reservation_history.py) ·
[IT-1–IT-6](MASTER_PLAN.md#8-integration-acceptance-tests)

## Earlier compound-policy diagnostics

**Keep ordinary C4 disabled.** The compound policy's declared offline and live
qualification checks now pass. This is an integration milestone, not acceptance
of the original augmented-forest deliverable or the final benchmark.

**Evidence check, 2026-12-01:** The detailed live reports named below were
not found in the fetched branch histories or the VM searches documented in
the [deadline handoff](FINAL_HANDOFF.md#g4-evidence-still-to-recover).
The live statuses below are historical summaries whose supporting evidence
was unavailable for this review. The committed
[compound-policy evaluation](evidence/corroborated_policy/evaluation.json)
is offline; its file and the freeze metadata match the hashes in
`qualification.json`.

**Replacement candidate:** [`v2d` did not qualify](MEMBER_B_POST_V5_MODEL_PROTOCOL.md#final-v2d-qualification-decision).
It passed the independent benign/DoW checks, but its controlled v3 kernel
pair produced zero mask-driven flag changes despite measured connection uplift.
This leaves exact-candidate G4 and the matched G5 benchmark blocked.

| Requirement | Status | Evidence |
|---|---|---|
| Real bridge, middleware ban, map insertion, per-IP drop and expiry (IT-1/4) | Passed diagnostics | `SENSOR_INTEGRATION_RESULTS.md`, `CORROBORATED_LIVE_RESULTS.md` |
| Kernel signal corroboration (IT-2) | Passed constructed compound mechanism/control cases | `CORROBORATED_LIVE_RESULTS.md`; no natural incremental detection claimed |
| Kernel/mock/token calibration (IT-3) | Passed | `TRAFFIC_TOKEN_CROSSCHECK_RESULTS.md` |
| Combined sensor/Redis/loader failure and recovery (IT-5) | Passed declared diagnostics | `CORROBORATED_LIVE_RESULTS.md`; explicit sensor restart remains an intervention |
| Independent enforcing benign safety (IT-6) | Passed all 24 cells, 5,100 requests | `BENIGN_SAFETY_RESULTS.md` |
| Accepted trained augmented IsolationForest | **Open** | Prior candidates remain inactive/rejected; the compound layer retains the original base forest |
| Coordinated acceptance and normal C4 startup | **Open** | Qualification opt-in/manifest remains required; no default activation |
| Final matched C0–C4 attack/benign benchmark | **Open** | Earlier C0–C3 campaigns and current diagnostics are preserved separately |

The coordinated master plan retains reproducible base/augmented training and an
augmented model in G4 (ML requirements and integration gate). Adding a kernel
predicate around the accepted base forest does not make it a trained augmented
forest. This decision preserves that requirement and resolves the ambiguity:
passing compound IT-6 does **not** grant permission to call the forest qualified
or enable normal C4. No gates are waived or thresholds tuned on opened data.

B's next model work must start with a prospective design/calibration protocol,
unused benign fitting/calibration and independent attack/benign test groups, and
frozen acceptance criteria. Only an independently accepted candidate can close
the retained model requirement. Any formally agreed change to that deliverable
would need an explicit coordinated plan update; none is assumed here.

There is no missing new Member A source delivery blocking that research. Joint
acceptance, final benchmark, presentation responsibilities and demo rehearsals
still involve both members. The base model, validated budgets, shared schema2
and all five configuration meanings remain unchanged.
