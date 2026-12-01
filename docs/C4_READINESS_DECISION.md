# C4 readiness decision — 2026-11-27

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
