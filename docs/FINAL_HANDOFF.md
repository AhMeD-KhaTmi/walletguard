# WalletGuard — deadline handoff

**Review owner:** Member A is covering both tracks for the deadline, per their
handoff. This records who can review the submission; it is neither a second
reviewer’s sign-off nor evidence that a technical gate passed.

**Submission status:** The application and C2/C3 comparisons are documented.
The final seven-run sensor-backed C1 evaluation completed and was verified.
The trained augmented candidate failed independent acceptance. Ordinary C4
remains disabled, and the final matched C0–C4 benchmark was not run.

| Deliverable | Status | Evidence |
|---|---|---|
| API, synthetic mock, dashboard and Redis bridge contract | Implemented | [Quick start](../README.md#quick-start), [OpenAPI](../contract/openapi.json), [schema v2](../contract/redis_schema.md) |
| Live FreeLLMAPI C0/C3 | Verified live reply, pre-generation wallet block, and in-budget reply | [Live demo setup](../README.md#optional-live-chat-with-freellmapi) |
| Application-only comparison | 81 valid matched C0/C2/C3 runs at the recorded revision; original safety and performance issues retained | [Report](PROFESSOR_BENCHMARK_RESULTS.md), [per-run CSV](evidence/professor_benchmark/results.csv), [summary CSV](evidence/professor_benchmark/summary.csv) |
| Later C3 model and resource policy | Separate validation campaigns | [Directional-volume model](DETECTOR_VOLUME_RESULTS.md), [resource-policy follow-up](FOLLOWUP_RESULTS.md) |
| Real-sensor independent v5 evaluation | 7/7 indexed and verified; no retuning | [Results](CONDITIONAL_V5_RESULTS.md), [verification](../eval/results/conditional-v5-verification.json), [benign](../eval/results/conditional-v5-benign.json), [kernel](../eval/results/conditional-v5-kernel.json), [fallback](../eval/results/conditional-v5-fallback.json) |
| Exact-candidate IT-1–IT-6 and ordinary C4 | Open; the [readiness decision](C4_READINESS_DECISION.md) summarizes prior diagnostics on a different configuration | [Acceptance tests](MASTER_PLAN.md#8-integration-acceptance-tests) |
| Matched C0–C4 benchmark | Not run; no C4 values to report | [Measurement protocol](MASTER_PLAN.md#7-evaluation-specification) |
| Post-v5 model experiment | `v2d` collected 10/10 and passed independent chat-benign/DoW evaluation (0/1,106 varied benign vs C3 585/1,106; 517/517 DoW). Separate non-chat C3 fallback was reported. The v3 kernel pair matched all 160 rows with measured connection uplift, but masking changed zero scores and zero flags. **v2d did not qualify; C4 stays disabled and G4/G5 remain blocked.** | [Independent evaluation](MEMBER_B_POST_V5_MODEL_PROTOCOL.md#independent-evaluation-outcome-for-v2d) and [qualification decision](MEMBER_B_POST_V5_MODEL_PROTOCOL.md#final-v2d-qualification-decision) |
| Defense | [20-slide HTML deck](WalletGuard_Final_2026-2027.html) with the live C0/C3 walkthrough. The [18-slide PowerPoint](WalletGuard_Defense.pptx) and [narrated backup walkthrough](WalletGuard_Backup_Walkthrough.mp4) cover the earlier demo. | This handoff |

The four v5 reports were published in `00fcf4f`. The raw v5 captures remain on
the VM under `~/walletguard-audit-d54bc9f/eval/runs/conditional-followup-v5/`.
The older application campaign's raw archive has a separate location and
checksum in its report. Keep the campaigns separate in the submission.

### G4 evidence still to recover

The readiness decision names `SENSOR_INTEGRATION_RESULTS.md`,
`CORROBORATED_LIVE_RESULTS.md`, `TRAFFIC_TOKEN_CROSSCHECK_RESULTS.md`, and
`BENIGN_SAFETY_RESULTS.md`. They were not found in the fetched `origin`
branch histories or by filename under `~/walletguard` and
`~/walletguard-audit-d54bc9f` on the VM. A broader name search through six
levels of the VM user's home found only the existing compound-policy code,
its bytecode cache and its evidence directories. The repository's
[compound-policy report](evidence/corroborated_policy/evaluation.json) is an
offline evaluation. Its hash and the freeze metadata hash match the
qualification manifest. Treat the live diagnostics as reported in the
readiness summary but not independently verified here. Recovered
diagnostics would still be for an earlier configuration.

## Demo script

Use slide 18 of the [HTML deck](WalletGuard_Final_2026-2027.html). Start both
instances using the [FreeLLMAPI setup](../README.md#optional-live-chat-with-freellmapi).

1. In C0 on port 8002, send an ordinary greeting with a 128-token output limit.
   Show the returned model and reported input and output token counts.
2. In C3 on port 8003, send the same prompt with the same limit. The 64-token
   demo wallet rejects it before generation. Open `/dashboard` and point to
   `wallet_task_exceeds_capacity` under **Recent WAF decisions**.
3. In C3, lower the limit to 32 and show an in-budget request reaching the model.
4. Present the archived ASR, benign false positives and latency from slides
   16–17. Present the eBPF capture separately and report the open C4 gates.

If the live provider times out, use the archived benchmark and the dashboard's
fresh C3 denial. [The Windows check](../scripts/check_live_defense.py) verifies the
C3 rejection before requesting a C0 reply. [The ASR script](../scripts/show_defense_asr.py)
recalculates the archived per-run results and medians.

### Mock-backed fallback

**VM — goal: show the application and dashboard using local synthetic data.**
Use the existing project virtual environment and a dedicated demo Redis
instance. Choose one launch mode per session; stop the launcher with
**Ctrl+C** before switching modes. These commands do not reset Redis.

```bash
cd ~/walletguard-audit-d54bc9f
.venv/bin/python scripts/run_demo.py --mode off
```

1. In the browser, open the loopback application and sign in with a documented
   synthetic demo account. Browse the catalogue and send one ordinary chat
   request. Point out the model's simulated token and cost accounting.
2. **VM — goal: show C2 defenses and their effective configuration.** Stop
   C0, then start `.venv/bin/python scripts/run_demo.py --mode enforce`.
   Open `/dashboard` on the same loopback address and show the real counters.
3. **VM — goal: show the C3 model in the dashboard.** Stop C2, then start
   `.venv/bin/python scripts/run_demo.py --mode enforce --model ml/artifacts/model_base_volume_v1.joblib`.
   Identify the model separately from the policy decisions.
4. Show the preserved CSV and v5 reports. Explain why the kernel signal was
   measurable but the controlled-pair gate failed, and why C4 stays disabled.
   The demonstration is a walkthrough; use the archived evidence for claims
   about matched runs.

If the presentation browser is on a different machine, use the project's
loopback access through an SSH local port forward rather than exposing the
management dashboard. The backup video uses archived development screenshots
and synthesized narration. It is suitable as a fallback walkthrough; it
does not capture a fresh live run or show C4 enforcement.

## Before submitting

- Rehearse the 20-slide walkthrough and check playback in the
  presentation environment. Record the live demo if required by the rubric.
- Submit the feature branch, this handoff, the HTML deck and the backup
  video. Preserve the VM raw archives.
- Report C4 and G5 as open. The v2d candidate failed the independent kernel
  attribution gate.
