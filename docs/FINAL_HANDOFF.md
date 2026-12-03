# WalletGuard — deadline handoff

**Review owner:** Member A is covering both tracks for the deadline, per their
handoff. This records who can review the submission; it is neither a second
reviewer’s sign-off nor evidence that a technical gate passed.

**Submission status:** The application and C2/C3 comparisons are documented.
The final seven-run sensor-backed C1 evaluation completed and was verified.
Joint-step-v1 passed the independent benign and kernel attribution gates.
Two independent workload checks remain open. Ordinary C4 remains disabled
and the final matched C0–C4 benchmark is pending.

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

The [joint spending and transport candidate](JOINT_AUGMENTED_MODEL_PROTOCOL.md)
completed ten fresh benign fitting and calibration runs and was frozen on the
VM. The artifact and manifest were committed together at `e649fdb`. Eight
independent captures validated. The kernel attribution gate passed and the
benign gate failed, so joint-v1 did not qualify. Ordinary C4 stays disabled.
The [kernel report](../eval/results/conditional-joint-v1-kernel.json) records
155/160 churn flag changes and zero control changes. The
[benign report](../eval/results/conditional-joint-v1-benign.json) records
38/295 one-step flags against the 10% per-group limit.

The [one-step calibration follow-up](JOINT_STEP_CALIBRATION_PROTOCOL.md) was
frozen at `d5c695d`. It recorded 0/296 flags in the fresh varied one-step
cohort and passed the matched kernel check. Independent spending-abuse and
C3 fallback checks remain open for this artifact. See the
[freeze manifest](../eval/results/conditional-joint-step-v1-manifest.json),
[benign report](../eval/results/conditional-joint-step-v1-benign.json), and
[kernel report](../eval/results/conditional-joint-step-v1-kernel.json).
The [offline routing check](../eval/results/conditional-joint-step-v1-routing-inventory.json)
matched C3 on all 1,155 recorded benign non-chat requests. The VM inventory
found no eligible independent workload captures for the outstanding gates.
The [Ubuntu observe smoke](../eval/results/joint-step-v1-ubuntu-observe-smoke.json)
passed with the real sensor, exact frozen artifacts, and 150 successful benign
requests. Enforcement remained disabled.

Use the existing C0/C2/C3 demo for the first rehearsal.

### Member B verification

From the repository root, install `requirements.txt` in the project virtual
environment and run the local routing and safety checks.

```bash
python -m pytest -q tests/test_live_reservation_history.py tests/test_reservation_history.py tests/test_shadow_detector.py tests/test_scoring_queue.py
python scripts/check_g4_entry.py
```

The entry check currently reports passed benign and kernel gates and missing
spending and fallback evidence. Use the
[offline checker](../scripts/check_joint_step_offline.py) for approved saved
evidence. Run `python -m scripts.check_joint_step_offline --fixtures` for the
local C3 routing fixtures.

To reproduce the benign observe smoke on Ubuntu, use the project’s existing
Linux lab environment. Keep the VM-exported
`model_conditional_joint_step_v1.joblib` and its exact JSON manifest together.
The archived [manifest](../eval/results/conditional-joint-step-v1-manifest.json)
records the binary checksum. Member A's VM checkout
`~/walletguard-joint-step-v1-run` retains the frozen files.

```bash
bash scripts/run_g4_observe.sh /path/to/model_conditional_joint_step_v1.json
```

The launcher uses a dedicated loopback Redis instance and alternate lab API
and mock ports. It writes new evidence under `eval/runs/` and runs only the
benign fixed journey in C1 observe mode.

#### Transfer the frozen artifacts and raw runs

Run [the VM export script](../scripts/export_vm_handoff.sh) as the owner of
the original VM checkouts. It checks both frozen files against their
published digests. It exports the joint-v1 and joint-step-v1 calibration and
diagnostic runs, the Ubuntu observe run, both model artifacts, and a Git
bundle that retains the actual freeze and observe checkpoints. It prints
the archive and SHA-256 sidecar paths. Share both files privately with
Member B because the GitHub source repository is public.

On the receiving PC, check the archive's SHA-256 against the sidecar and
extract it into a fresh clone of the review branch. The archive keeps the
repository-relative layout for `ml/artifacts/` and `eval/runs/`. Import
the VM commit history alongside the review branch when the offline checker
needs the original capture revision:

```bash
git fetch ./provenance/walletguard-vm.bundle HEAD:refs/heads/vm/g4-evidence
git cat-file -t d5c695d2691caf670f64263c52283805b11afd7e
```

The expected second output is `commit`. Keep the review branch checked out
to use the verification code above.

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

- Rehearse the 20-slide walkthrough with the current C0/C2/C3 prototype.
  Time the walkthrough and practice switching from the live provider to the mock.
- Rehearse again with the submission revision on the presentation machine.
  Confirm the backup video's picture and audio, and note the revision,
  presenters, runtime, and any follow-up in the project journal.
- Submit the feature branch, this handoff, the HTML deck and the backup
  video. Preserve the VM raw archives.
- Report C4 and G5 as open. The v2d candidate failed the independent kernel
  attribution gate.
