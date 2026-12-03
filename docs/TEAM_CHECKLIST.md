# WalletGuard team checklist

## Done

- [x] **A:** Deliver attack and benign workloads, labeled C1 data, and the C0/C2 benchmark package.
- [x] **B:** Build the API, mock LLM, C2 defenses, and dashboard. Train and test the base C3 model locally.
- [x] **B:** Prepare and rehearse the C2/C3 application timing and benign metrics checks.

## Next — C2/C3 benchmark

- [x] **B:** Apply the professor's agent-loop, exact-token, latency and environment requirements. Refresh C1 data and the version-3 model. [Current update](PROFESSOR_UPDATE.md)
- [x] **B:** Publish the current agent app, frozen version-3 model, updated plans, journal and reports on `main` through [merged PR #2](https://github.com/AhMeD-KhaTmi/walletguard/pull/2). A can branch from `origin/main` now.
- [x] **B, authorized on A's track:** Enable C3 in the harness, fix failure and timeout handling, and save the app timing snapshot for each run. Tested on local branch `codex/c3-benchmark`.
- [x] **Both — integrate here:** Combined A's workloads and B's frozen model on the Linux VM. All 54 matched C2/C3 runs passed, with three repetitions per workload and configuration. [Results](C23_BENCHMARK_RESULTS.md)
- [x] **B, using A's metrics:** Report attack success, token usage, cost, benign false positives, latency, WAF overhead, and scoring time for C2/C3. Share these results and source changes with A.
- [x] **B:** Complete the current agent benchmark: 81 valid matched C0/C2/C3 runs, three repetitions per workload/configuration, with p50/p95 baseline differences. [Results](PROFESSOR_BENCHMARK_RESULTS.md). The previous 54 runs remain historical single-call evidence.
- [x] **B:** Calibrate whole-agent budgets on new data and complete 36 independent runs: zero observed benign denials/bans, with two shutdown-interrupted requests retained as unknowns. [Results](BUDGET_VALIDATION_RESULTS.md).
- [x] **B:** Collect nine fresh detector test groups and assess new profiles. Reject the final candidate (6.77% recall / 88.20% precision); preserve the original forest and all results. [Research record](MODEL_CALIBRATION_REVISIONS.md).
- [x] **B:** Validate scoring latency with twelve matched direct/batched runs using the original model. Mixed benign p95 median 712→291ms; one direct shutdown outcome remains unknown. [Results](SCORING_PERFORMANCE_RESULTS.md).
- [x] **B:** Diagnose low recall; freeze a new benign-only model, collect 21 fresh C1 groups, pass offline gates, preserve the first live failure, fix shutdown in B's opt-in driver, and pass 18 fresh live confirmations. Activate the qualified volume model after final startup checks. [Results](DETECTOR_VOLUME_RESULTS.md).

- [x] **B:** Publish budget calibration, validated batching, model rejection evidence and updated plans on `main` ([01d21d9](https://github.com/AhMeD-KhaTmi/walletguard/commit/01d21d934c7e6077afa713b1d4c707bc9655d68d)).

- [x] **B:** Publish the qualified volume model, lifecycle fix, evidence and master v1.5 on `main` ([fa95a24](https://github.com/AhMeD-KhaTmi/walletguard/commit/fa95a240e7e1d6159b81a7e68f054845df639249)).

- [x] **B:** Publish robustness source, unfavorable findings, evidence and coordinated plans on `main` ([259d366](https://github.com/AhMeD-KhaTmi/walletguard/commit/259d366a2337d393e7a86eec468c11cf64612e4c)).

## Application robustness follow-up

- [x] **B:** Complete five harder profiles in 45 matched C0/C2/C3 captures, three fresh repetitions, plus 15 separate pipeline smokes. Preserve unfavorable results and unchanged controls. [Results](ROBUSTNESS_RESULTS.md).
- [x] **B:** Define account-attribution/global-wallet remedies, calibrate on six fresh benign groups, and validate57 primary plus nine independent mixed captures. Qualify account-aware escalation; reject global default after mixed comfort failure, preserving opt-in candidate and all results. [Results](ACCOUNT_WALLET_REMEDY_RESULTS.md).
- [x] **B:** Fit/test task-size lanes, burst/item budgets and absolute synthetic caps on fresh groups; pass93 component and12 combined captures, then qualify lane/IP/item defaults. [Results](FOLLOWUP_RESULTS.md).
- [x] **B:** Implement and compare clients honoring Retry-After against fixed schedules. Waiting alone reduces baseline denials but preserves collateral bans; fitted candidate passes. [Results](FOLLOWUP_RESULTS.md).
- [ ] **B:** Prospectively investigate identical small-job contention, broader tenant fairness and unique public-catalogue extraction; volume throttling does not prevent all extraction. Use new unopened groups.

- [x] **B:** Publish the tested split remedy decision, evidence and masterv1.7 on `main` ([8c40962](https://github.com/AhMeD-KhaTmi/walletguard/commit/8c40962d82941291f546ef3a24249aee54898f81)).

- [x] **B:** Publish qualified resource defaults, optional spending, full evidence and masterv1.8 on `main` ([fc37e6d](https://github.com/AhMeD-KhaTmi/walletguard/commit/fc37e6d4887e8b35641322084b500de64846275c)).

## In parallel — C4 kernel work

- [x] **A:** Deliver the app-scoped sensor and expiring XDP consumer. [Kernel component handoff](https://github.com/AhMeD-KhaTmi/walletguard/blob/codex/member-a-kernel/docs/KERNEL_HANDOFF.md)
- [x] **Both:** Collect real [Redis schema v2](../contract/redis_schema.md) telemetry in observe mode. [Sensor-backed evidence](CONDITIONAL_V5_RESULTS.md)
- [x] **B:** Freeze and independently evaluate v2d. The matched kernel comparison produced zero flag changes, so the candidate remains inactive. [Decision](MEMBER_B_POST_V5_MODEL_PROTOCOL.md#final-v2d-qualification-decision)
- [x] **Both:** Run the new joint detector's Ubuntu dry run. The focused suite passed 57 tests and all ten benign preflights completed. [Journal](PROJECT_JOURNAL.md#2026-12-02--ubuntu-preflight-passed)
- [x] **Both:** Approve the [new joint detector declaration](JOINT_AUGMENTED_MODEL_PROTOCOL.md), validate all ten benign fitting and calibration runs, and freeze the candidate. [Journal](PROJECT_JOURNAL.md#2026-12-02--joint-v1-fit-and-freeze-completed-on-ubuntu)
- [x] **Both:** Commit the frozen candidate and manifest before independent capture. [Journal](PROJECT_JOURNAL.md#2026-12-02--joint-v1-artifact-checkpoint-and-diagnostics-prepared)
- [x] **Both:** Run six independent benign tests and both matched kernel arms for joint-v1. The kernel attribution gate passed and the benign gate failed. [Journal](PROJECT_JOURNAL.md#2026-12-03--joint-v1-kernel-attribution-passed-and-benign-gate-failed)
- [x] **Both:** Calibrate and freeze joint-step-v1, then pass the fresh benign and kernel attribution checks. [Journal](PROJECT_JOURNAL.md#2026-12-03--joint-step-v1-passed-benign-and-kernel-checks)
- [x] **Both:** Archive and verify the joint-step-v1 freeze manifest and diagnostic reports. [Journal](PROJECT_JOURNAL.md#2026-12-03--joint-step-v1-reports-verified-and-retained)
- [ ] **Both:** Complete the independent spending-abuse and C3 fallback checks on the frozen joint-step-v1 candidate.
- [ ] **Both:** Retain IT‑1–IT‑6 evidence for the qualified stack and actual enforcement mode before enabling ordinary C4. [Integration tests](MASTER_PLAN.md#8-integration-acceptance-tests)
- [ ] **Both:** Complete and publish the fresh matched C0–C4 results with manifests and raw evidence. [Evaluation protocol](MASTER_PLAN.md#7-evaluation-specification)

## Finish

- [ ] **A:** Slides 2, 3, 4, 7, 9, 12, 13, 15. **B:** Slides 1, 5, 6, 10, 11, 14, 16, 18.
- [ ] **Both:** Slides 8 and 17, two demo rehearsals, and a backup recording.
