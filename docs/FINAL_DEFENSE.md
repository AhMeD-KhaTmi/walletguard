# WalletGuard — 18-slide defense draft

The [20-slide HTML deck](WalletGuard_Final_2026-2027.html) includes the current
FreeLLMAPI walkthrough. Use the [live demo run of show](FINAL_HANDOFF.md#demo-script)
with slide 18 of that deck. The outline below corresponds to the 18-slide PowerPoint.

Use one numbered section per slide. The team’s [master plan](MASTER_PLAN.md#9-presentation-and-final-package) records the original allocation. The [final handoff](FINAL_HANDOFF.md) contains the live demo sequence.

### 1. WalletGuard: application and kernel defense
Evaluate the impact of synthetic API abuse and the trade-offs of layered protection. Application controls and sensor-backed evaluation are complete; augmented C4 acceptance is open.

### 2. What the lab measures
Track credential success, catalogue retrieval and synthetic token spend as separate outcomes. Lab traffic uses synthetic data and a local mock. [Definitions](MASTER_PLAN.md#71-per-request-truth-and-success)

### 3. Controlled setup
One application revision per campaign, matched settings across configurations, multiple source IPs, and separate setup and measurement phases. [Protocol](MASTER_PLAN.md#72-run-procedure)

### 4. Architecture
Client → ASGI WAF → API → mock. The sensor observes scoped events. Redis connects the application and kernel tracks through versioned signals, decisions and bans. [Architecture](MASTER_PLAN.md#3-architecture-and-fixed-design-decisions)

### 5. Configurations
C0 baseline; C1 observe; C2 buckets and honeypot; C3 adds the base model; C4 adds qualified kernel integration and an accepted augmented model. Show C4 as open. [Configuration definitions](MASTER_PLAN.md#32-configurations--meanings-and-flag-names-unchanged)

### 6. Whole-task accounting
Agent steps add context and generate backend calls. The app reserves for the whole task and reconciles known usage. USD prices are simulated. [API contract](../contract/api_handoff.md)

### 7. What the kernel sees
Report connections, SYNs, failures and bytes as distinct measurements. Freshness and availability determine whether a signal is usable. [Sensor protocol](MASTER_PLAN.md#6-ml-and-sensor-data-protocol)

### 8. Evidence and provenance
Join request decisions and features by request ID. Keep unknown outcomes, record model and evidence hashes, and keep fitting, calibration and test runs disjoint. [v5 verifier](../eval/results/conditional-v5-verification.json)

### 9. Detection, success and drops
An observed flag is different from an enforcement denial. Attribute packet drops only where there is per-source evidence. Show client timeouts separately from actual mock usage. [Metric definitions](MASTER_PLAN.md#73-metrics-and-proposed-result-schema)

### 10. Matched application results
In the 81-run campaign, median scraping ASR was **99.99% / 0.97% / 4.00%** for C0/C2/C3. Under-cap DoW ASR was **100.00% / 0.07% / 0.13%**. C3 did not improve every result over C2. [Measured report](PROFESSOR_BENCHMARK_RESULTS.md#attack-outcomes)

### 11. Benign safety and latency
The original campaign missed its benign safety target. Report its original latency and denial counts alongside the distinct later budget and policy validations. [Original impact](PROFESSOR_BENCHMARK_RESULTS.md#benign-safety-and-latency) · [Follow-up](FOLLOWUP_RESULTS.md)

### 12. What v5 collected
Three varied benign runs, a kernel comparison pair, and two non-chat fallback runs. All seven were indexed and verified; all were C1 with real sensor data. [v5 results](CONDITIONAL_V5_RESULTS.md)

### 13. Kernel comparison: diagnostic signal
Churn showed **1,265** mask-dependent changes with measured uplift; control showed **0** changes. There were 798 context mismatches, eight relative-window shifts and two unpaired control rows. The pair did not qualify. [Kernel report](../eval/results/conditional-v5-kernel.json)

### 14. Model comparison: independent benign failure
Frozen candidate **1,061/1,095 (96.89%)**, C3 **585/1,095 (53.42%)**. Show two bars labeled *raw benign flag rate*. Masking changed zero benign flags. Non-chat fallback results use C3 and have separate denominators. [Benign report](../eval/results/conditional-v5-benign.json) · [Fallback report](../eval/results/conditional-v5-fallback.json)

### 15. Integration gates
Show bans, signals, traffic accounting, closed-loop evidence, recovery, and benign safety. Earlier diagnostics cover parts of these gates; exact-candidate C4 acceptance and the final benchmark remain open. [Readiness decision](C4_READINESS_DECISION.md)

### 16. Demo walkthrough
Show ordinary synthetic chat, its token accounting, and effective C2/C3 configuration in the local dashboard. Switch to archived evidence for quantitative comparison. [Run of show](FINAL_HANDOFF.md#demo-script)

### 17. Limits and remaining work
C1 raw flags cannot establish enforcement FPR. Synthetic prices and lab workloads bound generalization. Preserve the negative v5 outcome and require independent evidence for a new model. [Post-v5 protocol](MEMBER_B_POST_V5_MODEL_PROTOCOL.md)

### 18. Conclusion and evidence
WalletGuard demonstrated application policy and measured a real sensor signal. The independent result prevented an unqualified model from being enabled. Point reviewers to the [evidence inventory](FINAL_HANDOFF.md).
