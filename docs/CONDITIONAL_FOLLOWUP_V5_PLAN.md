# Prospective v5 conditional-detector follow-up (2026-11-30)

**Status: v5 completed on 2026-12-01; see
[results](CONDITIONAL_V5_RESULTS.md).** This is the final lifecycle attempt declared
after a verified accounting-gate correction. Preserve v1–v4 byte-for-byte;
none of their requests belongs in the v5 denominator.

## Why v5 exists, and what is excluded

- v1 stopped on exact float-cost equality; its read-only audit found a
  `-9.1E-16` USD aggregate difference.
- v2 produced three valid varied benign runs, then one shutdown
  `GreenletExit` left an `unknown` chat without a paired probe.
- v3 produced two valid varied benign runs, then two mid-run `/products`
  `ConnectionError`s at the five-second Uvicorn idle boundary.
- v4 produced five valid runs (three varied benign, keep-alive control,
  churn), then the credential fallback was rejected because the non-chat
  usage gate treated an **absent** API usage hash (`{}`) as `-1`. Mock calls
  were unchanged (9 → 9), the sensor stopped with zero loss, and all 5,292
  attempts resolved. The gate is corrected at `6966da6` and unit-tested;
  scraping was never started.

No candidate or C3 scores from any prior campaign were opened before this
declaration. Repeating seeds is a deliberate no-selection choice. **V5 is the
final attempt: any v5 failure ends the campaign with a preserved handoff — no
v6 and no retry-until-pass.**

## Frozen inputs

- Candidate `ml/artifacts/model_conditional_v1.joblib`, SHA-256
  `f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
  revision `035b9e3`, threshold `-0.6372209587535035`, manifest
  `f74be4a0aeca789c4c1534a8f2e22de3c882e39f4699c7ec60233432e5645b90`.
- C3 comparison artifact SHA-256
  `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.
- `locust/varied_journey.py` SHA-256
  `20eed68e6faee7ad07a2b92f556ad05ef656509ceba4dc0570eb7889b559f458`
  (idle-pool retirement after declared five-second gaps).
- `locust/kernel_pair_journey.py` SHA-256
  `40de0ba687e67739064f7804e2e7e07fd302a49faab0362bb43e5d471e9f79d1`
  (18-second tail drain).
- Unchanged: inputs/features, threshold, prompts, seeds (501–503, 611, 611,
  701, 702), users, durations, timeouts, account/source mappings, 75-second
  warm-up, freshness/98% join rules and accounting rules.

## Immutable v5 matrix

New ignored root **`eval/runs/conditional-followup-v5/`**; the collector
requires `--matrix v5` and refuses v1–v4.

| Run ID | Seed | Workload / journey | Users / run |
|---|---:|---|---|
| `conditional-v5-varied-benign-r1` | 501 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v5-varied-benign-r2` | 502 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v5-varied-benign-r3` | 503 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v5-kernel-keepalive-r1` | 611 | benign diagnostic / `kernel-pair-v1`, keep-alive | 10 / 90 s |
| `conditional-v5-kernel-churn-r1` | 611 | controlled probe / `kernel-pair-v1`, churn | 10 / 90 s |
| `conditional-v5-varied-credential-r1` | 701 | credential stuffing / C3 fallback only | 3 / 60 s |
| `conditional-v5-varied-scraping-r1` | 702 | scraping / C3 fallback only | 3 / 60 s |

## Collection and verification

Commit this plan and the v5 collector/tests before traffic. On the VM: clean
checkout, v1–v4 present, v5 absent, focused tests, seven-job no-traffic
dry-run, dedicated idle DB0. Collect one job per invocation in matrix order;
each invocation revalidates all prior indexed captures and stops on any
readiness, accounting, probe, provenance or sensor-loss failure. Never retry
a failed ID. DB15 is only for isolated smokes and is never flushed.

After collection, the read-only verifier must report `VERIFY-OK 7/7`:

```
python scripts/verify_followup_capture.py \
  --out eval/runs/conditional-followup-v5 --matrix v5 \
  --report eval/results/conditional-v5-verification.json
```

## Declared scoring (unchanged frozen model, no retuning)

1. Varied benign cohort vs C3:
   ```
   python ml/evaluate_conditional.py \
     --runs eval/runs/conditional-followup-v5/runs \
     --run conditional-v5-varied-benign-r1 \
           conditional-v5-varied-benign-r2 \
           conditional-v5-varied-benign-r3 \
     --out eval/results/conditional-v5-benign.json \
     --allow-revision-mismatch
   ```
   Report the benign group/step checks exactly as computed. The evaluator's
   `dow_recall_preserved` check is **not applicable** to this benign-only
   invocation: DoW recall remains the historical six-run evidence for this
   exact frozen model, not new v5 data. Do not present the script's overall
   `passed=false` (from the missing DoW group) as a benign failure, and do not
   present the benign checks as a full-protocol pass.
2. Controlled kernel pair:
   ```
   python ml/evaluate_kernel_pair.py \
     --runs eval/runs/conditional-followup-v5/runs \
     --control conditional-v5-kernel-keepalive-r1 \
     --churn conditional-v5-kernel-churn-r1 \
     --out eval/results/conditional-v5-kernel.json \
     --allow-revision-mismatch
   ```
   `qualifying_flag_flip_observed` requires a controlled pairing, at least one
   churn mask-flag change with measured connection uplift, and zero control
   flag changes. Report it as met/unmet; do not search for another threshold.
3. Non-chat C3 fallback (separate from conditional chat):
   ```
   python ml/evaluate_followup_fallback.py \
     --runs eval/runs/conditional-followup-v5/runs \
     --credential conditional-v5-varied-credential-r1 \
     --scraping conditional-v5-varied-scraping-r1 \
     --out eval/results/conditional-v5-fallback.json \
     --allow-revision-mismatch
   ```
   Report attack-family flags/rates and objective denominators separately;
   these are not conditional-forest detections.

Report failures without retuning. Even a complete pass cannot establish
enforcement FPR, benign autobans, exact-candidate integration, IT-1–IT-6,
matched C0–C4/G5 or C4 acceptance; those remain for joint review with
Member B.

## Outcome

V5 completed 7/7 and verified clean, but the frozen candidate failed the
varied-benign gate (1,061/1,095 candidate flags versus 585/1,095 C3), and the
kernel pair did not meet the predeclared controlled-pair condition
(`controlled: false`; 798 context mismatches, 8 relative-window shifts and
2 unpaired control rows) despite 1,265 churn mask flips. Non-chat fallback is
reported separately. The exact results are in
[`CONDITIONAL_V5_RESULTS.md`](CONDITIONAL_V5_RESULTS.md). No retuning, no v6,
no C4 enablement.
