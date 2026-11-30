# Prospective v4 conditional-detector follow-up (2026-11-30)

**No v4 run has been opened.** This is a new seven-run cohort declared after a
verified *transport* correction, not a continuation of v1, v2 or v3. Preserve
all three earlier campaign directories byte-for-byte:

- `eval/runs/conditional-followup-v1/` — original collector stopped on exact
  floating-point cost equality; the later read-only audit found a `-9.1E-16`
  USD aggregate difference. Manifest SHA-256
  `3dc1944311f3972300eca163d5cc4988075e1fd35d18a61cc5d67435e0767acb`.
- `eval/runs/conditional-followup-v2/` — three valid varied benign runs, then
  `conditional-v2-kernel-keepalive-r1` was invalidated by one shutdown
  `GreenletExit` with `unknown` HTTP outcome and no paired probe UUID.
- `eval/runs/conditional-followup-v3/` — two valid varied benign runs, then
  `conditional-v3-varied-benign-r3` recorded two mid-run `/products`
  `ConnectionError`s at the five-second idle keep-alive boundary.

None of their requests belong in the v4 denominator. **No candidate or C3
scores from any earlier campaign were opened before declaring v4.** Repeating
the predeclared seeds is a deliberate no-selection choice, not a search for a
passing outcome.

## Frozen inputs

- Candidate `ml/artifacts/model_conditional_v1.joblib`, SHA-256
  `f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
  frozen revision `035b9e3`, threshold `-0.6372209587535035`. Manifest
  SHA-256 `f74be4a0aeca789c4c1534a8f2e22de3c882e39f4699c7ec60233432e5645b90`.
- Pinned C3 comparison artifact SHA-256
  `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.
- `locust/varied_journey.py` SHA-256
  `20eed68e6faee7ad07a2b92f556ad05ef656509ceba4dc0570eb7889b559f458`
  (includes the idle-pool retirement rule).
- `locust/kernel_pair_journey.py` SHA-256
  `40de0ba687e67739064f7804e2e7e07fd302a49faab0362bb43e5d471e9f79d1`
  (includes the 18-second tail drain).
- Unchanged: model inputs/features, threshold, HTTP fields, prompts, seeds
  (501–503, 611, 611, 701, 702), account/source mappings, durations, user
  counts, timeouts, 75-second sensor warm-up, freshness rules, 98% join
  gates, accounting rules and acceptance/stop conditions.

There is **no refit, threshold search, feature change or score-driven traffic
selection**. The v1/v2/v3 evidence remains historical and excluded.

## The single new lifecycle rule versus v3

V3's failure was transport, not detection: two keep-alive product requests
began 5,004 ms and 5,002 ms after the same user's previous chat and were reset
mid-run. The VM's Uvicorn `timeout_keep_alive` is 5 seconds. After a completed
varied-journey action whose declared next gap is at least five seconds, the
user's Requests session now retires its pooled connections, so the next
keep-alive-header action opens a fresh TCP connection. Shorter gaps keep normal
pool reuse; no header, gap, step, seed, prompt or order changes; no HTTP retry
and no dropped attempt.

This rule was committed at `af02e77` and verified at `2a207b5` on the VM:
**22 focused tests passed** and `scripts/smoke_varied_idle_pool.py` reported
`IDLE-POOL-SMOKE-OK` with two real loopback TCP connections and a five-second
idle timeout. The smoke's first attempt at `7796157` aborted before traffic
because importing Locust after `requests`/ssl recursed under gevent on Python
3.12; that was a smoke-harness defect and is recorded, not a transport result.

## Immutable v4 capture matrix

New ignored output root: **`eval/runs/conditional-followup-v4/`**. The
collector requires `--matrix v4` and refuses v1, v2 or v3 paths. Every job uses
C1 observe+real sensor, ML off, XDP detached, and starts only the next ID.

| Run ID | Seed | Workload / journey | Users / scheduled run |
|---|---:|---|---|
| `conditional-v4-varied-benign-r1` | 501 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v4-varied-benign-r2` | 502 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v4-varied-benign-r3` | 503 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v4-kernel-keepalive-r1` | 611 | benign diagnostic / `kernel-pair-v1`, keep-alive | 10 / 90 s (18-s drain) |
| `conditional-v4-kernel-churn-r1` | 611 | controlled probe / `kernel-pair-v1`, churn | 10 / 90 s (18-s drain) |
| `conditional-v4-varied-credential-r1` | 701 | credential stuffing / C3 fallback only | 3 / 60 s |
| `conditional-v4-varied-scraping-r1` | 702 | scraping / C3 fallback only | 3 / 60 s |

## Gates before and after collection

Commit this plan and the v4 collector/tests **before** opening v4 data. On the
VM, verify the clean source revision, confirm v1/v2/v3 still exist and the v4
root is absent, run the focused tests and a no-traffic seven-job dry-run.
Confirm Redis DB0 is dedicated and idle before a measured run; DB15 is only
for isolated smokes, must be empty and is never flushed. Keep every raw file,
failure, manifest and hash. The loop may run sequentially only because each
invocation revalidates all prior indexed captures before the next; stop at the
first invalid run and do not rerun that ID.

**Stop rule:** if v4 fails for a new reason, preserve it and stop. Do not
declare v5 automatically, do not retry until a pass, and do not open scores
from a failed or partial campaign. Another cohort requires explicit review.

Evaluate the unchanged frozen candidate and C3 only after valid independent
v4 evidence exists, under the original `CONDITIONAL_SPENDING_PROTOCOL.md`
criteria. V1/v2/v3 evidence is labeled historical and excluded. This matrix
cannot establish enforcement FPR, benign autobans, exact-candidate
integration, IT-1–IT-6, matched C0–C4/G5 or C4 acceptance; those remain for
joint review with Member B.
