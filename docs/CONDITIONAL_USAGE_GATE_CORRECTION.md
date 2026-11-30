# Non-chat usage-gate correction after interrupted v4 (2026-11-30)

**Diagnostic and code correction only. No detector or C3 score was opened, and
no v5 matrix is declared.**

## What happened

At collection revision `2c3187b`, v4's loop produced five indexed, collector-
valid captures: three varied benign runs, the keep-alive control and the churn
arm. It then stopped at `conditional-v4-varied-credential-r1` with:

```
ValueError: conditional-v4-varied-credential-r1: non-chat API/mock usage accounting failed
```

Read-only inspection of that preserved, unindexed capture found:

- manifest `invalid_reasons: []`; sensor `stopped`, `lost_events: 0`;
- 5,292 measured attempts, all resolved: 4,779 `/login` `fail` and 513
  `/login` `success`, no `/chat`;
- 5,292 archived WAF decisions, all `observe`;
- mock usage `calls: 9` before and `calls: 9` after, unchanged;
- API usage `before: {}` and `after: {}`.

## Why the gate rejected it

`GET /_metrics/usage` returns `hgetall("p20:app:usage:total")`, which is `{}`
when no chat request has ever been charged; the hash is absent rather than
zero-filled (`tests/test_baseline.py` already asserts this). The fallback gate
used `int(after.get("requests", -1)) == 0`, so an absent hash became the
sentinel `-1` and failed even though the intended invariant — **no API chat
usage and no extra mock calls during a non-chat run** — held.

The gate now lives in `check_nonchat_usage()`:

- an empty or explicitly zero API usage record passes;
- any nonzero `requests`, `tokens_in`, `tokens_out` or `cost_usd` fails;
- an unreachable endpoint (`null` in `usage.json`) fails;
- unknown/unparseable counters fail;
- `mock_after.calls` must equal `mock_before.calls`.

Regression tests cover the absent-record pass and each rejection. This is an
accounting false-negative correction, not a performance result.

## Effect on v4

**v4 is interrupted at 5/7 and is not resumed.** The collector binds every
indexed capture's manifest to the collection revision and revalidates the whole
index before the next job. A later revision therefore cannot append the
credential run or continue to scraping without rewriting provenance; hand-
editing `index.json` is not permitted. The credential capture stays unindexed
and the scraping run was never started.

The five valid v4 captures remain historical diagnostic evidence, **excluded**
from a complete independent cohort. The corrected gate may be used for a
future campaign only after explicit prospective declaration and joint review;
it must not be used to retroactively bless v4 as a clean seven-run matrix.

No v5 is declared here. A further cohort requires the same seeds/workloads,
a new output root and IDs, the frozen model unchanged, and the stop rule that a
new failure ends the campaign rather than triggering another attempt.
