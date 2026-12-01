# Member B: prospective augmented-model recovery after v5

**Status (2026-12-01): fit/calibration collection stopped at 8/10;
no fitted model, threshold, independent validation or C4 authorization.**
The seven-run v5 matrix is complete and immutable; it is not another fitting,
calibration or test pool. This is a new model experiment, **not v6** of the
stopped follow-up campaign.

## Decision and separation

The frozen conditional candidate at `035b9e3` failed on 1,061/1,095 varied
benign chat rows versus 585/1,095 C3 flags. Its kernel-mask ablation changed
zero varied benign flags. The controlled kernel comparison also failed its
pairing rule despite a measured churn signal. These facts motivate *new*
prospective work; they do not authorize finding a favorable threshold,
discarding a step group, fitting on any opened v1ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œv5 capture, or rescoring v5
as a new independent test.

Keep the existing model, C3 default, budgets, application behavior, feature
version 3, schema 2 and C0ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œC4 meanings unchanged. Ordinary C4 remains
disabled. Member B owns model/freeze/evaluation code in `ml/` and application
integration in `app/` and `waf/`; the traffic, sensor and capture harness in
`locust/`, `ebpf/` and `eval/` remain Member A-owned and read-only here.

## One candidate hypothesis, fixed before new data

**First candidate: diverse-benign refit of the existing directional
IsolationForest, not an on-v5 parameter search.** Use the unchanged
`ConditionalSpendingScorer` inputs, score mapping, connection corroboration,
100 trees, seed 42, step-specific fitting 95th-percentile scales and separate
benign-calibration lower 0.5th-percentile threshold. In particular, do not
replace absent sensor values with zero or weaken the connection mask.

Unlike the old fixed-v1-only fit, eligible fresh fitting and calibration
groups contain **both** fixed-v1 and varied-v1 benign chat. This tests the
hypothesis that calibration support should include legitimate large/varied
tasks and shared-source context. No result on v5 can establish that the new
fit works. If this one candidate fails its fresh independent test, report the
failure and stop; do not choose another fit mixture, percentile, feature or
threshold using those test rows.

The new B-owned freeze entry point must accept only explicitly listed
journey IDs, verify each journey script hash and every manifest/raw evidence
hash, reject overlapping run/request IDs and different capture revisions,
require real attached/stopped sensor with zero loss and fresh join coverage
at least 98% per run, and verify API/mock usage accounting before fitting.
All intended step groups `{1, 3, 5, 8}` must be represented in **each**
fit and calibration split; neither the connection probe nor attack rows
belong in either split. Do not change `ml/freeze_conditional.py` in ways that
alter the historical v1 reproduction. Freeze the new artifact with a
different name and a complete versioned manifest (feature order, journey
hashes, dataset/manifest hashes, split IDs, threshold, code/dependency
versions) **before** opening independent test data. Never overwrite the v1
artifact. Synthetic unit fixtures may test logic but cannot qualify the model.

## Proposed fresh capture roles (requires A/VM preflight)

Use *new* root and IDs, fixed-v1 and varied-v1 scripts at their recorded
hashes, real C1+sensor, five benign namespace source IPs with distinct
per-user synthetic accounts within each source, setup excluded from measured
denominators, and existing recorded usage/probe gates. Accounts may recur in
later runs; **run and request identities**, not accounts, define disjoint
fit/calibration/test splits. These are distinct groups; seeds are identifiers,
not a promise of deterministic timing. Do not start traffic merely because
these roles are written down.

| Role | New run IDs (each repetition is separate) | Seeds | Purpose |
|---|---|---|---|
| Fit fixed | `aug2-fit-fixed-r1`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦`r3` | 1701ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1703 | Supported ordinary steps and spending |
| Fit varied | `aug2-fit-varied-r1`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦`r3` | 1711ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1713 | Legitimate varied tasks/shared sources |
| Calibrate fixed | `aug2-cal-fixed-r1`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦`r2` | 1721ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1722 | Separate benign threshold group |
| Calibrate varied | `aug2-cal-varied-r1`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦`r2` | 1731ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1732 | Separate benign threshold group |
| Test fixed | `aug2-test-fixed-r1`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦`r3` | 1741ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1743 | Independent control benign |
| Test varied | `aug2-test-varied-r1`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦`r3` | 1751ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1753 | Independent varied benign gate |
| Test DoW | `aug2-test-dow-pace-0_5`, `-1_0`, `-2_0` | 1761ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1763 | Independent labeled attack by pace |
| Kernel diagnostic | `aug2-test-kernel-keepalive-r1`, `-churn-r1` | 1771, 1771 | New controlled comparison, **not** fit |
| Non-chat fallback | `aug2-test-credential-r1`, `-scraping-r1` | 1781, 1782 | C3-only, separate from chat recall |

### Existing-harness parameter review (no traffic)

The unchanged `eval/harness.py` accepts the first ten fit/calibration and
nine offline test roles with `--config C1 --sensor --sensor-warmup 75` on the
dedicated DB0. A preflight `--dry-run` performs readiness checks but does
**not** reset state or create measured data. Reviewed settings:

| Roles | Workload / journey | Users | Measured duration | Timeout | Other flags |
|---|---|---:|---:|---:|---|
| Fixed fit/cal/test | `benign` / `fixed-v1` | 10 | 120 s | 25 s | `--journey-cadence 2.5` |
| Varied fit/cal/test | `benign` / `varied-v1` | 10 | 120 s | 25 s | scripted gaps, no cadence override |
| DoW test | `dow` / none | 3 | 60 s | 15 s | `--profile undercap`, `--dow-pace 0.5`, `1.0`, `2.0` respectively |
| Kernel diagnostic | `benign` / `kernel-pair-v1` | 10 | 90 s | 15 s | keepalive/churn styles; **not cleared for traffic** |
| Non-chat fallback | credential stuffing / scraping | 3 | 60 s | 15 s | no benign journey, C3 only |

Pin source SHA-256s at preflight: `fixed-v1`
`c7b81ba73fff55e84c8d575c9af114bb7a6fc151d40484d38a40b512348370ac`,
`varied-v1`
`20eed68e6faee7ad07a2b92f556ad05ef656509ceba4dc0570eb7889b559f458`,
and current `kernel-pair-v1`
`40de0ba687e67739064f7804e2e7e07fd302a49faab0362bb43e5d471e9f79d1`.
The last hash is a **diagnostic reference, not acceptance** of a new
controlled design. The current v5 pair had 798 context mismatches, eight
relative-window shifts and two unmatched control rows; merely repeating it
under a new ID is not a qualifying prospective control.

Order must be **ten fit/calibration runs ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ verified model freeze ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ commit the
exact artifact/manifest ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ nine independent offline test runs**. Independent
test collection must refuse a missing/uncommitted artifact; the evaluator
requires its exact bytes in the recorded test-capture commit. Kernel and
non-chat probes are reported separately. A-owned collection needs an
individual-run plan/index, raw evidence hashes, and a stop-on-first-invalid
rule; do not use the old six-run collector that runs a whole cohort without
the freeze boundary. Confirm all 23 IDs unused and complete the kernel
control review before launching a campaign.

Before collection, reconcile the table with Member A's actual harness
interfaces: durations, user counts, step/pace settings, IP and account
mapping, exact scripts/hashes, output root, run order and warm-up must be
committed as an executable prospective matrix. Confirm every ID/path unused
and the VM checkout clean. The *kernel* pair needs a revised prospective
traffic-control method that matches HTTP/reservation context and relative
windows; do not silently loosen v5's pairing rule. Any A-owned journey or
harness change requires explicit ownership review and its own revision/hash.
Collect one job at a time; stop and preserve the evidence on any readiness,
accounting, probe, provenance, unknown-outcome or sensor-loss failure. No
automatic replacement cohort or failed-ID retry. DB15 is for isolated
smokes only after confirming it is empty; never flush it.

## Frozen independent acceptance

Compare new candidate and pinned C3 on identical, joined test rows, using
the original criteria in `CONDITIONAL_SPENDING_PROTOCOL.md`:

1. Candidate DoW recall at **each** of the three paces at least C3, with
   zero C3-only detections; aggregate threat recall within one percentage
   point of C3.
2. On the declared varied benign chat cohort, candidate flags strictly
   fewer than C3, at most 10% overall and **each** step group, and aggregate
   candidate rate no more than C3 plus one percentage point. Report fixed
   benign, per-run and per-step counts too, without selecting a subgroup.
3. Report precision/recall by family, model scoring overhead, unknowns,
   sensor availability and C3 fallback rows separately. C1 raw flags are
   not enforcement FPR.
4. Qualifying kernel contribution requires matched controlled rows/windows,
   measured source-specific connection uplift, a candidate mask-dependent
   flag change on churn and zero control flag changes. Preserve unpaired and
   context-mismatched rows and report a non-qualification if control fails.
5. **Only after** the offline gates pass: deploy the exact frozen artifact
   through the intended application fallback and run new joint integration
   and enforcing benign tests with zero autobans and at most 1% enforcement
   FPR. No default C4 startup before joint acceptance.

The independent test is opened only once after artifact and code are frozen.
No historical v5 result can be counted in a new denominator. Failure is a
finished, publishable outcome, not an instruction to retune.

## Member B execution boundary

First B-only code is `ml/freeze_conditional_v2.py`, with synthetic guard
tests in `tests/test_conditional_v2_freeze.py`. It accepts only the ten
predeclared fit/calibration IDs at the new root, requires disjoint measured
UUIDs, exact step coverage and one clean capture revision, and validates
journey hashes, sensor/feature joins and API/mock accounting before freezing.
It refuses any test directory and never overwrites a model. This is
**synthetic-tested implementation preparation, not a fitted artifact**:
the Linux VM reported 43 focused tests passing at `7dc4a6c`; no real v2
run was opened.

The matching B-owned `ml/evaluate_conditional_v2.py` and
`tests/test_conditional_v2_evaluator.py` prepare the independent fixed,
varied and DoW scoring. The evaluator refuses old paths or split IDs,
uncommitted/changed candidate artifacts, requires that the **exact model
and manifest blobs were already present in the recorded test-capture
commit**, and rejects mismatched source code and
incomplete test manifests. It computes acceptance only over varied benign
and DoW rows, with fixed-benign diagnostics separate. A completed frozen
artifact and all nine *new* test groups are required before running it;
it has not been run on real rows. The controlled kernel pair and non-chat
fallback remain separate reports, not optional criteria.

### Benign fit/calibration collection tooling

`scripts/collect_conditional_v2_benign.py` implements the first ten roles,
in table order, against the unchanged harness. It pins both journey hashes,
uses the dedicated VM DB0, and runs exactly one named benign job per live
invocation. It binds the plan to one clean Git revision; before accepting
another job, it checks the existing index and re-audits prior captures.
Failed or unindexed artifacts prevent collection from continuing. The
freezer also checks the complete index and hashes again before fitting.

**VM ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â goal: check all ten benign commands without traffic or resets.**
On the intended clean feature revision:

```bash
sudo .venv/bin/python scripts/collect_conditional_v2_benign.py \
  --redis-url redis://127.0.0.1:6379/0 --dry-run
```

A dry-run cannot demonstrate live sensor readiness. Live collection still
requires confirming the dedicated VM instance is ready. This tool covers
only fit/calibration. The controlled comparison and independent test
collection are separate, as are IT-1ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œIT-6, matched C0ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œC4/G5 and C4 acceptance.

### Collection outcome at `805bb83`

The VM passed the nine focused tests and all ten benign dry-runs. Six fitting
and two fixed calibration captures were indexed. The first varied calibration
capture, `aug2-cal-varied-r1`, stopped cleanly but reported **two failed BPF
perf submissions** (`lost_perf_events: 2`) and zero callback-reported lost
records (`perf_lost_records: 0`). The summary's `lost_events: 2` triggered the
collector's loss gate despite an empty `invalid_reasons` list. The sensor used
64 perf buffer pages. The available counters do not establish why the
submissions failed.

The failed capture is unindexed, `aug2-cal-varied-r2` was not started, and
the campaign is closed as incomplete. Do not reuse either ID, edit the index,
fit on the eight indexed captures, or automatically declare a replacement.
The VM preserves the evidence under `eval/runs/augmented-v2/`.

| File relative to that root | SHA-256 |
|---|---|
| `index.json` | `d90f420a02972c460e79ce6427dab0d46010483af010b9d7b8458d70b2e87c59` |
| `runs/aug2-cal-varied-r1/manifest.json` | `d7694955013ca1c17b4dabcd0874b8d2e1d33d71cdddf02f6e15beb786372f27` |
| `runs/aug2-cal-varied-r1/sensor.log` | `23c44d2ebcb5d13f8a9553474338ccb02518c8a8e1e6fac9e1301f47ca27e780` |
| `aug2-cal-varied-r1.log` | `41151f52bc0b94dff00dd4a5bd262f80a1e45fd3acec3f79ce0009403e78b7ed` |

### Benign sensor smoke after the interruption

`aug-sensor-smoke-64-r1` used isolated DB15 (empty before start), the
existing 64-page perf-buffer setting, the varied benign journey, seed 1731,
10 users, 75 seconds of sensor warm-up and 120 seconds of measured traffic.
The harness reported clean readiness and shutdown and archived 564 decision
records and 564 feature rows. The read-only loader and accounting audit passed:
`lost_perf_events: 0`, `perf_lost_records: 0`, and fresh join coverage `1.0`.
The evidence is separate under `eval/runs/augmented-sensor-smoke/`.

The original setting worked for this smoke. The earlier loss remains
unexplained; the smoke is not fitting, calibration, or held-out evidence.
The smoke itself did not authorize new measured collection.

### Approved replacement fit/calibration matrix: `augmented-v2b`

After reviewing the smoke, the project owner approved a separate benign
campaign. It uses `eval/runs/augmented-v2b/` and the ten IDs below, in order.
Only the IDs and paths change; the model recipe, seeds, journey hashes,
source/account mapping, 10 users, 120-second duration, 25-second timeout,
75-second warm-up and 64-page sensor setting stay fixed. Live runs use the
idle, dedicated VM DB0. DB15 remains reserved for isolated smokes.

| Role | Fresh run IDs | Seeds |
|---|---|---|
| Fit fixed | `aug2b-fit-fixed-r1` through `r3` | 1701ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1703 |
| Fit varied | `aug2b-fit-varied-r1` through `r3` | 1711ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1713 |
| Calibrate fixed | `aug2b-cal-fixed-r1` through `r2` | 1721ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1722 |
| Calibrate varied | `aug2b-cal-varied-r1` through `r2` | 1731ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1732 |

**VM ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â goal: dry-run the approved replacement without measured traffic.**
Use `scripts/collect_conditional_v2_benign.py --campaign v2b
--redis-url redis://127.0.0.1:6379/0 --dry-run` from the clean capture revision
with the VM virtualenv and root privileges. Confirm all ten preflights pass
before any measured run. Each live invocation names one next `aug2b-*` ID
with `--run-id`. Stop on any failure and preserve the index and raw files;
no retries or automatic replacement. The old `augmented-v2` and smoke
directories are excluded.

After 10/10 only, freeze on the same clean capture revision with
`.venv/bin/python -m ml.freeze_conditional_v2 --campaign v2b`. The distinct
outputs are `ml/artifacts/model_conditional_v2b.joblib` and its JSON
manifest. Commit both before collecting independent test evidence. This
declaration is for fitting and calibration only; the independent evaluator
must be bound to the new artifact and fresh test runs in a separate review.
No v2b capture or artifact existed at declaration time.

### Replacement outcome at `27375ae`

The VM passed 16 focused tests and all ten no-traffic preflights. The live
collector stopped on the first fitting job, `aug2b-fit-fixed-r1`, because
the manifest reported sensor loss. The job is unindexed (0/10); none of the
other jobs started, and no model was fitted. This is a second interrupted
campaign, separate from the loss at `aug2-cal-varied-r1`. The sensor
reported four failed perf submissions at line 3, shortly after its attach
record at line 1. The stop record at line 6,729 still showed four failed
submissions and zero callback losses. Preserve `eval/runs/augmented-v2b/`.

| File relative to that root | SHA-256 |
|---|---|
| `index.json` | `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570` |
| `runs/aug2b-fit-fixed-r1/manifest.json` | `1d605ece113f20021f90456565fcce46537745318c7d5e8b0b5abbffd1ce88e7` |
| `runs/aug2b-fit-fixed-r1/sensor.log` | `d6b499971e00112460e9e348b5126e4d5e40b860a721fdbef0af77ecbaa48de7` |
| `aug2b-fit-fixed-r1.log` | `2602a72680a8b82bd0dd0c82da5e817e053a5e5a5befdde5fe8d1dd458baf5df` |

The early report is consistent with a startup ordering race, but the old
log does not establish the kernel helper's failure reason. BCC can
auto-attach tracepoints during initialization; explicit probes were also
attached before the perf buffers opened. The sensor now arms BPF output
after buffer setup, starts the freshness clock at arming, and records when
any later perf-submit loss was observed. Post-arming loss still invalidates
sensor evidence. The 64-page setting and zero-loss acceptance are unchanged.

### Verification of the sensor startup change

At `7e60746`, all 14 focused sensor/signals tests passed on the VM. The
first smoke, `aug-sensor-smoke-armed-fixed-r1`, stopped before measurement:
the system `redis-py` rejected `socket_connect_timeout` on a Unix-domain
socket. The sensor had not reached BCC initialization.

The separate `aug-sensor-smoke-armed-fixed-tcp-r1` used a private loopback
Redis instance with DB15 verified empty. With the original 64-page
setting, the fixed benign journey ran for 120 seconds with 10 users and
seed 1701 after the 75-second warm-up. The archived attach record confirmed
`capture_armed_after_perf_setup: true`. The harness archived 480 decisions
and 480 feature rows, and the read-only accounting audit passed with
100% fresh join coverage and both loss counters at zero. The original
smoke artifacts and the two interrupted campaigns remain separate under
`eval/runs/`. This is a passing smoke on the revised startup path, not
proof of the cause of the earlier losses. It is excluded from model splits.
No further campaign is authorized here.

### Approved replacement fit/calibration matrix: `augmented-v2c`

The project owner reviewed the isolated smoke and approved a fresh benign
campaign using the revised sensor. Its root is `eval/runs/augmented-v2c/`.
Six fitting jobs precede four calibration jobs:

| Role | Fresh run IDs | Seeds |
|---|---|---|
| Fit fixed | `aug2c-fit-fixed-r1` through `r3` | 1701ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1703 |
| Fit varied | `aug2c-fit-varied-r1` through `r3` | 1711ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1713 |
| Calibrate fixed | `aug2c-cal-fixed-r1` through `r2` | 1721ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1722 |
| Calibrate varied | `aug2c-cal-varied-r1` through `r2` | 1731ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1732 |

The recipes, journey hashes, user counts, durations, seeds, timeout,
75-second warm-up and 64-page setting match v2b. The sensor incorporates the
verified startup ordering change at `7e60746`. Every indexed run must record
`capture_armed_after_perf_setup: true` and zero reported loss. The old
campaigns and smoke runs are excluded in their entirety.

Run focused VM tests and the collector's `--campaign v2c --dry-run` before
using the dedicated idle VM DB0 for measured runs. Collect one job at a
time, in table order. The first invalid or unindexed run stops the
campaign. Preserve evidence, never retry a failed ID, and do not
automatically replace this campaign again.

Only after 10/10 valid runs, freeze from the same clean capture revision
with `ml.freeze_conditional_v2 --campaign v2c`. The outputs are
`ml/artifacts/model_conditional_v2c.joblib` and its JSON manifest. Commit
both before opening held-out data. This approval covers benign fit and
calibration only. Independent evaluation is a separate gate.

### Collection outcome at `98554a5`

The VM passed 19 focused tests and all ten no-traffic preflights.
`augmented-v2c` stopped at **4/10 indexed**: the first three fixed fitting
runs and the first varied fitting run passed. The audit rejected
`aug2c-fit-varied-r2` at the attempt-outcome gate, after the sensor gate.
The broad exception does not distinguish missing attempts from unresolved
or failed outcomes; classify it using the preserved attempt and driver
logs. The failed capture remains unindexed. The last five jobs never
started, no model was fitted, and neither a retry nor a replacement
campaign was authorized.

### Failure classification and supervised-lifecycle remedy

The preserved run reported five attempt files, 550 successful measured
requests, ten successful setup logins, one measured `unknown`, zero
`lost_perf_events` and zero `perf_lost_records`. The unknown was a chat on
`10.20.0.13` that ended about 1 ms after it started with reason
`GreenletExit`. The harness had already reported clean readiness, a warm
sensor and a complete 120.32-second measured window, so this was not sensor
loss, accounting loss or a join gap.

The cause is the default worker lifecycle: on deadline, `_past_deadline`
calls `runner.quit()` from inside a user task, which can interrupt another
user's in-flight request. `scripts/supervised_harness.py` opts into the
already recorded `supervised_deadline_v1` lifecycle: expired users stop
themselves and a separate supervisor greenlet quits Locust. It also extends
the non-gated `-t` by ten seconds and uses `--stop-timeout 5`, so in-flight
requests drain before shutdown. The manifest records the lifecycle name,
the stop timeout and the hashes of both the driver and this wrapper.

This wrapper does not edit `eval/`, does not change journey code, seeds,
duration or the 64-page sensor setting, and does not relax the
attempt-outcome, accounting, sensor-loss or join gates. `v2c` remains
closed at 4/10. A fresh campaign may be proposed only after the wrapper
passes an isolated smoke and the owner explicitly authorizes new IDs.

### Supervised-lifecycle smoke at `22eb209`

The isolated smoke `aug-smoke-supervised-120-r1` used the same fixed
benign profile as the failed run: seed 1701, 10 users, 120 seconds, a
25-second timeout, 75 seconds of sensor warm-up, 64 perf pages and the
revised sensor. It ran under
`eval/runs/augmented-smoke-supervised/` on a private loopback Redis with
DB15 confirmed empty; the instance was shut down without saving. It is not
fit, calibration or held-out evidence.

The manifest recorded a clean revision (`22eb209`, not dirty),
`invalid: false`, no late traffic, no overrun, and
`worker_lifecycle: supervised_deadline_v1` with a 5-second stop. Both the
driver and wrapper hashes matched. The sensor stopped with
`lost_perf_events: 0` and `perf_lost_records: 0`. Attempts were 470
measured successes plus 10 setup logins, with no unknown, error or timeout.
Join quality passed at 470/470 eligible and joined, `request_id_coverage`
1.0, `fresh_coverage` 1.0, zero unknowns. The read-only accounting audit
passed: 470 measured attempts, 270 measured chats, 1,103,480 input and
387,200 output tokens, and a zero client/mock/API cost difference within
tolerance. Manifest SHA-256:
`ac209882df8f1016b31ceb3645342bd7cf5cd9a8fee55e4f9fb8a6fea822a9fd`.

This is one passing smoke on the startup and shutdown path. It does not
prove the frequency of the earlier interruption. No campaign has been
declared or restarted from it.

### Approved recovery campaign: `augmented-v2d`

After reviewing the passing smoke, the project owner explicitly approved
one more benign fit/calibration campaign with new IDs and a new root. The
root is `eval/runs/augmented-v2d/`; the artifact is
`ml/artifacts/model_conditional_v2d.joblib`.

| Role | Fresh run IDs | Seeds |
|---|---|---|
| Fit fixed | `aug2d-fit-fixed-r1` through `r3` | 1701ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1703 |
| Fit varied | `aug2d-fit-varied-r1` through `r3` | 1711ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1713 |
| Calibrate fixed | `aug2d-cal-fixed-r1` through `r2` | 1721ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1722 |
| Calibrate varied | `aug2d-cal-varied-r1` through `r2` | 1731ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ1732 |

Recipes, journey hashes, user counts, durations, seeds, timeout,
75-second warm-up and the 64-page sensor setting match v2c. Every run must
use `scripts/supervised_harness.py` and record
`worker_lifecycle: supervised_deadline_v1`, the verified driver and wrapper
hashes, `capture_armed_after_perf_setup: true`, and zero reported sensor
loss. The collector and freezer enforce these markers. The failed v2c
capture, its unindexed run and every earlier campaign remain excluded and
preserved.

Run focused VM tests and the `--campaign v2d --dry-run` preflight, then
collect one job at a time in table order against the dedicated idle DB0.
The first invalid or unindexed run stops the campaign; never retry a
failed ID and do not automatically replace this campaign. Freeze only
after 10/10 valid runs, commit both artifact and manifest, and treat
independent evaluation as a separate gate.

### Frozen `augmented-v2d` candidate

The VM passed 29 focused tests and all ten no-traffic preflights at
`70540c8`. Measured collection then completed **10/10** valid runs in the
declared order, each with the supervised lifecycle, sensor arming marker,
zero reported loss on both counters and a passing index re-audit. The
fit/calibration index lists only the ten declared IDs; no test ID was created.

The freezer ran on the same clean revision before any held-out data was
opened and wrote:

| Field | Value |
|---|---|
| Artifact | `ml/artifacts/model_conditional_v2d.joblib` |
| Model SHA-256 | `6364ce45f30b375c90eb1dc03b2641f97be54d5a1b35e6c7270f2253b84f97ce` |
| Threshold | `-0.68705738692722` |
| Dataset SHA-256 | `5045f8eae9fbd233e96ba9ec24c74b82b98f3f79d1a905d33ce23ba3e47e6381` |
| Fit rows | 1,906 across six runs |
| Calibration rows | 1,273 across four runs |
| Freeze commit | `8e00d30602fb2498c841bef78c55c385115be8d6` |

The model and JSON manifest were committed together before any test
capture. Independent evaluation, the kernel controlled pair and the
non-chat C3 fallback remain separate gates.

### Bound independent test matrix for `v2d`

The independent matrix is stored in a separate root,
`eval/runs/augmented-v2d-test/runs`, so the fit/calibration evidence and
index are never overwritten. New test IDs and seeds avoid every opened
campaign and smoke:

| Group | Run IDs | Seeds | Settings |
|---|---|---|---|
| Fixed benign | `aug2d-test-fixed-r1`ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“`r3` | 1771ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“1773 | fixed-v1, 10 users, 120 s |
| Varied benign | `aug2d-test-varied-r1`ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“`r3` | 1781ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“1783 | varied-v1, 10 users, 120 s |
| DoW paces | `aug2d-test-dow-pace-0_5`, `-1_0`, `-2_0` | 1791ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“1793 | undercap, 3 users, 60 s |

All test runs use the revised sensor at 64 pages, a 75-second warm-up and
the supervised lifecycle. Collection is owned by
`scripts/collect_conditional_v2d_tests.py`, which verifies the exact frozen
artifact and manifest before creating the output directory, refuses a dirty
checkout or a mismatched scorer, and stops on the first invalid or unindexed
run. Its `--dry-run` prints and validates the matrix without creating the
directory or sending traffic. Because the collector lives on the same branch
after the freeze commit, the test capture runs at the collector commit with
`--allow-revision-mismatch`; the collector refuses that deviation unless the
four frozen scorer files are byte-identical to `8e00d30`, and `plan.json`
records both the freeze and capture revisions. The evaluator reports the same
deviation explicitly instead of hiding it. The evaluator requires the model
and manifest bytes to exist at the recorded test-capture commit, and it keeps
fixed-benign diagnostics separated from the varied/DoW acceptance groups.
Kernel and non-chat probes are not counted as augmented chat recall.
