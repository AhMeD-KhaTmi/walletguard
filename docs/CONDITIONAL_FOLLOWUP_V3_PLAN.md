# Prospective v3 conditional-detector follow-up (2026-11-30)

**No v3 run has been opened.** Close both previous campaigns as interrupted
diagnostics. Do not delete or alter either `eval/runs/conditional-followup-v1/`
or `eval/runs/conditional-followup-v2/`, and do not reuse their run IDs or
include their requests in the v3 independent acceptance cohort. No detector
or C3 scores from either campaign were opened before declaring v3.

The v1 collector stopped at exact equality of floating-point API and client
USD aggregates. The separately versioned audit found a `-9.1E-16` USD
representation difference; the corrected `1E-7` USD tolerance was committed
before v2. The v2 collector validated its three varied benign runs, then
correctly stopped on `conditional-v2-kernel-keepalive-r1`: one measured chat
ended `unknown`/`GreenletExit` at shutdown without a response UUID or paired
TCP-probe record; the other **1,695** chats/probes matched, ten probe files
reported no failures, and the sensor stopped with zero loss. The invalid
chat remains in the denominator and cannot be discarded or relabeled. No
v2 churn or non-chat fallback run was opened.

## Single prospective lifecycle correction

Keep the frozen candidate (`ml/artifacts/model_conditional_v1.joblib`, SHA-256
`f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
threshold `-0.6372209587535035`, revision `035b9e3`) and pinned C3 artifact
(`1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`)
unchanged. There is **no model/threshold/feature/acceptance retuning**.
Reuse the v2 varied and non-chat workload definitions, namespaces, accounts,
seeds and validated integer-usage and cost-accounting rules. Do not select
traffic from opened score tables.

For `kernel-pair-v1` **only**, keep its step-3/output-64 chat, 0.5-second
per-user cadence, same prompts and three extra *real* API TCP connects in
the churn arm. Its 90-second scheduled run now stops *starting* tasks
18 seconds before Locust shutdown, leaving a declared drain interval
greater than the 15-second client timeout. After the cutoff, a user stops
locally **without quitting the whole runner**, so another user's in-flight
request is not interrupted by a peer reaching its deadline. Both control
and churn use the identical cutoff. The run still captures sensor/usage over
90 seconds; actual attempts/timing and source-relative window coverage are
reported, never imputed as 90 seconds of sustained traffic. This is a
prospective validity/lifecycle correction, not a favorable response to a
detector score. A further unknown, unmatched probe, invalid accounting,
sensor loss, or unmatched control/churn context is a failed gate to report,
not permission to tune or repeat until a flag changes.

## Immutable v3 capture matrix

New ignored output root: **`eval/runs/conditional-followup-v3/`**. The
collector requires `--matrix v3` and refuses v1 or v2 paths. Every command
uses C1 observe+real sensor, ML off, XDP detached, 75-second warm-up,
freshness and UUID/usage/hash gates, and starts only the next ID.

| Run ID | Seed | Workload / journey | Users / scheduled run |
|---|---:|---|---|
| `conditional-v3-varied-benign-r1` | 501 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v3-varied-benign-r2` | 502 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v3-varied-benign-r3` | 503 | benign / `varied-v1` | 10 / 120 s |
| `conditional-v3-kernel-keepalive-r1` | 611 | benign diagnostic / `kernel-pair-v1`, keep-alive | 10 / 90 s (18-s drain) |
| `conditional-v3-kernel-churn-r1` | 611 | controlled probe / `kernel-pair-v1`, churn | 10 / 90 s (18-s drain) |
| `conditional-v3-varied-credential-r1` | 701 | credential stuffing / C3 fallback only | 3 / 60 s |
| `conditional-v3-varied-scraping-r1` | 702 | scraping / C3 fallback only | 3 / 60 s |

## Gates before and after collection

Commit this plan, revised workload/manifest hash and tests **before** opening
v3 data. On the VM verify the clean source revision, old directories still
present and the new v3 root absent; run focused tests and a no-traffic
seven-job dry-run. Confirm dedicated idle DB0 before a measured run. DB15 is
for isolated smokes only: refuse nonempty DB15 and never flush it. Keep each
run's raw files, failures, manifests and hashes; stop at the first invalid
run. The collector may run sequentially after human review only because it
revalidates all prior indexed captures before opening the next.

Evaluate the unchanged frozen candidate and C3 only after valid independent
v3 evidence exists, under the original
`CONDITIONAL_SPENDING_PROTOCOL.md` acceptance criteria. V1/v2 evidence is
labeled historical and **excluded** from this independent denominator.
Matched kernel context and an actual qualifying flag flip remain unproven.
No C1 run can establish enforcement FPR or benign autobans; exact-candidate
integration, IT-1–IT-6, matched C0–C4/G5 and C4 activation require joint
review with Member B.
