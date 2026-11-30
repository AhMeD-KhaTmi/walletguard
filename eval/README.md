# Member A — traffic, evaluation and data handoff

What this is: the client side of Project 20. Three runnable attacks, a benign
generator, real multi-IP identities, per-attempt truth records, run manifests, result
aggregation and the label file B's ML tooling needs.

What this is **not**: the kernel layer (`ebpf/`, second PR), the WAF, or B's latency/ML
measurements. Nothing here claims C3 or C4 results.

## 1. Where to find each deliverable

| Need | Path |
|---|---|
| Attack workloads | `locust/attack_credential_stuffing.py`, `locust/attack_scraping.py`, `locust/attack_dow.py` |
| Integration probes (decoy ban, connection churn) | `locust/attack_honeypot.py`, `locust/attack_churn.py` |
| Benign generator | `locust/benign.py` |
| Seeded synthetic credentials | `locust/data/make_creds.py` (output is git-ignored) |
| Identity plan (IP ↔ role ↔ accounts) | `eval/identities.json` |
| Namespace setup/cleanup | `scripts/make_netns.sh`, `scripts/teardown_netns.sh`, `eval/netns.py` |
| Per-attempt records and objective predicates | `eval/clientlog.py` |
| Run manifests | `eval/manifest.py` |
| Config orchestration (C0/C1/C2) | `eval/harness.py` |
| Result aggregation | `eval/compute_metrics.py` → `eval/results.csv` |
| Label file for ML | `eval/labels.py` → `eval/labels.json` (`--splits-out eval/splits.json`) |
| Labeled feature CSV for `ml/` | `eval/export_features.py` → `features-csv/<run_id>.csv` |
| Column definitions | `eval/schema.md` |

## 2. One-time setup on the lab VM

```bash
cd ~/walletguard
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r locust/requirements.txt
python3 locust/data/make_creds.py --seed 42            # writes locust/data/creds_seed42.json

sudo bash scripts/make_netns.sh                        # bridge + 15 namespaces
sudo python3 eval/netns.py check                       # every declared address present
```

`scripts/make_netns.sh` is idempotent: it removes and recreates the namespaces and the
`p20br0` bridge. `scripts/teardown_netns.sh` removes exactly what the identity plan
declares and nothing else.

## 3. Identities (one source of truth)

| Role | Namespaces | Addresses |
|---|---|---|
| Management | host | `127.0.0.1`, `10.20.0.1` — the only allowlistable addresses |
| Benign | ns1–ns5 | `10.20.0.11–.15` (accounts `user1..user49`) |
| Credential stuffing | ns6–ns8 | `10.20.0.16–.18` |
| Scraping | ns9–ns11 | `10.20.0.19–.21` |
| Denial-of-Wallet | ns12–ns14 | `10.20.0.22–.24` (account `user50`) |
| Probes | ns15 | `10.20.0.25` (honeypot and churn, separate runs) |

Measured traffic never runs from a management address and is never allowlisted; the
harness refuses to start if an attacker or benign address is found in `p20:allowlist`.

## 4. Running one measured run

The harness starts the mock and API itself with explicit flags, verifies the effective
configuration through `/health`, resets runtime state, drives the workload from the
declared namespaces, archives evidence, then stops the services.

```bash
# C0 baseline, three attack IPs per attack
sudo .venv/bin/python eval/harness.py run --config C0 --workload credential_stuffing --duration 45s
sudo .venv/bin/python eval/harness.py run --config C0 --workload scraping           --duration 45s
sudo .venv/bin/python eval/harness.py run --config C0 --workload dow --profile undercap --duration 45s
sudo .venv/bin/python eval/harness.py run --config C0 --workload dow --profile overcap  --duration 45s

# Benign, probes, and the two combined workloads required by the plan
sudo .venv/bin/python eval/harness.py run --config C0 --workload benign    --duration 90s --users 10
sudo .venv/bin/python eval/harness.py run --config C0 --workload honeypot  --duration 20s
sudo .venv/bin/python eval/harness.py run --config C0 --workload churn     --duration 20s
sudo .venv/bin/python eval/harness.py run --config C0 --workload combined  --duration 45s
sudo .venv/bin/python eval/harness.py run --config C0 --workload mixed     --duration 90s

# Same set against C2 (buckets + honeypot), and C1 for ML collection
sudo .venv/bin/python eval/harness.py run --config C2 --workload scraping --duration 45s
sudo .venv/bin/python eval/harness.py run --config C1 --workload benign   --duration 90s --users 10

# Paced under-cap DoW: the only traffic shape that reaches llm_tok. The default burst
# spends the account's 10 chat_req tokens in under a second, so ip_req/chat_req throttle
# and strike-ban before token accounting runs.
sudo .venv/bin/python eval/harness.py run --config C2 --workload dow --profile undercap \
    --dow-pace 7 --duration 150s
```

`dow` runs use the plan's setup → reset → measure sequence automatically: the attackers
log in at a normal rate (`phase="setup"`), the harness then clears buckets, bans, strikes
and streams while keeping `p20:app:session:*`, and only then does measured traffic start.
The handshake is file-based (`<run>/gate/`): each user writes a `setup-ready-*.json`
marker after its setup login, and the harness writes `gate.json` with `measured: true`
once every marker exists and state is reset. Files are used rather than Redis because the
clients run inside `ip netns exec`, whose loopback is not the host's. Use
`--no-setup-gate` only to debug the workload, never for a reported run.

`mixed` runs five benign identities concurrently with all three attack pools; `combined`
runs the three attacks together with no setup phase. Both are single rows whose ASR is
aggregated across attack types — per-attack ASR comes from the separated workloads, and
`unique_objectives` is reported as unavailable in those rows rather than invented.

`C3` requires the compatible frozen model selected by `--model`. `C4` remains refused
until the augmented detector and joint IT-1..IT-6 qualification have passed. For
prospective augmented-model collection only, `C1 --sensor` is the authorized C1
variant (`observe`, ML off, real eBPF signals on); it does not create a sixth config.
`--dry-run` prints the exact commands without resetting or starting anything.
`--no-netns` runs from the host address and is only for a local smoke test.

Each run writes `eval/runs/<run_id>/` (see `eval/schema.md` §4).

A run is valid only if readiness passed, measured attempts exist, and no invalidation
reason was recorded. `manifest.invalid_reasons` names late traffic, non-zero worker
exits and workers terminated at the deadline; such rows stay in `results.csv` with
`run_valid=false` and are excluded from the medians, rather than silently shortening the
attempt denominator.

C1 runs also archive `p20:stream:waf_features` to `features.jsonl` before the next reset,
with the row count and SHA-256 in `manifest.features`. `scripts/reset_state.py`
deletes that stream, so a C1 run that is not archived leaves no recoverable feature matrix.
Each workload process writes `worker-<ip>-<pid>.json` with the seed it actually used
(`seed ^ pid`), not just the configured value.

`latency_p50/p95/p99_ms` are benign end-to-end latencies (`objective=false`). Attack
successes are a different route/response mix — a DoW generation is not a page fetch — so
their latency stays in the per-attempt JSONL and is never published as a benign percentile.

## 5. Aggregating and labelling

```bash
# Derived artifacts live next to the results, not inside the raw-evidence directory
# (eval/runs/ is gitignored: those records stay on the measuring host).
.venv/bin/python eval/labels.py --runs eval/runs --out eval/labels.json \
    --splits-out eval/splits.json
.venv/bin/python eval/compute_metrics.py --runs eval/runs --out eval/results.csv \
    --json eval/metrics.json --labels eval/labels.json \
    --summary-out eval/summary.csv
```

`eval/summary.csv` is the plan's §7.2.6 summary: median, min and max per
`(config, workload, profile, code_revision, dow_pace_s)` over the **valid** repetitions, with the contributing run
count in the `repetitions` column. The profile is part of the key because `dow` is run
twice with different traffic shapes (`undercap`, `overcap`); averaging them would produce
a median that no run ever measured. Per-run rows stay in `eval/results.csv`; the summary
never replaces them and never averages an invalid run in.

Pacing and code revisions also define comparable repetitions. New standalone DoW
manifests record `dow_pace_s` (0 for burst); old ones remain unavailable rather than
being assigned an invented zero. The existing paced probe and historical burst runs
have different revisions, so they no longer share a summary. A group of one remains
single-run evidence, not a repeated benchmark. `dow_pace_s` is a post-request wait,
not an exact start-to-start interval; request processing adds to that interval.

`labels.json` labels each run's source IPs `benign`, `attack` or `probe` (connection
churn is a kernel-sensor probe, not an attack). `splits.json` proposes disjoint
fit/calibration/test groups from **C1** runs that also have a **non-empty archived
feature export** (`manifest.features.rows > 0` and the file present). A C1 run recorded
before the archive step existed, or one whose export is empty, is excluded instead of
silently landing in fit or calibration. When no feature-carrying C1 attack run exists,
the file records `attack_features: "unavailable"` rather than implying detector
precision/recall can be computed from enforcement runs.

`eval/export_features.py` renders the archived rows as CSV with a `label` column joined
from `labels.json` (`unknown` when the address is not listed, never guessed), which is the
format `ml/train.py` and `ml/evaluate.py` read:

```bash
.venv/bin/python eval/export_features.py --runs eval/runs --labels eval/labels.json \
    --out-dir eval/handoff/features-csv
```

Minimum grid for a reportable number: **three repetitions per (config, workload)**, with
`--repetition 1|2|3` and varied execution order. Fewer repetitions still produce a valid
row, they just cannot be summarised as a median.

```bash
# The plan-compliant grid: 9 workloads x 3 repetitions, order rotated per repetition.
sudo ./eval/run_grid.sh C0
sudo ./eval/run_grid.sh C2
sudo ./eval/run_grid.sh C1 1     # C1 is benign-only data collection, not an attack grid
```

The grid reports each failed or invalid run and keeps going; its exit status is the number
of failures. Run `sudo ./eval/run_grid.sh C0 -- --dry-run` first to print the exact
commands without touching Redis or starting a service.

Aggregation needs at least three independent **C1** benign runs **with an archived
feature export** before `labels.py` can suggest disjoint fit/calibration/test groups:
those are the only runs that produce `waf_features`. Benign runs at C0 or C2 are still
valid evidence for the FPR and ASR comparison, they simply cannot train a detector.

## 5a. Packaging the handoff

```bash
bash eval/package_handoff.sh                       # -> eval/handoff/p20-handoff-<commit>-<utc>.tar.gz
```

The archive contains `features/<run_id>.jsonl` (exact Redis rows),
`features-csv/<run_id>.csv` (same rows plus the joined `label`, for `ml/train.py`),
`manifests/`, `raw/<run_id>/` (attempts, decisions, bans, `usage.json`, worker seeds,
logs), `labels.json`, `splits.json`, `results.csv`, `summary.csv` and a generated
`HANDOFF.md` with row counts and per-file SHA-256. It exits non-zero if no run has a
feature export, because an archive without features
cannot start C3. Runtime evidence stays out of git; the archive path and its SHA-256
are what get shared.

## 6. Running a single workload without the harness

```bash
sudo ip netns exec ns9 env P20_RUN_ID=manual-scrape-01 P20_RUNS_DIR=$PWD/eval/runs \
  P20_EXPECT_IP=10.20.0.19 P20_TIMEOUT=3 \
  .venv/bin/locust -f locust/attack_scraping.py --headless -u 2 -r 2 -t 30s \
  --host http://10.20.0.1:8000 --only-summary
```

Every workload honours `P20_RUN_ID`, `P20_RUNS_DIR`, `P20_SEED`, `P20_TIMEOUT` and
`P20_EXPECT_IP`. The expected address check makes a mis-targeted namespace fail loudly
instead of producing measurements from the wrong source IP.

## 7. Sensor-backed conditional model workflow

The augmented detector is collected, frozen and evaluated in that order. The frozen
artifact and its manifest are written together, and every later step refuses to run if
the artifact hash, input order, feature version, dependency versions or code revision no
longer match. Fit, calibration and independent captures use the deterministic
`fixed-v1` journey (`locust/fixed_journey.py`), whose agent-step groups are 1, 3, 5 and 8.

```bash
# 1) Two disjoint fitting runs and two disjoint calibration runs.
#    Each run needs at least 75s of real warm-up traffic, so the 60s host window is honest.
sudo .venv/bin/python eval/harness.py --runs eval/runs run --config C1 --sensor \
    --workload benign --journey fixed-v1 --users 10 --duration 120s \
    --run-id benign-c1-fit-r1
sudo .venv/bin/python eval/harness.py --runs eval/runs run --config C1 --sensor \
    --workload benign --journey fixed-v1 --users 10 --duration 120s \
    --run-id benign-c1-fit-r2
sudo .venv/bin/python eval/harness.py --runs eval/runs run --config C1 --sensor \
    --workload benign --journey fixed-v1 --users 10 --duration 120s \
    --run-id benign-c1-cal-r1
sudo .venv/bin/python eval/harness.py --runs eval/runs run --config C1 --sensor \
    --workload benign --journey fixed-v1 --users 10 --duration 120s \
    --run-id benign-c1-cal-r2

# 2) Freeze on the clean revision that produced every capture. This must complete
#    before any held-out run is opened; it fails on a dirty tree or mixed revisions.
.venv/bin/python -m ml.freeze_conditional --runs eval/runs \
    --fit benign-c1-fit-r1 benign-c1-fit-r2 \
    --calibration benign-c1-cal-r1 benign-c1-cal-r2 \
    --out ml/artifacts/model_conditional_v1.joblib

# 3) Predeclared held-out matrix: three benign runs and DoW at 0.5/1.0/2.0s.
#    The script verifies the frozen artifact before creating any output directory.
sudo .venv/bin/python scripts/collect_model_test.py \
    --out eval/captures/conditional-test-v1 \
    --redis-url redis://127.0.0.1:6379/0 \
    --frozen-manifest ml/artifacts/model_conditional_v1.json

# 4) Score the frozen candidate and C3 on identical held-out rows.
.venv/bin/python -m ml.evaluate_conditional \
    --runs eval/captures/conditional-test-v1/runs \
    --run conditional-test-benign-r1 conditional-test-benign-r2 \
          conditional-test-benign-r3 conditional-test-dow-pace-0_5 \
          conditional-test-dow-pace-1_0 conditional-test-dow-pace-2_0 \
    --out eval/results/conditional-eval.json
```

`ml/evaluate_conditional.py` also reports a kernel-mask ablation (the same model scored
without the connection channel) and per-group C3-only/candidate-only rows, so a recall
change cannot hide behind aggregate numbers. The evaluation report keeps the frozen hash,
code revision and dependency versions it was produced under.

### Frozen evidence (2026-11-30)

The four fit/calibration captures are committed under
`eval/captures/conditional-fit-v1/runs/`; the six independent captures and
their predeclared `plan.json`/`index.json` are under
`eval/captures/conditional-test-v1/`. The frozen artifact and manifest are
`ml/artifacts/model_conditional_v1.{joblib,json}`; the matched offline report is
`eval/results/conditional-eval.json`. The fit/calibration evidence includes the
original manifests, feature and sensor-event streams, per-source attempts,
usage snapshots, WAF decisions and API/mock/sensor/worker logs;
the held-out evidence includes the complete run directories and logs.

The independent fit/calibration accounting audit and per-file SHA-256 hashes
are in `eval/results/conditional-fit-accounting.json`. Recheck without
opening, refitting or changing the frozen model:

```bash
python3 scripts/audit_conditional_accounting.py \
    --runs eval/captures/conditional-fit-v1/runs \
    --frozen-manifest ml/artifacts/model_conditional_v1.json \
    --out eval/runs/conditional-accounting-recheck.json
```

The output path must be new (the audit refuses overwrites). For each run the
audit verifies frozen manifest/feature hashes, raw sensor archive and log
hashes, unique measured request UUID joins into features and decisions, and
API chat/call/token/cost totals against successful client attempts and the
**mock-after minus mock-before** counters. The latter subtracts the declared
premeasurement sensor warm-up; comparing raw mock-after to the API's measured
usage would incorrectly include warm-up traffic. All four archived runs pass.

The model was frozen at clean revision `035b9e3` before the independent matrix
ran. Its SHA-256 is
`f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
its training dataset SHA-256 is
`46abdb84fb5d004a1d842756784bcf2cb5ac0f26f2aa354b06a1d4f5d5c963e1`,
and its threshold is `-0.6372209587535035`. The compared C3 artifact SHA-256
is `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.
Both models were scored on identical rows under the VM's Python 3.12.3,
NumPy 2.5.5 and scikit-learn 1.9.1; C3's original manifest records
Python 3.11.18 and NumPy 2.4.6 (same scikit-learn version).

On the declared `fixed-v1` cohort, the candidate raised 0/810 benign raw flags
versus C3's 390/810, and detected all 504/504 measured DoW chat requests:
267/267 at 0.5 s, 153/153 at 1.0 s, and 84/84 at 2.0 s; C3 detected the
same rows. Candidate precision and recall on this cohort are 1.0, versus C3
precision 0.5638 and recall 1.0. The batch scoring median over three passes
was 0.00519 ms/row (candidate) and 0.00442 ms/row (C3), **not** client
end-to-end or WAF p50/p95 latency. Masking the connection input changed
0/1,314 flags on natural held-out captures; the report's mean score delta
*on changed flags* is therefore null, not proof of a kernel-driven gain.

`report.passed` means its implemented offline checks passed, **not** that every
criterion in `docs/CONDITIONAL_SPENDING_PROTOCOL.md` passed. In particular,
the declared benign cohort is fixed, not independently varied; only DoW attack
rows were captured (no other attack-family recall); the controlled test proves
a connection-dependent score difference but not a qualifying flag flip; and
observe-mode C1 cannot establish enforcement false positives or benign autobans.
Joint IT-1..IT-6, exact-candidate integration and matched C0-C4 validation
remain open. Do not enable C4 on this evidence alone.

The separate prospective `docs/CONDITIONAL_FOLLOWUP_PLAN.md` declares new
varied benign and controlled-kernel runs before collection. `varied-v1` has
its own recorded script hash, mixed keep-alive/close requests and scripted
0.5/2.5/5-second gaps; it is **not** a replacement for the `fixed-v1`
fit/calibration journey and is not yet measured. The evaluator checks the
declared benign journey script hash and the unchanged frozen model; when
scoring on a later code commit, `--allow-revision-mismatch` must be
explicitly recorded as a deviation from the original freeze revision.
The separate `kernel-pair-v1` probe has paired keep-alive/churn arms: its
sidecar records actual TCP-only attempts, their API source IP and the linked
chat request UUID; the run manifest hashes the sidecars. After both *new*
valid sensor-backed runs exist, `python3 -m ml.evaluate_kernel_pair` reports
matched-context control/churn scores and flag changes (it does not fit a
model). Neither run has yet been captured or qualifies C4.
`scripts/collect_conditional_followup.py` first checks the frozen artifact,
clean revision, and unchanged scorer source. Its `--dry-run` checks all seven
predeclared jobs without creating captures; a measured invocation additionally
requires `--run-id` and opens **only the next** job. It refuses an unindexed
or altered previous run instead of overwriting it. Use an ignored
`eval/runs/<new-followup-dir>` output and preserve the entire directory and
driver logs; do not run a measured job until the VM checks and joint review
of the prospective protocol are complete. The scorer's
`--allow-revision-mismatch` acknowledges the collection code's post-freeze
revision, never a model refit.
**Update after the first attempted run:** v1 stopped at the original
exact-float-cost accounting gate, before an index was published. Preserve
`eval/runs/conditional-followup-v1/` unchanged as an interrupted diagnostic.
The separately declared [v2 matrix](../docs/CONDITIONAL_FOLLOWUP_V2_PLAN.md)
uses new run IDs, the same traffic and seeds, and a versioned numeric audit
rule. The collector now requires `--matrix v2` and the exact new output
`eval/runs/conditional-followup-v2/`; it could not resume v1. A revised audit
does not retroactively turn the original failure
into a clean collector pass.
**Subsequent status:** v2 opened three valid varied benign captures, then
stopped at an invalid keep-alive run with one shutdown `GreenletExit` unknown
and unpaired probe. Preserve v2 as interrupted; do not score it as the
complete cohort. The separately declared
[v3 matrix](../docs/CONDITIONAL_FOLLOWUP_V3_PLAN.md) uses a new output root
and a precommitted kernel-pair tail-drain rule for both arms. The collector
required `--matrix v3`; its declaration preceded every v3 capture.
**Subsequent status:** v3 stopped after two valid varied runs when its third
recorded two mid-run `/products` connection errors at a five-second idle
keep-alive boundary. Preserve the failed attempt denominators. The
[transport remediation](../docs/CONDITIONAL_TRANSPORT_REMEDIATION.md) was
verified at `2a207b5` (22 focused tests plus a loopback idle-pool smoke) and
is a client-lifecycle fix only. The separately declared
[v4 matrix](../docs/CONDITIONAL_FOLLOWUP_V4_PLAN.md) uses new run IDs, a new
output root, the same seeds and workloads, and the verified journey-script
hash. The collector requires `--matrix v4`; no v4 capture exists.
**Subsequent status:** v4 produced five indexed valid captures (three varied
benign, keep-alive control, churn), then stopped at the credential fallback on
a usage-gate false negative. The API usage hash is absent (`{}`) when no chat
is charged; the gate now accepts that as zero in
[`check_nonchat_usage`](../ml/evaluate_followup_fallback.py) while still
rejecting any nonzero or unknown counter. V4 stays interrupted at 5/7 and
cannot be resumed, because the collector binds each capture to the collection
revision; see
[the gate correction](../docs/CONDITIONAL_USAGE_GATE_CORRECTION.md). No v5 is
declared and no v4 scores were opened.
**Final attempt declared:** the
[v5 matrix](../docs/CONDITIONAL_FOLLOWUP_V5_PLAN.md) uses new IDs and root,
the same seeds/workloads/frozen inputs, and the corrected gate. The collector
requires `--matrix v5`. `scripts/verify_followup_capture.py` re-verifies all
indexed hashes and joins read-only after collection. Any v5 failure ends the
campaign; there is no v6.
**Final status:** v5 completed 7/7 and the verifier reported `VERIFY-OK 7/7`.
The frozen candidate failed the varied-benign gate (1,061/1,095 candidate
flags versus 585/1,095 C3), and the kernel pair was not qualifying
(`controlled: false`) despite 1,265 churn mask flips. Non-chat fallback is
reported separately. See
[`CONDITIONAL_V5_RESULTS.md`](../docs/CONDITIONAL_V5_RESULTS.md). No
retuning and no v6.

The evidence was committed *after* the freeze revision. For a historical
reproduction, make a separate clean checkout of `035b9e3`, copy the four
archived fit/calibration directories from the evidence commit into its
ignored `eval/runs/` directory, and run the freeze command above with a
**new output path under `eval/runs/`**. Keep that replay separate from the
frozen study; do not overwrite or retune the committed artifact after viewing
the held-out data. Evaluation's revision gate likewise expects `035b9e3`;
on a later documentation/evidence commit, use
`--allow-revision-mismatch` only if recording that deviation and keeping the
model, threshold, features, and scoring code unchanged.

## 8. Status

Implemented and unit-tested: identity plan, namespace command generation, credential
generator, objective predicates, attempt records, aggregation maths, label file.
Measured against a running application: **see the journal entry for the exact runs and
outcomes.** Anything not in that entry is unverified.

Known limitations to keep in the report:

* one Uvicorn worker, one VM; per-IP identity is client-side only, so NAT or a proxy
  would collapse it — `--no-proxy-headers` is mandatory;
* `time_to_ban_ms` for the honeypot workload is client-observed, not the kernel ban
  timestamp; kernel timings arrive with the second PR;
* keep-alive means scraping produces few TCP connections; the churn probe exists
  precisely because of that;
* the DoW account `user50` is shared by the three attacker IPs, so token-budget
  contention between them is expected and must be reported, not hidden;
* Windows is an authoring platform only: namespaces, measured runs and ASR numbers
  require the Linux VM.
