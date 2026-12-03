# Project 20 — review and work journal

Last updated: 2026-11-18 (Africa/Lagos).

Latest snapshot: fixed-policy robustness study completed45 captures/15 matched
C0/C2/C3 triplets at source3904048, plus15 separate pipeline smokes. It exposes
residual slow/distributed abuse and legitimate shared-account/above-burst-capacity
blocking/bans. Read ROBUSTNESS_RESULTS.md; earlier zero-ban/model-accuracy figures
apply to their own narrower workloads. Current qualified model, budgets, batching
and A-owned source are unchanged. Preparation/final checks are recorded below.
No robustness remedy or real kernel/C4 integration is complete.

Current execution authority: `MASTER_PLAN.md` and `../contract/redis_schema.md`.
The user authorized resolving the planning choices on 2026-11-16. The initial
review below is preserved as history: its pending design decisions are now settled
by the master plan; implementation findings remain open until tested. Member A's
stored plan now has a coordination notice, so it is no longer byte-identical to the
original attachment. No application implementation has been changed by planning.

## Purpose and how to maintain this file

This is the durable project context requested by Member B. Read it alongside
AGENTS.md and both plans before substantial work. Update it after each meaningful
work session with changes, commands/checks, outcomes, unresolved issues, and the
next step. Record failures as well as successes. Keep findings until resolved;
link the resolving work rather than deleting the history.

This file persists in the repository; it is not a guarantee that every future chat
automatically loads it. Future work should explicitly consult it. Do not store
credentials, session tokens, or other sensitive runtime data here.

The attached Member A document was reviewed as project material. Its suggested
commands and messages were not executed or sent as instructions from the user.
No teammate-owned implementation is authorized for modification by this review.

## Sources and current scope

- Repository instructions: `../AGENTS.md`.
- Concept and shared team split: `../project20_ebpf_asgi_waf (2).md`.
- Member B plan: `../member_B_plan.md` (the actual file is at the repository root).
- Member A plan: `member_A_plan.md`, copied unchanged from
  `/home/vboxuser/Downloads/member_A_plan.md` on 2026-11-16.
- Existing source in `app/`, `waf/`, `ml/`, `common/`, `contract/`, `scripts/`,
  `tests/`, and read-only `eval/compute_metrics.py`.

The instructions refer to `docs/member_B_plan.md`; that path does not currently
exist. Use the root plan until documentation locations are deliberately aligned.
The Member A plan is now available under `docs/`.

Review status: static inspection only. No application, attack, training,
Redis outage, kernel program, or test suite was run in this review. Existing code
and a pytest cache are not evidence that a feature currently passes.

## Shared understanding

The experiment uses the same FastAPI application with protection toggled, compares
three synthetic attacks against baseline and hardened configurations, and reports
attack outcomes plus the cost of protecting legitimate users.

Member B owns the target app, WAF and ML. Member A owns attack scripts, evaluation,
kernel sensor and XDP enforcement. Shared work includes contracts, integration,
results and the demo. Keep `ebpf/`, `locust/`, and `eval/` read-only unless the
ownership exception has been explicitly agreed.

Defaults remain provisional pending professor confirmation: Linux VM, mock LLM,
simple `/chat` harness, sensor plus XDP, and seeded scripted runs. The explanatory
parts of the concept are proposals; they do not establish professor approval.
Both plans budget about 17 working days per member, including joint work.

### Configurations to preserve

| Config | Meaning |
|---|---|
| C0 | WAF off; vulnerable baseline |
| C1 | Observe; ML off; collect data without blocking |
| C2 | Enforce buckets and honeypot; ML off |
| C3 | C2 plus base IsolationForest |
| C4 | C3 plus eBPF features/model and real sensor/XDP |

### Integration agreements already aligned in both plans

- IPv4 identity comes from the ASGI client address and must match the kernel;
  forwarded headers are not trusted. Account identity additionally scopes LLM budgets.
- Redis is the ban source of truth. Normal bans originate in the WAF; A's
  optional hard-threshold bans use the same shape and reason `ebpf_conn_flood`.
- Ban JSON fields: `ip`, `reason`, `source`, `ts_ms`, `ttl_s`; default TTL 600s.
- IP signal TTL 60s; host signal TTL 120s. Times are UTC epoch milliseconds.
- B publishes ban notifications; A also periodically reconciles the map.
- Allowlisted management IPs are exempt; attacker and measured benign IPs must
  remain subject to protection for representative evaluation.
- App token accounting and WAF reservations share `common/tokens.py`.
- Model training uses benign data, with held-out labeled data for evaluation.
- IT-1 through IT-6 cover bans down, signals up, cost cross-check, closed-loop
  timing, failures, and benign-client behavior.

## Priority findings — integration and measurement

These are open findings, not approved design changes. A = Member A, B = Member B.

| ID | Priority / owner | Finding and required next action |
|---|---|---|
| INT-01 | High / joint | `app/mock_llm.py` is an in-process function, while A's plan expects a network LLM endpoint. IT-3 cannot measure its LLM egress as written. Agree whether to expose the same mock through a local HTTP service or explicitly revise the test. Keep the backend identical across compared configurations. |
| INT-02 | High / joint | Network bytes and token counts have different units. A 10% comparison needs a defined mapping, traffic direction, protocol overhead allowance, observation window and workload calibration. Do not claim bytes equal tokens or cost. |
| INT-03 | High / joint | `contract/` lacks the written shared schema and OpenAPI export. Freeze version 1, allowed decision values, signal units, private prefixes, TTLs and result definitions before independent implementation drifts. |
| INT-04 | High / A | A's planned harness uses Locust failure counts for ASR although its attacks mark blocked replies as Locust successes. Its own note acknowledges the problem. Add objective-specific attempt/hit records; exclude setup logins and management calls from attack denominators. |
| INT-05 | High / A | The planned harness loops over C0–C4 labels without restarting/configuring the app or managing sensor/XDP state. Labels alone do not change protection. Record and verify the actual configuration for each run. |
| INT-06 | High / joint | Current `eval/compute_metrics.py` counts all non-allow decisions as false positives without labels. It cannot establish FPR on mixed traffic. Use run-specific benign/attacker labels and report actual benign harm separately from observe-mode hypothetical decisions. Ask A to address this in their track. |
| INT-07 | High / joint | Planned time-to-ban polling starts after the attack finishes and uses a placeholder IP. Define separate times to Redis ban, map insertion, and first attributable XDP drop, collecting events while the attack runs. |
| INT-08 | High / joint | C0 has no WAF decision stream; XDP-dropped requests never reach that stream either. ASR denominators and end-to-end latency require client-side records, including timeouts. Per-IP drop telemetry is needed for attribution. |
| INT-09 | Medium / joint | A's proposed result schema is per config/attack but suggests merging B metrics on config only. Agree run IDs, repetition IDs, workload, seed, IP/account roles and join keys to avoid mixing unrelated measurements. |
| INT-10 | High / joint | Reset script clears only some Redis state. A's proposed evaluation counters, kernel counters/maps, sensor in-memory history and surviving agent state need coordinated reset/readiness checks. Avoid clearing live signals mid-measurement. |
| INT-11 | Medium / joint | Observe-mode `would_*` decisions extend the concept's four-value decision enum. B explicitly proposes them; freeze this extension with A and document consumer behavior before relying on it. |
| INT-12 | Medium / joint | IT-2 says the anomaly score rises, but B uses `score_samples`, where lower means more anomalous. Define the direction precisely, or state that abnormality/strikes increase. |
| INT-13 | High / joint | WAF local buckets alone do not keep the whole app functional during a Redis outage: login sessions and usage accounting also depend on Redis. Define the expected behavior of authenticated requests and telemetry during IT-5. |

## Confirmed findings in Member B's current code

Confirmed means visible in source, not reproduced at runtime.

| ID | Priority | Evidence and action |
|---|---|---|
| B-01 | High | `waf/middleware.py` and bucket/ban helpers propagate Redis failures; there is no local bucket fallback. Implement the required degraded protection and test recovery. Resolve the convention tension between Redis-only Lua math and a Redis-independent fallback explicitly. |
| B-02 | High | Observe mode still executes bucket/ban checks and can return before `features.extract`. It also changes budget/strike state. Collect all intended observations and define shadow decisions without letting early verdicts censor the dataset. |
| B-03 | High | `ChatIn.max_output_tokens` has no lower bound; WAF reservation adds negative output counts, whereas the mock produces at least one token. A sufficiently negative cost can increase bucket balance. Align validation and reservation for valid inputs in the same app across C0–C4. |
| B-04 | High | If ML bans after an LLM reservation, the returned ban verdict loses `reserved` and the denied branch does not refund. Ensure reserved budget is returned whenever generation does not occur; also cover exceptions, cancellation and unsuccessful requests. |
| B-05 | High | `_log` writes the reservation as `llm_tokens_charged`, not observed actual usage after refund. Define and log actual charged usage consistently for evaluation. |
| B-06 | High | ML requested with a missing model silently creates no scorer. Make effective ML state explicit and prevent measured C3/C4 runs from silently behaving like C2. |
| B-07 | Medium | The current overhead timer stops before ban writing, feature recording, decision logging and refund. Treat it as partial decision time until full WAF overhead is measured excluding app/LLM execution. |
| B-08 | Medium | `features.extract` duplicates token estimation instead of using `estimate_tokens`. Route every estimate through the common helper. |
| B-09 | Medium | The per-IP event list retains only 100 events, so 10s/60s request counts saturate during high-rate traffic. Decide how to retain accurate bounded-window statistics. |
| B-10 | Medium | eBPF features do not inspect `updated_ms`; stale values can be used until TTL expiry. Specify freshness and missing-sensor behavior and train/evaluate accordingly. Host-wide egress also affects all clients; it is not per-client attribution. |
| B-11 | Medium | Model scoring is synchronous in the async request path. Measure it and move costly scoring off the event loop as required by project conventions. |
| B-12 | Medium | Training randomly splits adjacent rows with overlapping traffic history. Use separate sessions/runs or an appropriate temporal/group split for credible held-out evaluation; preserve a separate threshold-calibration set. |
| B-13 | Medium | There are no datasets, model artifacts or model evaluation script in the visible tree. `ml/export.py` also hardcodes the default Redis connection and does not preserve stream IDs as columns. Add run identity, timestamps and labels to the collection/export design. |
| B-14 | Medium | `add_strike` uses separate INCR and EXPIRE calls. An interruption between them can leave a strike key without TTL. Make the increment/initial expiry operation atomic. |
| B-15 | Medium | Lua accepts unvalidated cost/capacity/rate. A cost above capacity can never succeed although the code returns a finite retry. Define input validation and permanent-denial behavior, retaining atomic take/refund. |
| B-16 | Medium | `reset_state.sh` can continue after Docker/Redis errors and still print success. Make reset failure observable before relying on reproducibility claims. |
| B-17 | Medium | Only `tests/test_buckets.py` exists. Add meaningful middleware, ban, observe-mode, accounting, concurrency and outage tests using isolated Redis DB 15 where required. |
| B-18 | Medium | `path.startswith(honeypot_paths)` also matches extra suffixes. Specify exact versus descendant honeypot matching so legitimate paths are not accidentally banned. |

Additional behavior to verify during implementation: ASGI body replay and
disconnect handling, malformed payloads, reservation/actual reconciliation on
errors, shared-account contention, allowlist races and logging failures. These
are test targets, not claims of demonstrated vulnerabilities.

The baseline's deliberately weak authentication and unrestricted valid traffic
are intentional experiment behavior. Preserve those properties in C0 while
correcting accounting and invalid-input inconsistencies.

## Member A plan review — concerns to hand off

These findings concern snippets in `docs/member_A_plan.md`; the actual `ebpf/`
and `locust/` implementations are absent from this checkout. Do not describe them
as tested defects in implemented code. Verify kernel/tool details against official
documentation and the target VM before implementation.

- **Sensor hook:** the accept snippet reads a socket argument from an entry
  probe. Review the target function signature and whether the accepted socket
  must be obtained at return. Confirm correct source address and app/port filtering.
- **Signal semantics:** `syn_rate_10s` is copied from accepted connections;
  failed connections and input bytes are zero placeholders. Publish measured
  quantities or explicitly mark them unavailable; define whether `*_rate_10s`
  means a window count or a per-second rate.
- **Keep-alive:** many HTTP requests may reuse one connection. IT-2 needs a
  connection-churn scenario rather than assuming every scraping request adds a
  connection. Preserve realistic keep-alive in the other experiments.
- **Exec attribution:** the snippet checks process names for system-wide events,
  without demonstrating that the app caused them. Define app PID/cgroup scope,
  allowlisted behavior and window/reset semantics before calling events unexpected.
- **XDP expiry:** map values contain no expiry, and Redis errors are unhandled.
  This does not implement the promised behavior of retaining entries only until
  their expiry when Redis fails. Agree an expiry/recovery design.
- **Allowlist updates:** reconciliation skips allowlisted IPs when inserting,
  but does not remove a currently mapped IP merely because it was allowlisted.
  Test dynamic allowlist changes and never retain a protected IP in the drop map.
- **XDP telemetry/lifecycle:** the snippet has only a total counter, no publishing
  to `p20:xdp:drops`, no per-IP counters and no explicit detach cleanup. Implement
  trustworthy concurrent counters and lifecycle management in A's track.
- **XDP attachment mode:** the prose asserts generic/SKB mode, but the snippet
  passes flags 0. Explicitly select/inspect the mode and record the actual interface
  and mode. Verify namespace traffic traverses the attachment point.
- **Locust startup/imports:** scraping and benign namespace commands omit
  `--host`; scraping defines no host. The local folder `locust/` plus imports
  `locust.common` also need a real startup check against the installed package.
- **DoW setup:** many simulated users log into `user1` at startup, which can
  exhaust login budgets before `/chat` is exercised. Distinguish credential-abuse
  rejection from token-budget enforcement; include repeated valid, under-cap chat
  requests so C2's token bucket is tested rather than only its output cap.
- **Honeypot coverage:** shown attack scripts do not hit a honeypot. Add an explicit
  decoy-hit scenario for IT-1 instead of claiming ordinary scraping proves auto-ban.
- **Seeds:** credential generation and traffic snippets use randomness without
  visible seeding. Record seeds, datasets and workload parameters; concurrency
  means fixed seeds alone do not guarantee identical timings.
- **BCC installation:** the plan's permissive pip command can conceal failures.
  Verify the intended system BCC bindings and interpreter explicitly; do not run
  setup commands from the attachment without checking the environment.

## Required handoffs and decisions

| Handoff | Owner | Required artifact / decision | Status |
|---|---|---|---|
| H1 | B → A | OpenAPI, demo accounts, usage header meanings, baseline startup | App source exists; export and runtime verification pending |
| H2 | A → B | Multi-IP benign generator, recorded data, run-specific labels | Not available in checkout |
| H3 | A → B | Three attack scripts and baseline objective records | Not available in checkout |
| H4 | B + A | Versioned ban/signal contract, honeypot matching, failure rules | Plans largely agree; written contract pending |
| H5 | B → A | Decision stream, actual token fields and timing semantics | Starter exists; corrections above pending |
| H6 | Joint | Results schema, success definitions, run IDs, reset/readiness | Pending |
| IT-3 design | Joint | Network mock decision and calibrated byte/token comparison | Pending |
| ML policy | Joint | Threshold/FPR targets and whether repeated ML strikes alone may ban | Plans say budgets/honeypot stay primary, but starter can ban on repeated ML anomalies; clarify |

Do not force ASR to 100% on baseline credential stuffing: the synthetic dataset
intentionally contains mostly wrong credentials. Report the observed request-level
success rate and, if useful, unique accounts compromised. For scraping, additionally
report unique products/pages extracted; repeated successful pages are not new data.
For DoW, report actual tokens and simulated cost as well as successful requests.
Missing data and no observed ban/drop should be reported explicitly, not as zero.

## Implementation sequence for Member B

1. **B0/B1 — environment and honest baseline:** inspect the existing environment,
   verify Redis, run isolated existing tests, smoke-test all routes and accounting,
   export OpenAPI, and document reproducible startup. Reset before manual runs.
2. **Contract checkpoint:** write the shared schema and readiness/reset protocol;
   take INT-01/02 and metric definitions to A before changing shared behavior.
3. **B2/B3 — C2:** correct accounting and validation, atomic operations, bans,
   observe behavior and Redis degradation. Add targeted tests and compare A's
   attacks on C0/C2. Do not claim attack validation until their scripts exist.
4. **B4 — C1 then C3:** collect representative labeled multi-IP traffic, train only
   on benign training data, calibrate thresholds, evaluate on separate runs and
   report precision/recall/FPR/scoring time. Never train on fabricated eBPF zeros
   and present the result as a real eBPF-augmented model.
5. **C4:** train with real sensor data; run IT-1 through IT-6 jointly, including
   missing/stale signals, Redis failure, map expiry and benign traffic.
6. **B5/B6:** repeat matched workloads at least three times, record latency
   percentiles, full WAF overhead, CPU/memory and model time, then build slides
   and rehearse. Verify official security mappings/citations before publication.

## Work log

### 2026-11-16 — initial concept/B review (earlier in this chat)

- Read the concept, Member B plan, repository instructions and starter source.
- Explained B's ownership and staged milestones to the user.
- Noted that the standalone A plan was missing at that time.
- Made no implementation changes or runtime claims.

### 2026-11-16 — combined A/B review and persistent journal

User request: review both plans, create a Markdown file with all current remarks,
and record future work steps here as persistent project context.

Completed:

1. Read `/home/vboxuser/Downloads/member_A_plan.md` in full.
2. Compared ownership, Redis fields/TTLs, configs, handoffs and integration tests
   with the concept and Member B plan reviewed earlier in the same chat.
3. Re-read the existing app, WAF, ML, token helper, reset script, test and metrics
   source; inventoried visible project files using `rg --files`.
4. Copied A's plan unchanged to `docs/member_A_plan.md` for repository context.
5. Created this journal with evidence-qualified findings and next steps.
6. Checked the saved journal and compared the copied plan against its source.

Files added: `docs/member_A_plan.md`, `docs/PROJECT_JOURNAL.md`.
Application, ML, attack, kernel and evaluation code changes: none.
Tests, attacks, training, Redis reset and service changes: not run for this review.
Documentation checks: journal exists and is readable; copied A plan matches source.

Next action: begin B0/B1 environment and baseline verification. Keep unresolved
shared design decisions visible while completing independent baseline work.

### 2026-11-16 — consolidated execution plan

User request: both members agree; choose and write the best organized plan.

Completed:

1. Re-read the journal and repository instructions; consolidated the concept and
   both previously reviewed member plans into `docs/MASTER_PLAN.md`.
2. Settled the local HTTP mock, calibrated traffic cross-check, corroborated ML
   policy, complete observe-mode collection, bounded outage/recovery behavior and
   run-based evaluation definitions. Preserved C0–C4 meanings and ownership.
3. Added `contract/redis_schema.md` as the operational version 2 specification,
   explicitly covering availability metadata, correlation and shadow decisions.
   This flags changes to both tracks via notices in both member plans.
4. Added coordination notices to the original plans; corrected plan paths in
   AGENTS.md and added the journal/master-plan reading workflow and the explicit
   local-bucket fallback exception required by the agreed outage behavior.
5. Checked local Markdown links, required sections, config flag names and document
   presence. One initial patch failed to match a context line; no file changed
   from that attempt, and a corrected patch applied successfully.

Design status: journal INT-01–13 and B-01–18 now have a planned disposition in
master-plan section 10. These are not closed implementation findings.
Runtime status: tests, service operations, attacks, training and kernel checks
were not run; no performance/security outcomes are claimed.
Teammate implementation status: `ebpf/`, `locust/`, `eval/` remain untouched.
Next action: master-plan G0 and B0/B1 environment/baseline verification.

### 2026-11-16 — visual scope and B0/B1 started

User authorized adding the visual app/dashboard, starting implementation, testing
each step and maintaining this journal.

- Added visual scope, security boundary, staged delivery and browser checks to
  master plan v1.1. No visual implementation yet.
- Re-read instructions, master plan, journal, both member-plan summaries and source.
- Environment: system Python 3.10.12; existing `.venv` Python 3.11.18 is suitable.
  `.venv/bin/python -m pip check` reports no broken requirements. Dependencies are
  installed; no reinstall/replacement was needed. Docker is absent; system Redis
  tools and an existing Redis service are present.
- Initial Redis and pytest checks failed inside the sandbox because socket access
  is restricted. An approved `redis-cli` check outside the sandbox returned PONG.
  The initial pytest failure was connectivity, not a demonstrated bucket defect.
- The initial pytest run also reported an unset async fixture loop-scope warning;
  make the intended function scope explicit when adding integration fixtures.
- Existing test rerun with local socket access is in progress. Next: reliable
  scoped reset, baseline smoke tests, HTTP mock and OpenAPI handoff.

### 2026-11-16 — B0/B1 first implementation and verification

Completed steps:

1. **Visual planning:** master plan v1.1 now assigns B a demo page (login,
   products and chat) and a read-only management dashboard. Added management-IP
   restrictions, real/missing telemetry states, staged delivery and browser QA.
   Both original plans link to the added scope. No custom interface is built yet.
2. **Initial test:** reran `.venv/bin/python -m pytest -q` with permitted local
   socket access. Existing bucket test passed (1 test, 2.19s). Redis DB 15 only.
3. **Reset:** replaced the Docker-only shell implementation with a fail-fast
   wrapper plus `scripts/reset_state.py`, honoring REDIS_URL and deleting only
   documented P20 runtime keys. Preserves allowlist, schema, unknown and unrelated
   keys. Explicitly states it cannot reset process/kernel state. Reset success
   and failure behavior were tested using scratch DB 15 and a closed local port.
4. **Network mock:** added `app/llm_service.py` exposing `/complete` and `/health`.
   It uses the existing synthetic estimator/pricing/output cap. The target now
   calls this backend through a lifespan-managed asynchronous HTTP client, with
   no automatic generation retry. This supplies a real network path for A's
   future sensor; no eBPF measurement or IT-3 calibration has been performed.
5. **API correctness:** added shared request/response schemas and environment
   settings. Positive strict integer output counts are required in API and mock;
   zero, negative, boolean, float and string values are rejected. The same API
   is used in every mode; C0 valid requests remain unlimited. Usage counters now
   include requests/input/output/cost for both account and total.
6. **Lifecycle/status:** Redis and HTTP clients are opened/closed through FastAPI
   lifespan. Added `/health` for Redis/mock connectivity and mode. Session-store,
   backend and usage-store failures have explicit HTTP errors. This is not the
   later full cached-auth/local-accounting/WAF-fallback implementation. Health
   does not yet verify model loading or kernel readiness.
7. **Tests:** added real-HTTP-mock integration fixtures with a reserved ephemeral
   loopback socket; each Redis fixture flushes scratch DB 15 and cleans up. Tests
   cover 1,000 baseline invalid login attempts without throttling, a full 5,000
   product crawl, repeated 32,000-token chat, exact usage/cost reconciliation,
   session validity/expiry, invalid output, missing/invalid/timed-out backend,
   readiness, OpenAPI and scoped reset. Explicit async fixture loop scope removes
   the previous deprecation warning. No WAF module was changed.
8. **Test result:** expanded suite passed 17/17 (6.96s). Final rerun after the
   conftest-import cleanup also passed; machine-readable evidence is saved in
   `docs/evidence/b0_b1_tests.xml`.
9. **Real network smoke:** ran owned API and mock Uvicorn subprocesses on reserved
   ephemeral loopback ports, with all WAF flags off and Redis DB 15. Ran
   `bash scripts/reset_state.sh` before the check and after stopping both processes.
   `scripts/smoke_baseline.py` verified health, login, products, chat, usage delta,
   negative-output rejection and `/docs`/OpenAPI. All checks passed. Temporary
   processes stopped; 3 created runtime keys were removed. No DB 0 reset occurred.
10. **Handoff:** exported `contract/openapi.json`; wrote `contract/api_handoff.md`
    with accounts, routes, headers, mock port, failure semantics and pending A
    dependencies. Added README startup/reset/test instructions and `.gitignore`.
    Target startup uses `--no-proxy-headers` to preserve connection identity.
11. **Documentation/evidence checks:** `bash -n scripts/reset_state.sh` passed.
    Local Markdown links and fences, expected OpenAPI paths, and sanitized smoke
    report were checked. Dependency versions/Python are recorded in
    `docs/evidence/b0_b1_environment.json`. No bearer session or password from a
    runtime response was saved in test/smoke evidence.

Useful commands:

```bash
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q --junitxml=docs/evidence/b0_b1_tests.xml
bash -n scripts/reset_state.sh
# With an owned C0 API/mock running, reset the selected development Redis first:
REDIS_URL=redis://127.0.0.1:6379/0 bash scripts/reset_state.sh
.venv/bin/python scripts/smoke_baseline.py --output docs/evidence/b0_b1_smoke.json
```

The stored smoke report used temporary ports which are now closed. README contains
the repeatable 8000/8001 startup procedure. The reset command above clears sessions;
stop traffic before executing it. Tests require database 15 exclusively.

Evidence:

- [Functional smoke report](evidence/b0_b1_smoke.json)
- [Test report](evidence/b0_b1_tests.xml)
- [Environment snapshot](evidence/b0_b1_environment.json)
- [API contract](../contract/openapi.json)

Finding status: B-03's invalid-output validation is corrected and tested; B-16's
Redis-reset failure reporting is corrected and tested. INT-01's HTTP backend is
implemented, but real eBPF observation/IT-3 remain pending. B-17 test coverage has
started; WAF/bans/outage tests remain required with their implementation. Other
previously identified middleware/ML issues remain open.

Implementation notes: an initial combined delete/add patch for the same file was
rejected by patch validation without applying changes; corrected patches applied.
No teammate-owned code, model, signal key or shared TTL was changed. No Docker
installation/service replacement, kernel modification, model training or attack
script execution occurred.

Gate status: B0 environment/basic Redis testing verified. B1 baseline functional
checks and OpenAPI are ready for development handoff. G0/G1 as joint acceptance
gates remain partial: A's network namespaces, attack scripts, sensor and objective
logs are absent here. No ASR, defense effectiveness, final benchmark or complete
failure-resilience claim is made.

Next work: build the demo interface on the verified API, then the basic restricted
dashboard status view. Connect real WAF/ML/kernel telemetry as those components
are implemented, test each addition and keep advancing C2 independently of A's
pending traffic handoff. Consult the Sites skill before beginning website UI work.

### 2026-11-16 — demo UI and restricted dashboard, before integration

User request: implement the visual milestone and stop before the integration
point. Scope was the demo application and management dashboard on the verified
baseline. No Person A component was connected, executed or edited. This session
does not claim that all B2–B4 defenses or joint acceptance gates are complete.

Completed steps:

1. Read the Sites skill and used its local-only workflow in the existing FastAPI
   checkout. No hosted Site was created or published. Read browser QA, screenshots
   and troubleshooting guidance as needed.
2. Added `app/templates/index.html` with login, catalogue pagination, mock chat,
   response text, input/output usage and clearly labeled simulated cost. Added
   local CSS/JS under `app/static/`; no frontend build or external assets required.
3. Added the read-only `/dashboard` page and `/dashboard/data` through `app/web.py`.
   The snapshot reads dependency health, actual accounted chat usage, the latest
   20 schema-v2-marked B decision records and WAF-written ban TTLs. It scans at
   most 200 ban keys for display, batches value/TTL reads, labels truncation and
   never reads A's signal hashes, XDP maps or attack-evaluation records.
4. Restricted both dashboard HTML and data by actual ASGI source address:
   loopback or exact Redis management allowlist entry. Forwarded headers do not
   grant access. Unknown nonlocal callers are denied if Redis is unreachable.
   Dashboard HTML is stored outside the public static-assets mount, preventing
   an alternate unprotected `/assets/dashboard.html` path.
5. Added CSP/no-store/nosniff headers for HTML and no-store for snapshot data.
   UI renders response/telemetry strings with textContent, not innerHTML. Session
   bearer stays in page memory only. Added `POST /logout` to revoke the actual
   server session. No management writes, attack generator or reset controls added.
6. Dashboard refresh is manual by default, with optional five-second polling
   paused while the tab is hidden. Missing/stale/unverified state is labeled;
   no fake kernel counters, ASR, detection rates or enabled-model claims appear.
   Corrupt/non-finite usage is unavailable rather than fabricated zero.
7. Added `scripts/run_demo.py`: launches owned API/mock subprocesses on reserved
   loopback ports with C0 flags and `--no-proxy-headers`, waits for dependencies,
   and stops both on Ctrl+C. It fails on occupied ports and never automatically
   resets data or replaces existing services. README contains the one-command
   launch procedure and access/polling/session limits.
8. Added `tests/test_web.py` covering public app/assets, protected HTML/data and
   redirect variants, spoofed headers, loopback/allowlisted management access,
   real counters, redaction, legacy telemetry, corrupt counters, Redis outage,
   read-only behavior and logout revocation. The existing baseline tests remain.
9. First expanded suite: 26/26 passed (7.57s). After corruption/read-only cases and
   error-state fixes, final suite: **31/31 passed (7.46s)**. All Redis integration
   tests used scratch DB 15. Final report: `docs/evidence/ui_tests.xml`.
10. Browser QA on owned C0 API/mock at 8765/8766: invalid login showed the intended
    error; valid login enabled chat; one real HTTP mock call produced 13 input
    tokens, 128 output tokens and simulated cost $0.001959. Next catalogue page
    showed Products 6–10. Sign out confirmed server revocation. Dashboard reflected
    that actual usage, connected Redis/mock, C0 protection off and disconnected
    integration. Manual/automatic refresh controls worked; polling was turned off.
11. Responsive QA at a 390×844 viewport showed stacked cards and no page-level
    horizontal overflow (document width 375, viewport 390). Inspected both mobile
    pages and saved four screenshots. Restored the default browser viewport.
    Browser console check returned no errors on the checked demo page.
12. Visual inspection caught a font shorthand typo; corrected it, reloaded and
    confirmed computed sans-serif typography. An offscreen pagination click from
    the browser helper failed; scrolling and the fresh accessibility button
    reference succeeded. No application pagination defect was observed.
13. `node --check` was unavailable because Node is not installed. No dependency
    was installed solely for it; actual browser execution verified the JavaScript
    interaction paths. A documentation patch initially failed context validation
    without changing files and was reapplied correctly.
14. The first temporary preview ended between QA and a later navigation. Reopened
    the current build in a retained terminal. The old browser error tab could not
    navigate due to its data-URL policy state; a fresh tab in the same browser
    successfully verified the final dashboard and connected dependencies. That
    clean snapshot correctly showed zero usage after the scratch reset.
15. Regenerated `contract/openapi.json` and updated the API handoff/README for the
    new logout and management routes. No existing target route was removed.
    Final preview services were stopped and scratch Redis runtime state cleaned.

Evidence (screenshots show synthetic development data, not benchmark results):

- [Desktop demo](evidence/demo_desktop.jpg)
- [Desktop dashboard](evidence/dashboard_desktop.jpg)
- [Mobile demo](evidence/demo_mobile.jpg)
- [Mobile dashboard](evidence/dashboard_mobile.jpg)
- [31-test report](evidence/ui_tests.xml)

Useful commands:

```bash
# Run from the repository root, with Redis already available:
.venv/bin/python scripts/run_demo.py
# Open http://127.0.0.1:8000/ and http://127.0.0.1:8000/dashboard
# Ctrl+C shuts down both owned services.
.venv/bin/python -m pytest -q --junitxml=docs/evidence/ui_tests.xml
```

Stop boundary: no eBPF loading, namespace changes, XDP synchronization, external
deployment, trained-model integration, A attack execution or final evaluation.
WAF middleware, buckets, bans and ML source were not changed in this UI milestone.
Their outstanding findings from the initial review remain open. The dashboard's
schema check is a display gate, not certification of WAF correctness.

Next work, only when requested: advance B2/B3 application defenses and their tests,
then real-data ML preparation. Joint integration still requires A's artifacts;
do not infer readiness from the presence of a polished interface.

### 2026-11-16 — independent application defenses in progress

User authorized continuing B-owned work before integration and requested a full
test at the end. Re-read current instructions, plans, journal and app/WAF/ML code.

Implementation underway:

- Replaced import-time policy globals with validated per-application Config.
- Added atomic Redis budgets plus locked monotonic local fallback and conservative
  reconnect limits; parameter validation rejects impossible costs.
- Added atomic ban/pubsub and strike TTL logic, precise honeypot boundaries,
  allowlist checks, typed strikes and expiring local ban snapshots/reconciliation.
- Reworked ASGI decisions, bounded body inspection/replay, exact generation-state
  accounting/refunds, complete non-enforcing C1 collection and schema-v2 output.
- Added bounded cached sessions and local outage accounting/events. Redis failures
  no longer automatically turn known completed generations into lost usage or retries.
- Replaced truncated 100-event features with bounded 60s windows and saturation
  flags using the common token estimator. No kernel data is read; C4 startup is
  explicitly rejected until integration is implemented.
- Prepared grouped benign-only model training, independent labeled evaluation and
  explicit model manifest loading; no real data/model artifact has been generated.
- Added regression/concurrency/outage/observe-mode tests on Redis DB 15. Full
  suite is being run and failures will be resolved before completion claims.

Status: active implementation, not a passed acceptance gate. No Person A source
or running system has been changed. Final test/evidence entry will follow.

### 2026-11-16 — independent defenses completed and full available test run

Scope: continue Member B-owned work before integration and run a full test at the
end. Implementation is independent of A's missing traffic/kernel artifacts. This
entry completes the in-progress entry above; old review findings remain as history.

Implemented:

1. `waf/config.py`: per-app validated policy, strict environment flags, shared
   budget definitions, run ID/model path and bounded caches/history. No import-time
   CFG instance remains. App and WAF mode/Redis URL must agree.
2. `waf/buckets.py`: atomic server-time Lua take/refund; finite positive parameter
   validation; explicit rejection when cost can never fit capacity; capped refunds.
   Locked local monotonic mirrors protect during Redis errors. Dirty balances
   reconcile by minimum on recovery; unknown balances start empty. Evicted dirty
   history is treated conservatively, not as a free full bucket.
3. `waf/bans.py`: precise decoy matching; atomic allowlist-aware ban write/pubsub;
   typed atomic strike counters and expiry. Local strike updates are locked;
   outage strike counts survive reconnect without extending their window. Cached
   bans expire locally; pending WAF bans reconcile with remaining lifetime, bounded
   by the original deadline. All incoming contract ban reasons use the same read
   behavior; this does not constitute running A's producer.
4. `waf/state.py`: bounded snapshots, cached session deadlines that do not extend
   Redis expiry, local logout revocation tombstones, local outage accounting/events,
   and nonfatal telemetry. Redis command retry is disabled to avoid silently
   repeating mutable operations after uncertain transport failure. No automatic
   merge/double-charge of uncertain Redis commits occurs.
5. `waf/middleware.py`: enforce/observe state separation, bounded ASGI body prefix
   inspection with original chunk replay, disconnect handling, request IDs,
   account/IP/request/token policy, precise strikes/ban verdicts, and full known
   reservation cleanup. Decisions preserve actual charged usage separately from
   reserve/refund. Unknown generation after timeout/invalid backend response retains
   its reservation conservatively. Duplicate authorization headers use the same
   first-value interpretation as FastAPI, preventing mismatched budget/accounting
   identities. Scoring runs off the event loop.
6. C1 collects intended samples even when a shadow verdict would deny. It writes
   neither real budgets/strikes nor real bans. Oversized input gets a bounded,
   explicitly truncated feature view but is replayed to the baseline API in full.
   Shadow state lives under `p20:shadow:*`.
7. `waf/features.py`: common token estimator; 60s Redis histories rather than a
   silently truncated 100-event list; configurable 10,000-event bound with explicit
   saturation; local history source on outage. No eBPF feature reader is connected.
8. API: shared runtime/cache for WAF and app authentication, explicit dependency
   health/control flags, exact usage scope for middleware finalization and
   `X-Usage-Store` on chat responses. Existing cached users can continue during a
   Redis outage when local budgets admit them; admitted new session writes fail
   explicitly. Revoked/expired local sessions are not resurrected.
9. Redis schema: C1/C2 initialize a missing version marker to 2; mismatches fail
   startup instead of being silently accepted. A startup Redis outage is recorded
   locally and does not disable local protection. The shared field names/TTLs
   remain those in schema v2; no kernel interface was secretly redefined.
10. ML: grouped benign-run fitting/calibration, seed 42, feature/version/dataset
    manifests, compatible-model loader, off-thread scoring, and held-out labeled
    evaluation with overlap rejection. Lower score means more anomalous. Repeated
    ML anomalies require an existing budget strike before banning; anomaly-only
    traffic is not auto-banned. Augmented/kernel corroboration is not enabled.
11. Export tooling retains stream IDs, run/request identity and explicit labels;
    unknown labels cannot be used as benign training data. C3 requires a real
    compatible saved model; absent/incompatible models fail explicitly. C4 and
    `--set ebpf` explicitly report integration pending. **No production model was
    trained or swapped** because no realistic CSV dataset exists in this checkout.
12. Management: bounded `/dashboard/evidence` exports full WAF timing spans,
    outage records/totals and drop/eviction counters without session tokens or
    prompts. Both JSON management endpoints remain connection-IP protected.
    Dashboard displays real current decisions and application enforcement, while
    clearly retaining the pre-kernel-integration boundary. Polling defaults off.
13. `scripts/run_demo.py --mode enforce` launches C2; `--mode observe` launches C1;
    default remains C0. It keeps ML/kernel disabled and owns only its processes.
    Updated README, OpenAPI, API handoff, master-plan progress and both plan notices.

Testing progression and corrections:

- First expanded suite: 47/48 passed. The one failing expectation attempted a new
  account during an outage: the unknown local account budget correctly denied it
  before persistence. The test was corrected to use an admitted, previously known
  account to exercise the required session-store 503. No fail-open change was made.
- Subsequent suites passed 52, 54, 58 and 61 tests as model-tooling, real outages,
  header/cancellation, recovery and schema cases were added.
- **Final full suite: 64/64 passed in 10.91s.** Saved JUnit report includes baseline,
  UI/access control, reset, atomic concurrency, actual/partial/unused refund,
  cancellation, output/token policies, honeypot/pubsub/TTL, cross-IP account limits,
  complete observation, outage/recovery, corrupt state and model-tooling checks.
- Real-outage tests start a disposable Redis on an ephemeral loopback port and
  use its DB 15. They terminate/restart only that owned process, proving cached
  authentication, local charge/ban behavior, expiry and recovery. The existing
  Redis service was not stopped or reconfigured. Other mutable Redis tests use
  the designated main-service scratch DB 15, flushed per test.
- ML tests train small deterministic synthetic fixtures only into pytest temporary
  paths. They validate manifests, splits, metric arithmetic, reproducibility and
  application model loading. These are not realistic detector performance numbers.
  Before/after real precision/recall/FPR: unavailable, because no prior or new
  production model/data exists. Do not present unit-fixture scores as project results.
- **12/12 real-HTTP developer probes passed twice**, including a rerun on the final
  code. Separate owned API processes tested C0/C1/C2 login bursts, catalogue bursts,
  large-output policy and decoy behavior against the actual HTTP mock. They reset
  scratch runtime state and restart per workload. C0 processed abuse; C2 throttled/
  blocked it; C1 forwarded with matching feature/decision counts and no real bans.
  This is not A's Locust attack evaluation, not final ASR and not realistic benign FPR.
- Browser C2 check: synthetic login succeeded; request for 32,000 output tokens
  showed `max_output_exceeds_policy`; subsequent 64-token request succeeded with
  9 input tokens, 64 output tokens and simulated $0.000987. Logout revoked the
  session. Dashboard showed those real allow/block decisions, connected Redis/mock,
  application enforcement, and disconnected ML/kernel. Saved screenshot/evidence.
- Python compilation and train/evaluate/export CLI help entry points passed.
  Updated OpenAPI and documentation/evidence checks were performed. Patch-context
  validation rejected a few draft edits without applying them; corrected patches
  were applied. No runtime test failures remain in the final suite.

Evidence and commands:

- [Full test report](evidence/application_defenses_tests.xml)
- [Real HTTP development checks](evidence/application_http_checks.json)
- [C2 dashboard screenshot](evidence/c2_dashboard.jpg)
- [C2 bounded process-local evidence](evidence/c2_local_evidence.json)
- [Independent status and source hashes](evidence/independent_status.json)

```bash
.venv/bin/python -m pytest -q --junitxml=docs/evidence/application_defenses_tests.xml
.venv/bin/python scripts/check_application.py
.venv/bin/python -m compileall -q app waf ml scripts tests
.venv/bin/python scripts/run_demo.py --mode enforce
```

Final cleanup: all test/probe/preview-owned app, mock and disposable Redis processes
were stopped; browser session signed out; 7 final scratch runtime keys were reset.
DB 0 was not reset, and teammate-owned `ebpf/`, `locust/`, `eval/` remain untouched.
No external deployment, credentials, real paid LLM, production model, or trained
augmented detector was introduced.

Resolved independently: B-01–09, B-11/12, B-14–16 and B-18 have implementations and
targeted checks (B-03/B-16 began in earlier work). B-13/B-17 are partially complete:
tooling/tests exist, but real data, detector metrics and A's attack validation are
still absent. B-10 and the C4 signal/expiry/model path await actual integration.
The WAF's prepared C3 path is not a claim of a production-ready trained detector.

Remaining gates and limitations:

- A must supply the three Locust attacks plus realistic multi-IP benign traffic,
  per-run IP/account labels and objective logs. Then collect multiple C1 runs,
  train/calibrate a base model and report independent precision/recall/FPR/time.
- Actual sensor signals, model freshness/fallback, augmented training, XDP and
  IT-1–6 joint runs remain pending. C4 startup is intentionally blocked for now.
- Final repeated ASR/latency/CPU-memory results and data-dependent slides need the
  matched real workloads. Available dev timings are not a final benchmark.
- Local fallback is one-worker and bounded; process restart/identity churn can lose
  local context. Unknown bucket balances stay conservative. Redis network blackholes
  can incur configured socket timeouts; tests cover service shutdown/refusal, not
  every possible network-failure latency. Unknown in-flight generation/commit can
  retain budget or need separate accounting reconciliation; no blind retries occur.
- Continue logging every further implementation/test session here. Next useful
  handoff is A's traffic and labels; no unsupported integration claim should be made.

### 2026-11-16 — updated Member B progress checklist

User requested marking their plan's checklist to track their current position.

- Updated `member_B_plan.md` section 13 against the saved 64-test report, 12 HTTP
  checks, independent status and previous work log.
- Checked B0 and independent B2/B3 implementation. Kept B1/H1, B4, the complete
  bridge deliverable and reproduction item partial; did not imply delivery to A,
  Git commits, trained production models or joint tests had occurred.
- Added completed visual/outage work, links to evidence and ordered next actions.
- Left final measurements, slides/video, full integration and oral readiness open.
- Documentation-only change: verified evidence counts and local links; no services
  started, no application changes and no unnecessary test rerun.

Next action: share the prepared handoff artifacts with A and obtain their traffic
scripts/labels. No message was sent automatically.

### 2026-11-16 — prepared the updated Member A plan for handoff

User asked whether A's plan needed changes before sending it. Reviewed the plan
against the implemented API handoff, schema v2 and current independent status.

- Added a prominent current-handoff section to `docs/member_A_plan.md`, stating
  B's implemented components, the immediate attack/benign/label deliverables and
  the fact that production ML/C4 are not ready yet.
- Listed required evaluation corrections: objective-based ASR, real config switching,
  run-key joins, labeled FPR, concurrent event capture, accounting/timing meanings,
  coordinated resets and distinct token-budget/honeypot/churn experiments.
- Listed required sensor/XDP design checks: v2 availability/units, scoped attribution,
  HTTP mock traffic, calibrated byte/token comparison, map expiry, reconciliation,
  dynamic allowlist handling and real per-IP telemetry.
- Kept old examples explicitly subordinate; corrected the old config-only merge
  instruction and unverified XDP-mode claim. No kernel function/tooling assertion
  was presented as verified; A must validate those details on the target VM.
- Added links to the files that must accompany the plan. No message or file was
  sent to A, and no teammate-owned implementation was edited.
- Documentation-only checks: local links/fences and required handoff topics.
  Runtime tests were not rerun because application code did not change.

Next action: user shares the updated plan with the linked contracts/master plan;
A supplies traffic scripts and run labels before full kernel integration.

### 2026-11-16 — connected walletguard GitHub repository

User explicitly requested linking and pushing this project to
`https://github.com/AhMeD-KhaTmi/walletguard.git`.

- The workspace had an empty `.git` directory, not a usable Git repository.
- `git ls-remote --symref` reached the remote and returned no existing refs;
  there was no remote history to overwrite or merge.
- Initialized branch `main` and added `origin` with the user-provided URL.
- No global identity was configured. Set repository-local name `AhMeD-KhaTmi`
  and email `AhMeD-KhaTmi@users.noreply.github.com`; global settings were untouched.
- Added ignores for local assistant/cloud configuration directories alongside
  virtualenv, caches and `.env` files. Checked source/evidence for common real
  credential/private-key patterns; none were found. Synthetic demo accounts remain.
- Preparing the initial commit with code, plans, contracts and saved test evidence.
  Push verification is recorded separately once GitHub confirms it.
- No application code changed; existing 64-test and 12-probe evidence is retained.

### 2026-11-16 — initial commit ready; GitHub push awaits authentication

- Created initial commit `b7a83ab` on `main`: application/WAF, UI, ML tooling,
  contracts, plans and independent test evidence (64 files). Whitespace check
  passed after removing an extra blank line at the end of requirements.txt;
  dependency entries and application behavior were unchanged.
- Confirmed virtualenv, caches, .env and local configuration directories were not
  staged. No force push, remote overwrite or branch deletion was attempted.
- `git push -u origin main` failed with: `could not read Username for
  'https://github.com': No such device or address`. This environment has no
  configured GitHub HTTPS credentials. The remote has not received this commit.
- Checked the plugin directory: GitHub is available but not connected; suggested
  its connection. The user must authenticate through a secure GitHub flow before
  an authenticated push can complete. Never request a token pasted into the chat.
- Project is linked locally to the requested origin and remains committed locally.
  Record successful remote verification in a later entry after authentication.

Next action: connect GitHub or configure Git HTTPS/SSH authentication, then run
`git push -u origin main` and verify local/remote branch heads match.

### 2026-11-16 — authenticated GitHub publication resumed

- User connected GitHub; the connected account is AhMeD-KhaTmi and has push access
  to the requested public walletguard repository. The repository was still empty.
- Retrying command-line HTTPS push still lacked a Git credential helper, so used
  the authenticated GitHub repository tools instead of requesting a pasted token.
- Initialized remote main with the current README, commit
  `ed31f81b6a2c25199f9a33e9b580edf69b01e6fa`.
- Uploading all 64 reviewed tracked files with their original executable modes.
  Local initial history will be preserved on a backup branch before main is
  aligned to the verified GitHub history. No force push or remote overwrite is used.
- Final publication verification will be recorded after the remote head and file
  tree have been checked. Existing application test evidence remains unchanged.

### 2026-11-16 — README team credit and interrupted upload recovery

- User requested adding Member A's email to the README. Added a Team table with
  B's GitHub identity and A's Attack & Kernel responsibilities/contact:
  `amantounsi@gmail.com`. This is README credit, not a repository invitation.
- A large screenshot read was truncated during blob upload; hash verification
  rejected it before any full-project tree was published. Switched to bounded
  reads. The turn was interrupted during that recovery, so publication is being
  resumed after checking the actual remote branch rather than assuming success.
- The remote bootstrap README commit remains the baseline for the complete tree.
  Text files can be submitted directly in the Git tree; binary files are uploaded
  with bounded reads and exact hash checks. No credentials or local configuration
  are included. Original local commits will remain on a backup branch.

### 2026-11-16 — full project published to walletguard

- Published all 64 reviewed files, including the README Team section with Member A
  and `amantounsi@gmail.com`, through the authenticated GitHub connection.
- Verified the complete GitHub tree SHA exactly matches the local committed tree:
  `57dada3909cfdd2989649ffbce9a23fdca749ab1`. Binary files were uploaded from bounded
  reads and individually verified against their Git blob hashes.
- Created project commit `fa16bbddb6a868829b31d26bc08af77974b17f5d` and advanced
  remote `main` without force from the known README bootstrap. `git ls-remote`
  confirmed that exact published head.
- Repository: `https://github.com/AhMeD-KhaTmi/walletguard`.
- This follow-up documentation records the verified publication and updates the
  checklist's commit status. Original local history is retained on
  `local-initial-history`; local `main` is aligned to track the GitHub branch.
- No runtime code changed in this publishing task. Existing 64-test/12-probe
  evidence remains valid; local caches, environments, .env and assistant/cloud
  configuration were excluded. No repository invitation or email message was sent.
- Command-line HTTPS Git still needs its own credential setup for future direct
  pushes; the connected GitHub tools successfully published this project without
  exposing or requesting tokens. Public fetch and remote verification work normally.

### 2026-11-16 — created Member A's AI-agent launch guide

- User requested a Markdown file explaining exactly what A's agent should read
  and push for B to review before integration.
- Added `docs/MEMBER_A_AGENT_HANDOFF.md` with the human's Member A launch prompt,
  exact reading order, ownership boundaries, current readiness, first traffic/data
  PR checklist, later kernel checklist, measurement rules and branch/PR workflow.
- Explicitly addressed the root AGENTS.md's Member B perspective: A's human should
  authorize their own track in the agent prompt; shared rules/B ownership remain.
- Prioritized attack scripts, multi-IP benign traffic and run labels before XDP,
  and required truthful test evidence plus independent train/calibration/test runs.
- Linked the guide from README. No application or teammate implementation changed;
  no invitation, message, integration or runtime test was performed by this edit.
- Checked local links, Markdown fences and required handoff topics. Existing
  runtime results are unchanged; documentation does not require rerunning them.

Publication: include the guide, README link and this journal entry in a
documentation-only GitHub update; verify the remote tree matches the local commit.
Next action: A reads the guide after cloning and submits the first traffic/data PR.

### 2026-11-16 — redesigned the repository README

- User requested a professional README. Reorganized it around WalletGuard's
  identity, threat/defense overview, clear readiness table, real screenshots,
  architecture, ordered quick start, validation, ML workflow, docs and team.
- Preserved Member A's email and the agent handoff link. Added static stack/status
  badges tied to actual files; explicitly labeled 64 tests/12 probes as recorded
  local evidence, not live CI or final integration results.
- Kept operational details in collapsible/manual sections, including source-IP
  identity, scratch DB 15, reset boundaries, mock-only costs, local fallback and
  missing production models/kernel integration. Documented redis-server as a
  prerequisite for the disposable outage-test cases.
- No runtime/dependency changes. Checked documentation links, fences, screenshot
  paths and consistency with launcher/settings and saved evidence. No unnecessary
  application test rerun for this presentation-only edit.

Publication: include README and journal in a documentation-only GitHub update,
checking the remote head and resulting tree before synchronizing local main.
### 2026-11-17 — Member A: gated DoW, §7.3 columns and grid tooling

Member A's track (`member-a/traffic-handoff`). `app/`, `waf/`, `ml/`, `contract/`
and `ebpf/` were not modified. Every traffic check ran on the p20 VM
(`172.25.235.250`, Ubuntu 24.04, Python 3.12.3, 4 cores); no traffic was run by the
assistant.

Delivered for MASTER_PLAN §7.1/§7.2/§7.3/§8:

- Gated DoW (`setup → reset → measure`): users log in once with `phase="setup"`, the
  harness waits for one marker file per user, clears runtime policy state with
  `scripts/reset_state.py --keep-sessions`, then opens the measured window. The gate
  uses files in the run directory, not Redis, because workload processes run inside
  `ip netns exec` and a network namespace has its own loopback.
- §7.3 column contract: provenance (`code_revision`, `policy_hash`), `app_cpu_pct`/
  `app_rss_mb` from a `/proc` sampler, `bans.json` archive with
  `time_to_redis_ban_ms`, `waf_overhead_ms_mean`, and unavailable-not-zero semantics
  for kernel/model fields.
- `mixed` and `combined` workloads with per-role identities and role labels; ASR for
  those rows is an aggregate and per-attack ASR comes from the separated workloads.
- Three repetitions with rotated order (`eval/run_grid.sh`), plus median/range
  summary output; a failed run is reported and re-run, never averaged in.

Checks and observed results:

- `.venv/bin/python -m pytest eval/tests -q` → **77 passed** (VM).
- Gated DoW smoke, C0, 30 s requested: 3 setup logins, 1231 measured attempts,
  `duration_s` 33.14, `wall_duration_s` 34.57, 0 bans, 0 non-zero exits,
  `invalid false`, `gate.json` `{"measured": true}`, 3 markers.
- C2 honeypot smoke, 20 s: 20 decisions archived, exactly one ban
  (`10.20.0.25`, `honeypot`, ttl 600), `time_to_redis_ban_ms` **2 ms**,
  `time_to_ban_ms` **5030 ms** (bounded by the client's 1 s probe cadence),
  `measured_attempts` 16 excluding the `phase="followup"` probes, 0 non-zero exits.
- Aggregating 13 development runs at `7849f3b` (dev evidence only, parked outside the
  repository in `~/p20-runs-dev`) gave C0 → C2 ASR: stuffing 0.1002 → 0.0,
  DoW over-cap 0.9667 → 0.0, scraping 0.9997 → 0.0081, benign FPR 0.0 in both
  configs. `app_cpu_pct` and `time_to_redis_ban_ms` were empty there, as they should
  be: those runs predate the sampler and `bans.json`.

Five defects in this tooling were found by the smoke runs and fixed before any
measured set was produced:

1. Locust discovered the `GatedUser` base class as a runnable user (no tasks) and
   wrote 3 × 323 MB of traceback with zero attempts; `abstract` must be declared on
   the subclass itself. Guard test added.
2. `deadline` existed only after `on_start` armed it, but a gated user's setup login
   also calls `send()`; the setup phase died with `AttributeError`.
3. The gate first used Redis at `127.0.0.1` from inside the namespaces, where nothing
   listens; replaced by the run-directory file handshake.
4. The setup-login count shadowed the config-flags dict in `run()`, crashing after
   traffic and losing the manifest; both renamed.
5. `time_to_ban_ms` was computed over `phase="measured"` while the real follow-up
   probes are `phase="followup"`, so it could never be produced; the unit-test fixture
   had the wrong phase and hid it. Also, the CSV dropped the manifest's `dirty` flag,
   so an uncommitted tree was stamped as a clean commit; it now ends in `-dirty`.

Open questions for Member B (not modified here):

- C2 scraping stopped at exactly 90 successes = 3 IPs × the `ip_req` capacity of 30,
  while capacity 30 + 2/s over 45 s implies ≈120 per IP. Either the bucket refill in
  `waf/buckets.py` does not accrue as configured, or successes are only attributed to
  the initial burst. Must be explained or reported, not smoothed over.
- C2 stuffing reached exactly ASR 0.0 with 200/2000 valid credentials. The plausible
  mechanism (the `ip_req` flood consumes the allowance before `login_ip` is charged)
  needs confirmation from the owner of `waf/`.

Limitations and next action: the 13-run aggregation is development evidence at
`7849f3b`, single-repetition, without `bans.json` or resource samples. The final set is
57 runs (27 C0 + 27 C2 + 3 C1 benign) at this commit, followed by `labels.py` and
`compute_metrics.py --summary-out`; results and this journal's numbers are then
committed separately.

### 2026-11-17 — Member A: measured C0/C2/C1 set (57 runs at `71f24b9`)

Scope: `member-a/traffic-handoff`. `app/`, `waf/`, `ml/`, `contract/` and `ebpf/` were
not modified. All traffic ran on the p20 VM (Ubuntu 24.04, Python 3.12.3, 4 cores,
`172.25.235.250`); no measurement was produced on Windows.

Provenance (checked from the manifests, not asserted):

```
manifests: 57
revisions: Counter({('71f24b9', False): 57})
configs:   Counter({'C0': 27, 'C2': 27, 'C1': 3})
dirty or wrong: 0
```

27 runs per config = 9 workloads × 3 repetitions with the execution order rotated per
repetition; 3 C1 benign runs are the observe-mode collection. Grids exited `0`:
`grid finished: 0 failed run(s)` and `exit=0` for both C0 and C2. The rows below were
aggregated by the tooling committed with this entry from runs whose manifests record
`71f24b9`; `eval/runs/` stays on the VM (gitignored), the derived files are in `eval/`.

Median of the three valid repetitions (C0 → C2):

| workload | attempts C0 → C2 | successes C0 → C2 | ASR C0 → C2 |
|---|---|---|---|
| scraping | 10 754 → 10 695 | 10 752 → **90** | 0.9998 → **0.0084** |
| credential stuffing | 4 751 → 4 694 | 471 → **0** (0, 0, 1) | 0.0991 → **0.0** |
| DoW over-cap | 90 → 4 901 | 90 → **0** | 1.0 → **0.0** |
| DoW under-cap | 1 811 → 4 814 | 1 811 → **10** | 1.0 → **0.0021** |
| combined | 18 431 → 21 895 | 13 850 → 100 | 0.7462 → 0.0046 |
| mixed | 35 581 → 42 910 | 26 652 → 103 | 0.7443 → 0.0024 |
| benign (FPR) | — | 0 denials both configs | 0.0 → 0.0 |

Benign impact and cost, same medians:

| metric | C0 | C2 |
|---|---|---|
| benign p50 / p95 | 4.755 / 32.662 ms | 7.073 / 35.294 ms |
| WAF overhead mean | WAF off | 3.168 ms (C1 observe: 4.196 ms) |
| combined tokens_out | 1 644 300 | 9 000 |
| combined simulated cost | $25.18 | $0.138 |
| app CPU, benign | 1.35 % | 2.23 % |
| app CPU, mixed | 29.55 % | 32.29 % |

Bans archived in C2 (all three repetitions identical): 0 for `benign`; 1 for
`honeypot` (reason `honeypot`, ttl 600); 1 for `churn`; 3 for each single attack; 9 for
`combined` and `mixed` (one per attacker address). No `anomaly` ban exists, which is
correct because `ml` is off in C2. Honeypot timing: `time_to_redis_ban_ms` **2 ms**
(server side, written while handling the decoy request) versus `time_to_ban_ms`
10 068 ms, which is the client's own probe cadence and must not be quoted as defense
latency. Budget bans land at 228–423 ms (`combined` 228, scraping 423, stuffing 262,
DoW under 311, DoW over 969).

Findings that need an owner in `waf/` (not modified here):

- C2 scraping stops at exactly **90 successes in every repetition** = 3 addresses × the
  `ip_req` capacity 30, while capacity 30 + 2/s over 45 s implies ≈120 per address. Either
  the refill does not accrue as configured, or successes are only counted from the
  initial burst.
- C2 credential stuffing is 0, 0 and 1 success over ~4 700 attempts with 200/2 000 valid
  credentials. The plausible mechanism (the `ip_req` flood consumes the allowance before
  `login_ip` is charged) needs confirmation; the ban reason is only `budget`, so this
  data cannot attribute it to a specific bucket.
- C2 under-cap DoW — designed to stay under the **token** budget — is banned after
  exactly **10 successes in all three repetitions** (311 ms). The stop is therefore the
  request-rate/shared budget, not token accounting; the under-cap row cannot be used to
  claim that token budgets stopped it. C2 over-cap is clean: 0 of 4 901 succeeded.
- `mixed` (103 successes) exceeds `combined` (100 = 90 scraping + 10 under-cap DoW). The
  aggregate row does not attribute per attack by design; per-attack ASR must come from
  the separated workloads.

Four aggregation defects were found and fixed before this entry was written; the traffic
was not re-run:

1. `dow` was summarised as one workload, mixing under-cap (1 811 attempts at C0) with
   over-cap (90), producing C0 medians of 935.5 attempts and 5 successes that no run ever
   produced. `profile` is now part of the result row and of the summary grouping key.
2. Connection churn was labelled `attack` in `labels.json` while `compute_metrics.py`
   treated it as a non-malicious probe. Churn is now labelled `probe` and kept out of the
   ML groups, per `MASTER_PLAN.md` 3.4/IT-2 (it exists to exercise kernel signals).
3. The suggested split drew benign fit/calibration runs from every config, including C0
   and C2, which write no `p20:stream:waf_features`. Splits are now restricted to C1.
4. `harness.py` wrote the `--profile` argparse default into every manifest, so 51 of 57
   runs carried `profile: "undercap"`. Manifests are immutable evidence, so the reader
   (`compute_metrics.py`) now reports a profile only for `dow`, and the harness no longer
   writes it for other workloads.

Still unavailable — do not plan around it:

- `p20:stream:waf_features` export. The stream is B's, and its export format should be
  specified by its owner rather than invented here; without it there is no feature
  matrix and no IsolationForest training.
- C1 observe-mode **attack** runs, so detector precision/recall (`MASTER_PLAN` 6.4) is
  not computable: `eval/splits.json` states `attack_features: "unavailable"`. The three
  C1 benign runs give fit/calibration/held-out benign groups only.
- Every kernel column (`time_to_map_insert_ms`, `time_to_first_xdp_drop_ms`, `agent_*`,
  `xdp_dropped_packets`): `ebpf/` is empty. C4 cannot start, and C3 needs a trained model.

`eval/schema.md` is now version 2 (adds `profile`, the DoW grouping rule, the probe label
and the C1-only split rule); `pytest eval/tests -q` → **82 passed** on the VM.

### 2026-11-17 — Member A: evidence fixes from B's review (no new traffic)

Scope: `member-a/traffic-handoff`; `app/`, `waf/`, `ml/`, `contract/`, `ebpf/` untouched.
B asked for four harness corrections, a C1 feature export, raw logs and an `llm_tok`
denial run. This entry covers the part that needs no new traffic; the rest is listed
below as still open.

Implemented, with `pytest eval/tests -q` → **94 passed** on the VM (12 new tests):

1. **A crashed or overrunning worker now invalidates the run.** `invalid_reasons()`
   combines late traffic, a non-zero exit and a worker terminated at the deadline;
   `manifest.invalid_reasons` names the worker, and `run_valid` follows it
   (MASTER_PLAN 7.2.5). Previously only `late_traffic` set `invalid`, so a worker that
   died mid-budget could still produce a "valid" row with a short denominator.
2. **The seed actually used is recorded.** `manifest.build(seed=...)` is now passed
   `--seed` instead of reading `P20_SEED` from the environment, which the harness only
   exported to the child processes — a `--seed 7` run would have been stamped 42. Each
   workload process also writes `worker-<ip>-<pid>.json` with `configured_seed` and
   `derived_seed = seed ^ pid`, collected into `manifest.workers`.
3. **Benign latency uses benign requests only** (MASTER_PLAN 7.3). `latency_p50/p95/p99_ms`
   now filter `objective=false`, so `combined`, `dow`, `scraping`, stuffing and the probe
   workloads report the latency columns as unavailable instead of publishing attack
   latency as a benign percentile. Attack latency remains in the per-attempt JSONL.
4. **C1 features are archived before the reset.** `snapshot_features()` copies
   `p20:stream:waf_features` to `<run>/features.jsonl` with `rows` and `sha256` in
   `manifest.features`. C0/C2 record `status: not_applicable`, which is not the
   same claim as an empty export. Rows already carry the WAF's `run_id` and `ip`, so
   they join to `labels.json` without re-deriving identities.

`eval/schema.md` is now version 3 (seed provenance, benign-only latency, the invalidation
rule, `features.jsonl`/`worker-*.json` in the run directory). No traffic was re-run: the
three derived artifacts were regenerated from the same 57 run directories, all still
stamped `71f24b9` and `run_valid=true`:

```
rows 57   valid {'true': 57}   configs {'C0': 27, 'C1': 3, 'C2': 27}
latency present for ['benign', 'mixed']; unavailable for the other six workloads
summary rows 159 (was 198; the removed rows are the three latency metrics for
attack-only/probe groups, not changed ASR, FPR, ban or cost values)
```

Still open, and not claimed as done:

- **No C1 feature file exists yet.** The archive step is new, and the three existing C1
  runs were reset before it existed, so their features cannot be recovered. New C1
  benign runs (three, for fit/calibration/test) plus labeled C1 attack runs are required
  before C3.
- **No `llm_tok` denial run exists.** The under-cap DoW is stopped by `ip_req` after
  10 successes, so token accounting never runs; a paced run under the request-rate
  capacity is needed, and the bucket attribution remains B's to confirm.
- **Raw per-run logs are not shared yet.** They stay on the VM under `eval/runs/`; the
  handoff needs a tar with a manifest, not a commit of runtime logs.
- The 57 existing manifests have `workers: []` because they predate the per-process
  seed record. Their derived seeds cannot be reconstructed.

Limitation to keep visible: `worker-*.json` and `features.jsonl` are inside the run
directory, so a run copied out without them loses that provenance — the manifest records
the counts and hashes, not the rows themselves.

### 2026-11-17 — Member A: paced DoW, feature-gated splits, handoff packaging (no new traffic)

Scope: `member-a/traffic-handoff`; `app/`, `waf/`, `ml/`, `contract/`, `ebpf/` untouched.
Second part of B's request, still without traffic: the three runs he needs cannot be
produced until the harness can reach `llm_tok`, can exclude featureless runs from splits,
and can hand over runtime evidence without committing it.

Implemented, with `pytest eval/tests -q` → **99 passed** on the VM (5 new tests):

1. **`llm_tok` is reachable with a paced DoW.** `locust/attack_dow.py` reads
   `P20_DOW_PACE_S` and uses `constant(pace)` instead of `between(0, 0.05)` when it is
   non-zero; `eval/harness.py` exposes `--dow-pace`, default `0` so the existing
   enforcement runs are unchanged. At the default burst the attacker account spends its
   10 `chat_req` tokens in under a second, so `ip_req`/`chat_req` throttle and
   strike-ban before `llm_tok` accounting runs; a paced run stays inside the request-rate
   bucket while it drains tokens.
2. **Splits only name runs that can train.** `labels.feature_runs()` requires
   `manifest.features.rows > 0` *and* the referenced file to exist. `suggest_splits()`
   filters both benign and attack candidates through it, so a C1 run recorded before the
   archive step can no longer land in fit or calibration. `attack_features` is now always
   written — a list when C1 attack features exist, `"unavailable"` plus a detail line
   otherwise — instead of being omitted on the successful path. `attack_runs` keeps the
   full inventory; `test` includes only runs that carry features.
3. **The handoff is reproducible.** `eval/package_handoff.sh` builds
   `features/<run_id>.jsonl`, `manifests/`, `raw/<run_id>/` (attempts, decisions, bans,
   logs), `labels.json`, `splits.json`, `results.csv`, `summary.csv` and a generated
   `HANDOFF.md` with per-file row counts and SHA-256, then prints the archive SHA-256. It
   exits non-zero when no run has a feature export, because such an archive cannot start
   C3.
4. **Manifest documentation corrected.** `manifest.build` merges `extra` at the top
   level, so the real keys are `manifest.features`, `manifest.workers` and
   `manifest.invalid_reasons`. `eval/README.md`, `eval/schema.md` and the previous journal
   entry said `manifest.extra.*`; the code was already right and only the docs changed.

Two of the five new tests initially failed on the VM for test-side reasons, both fixed:
`attack_features` was only set on the unavailable path, and Locust stores
`constant(7)`/`between(...)` as `lambda instance: ...`, so the tests must call
`wait_time(None)` rather than `wait_time()`. `bash -n eval/package_handoff.sh` →
`shell-ok` (bash is not installed on the Windows authoring machine, so the script is
syntax-checked only on the VM).

No artifacts were regenerated in this commit: the existing 57 runs are unchanged, and
`splits.json` must not be rewritten until C1 runs with archived features exist — as of
this commit it would correctly report `insufficient_benign_runs`.

### 2026-11-17 — Member A: labeled feature CSVs and usage records in the handoff (no new traffic)

B's checklist asks for the feature exports as **CSV** next to manifests, `labels.json` and
`splits.json`, and for the raw records to include usage data. The archive was JSONL-only,
so the same rows are now also rendered to CSV:

- `eval/export_features.py` reads each `<run>/features.jsonl`, joins the label from
  `labels.json` (`run_id -> ip -> benign/attack`), and writes
  `features-csv/<run_id>.csv` with identity columns first (`stream_id`, `run_id`, `ip`,
  `label`, `feature_version`, `ts_ms`, `method`, `route`) and then the feature columns.
  An address absent from the labels file is written as `unknown`, matching
  `ml/export.py`; it is never guessed benign. A run with an empty or missing export
  produces no CSV, and the command exits non-zero when no run has features.
- The result has every column `ml/train.py` validates (`FEATURES_BASE` plus `run_id`,
  `label`, `feature_version`), so it can be passed to `--csv` without conversion.
- `eval/package_handoff.sh` now runs that rendering when at least one export exists and
  fails loudly if it cannot, and copies `usage.json` (`/_metrics/usage` before/after) and
  `worker-*.json` (derived seeds) into `raw/<run_id>/` alongside attempts, decisions,
  bans and logs.

Three new tests cover the CSV join, the `unknown` fallback and the skip/no-export case.
No traffic was run and no artifact was regenerated; `bash -n eval/package_handoff.sh` is
checked on the VM because bash is not installed on the Windows authoring machine.

### 2026-11-17 — reviewed Member A's traffic and evaluation handoff

- Reviewed [draft PR #1](https://github.com/AhMeD-KhaTmi/walletguard/pull/1) at
  `5895cc44a4eb02dc8b374ffaf80a350bddce9bef` in a detached checkout based on
  `ca1375eb4879883cb6687672e1fb70e5fc89afab`. The PR adds Locust scenarios,
  an evaluation harness, namespace setup helpers, labels and split metadata,
  and 57 reported aggregate runs (27 C0, 3 C1, 27 C2). The eBPF track is a
  later handoff. Local `main` stayed on its original commit.
- Diff whitespace, Python compilation and shell syntax checks passed. The
  detached evaluation suite passed all 82 tests with one Locust/gevent import
  warning. All 64 existing application and contract tests passed with test
  Redis URLs redirected to the disposable instance in the detached checkout
  and `P20_PYTHON` pointed to the existing environment. The temporary changes
  to the two test files were reverted. Loopback runs used the real mock LLM,
  API and Locust workloads with `--no-netns`. Namespace and C4 verification
  remain pending. The 57 reported runs lack their per-run artifacts in the PR,
  so their source records could not be independently audited.
- Short loopback scraping runs succeeded on 854 of 856 C0 attempts and 30 of
  1,040 C2 attempts. C2 decisions recorded 30 allows, four `ip_req` throttles,
  one `budget` ban and 1,002 subsequent `banned` blocks. The quick ban explains
  why an abusive IP cannot keep using the bucket refill during this run. The
  over-cap chat probe recorded 12 of 12 C0 objective successes and 0 of 502
  in C2, where the decision stream included `max_output_exceeds_policy`.
  Credential stuffing, using the verified synthetic seed-42 dataset, went
  from 24 of 289 to 1 of 403. Its first C2 throttles were `login_ip`. Under-cap
  chat went from 196 of 196 to 10 of 487, with `chat_req` throttles and a
  `budget` ban in C2. A separate workload must elicit `llm_tok` denials to
  demonstrate the token budget under traffic.
- **Run validity.** `eval/harness.py` only sets `invalid` on late traffic and
  exits zero after it logs worker failures. A fault injection made one of three
  scraping workers exit 71. The harness returned 0 and `eval/compute_metrics.py`
  marked the partial run valid. Require every identity to finish and contribute
  the expected traffic before accepting a benchmark row.
- **C1 training input.** A loopback C1 run left 15 feature rows in Redis and no
  feature archive. The next run's reset clears `p20:stream:waf_features`. Export
  each C1 stream before reset and share it with its run/IP labels. Preserve
  disjoint benign fit, calibration and test runs and collect labeled C1 attack
  features for held-out detector evaluation. C0 and C2 attack rows supply ASR
  evidence. `eval/splits.json` records the absence of corresponding C1 features.
- **Measurement fidelity.** The smoke runs requested seed `53` and recorded
  `42`. Traffic RNG also incorporates the process ID. A simulated Locust read
  timeout passed through its HTTP client and was recorded as `http_0` with
  `unresolved=false`. The request calls do not consume the configured client
  timeout. A gated DoW run requested for two seconds ran for roughly five due
  to the client deadline grace. In a mixed fixture the evaluator included
  attack traffic in benign latency (190.5 ms p95 versus 10 ms benign-only)
  and counted a non-objective request from an attack-labeled IP as benign.
- Next action is to request these fixes and evidence from Member A before
  merging or using the run aggregates as final results. Review artifacts live
  under `/tmp/walletguard-review-runs.mns1p3z0` and
  `/tmp/walletguard-review-runs.b_jx6ujj` for this session.

### 2026-11-17 — verified Member A's updated traffic handoff and C1 data

- Reviewed PR #1 at `414a9a59ad577e85d5749e71cca62689d65629bb` in a detached
  worktree. Read A's new `docs/TRAFFIC_HANDOFF_2026-11-17.md` and journal.
  GitHub lists `traffic-handoff-20261117` as a prerelease. Its asset size and
  GitHub-reported SHA-256 match A's handoff. The full 141 MB archive transfer
  timed out locally. Verified the downloaded feature exports directly against
  their manifest hashes and audited the benchmark evidence available in the
  downloaded portion. Local `main` stayed at `ca1375e`.
- All six C1 CSVs match their feature JSONL exports and committed run/IP
  labels. Verified feature version, finite model inputs, disjoint groups and
  **15,613 rows**. The three benign runs contain 364, 401 and 387 rows from five
  IPs per run. The attack runs contain 4,171 stuffing, 7,000 scraping and
  3,290 under-cap DoW rows. The dataset unblocks B4 base-model work.
- Ran the existing `ml/train.py` and `ml/evaluate.py` logic on the delivered
  data in `/tmp/walletguard-c1-verified.qbf51j4u`, with a temporary model.
  Seed 42 selected `c1-benign-f1` for fitting and `c1-benign-f2` for calibration.
  On 14,848 held-out rows, detector precision was 99.91%, recall 22.81%, and
  FPR 0.78% (3 of 387 benign rows). DoW recall was 3,290 of 3,290, stuffing
  3 of 4,171, and scraping 6 of 7,000. These are detector-only results from
  the initial model. Preserve the held-out groups and use separate calibration
  data for any threshold tuning. No model was installed in the project.
- Archive metadata matched Git's labels, splits, results and summary after
  newline normalization. Inspected all 118 manifests, including 54 clean
  `4764f4b` runs with three repetitions per C0/C2 workload/profile. Recomputed
  eight corrected rows from their raw records and matched the published values.
  A's separate paced C2 probe reports 12 `llm_tok` throttles. Its committed
  row corroborates 29 of 66 successful attempts and a first Redis ban at
  91,642 ms. The paced probe's decision trace was outside the data audited.
- All 106 evaluation tests and 64 application/contract regression tests passed.
  The app tests used temporary Redis fixture URLs and `P20_PYTHON` in the review
  worktree. C1 loopback runs recorded the requested seed `53` and archived all
  feature rows (15 and 16). An injected worker exit 71 produced `invalid=true`
  and the aggregator excluded it. The CLI still returned 0, which the grid uses
  for failure counts. With Locust 2.47.0 the configured `timeout` was
  absent from the Requests call and an injected `ReadTimeout` still became
  `http_0` with `unresolved=false`. Gated DoW still adds three seconds to the
  client deadline. Benign metrics select `objective=false`; the source labels
  do not control that selection. Treat benchmark handling and timing as review
  findings before final acceptance.
- Next action for B is base-model work using the verified C1 files. A can fix
  the remaining harness issues and submit the separate eBPF/XDP handoff.
  Keep full C4 and IT-1–IT-6 verification pending.

### Template for later work entries

Date and task:

- User scope / relevant decisions:
- Files and behaviors changed:
- Checks and exact useful commands:
- Observed results and evidence paths:
- Resolved finding IDs:
- Remaining issues / external dependencies:
- Next action:

### 2026-11-17 — Member A: 63-run handoff checkpoint

- Added six measured runs: three C1 benign, C1 stuffing, C1 scraping,
  and C2 paced under-cap DoW. Aggregation reports 63 rows, 63 valid.
- Five archived C1 feature exports; C1 DoW collection remains pending.
- Paced C2 DoW: 29 successful attempts, 37 blocked, no unknown outcomes;
  first llm_tok throttle at 56537 ms, first Redis ban at 91642 ms.
- Fixed packaging of absent optional raw files; ignored eval/handoff/.
- VM checks: 102 pytest tests passed; shell syntax passed; packaging
  completed with 63 runs and five feature exports.
- Limitations: paced and unpaced under-cap runs currently share a summary
  group; pacing is absent from the measured run's manifest. Older C0/C2
  runs predate the latest harness fixes. These remain open.
- Next: collect C1 DoW, correct summary separation and finish benchmark
  reruns before producing the final handoff. No push authorized here.

### 2026-11-17 — C1 DoW received; pacing and summary comparability corrections

- Fast-forwarded the Windows branch to VM checkpoint bf681ed. The seven Windows
  working changes matched that checkpoint exactly; preserved them in a named stash.
- User verified C1 DoW at clean bf681ed: valid, no invalid reasons, 3290 feature
  rows, SHA-256 8a5a21f4d7dd80c1423fdaca10f6155575dc1356760126c526d7b817693b2d6f.
  This completes collection for all three C1 attack types; final aggregation pending.
- Harness now records effective dow_pace_s for future standalone DoW manifests.
  Historical manifests are not edited or assigned inferred pace values.
- Result schema v4 adds dow_pace_s. Summary grouping additionally separates code
  revision and pacing, preventing the 0eecf88 paced probe from joining the 71f24b9
  burst benchmark. Missing pacing stays unavailable, not zero.
- Four regression tests added for metadata, legacy missing values, revision and
  pacing separation. User reports 106 passed on the Linux VM.
- Only eval/ and shared docs changed. Next: user runs eval tests on VM, commit and
  synchronize clean revision before corrected C0/C2 benchmark reruns. No push.

### 2026-11-17 — Final PR #1 data and corrected benchmark delivery

- User completed 54 corrected C0/C2 runs at clean 4764f4b, three repetitions per
  each of nine workload/profile shapes per config, with varied execution order.
- User ran final aggregation/validation (FINAL-DATA-CHECK-OK) and verified the
  downloaded archive SHA-256. Artifact review shows 118 result rows, 118 valid;
  six complete labeled feature CSVs and matching JSONL exports, including C1 DoW.
- Archive labels/splits/results/summary match the working artifacts after line
  ending normalization. C0 intentionally has no decisions stream; C1/C2 decision
  records and all configs' usage/bans are included. Historical provenance remains
  unchanged, with unavailable pacing/worker metadata explicitly disclosed.
- Delivery asset: p20-handoff-4764f4be4548-20261117T152204Z.tar.gz,
  141492605 bytes; SHA-256
  84d0ab8c5b6f176ecab76fbcd9e422feeeca78d0ee0183a353c90f16d35cd55f.
- Added docs/TRAFFIC_HANDOFF_2026-11-17.md with B's requested deliverables,
  corrected benchmark selection, token-budget evidence, limitations and next steps.
  Current ml/train.py internally selects fit/calibration from at least two benign
  groups; f1 alone must not be represented as a sufficient training input.
- User authorized branch push and final archive Release upload. Publication is
  the next action; no merge to main, no B-owned code changes, no C3/C4 claims.
- Publication completed: delivery commit 351a0cd pushed to
  member-a/traffic-handoff; Release traffic-handoff-20261117 published at that
  commit with the archive and .sha256 attachment. GitHub reports the expected
  asset size and matching SHA-256 digest. The code/data release is marked
  prerelease, not a completed C3/C4 system release. Main was not modified.

### 2026-11-17 — integrated the traffic handoff and completed the C3 base model

- Fetched Member A's branch from GitHub and fast-forwarded local `main` from
  `ca1375e` to the reviewed `414a9a5`. Preserved A's journal entries and both B
  review entries. Continued locally in `ml/`, the demo launcher, tests and shared
  docs. GitHub publication was outside this update.
- Copied the six verified C1 CSVs to `ml/data/c1/` and assembled 765 benign
  fit/calibration rows and 14,848 held-out rows. `ml/train.py` and `ml/evaluate.py`
  now accept `--splits eval/splits.json`, enforce exact assignments and report
  counts by run. Verified the dataset, split, trainer and model hashes before
  saving [C3 evidence](evidence/c3_base_model.json). A second training run
  reproduced the manifest and model binary byte for byte. The adjacent manifest
  records dependency versions, feature units, the checked-out revision and the
  exact trainer source hash for the local edits.
- Trained 100 IsolationForest trees with seed 42 using `c1-benign-f1` and froze
  the 0.5th percentile threshold (`-0.6766539020512408`) on `c1-benign-f2`.
  On the separate held-out groups, precision was **99.91%** (3,299/3,302), recall
  **22.81%** (3,299/14,461) and benign detector FPR **0.78%** (3/387). DoW recall
  was 3,290/3,290, stuffing 3/4,171, and scraping 6/7,000. Held-out rows were
  used only for measurement. Any threshold tuning needs independent calibration
  data and a fresh held-out evaluation.
- Added `scripts/run_demo.py --mode enforce --model ml/model_base.joblib`.
  Rapid stop/start during testing exposed a local port reuse issue. Set
  `SO_REUSEADDR` for the reserved loopback sockets and verified consecutive
  launches on the same pair of ports.
- Ran 65 app/contract tests, 106 eval tests and 12 existing HTTP checks. App
  tests and original HTTP checks ran against a separate disposable Redis with
  fixture URLs redirected in a temporary copy. The split regression covers
  exact grouping, overlap rejection and run-level metrics.
- Ran A's three attack scripts and benign workload over loopback in each of
  C0/C2/C3. Used a clean disposable Redis reset before each run, one Locust user,
  three-second attack deadlines and six-second benign deadlines, with Locust
  2.47.0. Explicit per-user deadlines were needed after Locust's process shutdown
  stalled in a trial. C3 exposed real anomaly scores, logged ten anomaly strikes
  during the DoW run, and showed scoring timings in `/dashboard/evidence`. The
  three measured benign requests succeeded. These short checks confirm the app
  path and do not establish an enforcement FPR or improved attack ASR over C2.
- B4's C3 base-model work is complete. A's pending harness corrections and
  matched multi-IP VM repetitions remain required for final measurements. C4
  and augmented training require A's real sensor/XDP handoff and joint IT-1–6.

### 2026-11-17 — prepared the C2/C3 benchmark up to Member A's handoff

- Confirmed the remote traffic PR remains at `414a9a5`. Its CLI still rejects
  C3, and the worker exit-status, effective HTTP timeout and measured-window
  findings above remain open. Kept the frozen model, threshold and held-out
  split; SHA-256 of the model remains
  `591afffd16bac2bb45a13d5bf83fda7f2e10f09315df90f2bb15dc754fc4ddad`.
- Added `scripts/summarize_app_run.py`. It joins measured client requests to
  final timings by request ID, uses the run's source-IP labels for benign
  enforcement metrics, and reports coverage, benign latency, WAF overhead and
  scoring latency. It rejects marked-invalid runs, timing retention loss and
  unjoinable HTTP responses. TCP-only probes do not count as missing app timing.
- Added `WAF_TELEMETRY_LIMIT`, preserving the existing 10,000-row default and
  allowing a larger bounded buffer on both benchmark configurations. The
  [benchmark handoff](C3_BENCHMARK_HANDOFF.md) records the model fingerprint,
  required harness changes, matched run order, and how to capture and join
  the app snapshot while the API is still up.
- Ran three paired mixed-traffic rehearsals over real HTTP against disposable
  Redis. Each run used five distinct loopback source IPs, 83 measured requests,
  separate login setup and matched request counts. Confirmed all 498 measured
  HTTP requests joined to finalized app timings and that Redis saw the actual
  client source IPs. C2 and C3 each denied 0 of 54 benign requests. These
  fixed-count rehearsals verify the pipeline. The matched Linux namespace run
  is the benchmark. Summaries are in [C3 rehearsal evidence](evidence/c3_benchmark_rehearsal.json).
  Raw local records are under `/tmp/walletguard-c3-rehearsal.qq0b84_k`.
- `pytest -q tests contract` passed 68 tests, `pytest -q eval/tests` passed
  106 tests, and `scripts/check_application.py` passed all 12 HTTP checks.
  The app suite and HTTP checks used temporary fixture URLs and disposable
  Redis. Verified the handoff links, trial evidence and model hash.
- Member B's benchmark preparation is complete. The next step needs Member A
  to enable C3 and add the after-drain capture to the harness, resolve the
  worker/timeout/window findings, and deliver the paired VM run artifacts.
  The separate C4 work still awaits the real kernel handoff.

### 2026-11-17 — added the shared team checklist

- Added [TEAM_CHECKLIST.md](TEAM_CHECKLIST.md) with current status, owners,
  and the two points where A and B need to combine their work for C2/C3 and C4.
- Checked the checklist against the two member plans and the master plan,
  including integration order and slide ownership. Verified the local links.

### 2026-11-17 — verified C3 can run on this VM without kernel handoff

- Host `sudo -n` requires a password. A private user, network and mount
  namespace created all 15 client namespaces with `scripts/make_netns.sh` and
  verified their addresses with `eval/netns.py check`. `/run/netns` was mounted
  on a private tmpfs and the host network was outside the experiment.
- Used the existing harness in a disposable Python process with the old C3
  availability guard bypassed for the smoke run. Captured `/dashboard/evidence`
  before teardown. Application readiness confirmed C3 with the frozen model,
  and all eight measured benign requests from five declared client namespaces
  joined to app timing records. No requests were denied. Raw smoke evidence is
  in `/tmp/walletguard-rootless-c3.zbAGyR`.
- The C2/C3 grid can run independently of A's kernel work on this VM. The shared
  harness still needs the durable C3, failure, timeout and timing-capture changes
  before a full matched run. The smoke did not edit A-owned files or complete a
  benchmark checklist item.

### 2026-11-17 — started the full C2/C3 benchmark in an isolated checkout

- User authorized completing the harness fixes and matched runs. Created local
  branch `codex/c3-benchmark` at `/tmp/walletguard-c3-grid` and committed the
  benchmark source as `193bddcc9f9d97e76f663c9bf34016ceed7a095f`. Main retains
  its independent app changes. The benchmark uses the frozen C3 model hash
  `591afffd16bac2bb45a13d5bf83fda7f2e10f09315df90f2bb15dc754fc4ddad`.
- Harness changes include model loading and hashing, nonzero exit for invalid
  runs, effective Locust timeouts and status-zero error classification,
  stable worker seeds, and capture of the final app timing snapshot before
  shutdown. Gated chat now uses a shared fixed deadline. TCP-only churn
  records represent successful connections without an HTTP response.
- The eval and app-metrics suites passed 111 tests. Six namespace smoke runs
  passed across C2/C3 for under-cap DoW, churn and mixed workloads. Verified
  the same worker seeds and timeout in the paired smoke manifests and that
  only C3 recorded a model hash. Started the full sequential grid at the
  plan's workload durations under `eval/runs/c23-193bddc/`.

### 2026-11-17 — completed the 54-run C2/C3 Linux benchmark

- All 54 runs were accepted on their first attempt, with three repetitions
  per workload/profile/config and 291,096 measured attempts. Verified the clean
  benchmark revision `193bddc`, model hash, matched per-pair policy, namespaces,
  durations, rate/concurrency, stable worker seeds and timeouts. Raw evidence is
  under `eval/runs/c23-193bddc/`. Captured all HTTP responses' finalized timings;
  minimum HTTP timing coverage was 99.92% including transport-failed attempts.
- Archived raw evidence locally at `eval/handoff/c23-193bddc.tar.gz`, SHA-256
  `f32b530796e8ecc19e286a60d0def303680fdcf0939c00614c9900f0563f73b7`.
  The standalone eval suite passed 108 tests, plus the 68 application/contract
  tests and 12 real HTTP checks above.
- Copied the tested harness changes and runner from the isolated branch into
  the working checkout with pre-copy checks against each file's original
  contents. A-owned source changes are explicitly authorized by this task.
  The branch retains the exact measured code. Full application/contract
  regression passed 68 tests and the 12 HTTP checks passed. Eval/app-metrics
  regression passed 111 tests. A failed-worker injection verified both the
  nonzero CLI result and `exit:ns9:71` in the invalid manifest.
- Saved [per-run CSV](evidence/c23/results.csv),
  [median/range CSV](evidence/c23/summary.csv),
  [validated metadata](evidence/c23_benchmark.json) and
  [interpretation/reproduction](C23_BENCHMARK_RESULTS.md). Model, threshold,
  input features, and C1 test split remain frozen.
- Zero benign policy denials across 1,705 C2 and 1,653 C3 requests in the
  benign-only and mixed runs. Median benign-only p95 latency was 33.60 ms in
  C2 and 51.65 ms in C3. Mixed benign p95 was 36.96 versus 396.01 ms. Mixed
  finalized mean WAF overhead was 2.71 versus 132.30 ms. Median under-cap DoW
  successes were 10 for both configs, with 9,000 output tokens in both.
- C3 did not reduce successful abuse in the measured workloads. Closed-loop
  clients sent fewer attempts when responses were slower, so report the
  attempt counts and successful-request totals alongside ASR. No tuning was
  performed after measuring the held-out data or benchmark outcomes.
- Both checklist tasks are complete locally. The next collaboration with A is
  review/sharing of the benchmark branch and delivery of sensor/XDP code for
  C4. Final C0–C4 results and IT-1–IT-6 remain pending. No remote branch was
  changed during the local benchmark.

### 2026-11-17 — adopted the professor's agent and measurement requirements

- Read and visually checked all four pages of the user-supplied
  `docs/masterplan_vs_professor_diff.pdf`. Updated master plan to v1.3 and
  replaced both members' current execution instructions. The PDF reports the
  approval conditions and offers implementation suggestions. Optional live
  OpenAI/Ollama compatibility remains optional.
- Implemented a bounded simulated catalogue loop for `/chat`, default three
  steps and strict range 1–8. Each step grows context and opens a new local
  HTTP mock connection. Responses contain each step's usage and aggregate
  headers. The app charges confirmed partial usage on a later failure.
- Chose exact synthetic whitespace tokenization, version
  `synthetic-whitespace-v1`. The common estimator entry point now counts actual
  words in synthetic input/output. It has no provider-tokenizer equivalence.
  Seeded configurable latency and independent mock usage counters are recorded
  in run evidence. Whole-task WAF reservation accounts for repeated inputs,
  all outputs and deterministic tool markers. Uncertain generation retains the
  reservation, and known failures refund the unused balance.
- Moved features to version 3 with agent step and task-budget fields. Old
  models are rejected at readiness. Preserved the old binary under local
  `ml/data/historical/` and its manifest in
  `docs/evidence/model_base_v2_manifest.json`. Old C1/benchmark results are
  explicitly historical. Updated OpenAPI, API/Redis docs, the demo trace, and
  repository instructions so future work follows the professor's conditions.
- Environment check passed Ubuntu 22.04.5, kernel 6.8.0-149-generic and BTF.
  A's plan specifies app-scoped connect/execve and native-to-generic XDP with
  tc/nftables/WAF fallback recorded by backend and actual evidence. Real
  sensor/enforcement implementation remains the upcoming A handoff.
- Collected six fresh C1 runs with 10,650 feature rows. A missing generated
  credential file stopped the first attack capture at readiness. Generated the
  synthetic seed-42 file, preserved the failed manifest under the collection's
  excluded directory, and resumed after the three valid benign captures.
  Fit/calibration each used 187 rows and the held-out set used 10,276 rows.
  Base model precision was 66.67%, recall 0.0397%, benign detector FPR 1.047%
  (2/191). The low recall is recorded without tuning against held-out data.
- Application/contract tests passed 75 cases, eval tests passed 109, and all
  12 original HTTP checks passed. Six C0/C2/C3 namespace smoke runs passed.
  Created the clean measured snapshot `aa51185` on local branch
  `codex/professor-agent-update` and started 81 matched C0/C2/C3 runs at the
  existing workload durations. Current raw output is
  `eval/runs/professor-aa51185/`. Final validation follows completion.

### 2026-11-17 — finalized the professor-update campaign and current plans

- Completed **81 valid runs**, 27 per configuration C0/C2/C3, over nine profiles
  and three repetitions with seeds 42/43/44. No invalid attempts or retries.
  Verified all 27 matched triplets have identical policy, seed, source roles,
  timeout, duration and mock settings. All manifests identify clean measured
  source `aa51185caa87307672e4042683a9e6ccfbbfe59d`.
- Added `scripts/validate_professor_benchmark.py` and ran it against every raw
  manifest and usage snapshot. Independent API/mock steps, input/output tokens
  and cost agree in all 81 runs. Enforced-run finalized timing coverage exceeds
  98%. This post-run validator is the only Python/script addition after the
  measured snapshot; app/WAF/model/eval runtime source still matches it exactly.
- Published `docs/PROFESSOR_BENCHMARK_RESULTS.md` and per-run/aggregate/validated
  evidence under `docs/evidence/professor_benchmark/`. C0 over-cap clients time out
  on all 45 attempts per run, while server counters prove 4.32 million output
  tokens and simulated cost $77.79105. Its client ASR 0% is an unknown-outcome
  lower bound, not evidence of prevention. C2/C3 generate zero tokens for that
  profile. Kept the timeout and workload unchanged across configurations.
- Safety targets remain **unmet**: C2 denies 40/1,702 benign requests (2.350%),
  C3 denies 37/1,629 (2.271%); each has one benign budget auto-ban. No benign
  errors, timeouts or unknown outcomes. C3's new model has only 0.0397% held-out
  detector recall, and mixed-load client p95 is 645.329 ms versus C0's 96.847 ms.
  Recorded independent budget calibration, detector investigation and fresh
  held-out retesting as B's remaining work. No tuning used these held-out results.
- Verified the C3 browser interface with synthetic user1: prompt `hello world`,
  three steps and eight output tokens per step. Visible inputs were 2/19/36,
  output 8/8/8, totals 57 input and 24 output, simulated cost $0.000531.
  Stopped the disposable preview API/mock/Redis after inspection. An initial
  preview approval request hit a usage-limit rejection; after the user's
  continuation, the approved retry and browser check completed successfully.
- Preserved current 12 HTTP checks in `docs/evidence/professor_http_checks.json`;
  updated the professor metadata with 75 app/contract tests, 109 eval tests,
  six namespace smoke runs and the browser result. One known Locust/gevent
  monkeypatch warning occurred during eval tests; all cases passed.
- Updated master plan, both current member checklists, README and simple team
  checklist. The 81-run measurement task is checked; final security acceptance,
  independent calibration, real sensor/enforcement and C0–C4 integration remain
  unchecked. Original starter examples and version-2 evidence remain historical.
- Packaged source aa51185, fresh C1 data, frozen model and all 81 raw runs in local
  `eval/handoff/professor-agent3-aa51185.tar.gz`, 80,172,140 bytes, SHA-256
  `96059c0be3a11ba0eb9a77a8043bb8f7bfb04b9c06efc83e3f5b90dbaa9e753a`.
  Inventory/checksum: `docs/evidence/professor_handoff.json`. Nothing was pushed
  or sent to A during this session.
- Final checks: benchmark validator passes, pooled benign denominators and zero
  benign errors/timeouts/unknowns rechecked, current plan/report local links resolve,
  `git diff --check` passes. No source runtime changes followed the completed
  regression suites or campaign.

Next: share the prepared update with A; B can independently calibrate budgets
and investigate detector performance. The next joint integration consumes A's
real sensor and tested enforcement backend, followed by augmented training and
IT-1–IT-6. Current acceptance failures must remain visible until fresh tests pass.

### 2026-11-17 — prepared the parallel-work publication

- The user authorized publishing the current work so A can develop in parallel.
  Checked the remote main head before pushing; it remains `ca1375eb`. The clean
  local review branch contains the integrated traffic work and professor update.
- Updated `docs/MEMBER_A_AGENT_HANDOFF.md` to start from the professor-update branch
  and proceed to kernel work. Its original first-PR instructions are now explicitly
  historical. A reads the current professor report and team checklist before work.
- Included the repository-generated frozen C3 model and manifest in `ml/artifacts/`
  so a fresh clone can run C3. Verified SHA-256
  `bb0116a167318df1749a0edf5cf5b95362ccde59f6b8580d732ed82d05722ca1` and successful
  runtime loader validation with 19 features. Documented dependency compatibility,
  startup commands and known detector limitations. No model retraining or runtime
  behavior changed. Large raw datasets/campaign archives remain outside Git history.
- Publishing on `codex/professor-agent-update` preserves remote main and lets A
  create an independent kernel branch from the shared tested source. Push outcome
  will be recorded after remote verification.

- Terminal push could not authenticate (no GitHub username/credential available).
  The connected GitHub app reports repository push permission. Publishing an
  equivalent complete source tree through that app instead; preserving original
  local commits including aa51185 in `docs/evidence/professor_source.bundle`.
  `git bundle verify` passes, and checksum/prerequisite metadata is saved beside it.
  This changes publication commit IDs, not the measured runtime file contents.

- Automatic approval review rejected uploading the Git history bundle because it
  could expose unreviewed historical files beyond the requested project-file push.
  Excluded that bundle and its metadata from the publication; it remains only in
  /tmp locally. Continuing with reviewed current files, the frozen model and
  explicit runtime provenance. No workaround is used to publish the rejected archive.

### 2026-11-17 — published the professor update for parallel work

- Published reviewed current files through the connected GitHub app on
  `codex/professor-agent-update`, initial commit
  `f053386d3cd2e7d8076cfca4785ec08b7ca37a50`. Remote tree
  `36d898fa9b15ab120eaea1f1c0bd503db99b21ba` exactly matches local checkpoint
  `e99aec6`; GitHub publication commit IDs differ because app-based commits were
  used instead of an authenticated terminal push.
- Fetched the remote branch and verified its frozen model's SHA-256 matches
  `bb0116a167318df1749a0edf5cf5b95362ccde59f6b8580d732ed82d05722ca1`.
  Confirmed remote main stayed at `ca1375eb`. No force push or merge was performed.
- Opened draft coordination PR #2:
  https://github.com/AhMeD-KhaTmi/walletguard/pull/2 . It explicitly lists the
  already-integrated A traffic handoff, professor changes, checks and open safety/
  model issues. A starts a separate kernel branch from the published update and
  reads `docs/MEMBER_A_AGENT_HANDOFF.md` first. No message was sent to A directly.
- Checked off the sharing task. The current source, model/manifest, plans, journal
  and summarized benchmark evidence are on GitHub. The 80 MB full raw-run package
  stays local. The rejected history bundle was excluded from the published tree.
- This final publication follow-up changes only the journal, checklist and
  publication provenance. Earlier application/eval tests and the frozen campaign
  remain applicable; no runtime source or model was changed after those checks.

### 2026-11-17 — merged the shared update into main

- The user clarified that the current project should be on main for parallel work.
  Rechecked remote main/head and verified main was an ancestor of the tested
  publication branch; there were no newer main changes or conflicts.
- Compared every saved measured runtime file and the frozen model hash to the
  published branch; all match the tested source. GitHub reports no commit status
  checks; the earlier local test/campaign evidence remains the validation basis.
- Marked PR #2 ready and merged it with expected head
  `76a5dc27224d381875d8eac04ab7bae303328b94`, without force. Merge commit:
  `f0c8f120780712a6b0f7facc49b40244bf146ace`.
- Updated A's current handoff and the sharing checklist to start from origin/main.
  Both members should create separate work branches from main and submit PRs.
  Budget/model calibration, sensor/enforcement and joint acceptance remain pending.
- This follow-up changes documentation/provenance only. No model/runtime changes
  require a new benchmark. Verify the final main tree and model after publication.

### 2026-11-17 — started independent Member B token-budget calibration

- Created `codex/b-budget-calibration` from synchronized main `a05542a`, leaving
  A free to develop the kernel layer. Main and the frozen model/81-run campaign
  stay unchanged during this work.
- Diagnosed the existing benign failures: `llm_tok` 429s for a legitimate shared
  account accumulated five budget strikes, then its IP ban also blocked catalogue
  requests. The initial 20,000-token capacity / 100-token-per-second refill predates
  repeated agent context. Existing failures identify the mechanism only; they do
  not select the replacement values.
- Wrote `docs/BUDGET_CALIBRATION.md` before new collection: C1 seeds 101/102/103,
  normal and varied-agent benign traffic, 120s each. Fixed the fitting rule in
  advance (125% peak 60s per-account demand and two-task burst). Independent
  validation uses seeds 201/202/203, C0/C2/C3, with normal/varied benign traffic,
  mixed traffic and paced under-cap DoW. Freeze the candidate before validation.
- Added B-owned scripts for a varied-step benign workload, explicit harness
  adaptation/metadata, private namespace orchestration, campaign execution and
  calibration fitting. A's `locust/`, `eval/` and `ebpf/` files were not edited.
  The adapter explicitly records the selected workload file/hash and effective
  policy; it uses A's original capture, timeout, invalidation and reset behavior.
- Calibration fitting rejects held-out/untagged/non-C1 runs and requires unique
  client/feature/decision joins with exact whole-task usage. Four new focused
  tests pass; the private launcher passes shell syntax checking. Next: namespace
  smoke check, six fresh C1 captures, fit/freeze and separate validation.

- Smoke attempt `budget-smoke-v1` stopped at readiness before traffic because
  Locust was missing from the virtualenv. Preserved its failed manifest/log.
  Installed the project's workload requirements with Locust 2.47.0; its Redis
  constraint moved the client from 8.1.0 to 6.4.0. Saved environment metadata and
  reran the full checks using an owned disposable Redis/DB 15: 79 app/contract,
  109 eval tests (one existing gevent warning), and 12 HTTP probes passed.
- All six clean-source C0/C2/C3 namespace smoke runs in `budget-smoke-v2` passed.
  API/mock step and token counts agree for both benign scenarios. Evidence for
  these baseline checks is under `docs/evidence/budget_calibration/`.
- Starting six 120s C1 calibration captures from a clean dedicated worktree;
  source is isolated from any subsequent report/helper edits. No policy values
  or model thresholds have changed yet.

- Collected all six C1 worker-valid captures (2,985 feature rows initially), with
  clean source `3cbb1f2` and exact API/mock totals. The stricter fitting gate
  rejected normal seed-101 run 1: nine client ReadTimeouts and one ConnectionError
  prevent complete request-ID joins. Server logs show no corresponding app
  exception; the cause of that transport interval is not established. Preserved
  the entire capture under `ml/data/budget-calibration-v1/excluded/`, including
  a rejection record, and started a full same-seed repetition with a new retry ID.
  No candidate was fitted from the incomplete run and no validation data was used.
- Added a regression for two concurrent eight-step normal tasks on one account.
  It reproduces `[200, 429]` under the original capacity, where the desired
  calibrated burst is `[200, 200]` with a later over-budget task still throttled.
  The expected old-policy failure XML is preserved. Six calibration/helper tests
  pass, including rejection of fractional costs and separation of normal/varied
  C0 baseline references. The validation summarizer now verifies all 36 planned
  runs, matched triplets, labeled benign bans and independent usage totals.
- A small offline probe on 32 calibration feature rows found identical scores
  when batched (max difference 0), with 177.11ms total single scoring versus
  7.00ms in one vectorized call. Saved it as an offline optimization lead, not a
  live latency claim. The frozen model/scoring path remains unchanged in this
  budget campaign so the allowance's effect can be measured independently.

- The same-seed replacement completed without chat transport failures. The six
  accepted calibration captures now contain 3,046 feature rows and 1,035 measured
  chats. The largest task costs 19,044 tokens; peak per-account 60s demand is
  113,550 tokens. The predeclared rule selects **40,000 capacity / 2,400 tokens/s**.
  Saved accepted run hashes and the fixed rule in
  `docs/evidence/budget_calibration/frozen_policy.json` before validation.
- Applied only those default token values in `waf/config.py`. Request/login/chat
  request limits, output cap, strike thresholds, ban expiry and scoring/model are
  unchanged. Updated capacity-sensitive tests and documented the derived private
  bucket cleanup TTL (34,334ms); shared TTLs/schema remain unchanged. Master plan
  v1.4 and both member plans explicitly mark independent validation as pending.

- Candidate regressions passed **82 app/contract tests**, **109 eval tests** and
  **12 HTTP probes**, all against owned disposable Redis/DB 15. The shared-account
  burst reproducer now passes: two large tasks succeed and a third is throttled
  without banning ordinary browsing. Saved candidate XML/HTTP evidence under
  `docs/evidence/budget_calibration/`. Frozen model SHA-256 is unchanged.
- Freezing the candidate source for the 36 independent validation runs: three
  repetitions at seeds 201/202/203, normal/varied benign, mixed and paced DoW,
  matched C0/C2/C3. No adjustment may use these results as calibration data.

- Independent validation is running from clean source `9cd6f4a` in
  `/tmp/walletguard-budget-validation`; artifacts are under
  `eval/runs/budget-validation-v1/`. After 24/36 runs, normal/varied benign-only
  C2 has 0 denials/0 bans over 1,498 requests and C3 has 0/0 over 1,495. These
  are interim counts, not final acceptance. First paced DoW server outputs are
  162,000 C0 / 70,200 C2 / 67,500 C3 tokens, with explicit token throttles in both
  enforced modes. The higher allowance supports normal agents but permits more
  residual abuse; do not describe it as complete attack prevention.
- Added post-run reporting for explicit token throttles, mixed per-attack outcomes
  and benign model flags separate from policy denials. No runtime/model changes
  enter the frozen budget campaign. Six accepted calibration CSVs are exported
  with labels for future independently split model work.
- Prepared a separate `codex/b-model-calibration` checkout at
  `/tmp/walletguard-model-work` for the next B phase. Its protocol is fixed before
  training: seven behavioral/cost inputs with log1p, 100-tree IsolationForest,
  seed 42, benign 101/102 fit and 103 calibration, a 5th-percentile flag threshold
  behind the unchanged corroboration gate, plus fresh C1 test seeds 301–303 and
  401–403. Original models/evidence stay immutable and budgets remain frozen.
- Prepared backward-compatible model input/transform manifests and bounded
  asynchronous microbatch scoring (32 rows, 2ms collection, 256 queued rows).
  Five focused queue tests passed in 0.06s with normal local event-loop/thread
  wakeups. The restricted test process stalled on cross-thread wakeups and was
  terminated by its timeout; the same tests pass with ordinary socket permissions.
  No production runtime workaround was added for that execution restriction.
  Full ML regressions/training are deferred until the measured budget run ends.

### 2026-11-18 — completed independent budget validation; continued model work

- All **36 runs** completed at source `9cd6f4a`, forming 12 matched C0/C2/C3
  triplets, seeds 201/202/203. The post-run validator checked clean code, identical
  scenario/policy settings within each triplet, full source coverage and exact
  independent API/mock tokens/steps/cost. Report:
  `docs/BUDGET_VALIDATION_RESULTS.md`; evidence in
  `docs/evidence/budget_calibration/results.csv` and `validation.json`.
- Policy safety targets met: **0/2,804 C2** and **0/2,749 C3** observed benign
  denials, zero benign bans across normal/varied benign and mixed runs. C2 has two
  unresolved `GreenletExit` requests at worker shutdown (one product read, one
  chat, each under 1ms). They remain unknown, not successes or blocked requests.
  Even the conservative per-run unknown-as-denial bound remains below 1%. The
  JSON keeps policy-safety and complete-client-outcome status distinct; strict
  complete-outcome status is false for the two affected C2 groups.
- Paced DoW medians: C0 outputs 162,000 tokens, C2 70,200 and C3 67,500. C2/C3
  each record 12 explicit token throttles across their three runs. Median ASR is
  100% / 41.27% / 40.32%. Report the allowance/security tradeoff and residual abuse;
  this is not full attack prevention. The original 81-run data remains frozen.
- Updated the current plans, checklist, README and Redis private-TTL notes to
  distinguish completed budget calibration from pending model/kernel work. No
  shared key/shape/TTL, request cap, strike limit, ban TTL or allowlist was changed.
- The separate model/scoring source passed **90 app/contract tests**, **109 eval
  tests**, and **12 HTTP probes**. Its adapter adds Locust's five-second graceful
  stop timeout to avoid the observed client-shutdown interruptions in future
  campaigns; it records that option without editing A's harness/workloads.
- Model source `86f34e5` reproduced the original forest's threshold and every
  preserved test score exactly. Candidate v1 (seven log1p inputs, fresh benign
  fit/calibration, 5th-percentile flags) achieved 99.82% historical recall but
  flagged 25/191 historical benign rows (13.09%); preserved and rejected it.
  Its hash is `8332d8a41b9a347eff8b9231680adc93c4c4f7e3b0b7eea6fd59432fa1e38d76`.
- Before opening fresh test metrics, defined v2 by adding only the original
  benign fitting run to fitting and its separate calibration run to calibration,
  covering both five- and ten-user normal traffic. Features, seed, tree count and
  percentile stay fixed; no held-out rows enter training. The still-unopened
  fresh C1 test set is collecting seeds 301–303 and 401–403. Revision rationale is
  in the local `docs/MODEL_CALIBRATION_REVISIONS.md`; v1 is not silently replaced.
  No new model has been deployed on main or in the completed budget campaign.

### 2026-11-18 — fresh model acceptance failed; isolate scoring performance

- Completed nine independent C1 test groups at clean source `86f34e5`: six
  normal/varied benign groups at seeds 301–303 and three attack groups at seeds
  401–403. Explicit request-ID joins yield 11,590 rows (2,308 benign / 9,282
  malicious), CSV SHA-256
  `d8c1f33ad7d29e37a03cb50ad3788ee855b52479e6d55a461e7f72cce859c251`.
- Preserved v1 and v2 development failures. Before opening fresh results,
  fixed final v3 to three log1p inputs (request rates and max output), with
  unchanged broadened benign groups, trees, seed and calibration rule. The
  revision record explains the historical comparisons and development bias.
- Final candidate hash
  `1b4dc810cb605abecb063a6e2624b4fda32fe696174ecb1df7c1c17784d1f361`
  achieved 628 TP / 84 FP / 8,654 FN / 2,224 TN: precision 88.20%, recall
  6.77%, benign detector flags 3.64%. Recall and precision fail the previously
  fixed >=20% / >=90% gates. Rejected it; no candidate live-safety campaign or
  deployment is authorized by those failed gates. Fresh test rows must not be
  reused to tune another candidate.
- Frozen original model remains active. On the same fresh groups its recall is
  0.0646%, precision 33.33%, benign detector flags 0.520%. These low-recall
  results remain explicit; budget enforcement does not establish model quality.
- Both explicit training input profiles and the scoring prototype now pass
  **91 app/contract tests**, **109 eval tests**, **12 HTTP checks**. Evidence:
  `docs/evidence/model_calibration/prototype_*`. Reproduced original training
  still matches every historical score and threshold exactly.
- Matched performance-only campaign is running at clean source `c220319` in
  `/tmp/walletguard-model-performance`, original model unchanged. Twelve C3
  direct/batched runs cover benign and mixed workloads at seeds 601–603.
  Each run records batching settings and a five-second Locust stop timeout.
  A's `eval/`, `locust/` and `ebpf/` files remain untouched.

### 2026-11-18 — recovered interrupted scoring campaign

- The environment restarted and cleared the temporary worktrees. Seven completed
  captures are intact. Mixed direct repetition 2 had empty manifest/ban/usage/app
  JSON snapshots despite appearing in the index; it is excluded and preserved
  under `eval/runs/model-performance-v1/excluded-restart/`. Repetition 3 had no
  manifest and did not start successfully. Do not treat those as valid results.
- Restored detached source `c220319` and its synthetic credential fixture. Replayed
  mixed direct seed 602 and the four seed-603 runs with identical commands, model,
  budgets, duration and batching settings. The same-seed reverse order for mixed
  repetition 2 remains batch then direct, with the restart between them. Record
  this interruption as a limitation; raw captures preserve both attempts.
- Updated stale journal summary, model research evidence and both plans. Model
  replacement remains rejected; source profile support alone does not deploy it.

### 2026-11-18 — completed scoring performance validation

- All twelve clean-source runs passed capture validation, matched as six pairs.
  Report `docs/SCORING_PERFORMANCE_RESULTS.md`; CSV/JSON under
  `docs/evidence/model_calibration/performance.*`. Validator checks matching
  source/model/policy/seeds/workloads, identities, timing and API/mock totals.
- Median benign p95: direct 128.56ms vs batch 120.18ms. Mixed-load benign p95:
  direct 712.05ms vs batch 291.50ms. Mixed scoring p95: 165.39ms vs 52.99ms.
  Keep bounded batching (32 rows, 2ms, capacity 256) as the default. Original
  model/threshold remain unchanged; size 1 retains the direct comparison path.
- Batched benign outcomes: zero denials/unknowns/bans over 1,088 requests.
  Direct: zero denials/bans over 1,044, with one 0.858ms chat GreenletExit at
  shutdown retained as unknown. Five-second graceful stopping reduces but does
  not eliminate every interruption. Earlier commentary claiming complete direct
  outcomes was premature; the final report includes the unknown explicitly.
- Mixed CPU median rises from 91.12% to 96.75% of one core as throughput changes;
  do not claim CPU-per-request savings. No C0 performance pair was measured in
  this campaign. C0 overhead evidence remains in the earlier matched campaigns.
- Final check command initially used a nonexistent contract/tests directory, then
  a pytest entrypoint missing repository imports. Corrected to python -m pytest
  tests contract in a private network namespace with disposable Redis DB15.
  These invocation failures did not indicate a runtime test failure.

- Final isolated regression completed: **91 app/contract tests**, **109 evaluation
  tests** (one known gevent monkey-patching warning), **12 real-HTTP checks**.
  Results: `docs/evidence/model_calibration/final_*`. Disposable Redis and every
  owned service stopped afterward. `git diff --check` passes; A-owned source
  directories have no changes from main. Original model SHA-256 remains `bb0116…ca1`.
- Next: publish reviewed source/reports to main, preserve ignored raw captures
  locally, and keep recall improvement and A's real kernel/C4 integration open.

### 2026-11-18 — published calibrated budgets and validated scoring on main

- Published reviewed source/reports through the GitHub connector at
  `01d21d934c7e6077afa713b1d4c707bc9655d68d` on `main`, using an expected-head
  check and no force push. Remote tree `76f21105256367999073ba6336e8610af5f4434d`
  exactly matches the tested local checkpoint `648a687` tree. GitHub recreates
  commit metadata; measured local revision IDs remain recorded honestly.
- Upload includes source, plans and compact evidence only. Raw captures and
  rejected model binaries stay in ignored local directories. Original deployed
  model remains byte-identical. No A-owned source changes or shared-schema changes.
- A can pull main and continue schema-v2 sensor/enforcement work in parallel.
  B still owns recall research with new independent test groups. Collect real
  sensor data jointly before augmented training/C4 and final IT-1–IT-6.

### 2026-11-18 — start independently split directional-volume experiment

- User authorized recall research, new data and replacement testing while keeping
  validated budgets/batching. Branch `codex/b-directional-volume`; protocol fixed
  in `docs/DETECTOR_VOLUME_EXPERIMENT.md` before any new collection or fitting.
- Benign-anchored synthetic probes confirm normal-score saturation beyond fitting
  support, including the rejected three-input forest. Saved diagnosis JSON and
  verified IsolationForest split/score behavior against official sklearn docs.
  No old held-out rows are used for this candidate's selection or training.
- New candidate retains IsolationForest, benign-only fitting, 100 trees, seed42.
  It models log1p(max scaled request/task volume), scales from fitting p95, and
  treats below-fitting-median intensity as normal. Threshold stays benign-calibrated
  fifth percentile. No score penalties, new blocking rule, feature version/Redis
  contract change or hardcoded attack threshold. Original model stays active.
- Added `ml/volume.py`, explicit volume artifact validation, trainer profile,
  fresh-data/live runners and five regression tests. Existing profiles remain
  compatible. **96 app/contract, 109 eval, 12 HTTP checks passed**; one known
  gevent warning. Initial restricted two HTTP fixture setups lacked sockets;
  rerun in disposable namespace passed. Evidence under `docs/evidence/volume_experiment/`.
- Fresh groups: fit701/702, cal703; held-out benign711–713 and attack721–743;
  live751–753 only after offline acceptance. No earlier held-out data is reused.
  Preserve all rejected captures. Acceptance criteria unchanged; no retuning from
  new held-out metrics. A's implementation directories remain untouched.

- Measurement source frozen at `816145e` in `/tmp/walletguard-volume`;
  output `ml/data/volume-v1`. First five fresh fitting/calibration captures
  accepted with clean source, no transport failures, and independent API/mock
  usage equality. No model/test metrics opened. Collection and conditional live
  replay use `/tmp/p20-volume-chain.py`; source protocol/runners are committed.

- All six benign fitting/calibration captures accepted without exclusion. Candidate
  frozen before test capture: SHA-256
  `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`.
  1,055 fitting / 519 calibration rows, threshold -0.4738787278010676; fitted
  scales [10, 50, 3226.8], median-intensity gate0.8. These values are now immutable.
  Fresh held-out collection begins; no model deployment or quality claim yet.

- All 21 C1 captures accepted without exclusions. Fresh test CSV has 23,368
  rows (1,594 benign / 21,774 malicious). Frozen volume candidate passes offline
  gates: TP21,558 FP92 FN216 TN1,502; precision99.575%, recall99.008%, benign
  detector flag rate5.772%. Every attack run has positive recall. Original on
  identical rows: TP15 FP10 FN21,759 TN1,584; precision60%, recall0.0689%,
  benign flags0.627%. Full per-run metrics and joins copied to evidence.
- The candidate remains inactive. Conditional live validation begins at unchanged
  source816145e, 18 matched C0/C3 runs, seeds751–753. Higher benign detector flags
  must not become unacceptable policy denials/bans. No post-test retuning.

- First live grid completed all18 valid captures, but strict live acceptance FAILED:
  one benign varied C3 product request ended GreenletExit at0.412ms, retained as
  unknown; no observed benign denials/bans. Full failed grid/report preserved.
  Candidate remains inactive despite its offline quality improvement.
- Root cause investigation: A's LoggedUser._past_deadline calls runner.quit from
  the user greenlet; installed Locust stop_users explicitly kills a current user
  that calls quit. Five-second stop-timeout alone does not remove this path.
- Defined an independent follow-up in the protocol BEFORE replay: opt-in B
  lifecycle driver and source/hash metadata, no A-owned source edits. Expired
  users stop individually; a separate supervisor drains/terminates the worker.
  Per-user deadlines unchanged; non-gated CLI watchdog +10s, overrun checks stay.
  Frozen candidate/hash/threshold unchanged. Focused tests plus six smoke runs
  precede one new 18-run confirmation at seeds761–763. Preserve both outcomes;
  this is a lifecycle fix, not retuning or relaxing the failed completeness gate.

- Lifecycle source frozen at `b152787` in a separate clean checkout. Seven focused
  volume/lifecycle tests pass. All six 7s C0/C3 normal/varied/mixed smoke runs
  meet the unchanged safety/completeness checks with supervised_deadline_v1.
  Smoke uses seed861 and is not final acceptance. New confirmation761–763 starts;
  original failed live grid and immutable offline artifact remain preserved.

### 2026-11-18 — qualified volume model, preserved lifecycle failure, activated default

- Independent confirmation completed18 matched C0/C3 runs at source `b152787`,
  new seeds761–763. Post-validator checks exact expected grid, source/model hashes,
  matching policy/workload/identity/scoring metadata and API/mock token/step/cost
  totals. All966 benign C3 requests: zero policy denials, unknown/errors/timeouts
  or bans. Offline quality gates and confirmation gate pass. Initial failed18-run
  grid remains under volume_experiment evidence, not overwritten or relabeled.
- Current C3 default is the frozen qualified volume artifact, hash1eb842…829e3,
  copied under `ml/artifacts/model_base_volume_v1.joblib` with its original JSON.
  Config default points to it; explicit historical overrides still work. Original
  artifact bb0116…ca1 remains byte-identical. No bucket/strike/ban/allowlist/schema
  or A-owned source change. The only post-measurement runtime change is the default
  artifact path; measured confirmation already used those exact frozen weights.
- Full final regression: **98 app/contract**, **109 eval** (one known gevent warning),
  **12 real-HTTP C0/C1/C2 probes**, plus a **real-HTTP default C3 startup/eight-step
  chat/dashboard probe**. A probe invocation initially omitted required redis_url;
  corrected standalone probe passes. Owned services/scratch Redis stopped.
- Re-trained both the new model and original base on their exact respective CSVs/
  splits. Each threshold and EVERY corresponding held-out score match exactly
  (23,368 new rows,10,276 historical rows). Frozen artifacts were not replaced by
  metadata-different replays. Proof in volume_confirmation/retraining_reproducibility.json.
- Updated master v1.5, both member plans, checklist, model cards and A-agent handoff.
  63 new captures total:21 C1 +18 first live(failed completeness) +6 driver smokes
  +18 independent confirmation. Report high benign detector flags5.77% separately
  from zero observed policy denials. These are short, synthetic workload-family
  checks; no production/C4/final joint benchmark claim. A's sensor/enforcement and
  joint real-signal data/augmented training remain the next integration point.

### 2026-11-18 — verified model publication

- Published qualified model, runtime, plans and compact evidence on main at
  `fa95a240e7e1d6159b81a7e68f054845df639249`, expected-head checked, no force.
  Fetched remote tree `fe02f29af9aaa3165b66e327a022e7b34599eacb` exactly matches
  tested local checkpoint0d5f0a6. Uploaded model Git blob SHA also matches locally.
  Original model remains bb0116…ca1; new artifact remains1eb842…829e3.
- GitHub recreates commit metadata; original measured source816145e/b152787 IDs
  and runtime/source hash evidence remain explicit.
  Raw CSVs/captures remain local/ignored; included binary and manifest let A run
  current C3 from a fresh clone without training on B's local files.
- Task complete for this B phase. Next: A pulls main, delivers real app-scoped
  sensor/enforcement telemetry, then both collect real-signal C1 data for augmented
  training and C4/IT-1–IT-6/final C0–C4 runs. Do not retune on the opened test groups.

### 2026-11-18 — begin fixed-policy robustness study

- User requested push of completed work and new slow/distributed/shared-account/
  legitimate-burst tests. Remote main verified already at79f3d24; clean qualified
  baseline preserved. Branch `codex/b-robustness-study`; protocol fixed before data
  in `docs/ROBUSTNESS_PROTOCOL.md`. No app/WAF/model or A-owned source changes.
- Added five B-owned profiles under scripts: slow mixed72s; distributed account/IP
  fanout60s; shared legitimate account36s; within-capacity bursts30s; above-burst-
  capacity but below-sustained-rate bursts50s. Each has matched C0/C2/C3 and three
  fresh repetitions1101–1103 (45 captures). Separate15 short pipeline checks use
  seed1191 and explicit0.1 smoke timing. No model fitting/threshold selection.
- Separate B identity files declare shared account user1 and attack-only source
  redistribution across14 existing namespaces. Canonical identities and all A
  source remain unchanged. Both maps validate and exclude management IPs.
- All actors synchronize on A's existing setup/measure gate through B's adapter;
  authenticated users log in, anonymous users announce ready. Runtime resets keep
  sessions. Supervised shutdown and explicit hashes/actual account/rate plans are
  recorded. Actual client outcomes/usage, not ideal scheduled counts, are evidence.
- Four focused tests verify that slow/distributed rates stay inside the declared
  individual allowances, shared-account pressure isolates account limits, and
  legitimate bursts separate capacity from sustained-rate constraints. **102
  app/contract tests,109 eval tests (known gevent warning),12 HTTP probes pass**.
  Evidence under docs/evidence/robustness. Window-counter boundaries also checked.
- Current qualified artifact remains1eb842…829e3; budgets40,000/2,400, batching32/2ms,
  strike/ban/allowlist/outage semantics and schema2 remain fixed. Unfavorable ASR
  or benign comfort outcomes are findings, never reasons to discard valid captures.
  Any later remedy requires a new prospective experiment and fresh validation.

- Source frozen at3904048 in `/tmp/walletguard-robustness`; root raw outputs
  `eval/runs/robustness-smoke-v1` and `eval/runs/robustness-v1`. All15 smoke
  captures passed identity coverage, clean-source/model checks, independent API/
  mock totals and transport/classification completeness. Smoke comfort/security
  outcomes are not acceptance data because timings were explicitly compressed.
- Fixed-policy45-run campaign starts at unchanged source/model/parameters. No
  tuning or code changes enter the frozen measurement checkout. Large raw logs
  remain ignored/local; compact smoke validation copied into durable evidence.

- Interim repetition1 findings (not final): slow mixed C0/C2/C3 each allow144/144
  scrape objectives and5/5 token-generation objectives; credentials3/15 successful
  in every mode. The attacks stay within individual allowances, exposing residual
  abuse despite earlier high-rate detector recall. Shared-account C0 allows180/180
  legitimate measured requests; C2 blocks102/180. C3 and further repetitions are
  captured separately. These are valid unfavorable observations, not excluded runs.
  Burst cases and all remaining repetitions continue with the frozen controls.

- Two full repetitions complete:30/45 captures, no exclusions/retries so far.
  First shared-account C2/C3 each block102/180 legitimate requests and ban4IPs;
  first above-cap burst C2 blocks480/630, C3 blocks475/630, each banning5 legitimate
  IPs. First within-cap burst C0/C2/C3 each succeed270/270. Second slow C3 repeats
  scrape144/144 and DoW5/5 success; correct synthetic credentials also continue.
- Clarified fixed-source assumptions without changing behavior: clients continue
  their schedule after429, no Retry-After backoff. Above-cap profile periodic rate
  is1.75/s; finite50s window includes126 requests/IP (2.52/s), inside integrated
  initial-plus-refill130 but above instantaneous capacity30. Actual rates are
  reported. These nuances remain visible in the protocol/results interpretation.
- Final repetition continues at3904048. No model retraining or policy change.

### 2026-11-18 — completed fixed-policy robustness matrix

- All45 measured captures form15 matched C0/C2/C3 triplets, three repetitions at
  seeds1101–1103, frozen source3904048. Fifteen compressed-timing smoke captures
  remain separate. Independent validator checks complete grid, clean source,
  identity/model/policy/workload/driver matching and independent API/mock totals.
  Report `docs/ROBUSTNESS_RESULTS.md`; CSV/JSON in docs/evidence/robustness.
- Current model and every app/WAF/ML/common runtime file remain unchanged from
  main79f3d24. No training or threshold/policy adjustment used this study's data.
  Findings apply to these new fixed-schedule profiles; no generalized protection
  or successful remediation claim. Canonical/A-owned source files are untouched.
- slow_mixed: C0 benign 0/450 denied, 0 bans; credential_stuffing success 13/45; scraping success 432/432; dow success 15/15; C2 benign 0/450 denied, 0 bans; credential_stuffing success 13/45; scraping success 432/432; dow success 15/15; C3 benign 0/450 denied, 0 bans; credential_stuffing success 13/45; scraping success 432/432; dow success 15/15;
- distributed: C0 benign N/A (attack-only); credential_stuffing success 19/75; scraping success 1500/1500; dow success 240/240; C2 benign N/A (attack-only); credential_stuffing success 19/75; scraping success 1500/1500; dow success 240/240; C3 benign N/A (attack-only); credential_stuffing success 19/75; scraping success 1500/1500; dow success 240/240;
- shared_account: C0 benign 0/540 denied, 0 bans; C2 benign 308/540 denied, 12 bans; C3 benign 310/540 denied, 12 bans;
- burst_within: C0 benign 0/810 denied, 0 bans; C2 benign 0/810 denied, 0 bans; C3 benign 0/810 denied, 0 bans;
- burst_above: C0 benign 0/1890 denied, 0 bans; C2 benign 1440/1890 denied, 15 bans; C3 benign 1425/1890 denied, 15 bans;
- Updated master v1.6, both member plans, checklist and README. New B work is a
  separate prospective study of account-versus-IP strike attribution, aggregate
  spending/harvesting scope and response-aware benign clients. Do not ban on every
  ML flag or retune using these opened tests. A continues kernel integration in
  parallel; its sensor/XDP work alone does not establish these application fixes.

- Final regression completed after measurement: **102 app/contract tests**, **109
  evaluation tests** (one known gevent warning), **12 real-HTTP probes**. Independent
  post-validator and outcome-partition sanity checks pass; no excluded/retried
  captures, zero unknown outcomes. `git diff --check` passes. Model SHA remains
  1eb842…829e3; runtime app/WAF/ML/common and A-owned source have zero diff from79f.
  Owned services and disposable Redis stopped. Raw logs remain local/ignored.
- Known-valid credential subsets are diagnostic; primary ASR keeps all malicious
  attempts. Ban counts sum per-run records, not unique people/IPs across resets.
  Current low-rate flags/blocks and benign comfort failures are evidence, not
  concealed as test failures. Final tables explicitly disclose fixed no-backoff
  pacing, partial-window burst rates, workload scope and the need for fresh remedies.

### 2026-11-18 — verified robustness-study publication

- Published reviewed source, plans and compact evidence to main at
  `259d366a2337d393e7a86eec468c11cf64612e4c`, with expected-head checking and no
  force. Fetched tree6b0cdeca636219cc9660d5eb1725498d16809fc9 exactly matches local
  checkpoint56d1a97. Earlier completed work was already published at79f3d24 when
  this task began. All requested test profiles are now completed and documented.
- GitHub recreates commit metadata; measured local3904048 remains recorded with
  workload-helper hashes so the actual run source is identifiable. Raw captures
  stay ignored/local. No app/WAF/ML/common runtime or A-owned source was changed.
- Next B phase is prospective remedy design with new independent validation;
  these now-opened datasets must not become tuning/acceptance data for a revision.
  A can pull main and continue sensor/enforcement work with unchanged contracts.

### 2026-11-18 — prospective account attribution and global wallet remedies

- User authorized implementation/testing of account-related ban and aggregate
  spending remedies. Protocol fixed before new calibration/validation in
  docs/ACCOUNT_WALLET_REMEDY_PROTOCOL.md. Branch codex/b-account-wallet-remedies.
- Candidate keeps account quota429s without treating them as IP-budget strikes.
  New private ip_budget strike namespace prevents old account-derived budget
  strikes from corroborating an anomaly after rollout. Existing active bans stay
  authoritative; IP request/login and honeypot defenses remain. Legacy variant
  is explicit and remains the default until gates pass.
- Added opt-in service-wide token bucket, using existing TokenBucket Lua/local
  conservative backend, no new math. Whole-task reservation is paired with account
  reservation; known unused tokens refunded in both; uncertain usage retained.
  Private wallet audit and bucket keys documented in contract; shared schema2
  and ban reasons/TTLs unchanged. This limits aggregate burst/sustained use, not
  a hard daily/monthly spend quota. Model/per-account allowances stay frozen.
- Seven core tests initially exposed a test-session assumption after Redis restarts;
  corrected test requires reauthentication after Redis loses sessions. Further
  migration test initially accessed lazy ASGI middleware before first request;
  corrected fixture, preserved failure XML. No auth/session policy was relaxed.
- Full checks now **113 app/contract**, **109 eval** (known gevent warning),
  **12 HTTP probes** pass. Cases include shared browsing, cross-account atomic
  admission/refunds, uncertain-generation retention, legacy-strike isolation,
  preserved IP login bans, and real Redis outage/conservative recovery.
- Fresh C1 calibration seeds1201–1203 fits a predeclared benign-only aggregate
  peak rule; no prior opened groups enter it. Freeze policy before57 validation
  captures, fresh1301–1303;19 separate smoke captures at1391. Components have
  separate acceptance gates; any failing wallet candidate remains inactive with
  no retuning. No A-owned implementation edits. Source/evidence will record all
  legacy/remedy policy flags, quota settings and private audit, not a new C0–C4 meaning.

### 2026-11-19 — fresh aggregate allowance frozen; matched remedy validation

- Candidate source frozen at5b9c23f in /tmp/walletguard-remedies. Six fresh C1
  normal/varied calibration captures at1201–1203 pass source/coverage/accounting.
  Fixed rule selects global capacity40,000/refill5,700 tokens/s, from473 measured
  chats, largest task19,092, rolling1s peak28,176 and rolling60s peak272,871.
  Policy/hash frozen before any validation; per-account40,000/2,400 unchanged.
- All19 short smoke captures pass pipeline transport/classification checks. New
  seeds1301–1303 now run57 matched acceptance captures. Default remains legacy
  until component gates are evaluated. No model fitting or test-based adjustment.
  Output: ml/data/wallet-calibration-v1 and eval/runs/account-wallet-validation-v1.
- New private wallet keys/audit and ip_budget strikes are documented in contract;
  no shared ban key, reason, required field or TTL changes. Teammate source remains
  read-only. Independent post-validator is being prepared without changing the
  frozen measurement checkout. Source control remains clean during every capture.
- Before any mixed-contention capture, added an independent nine-run gate with
  legitimate users competing against four separate DoW accounts (seeds1401–1403).
  This addresses starvation risk before global default activation. Policy/model
  and all original57 gates stay frozen; a failing mixed gate keeps wallet opt-in.
  New B-owned identity map/workload adapter leaves A and canonical inputs intact.
  Separate measured checkout will preserve the original candidate runtime bytes.
- All57 primary validation captures completed with no retries or unknowns. The
  independent reporter passes attribution, benign wallet and distributed token
  gates; API/mock/private audit reconcile and retained usage obeys C+R*elapsed.
  Shared C2 legacy310/540 denials/12 bans, C3 legacy317/540/13 bans; each remedy
  has192/540 chat denials, no browsing denials and no bans. Every distributed
  remedy capture uses274,896 vs343,620 legacy tokens (20% reduction).
- Account attribution is qualified: prepared account_pressure_bans=False default,
  explicit legacy1 replay remains. Both old/new anomaly-corroboration namespaces
  receive regression coverage. Global allowance remains pending nine separate
  mixed captures at frozen16b2503 (runtime identical5b9c23f); final tests follow.
  A-owned source unchanged, model hash remains1eb84211….
- Reporter invocation initially omitted --smoke and correctly rejected the
  19-run matrix as incomplete for57; corrected invocation passes smoke integrity.
- Mixed capture1 C0 has0/95 benign denials; first remedy C2 capture has2/95
  (2.11%), no unknowns/bans. The prospectively fixed per-run<=1% comfort gate
  fails, so the global default will remain0/0 (opt-in40,000/5,700). Finish all
  nine captures unchanged; do not increase allowances or retune on opened data.
  Attribution can qualify separately under the already declared component gate.
- All nine mixed captures completed with no retries/exclusions or unknowns.
  C0 benign0/285 denied; wallet C2 6/285 (2/95 each run); C3 4/285
  (2/95,0/95,2/95), no benign bans/setup/other failures. Global comfort gate
  FAILS; no tuning. Keep capacity/refill defaults0/0; frozen40,000/5,700 remains
  opt-in. Account-aware escalation is the qualified default; shared runs had no
  global denials, so disabling that inactive component preserves their result.
- Final isolated checks on resulting defaults: **118 app/contract**, **109 eval**
  (known gevent import warning), **12 real HTTP** all pass; owned services stopped
  and scratch DB15 reset. Added tests for actual known-short-generation refund,
  mixed identity separation, global throttles never banning under either legacy
  or current scope, default/legacy/opt-in config, and both corroboration namespaces.
- Files: docs/ACCOUNT_WALLET_REMEDY_RESULTS.md, component decision/provenance/raw
  hashes, primary/mixed/smoke CSV+JSON and XML/HTTP evidence; masterv1.7, both
  member plans, AGENTS, README, TEAM_CHECKLIST and A handoff now reflect the split
  decision/private keys. Model/account allowances/schema2 remain unchanged; no
  app/ebpf/locust/eval implementation edited. All91 fresh captures retained.
- Next: publish reviewed source and compact evidence to main; A continues real
  sensor/enforcement. B needs a prospectively defined fairness/isolation or hard
  spend experiment with new unopened groups, plus burst/harvesting/Retry-After
  follow-up. Do not retune using any now-opened experiment groups.
- Published reviewed source/reports to main **8c40962d82941291f546ef3a24249aee54898f81**, verified exact tree
  `ffd11b3d71b90a58634f5a2000fda01f8dda2ee6` against prepared09beed0; model hash unchanged. GitHub
  connected Git-data API used because terminal Git credentials are unavailable.
  No history bundle, real credentials or A-owned source changes were uploaded.
  Publication manifest records91 captures and118/109/12 final checks. Follow-up
  journal/provenance commit records this verification; then local main syncs.

### 2026-11-19 — independent fairness/burst/harvest/spend follow-up begins

- User authorized all remaining application robustness follow-ups. Frozen prospective
  protocol in docs/FAIRNESS_BURST_SPEND_PROTOCOL.md separates task-size lanes,
  benign-fitted IP/item budgets, response-aware clients and an absolute period cap.
  No labels/allowlist hints enter admission; model/account quotas stay fixed.
- Fresh fitting seeds2001–2003 normal/varied and2201–2203 bursts use existing C1
  runtime in a clean checkout while B prepares opt-in implementations separately.
  Validation seeds210x/230x/240x/250x are separate; no earlier opened data fitted.
  Hard cap is integer synthetic micro-USD with an explicitly initialized persistent
  ledger; unavailable authority cannot grant new spend. Normal default outage
  fallback remains unchanged. A-owned implementation stays read-only.
- All nine fresh C1 fits pass. Frozen rule selects wallet small9,000/1,800/s
  (302 tasks), general47,000/5,500/s (182 tasks), total56,000/7,300/s.
  Small threshold2,048 fixed prospectively. Burst peaks42 requests/800 items in1s,
  2,400 items/60s select IP capacity60 (refill2/s unchanged), item1,000/50/s.
- Implemented opt-in size lanes/item budgets and persistent integer spend ledger.
  Common synthetic prices remain exactly input3/output15 micro-USD/token. Hard
  cap cannot silently reset/refill; unavailable/missing authority blocks only
  capped chat admission. Runtime reset/API restart preserve ledger. Normal default
  local bucket fallback remains. Focused scratch-Redis **29 tests pass**, including
  concurrency/idempotency, known refunds/uncertain retention, Redis loss, restart,
  small/general isolation, preserved sustained IP bans and finite Retry-After.
- Prospective slow horizon clarified to120s before any validation (observe beyond
  short-burst depletion), with unchanged10% harvesting gate. Four separate8s smoke
  captures at2601 precede93 measured runs. All source/policy/model/client hashes
  will be fixed; no tuning from these groups or changing A-owned implementation.
- Pre-freeze full checks:132 app/contract and109 eval pass;12 real HTTP probes
  pass. Earlier131-test pass preceded an additional monetary-reservation/anomaly
  refund test. Query parsing now uses FastAPI/Pydantic integer semantics, so
  accepted values like per_page=100.0 cannot bypass item quotas. Added explicit
  regression coverage; no data-dependent policy/model adjustments.
- All four distinct pipeline smokes pass with no transport/classification unknowns.
  Their short-window security gates are not acceptance evidence. The93-run frozen
  validation matrix is running at e85db20, independently of fitting15e37e7.
- Corrected stale master next-step calibration prose and B's unchecked base-model
  improvement entry: those earlier gates already passed. Real augmented training,
  kernel integration and joint acceptance remain pending. No runtime source edits
  are made in the frozen measured checkout.
- Interim repetition1: lane C2/C3 mixed0/95 benign denied each, total302,091
  tokens vs370,815 current (18.53% lower). Varied benign lanes also have zero
  denials. Fixed bursts: current C2 denies480/630 with5 ban records; resource
  C2/C3 each0/630 denied,0 bans. These are interim, not final qualification.
- Retry baseline recorded30 backoff events (~30.09 completed wait seconds) in
  repetition1. Actual attempts/denials and fixed-schedule opportunities remain
  separate. Tail wait ending at deadline may lack a final stat write; documented
  recorded wait sums as lower bounds. Independent validator now also checks each
  lane's own C+R*elapsed bound without changing frozen runtime or test thresholds.
- Interim distributed repetition1: resource C2/C3 each160/375 successful scrape
  pages vs375/375 current (57.33% fewer successful page deliveries). All arms
  still extract all5,000 unique catalogue products. This is volume mitigation,
  NOT prevented unique-data harvesting. Independent report labels its original
  unchanged>=10% criterion scraping_volume, and reports unique products/run
  separately; no acceptance criterion or parameter was loosened after opening.
- Repetition1 complete (31/93). Slow resource C2/C3 volume reduction13.75%
  (207/240 vs240/240), no benign denials in250 attempts each. Absolute spend
  C2/C3 both charge991,620 micro-USD ($0.991620) vs C0$2.974860; ledger agrees
  exactly and remains below1,000,000 cap. Original A fast scraping replays complete;
  verify final independent preserved-defense gate across all repetitions.
- Before any combined capture, defined a separate12-run compatibility gate at
  seeds2701–2703 (plus8s smoke2709):30 users, ten benign burst users must complete
  all630 planned requests successfully while20 attack users run concurrently.
  This makes default rollout depend on both original component gates and fresh
  combined acceptance. All original93 runs continue unchanged at e85db20.
  New adapter extension changes only additional client profiles/variants; runtime
  code/parameters remain identical. No actor labels enter WAF admission.
- Repetition2 completes62/93 valid captures; no exclusion/retry/transport unknown
  observed. Resource bursts again0/630 denied in each candidate; current480/630
  with5 bans. Second cap runs both991,620 micro-USD, second fast C2/C3 each3 bans.
  Repetition3 is running. No fitted values or frozen runtime changed.
- Resumed from persistent evidence after temporary tool sessions/worktrees expired:
  all93 component captures had completed. Independent report passes fairness,
  bursts, strict hard spending, preserved defenses and both scraping-volume gates.
  No poor-outcome exclusions or retries. Restored only the frozen f6de6d2 combined
  checkout; runtime/model unchanged, raw evidence retained. Fresh combined smoke
  and12 compatibility captures now start before any default change.
- Combined gate passes:12/12 captures, each candidate completes exactly630 benign
  requests successfully (C2 1,890/1,890; C3 1,890/1,890), no bans/setup/other
  failures or all-actor unknowns. Original93 gates and audit bounds also pass.
  Total current study119 captures:9 fits,5 smokes,93 component+12 combined.
- Applied only the qualified Config defaults (lanes/IP/items), preserving account
  quotas/model and hard-spend opt-in0. Environment0/0 wallet disables default
  lanes; historical adapter explicitly restores old options. Historical boundary
  and pooled tests select their original policies; added real default-path test.
- Final133 app/contract and109 eval tests pass. Initial developer HTTP catalogue
  assertion failed because45 small20-item pages legitimately fit new quotas.
  Corrected the probe to explicitly request100-item pages (true resource flood),
  retaining its initial failure record; no runtime or acceptance target changed.
  Only the affected12 real-HTTP probes are rerunning. Pre-default132-test evidence
  remains separately saved; new monetary restart test also varies API run_id.
- Corrected12 real HTTP probes pass. Final total133 app/contract,109 eval and12
  HTTP checks all pass; scratch DB15 reset and all owned services stopped. Checked
  JSON/XML, report links, source-tree identity and unchanged model hash1eb84211….
  New defaults equal the explicit policy in accepted live captures; only Config
  default selection changed after measurement, not token math/decision logic.
- Results/controls guide, masterv1.8, both member plans, AGENTS, README, shared
  private-key contract, team checklist and A handoff now record the qualified
  release. Hard spending is always opt-in. Scrape volume gains are13.75% slow/
  57.33% distributed; public unique-catalogue exposure remains5,000 items.
  Identical small-job contention and real C4/IT-1–IT-6 remain open. No A-owned
  source changed. Remote main still6b82e70 before publication; reviewed release
  and compact evidence will publish with an expected-head lease and exact-tree check.
- Published reviewed release **fc37e6d4887e8b35641322084b500de64846275c** to main, verified exact tree
  `82bcf9a4a7a300c8255295b31d351e433a073211` against prepared3484c5f. Model hash remains1eb84211….
  Connected GitHub API used because terminal Git credentials are unavailable;
  no history archive or real credentials uploaded. Publication manifest records
  119 captures,133/109/12 final checks, fitted defaults, hard-cap opt-in and no
  A-owned source edits. Follow-up provenance/journal commit records this check.

### 2026-11-30 — augmented detector real-sensor freeze and independent offline comparison

- Topic branch `codex/augmented-detector-capture` starts at Member B's handoff
  `68c0d6f`; tooling commits `c07da66` through `035b9e3` add the real-sensor
  C1 collection path, deterministic fixed-v1 benign journey, strict freeze and
  independent offline evaluator. Ownership exception: A-owned `ebpf/`, `locust/`
  and `eval/` were changed for the requested joint handoff work, not silently.
  `ebpf/tests/` were restored and two stale smoke expectations corrected.
- Linux VM Ubuntu 24.04.5, kernel 6.8.0-149-generic, BTF present; 215 pytest
  tests passed on the VM before the smoke-expectation correction. The first
  inbound-byte smoke showed real attach, accept/SYN and 80 inbound bytes from
  `10.20.0.25`, but failed a stale `available_fields` assertion (missing the
  now-present `failed_conn_10s` in the test); scratch DB15 was empty afterward.
  The correction is `035b9e3`. Passing post-fix inbound/egress/exec smoke
  outputs were not supplied in this handoff, so do not mark them independently
  verified here.
- Four separate sensor-backed C1 runs (fit-r1/r2 and cal-r1/r2) each recorded
  `invalid=false`, zero reported sensor loss, 270 fresh measured chat rows and
  step counts 1:70, 3:70, 5:70, 8:60. C1 used
  `WAF_MODE=observe WAF_ML=0 WAF_EBPF_SIGNALS=1`, with XDP detached; it is a
  collection variant, not C4. Fit/calibration each contain 540 chat rows.
  Source manifests, attempts, features and measured sensor events are at
  `eval/captures/conditional-fit-v1/runs/`. Freeze occurred on clean `035b9e3`
  before independent data were opened. Artifact
  `ml/artifacts/model_conditional_v1.joblib` SHA-256
  `f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`;
  dataset SHA-256
  `46abdb84fb5d004a1d842756784bcf2cb5ac0f26f2aa354b06a1d4f5d5c963e1`,
  threshold `-0.6372209587535035`, seed 42, 100 trees. The JSON manifest
  records per-run hashes, input order and Python 3.12.3/NumPy 2.5.5/
  scikit-learn 1.9.1.
- The predeclared six held-out C1+sensor runs all printed VALID; raw archives,
  manifests, `plan.json`, and `index.json` are under
  `eval/captures/conditional-test-v1/`. Report:
  `eval/results/conditional-eval.json` (`passed=true` for its implemented
  offline checks). On 810 fixed-v1 benign chat rows candidate false flags
  0 versus C3 390 (C3 artifact SHA-256
  `1eb84211004b6abe42cd2b8ec03e4b06b8504884ad0a8b9c1ca81ce2f55829e3`);
  DoW recall 267/267, 153/153, 84/84 at 0.5/1.0/2.0-second pacing for
  **both** scorers, zero C3-only attack detections. Candidate precision 1.0,
  C3 precision 0.5638 on this cohort; both recall 1.0. C3's original manifest
  records Python 3.11.18/NumPy 2.4.6, while both scorers were evaluated
  together on this VM's Python 3.12.3/NumPy 2.5.5; scikit-learn 1.9.1 matches.
  Median batched scoring time: candidate 0.00519, C3 0.00442 ms/row.
- **Limits:** masking kernel connection counts changed 0/1,314 held-out flags
  (mean delta on changed flags is undefined). The synthetic unit test shows
  a changed *score* with HTTP corroboration, not the required qualifying flag
  flip. Benign held-out traffic is fixed-v1 rather than a separately varied
  cohort; only DoW attack-family recall was measured. Observe mode supplies no
  enforcement FPR or autoban claim, and these batch timings are not client or
  WAF p50/p95. Protocol criteria 1 and the measured part of 2/3 pass on the
  declared cohort; the complete criteria 2/3, kernel criterion 4, and joint
  criterion 5 remain open. C4 remains disabled pending B/A review and IT-1..IT-6.
- Evidence commit `2dc52f6` was pushed only to the topic branch using Windows
  credentials after fetching from the VM over SSH. Next: review this record
  and open a PR against `codex/augmented-detector-handoff` (not main);
  arrange independent varied benign/kernel-contribution and joint acceptance
  separately without tuning the already-opened evaluation set.

### 2026-11-30 — fit/calibration accounting archive completed

- Pulled byte-identical copies of the four original VM `eval/runs/benign-c1-*`
  directories over SSH into an ignored Windows import directory. Checked all
  32 previously archived files against those originals before adding the 68
  missing files (usage, decisions, API/mock/sensor/Locust logs, health/worker
  records and bans). The original VM runs and frozen model were not modified.
  Empty `gate/` directories contain no records to preserve.
- `scripts/audit_conditional_accounting.py` independently verifies the frozen
  manifest/feature hashes, sensor event and log hashes, measured UUID joins
  into both features and WAF decisions, and API/chat totals against client
  attempts and mock **after-minus-before** snapshots. The mock-before snapshot
  contains sensor warm-up traffic, so its absolute after value is not the
  measured-run total. All four runs pass: each has 270 measured chat attempts,
  1,110 backend calls, 1,103,480 input tokens, 387,200 output tokens and
  $9.11844 synthetic cost; zero mismatches. Machine-readable totals and the
  eight audited file hashes per run are preserved in
  `eval/results/conditional-fit-accounting.json`.
- Windows has no pytest package; the Python audit ran successfully on the
  complete source import and the augmented archive, and both audit source and
  new regression tests compile. Run the focused pytest check on the Linux VM
  when the branch is synced. Scoped `.gitattributes` keeps archived `.log`
  bytes LF on Windows checkouts so the original sensor-log hash remains
  reproducible. This closes the fit/calibration accounting packaging gap,
  **not** the varied-benign, kernel flag, enforcement, or joint C4 gates.

### 2026-11-30 — post-fix real-sensor scratch smokes

- The original VM checkout at `2dc52f6` retained its `.venv` and captured
  untracked evidence; a separate audit worktree at `d54bc9f` did not have a
  local `.venv`, so its first smoke stopped during the interpreter preflight.
  DB15 stayed empty. The smoke sources were unchanged between these revisions;
  all three smokes below were run from the original checkout instead. Do not
  discard or pull over its untracked capture files.
- Preflight: `redis-cli -n 15 dbsize` returned 0, API/mock ports 8000/8001 were
  free, and ns1..ns15 existed. The separate inbound smoke reported
  `API-NETNS-OK`, one accepted source `10.20.0.25`, one SYN and exactly 80
  measured inbound TCP payload bytes; DB15 returned to 0.
- The separate egress/host-window smoke reported `API-NETNS-OK`, two accepted
  source connections, 419 inbound payload bytes, an API-to-mock connect on
  127.0.0.1:8001 and 248 egress payload bytes. The published 60-second host
  `egress_bytes_llm_60s=248` matched the independent proxy count 248; the mock
  replied with a separate 262-byte channel. DB15 returned to 0.
- The exec smoke reported `REDIS-ACCEPT-OK`, one execve attributed to an API
  descendant (`comm=true`, `ip=""`), an accepted connection, complete IP/host
  field availability and the expected signal TTLs; DB15 returned to 0.
  These are isolated diagnostics, not exact-candidate IT-1..IT-6 or C4
  acceptance. The pasted terminal output is the source for this journal
  summary; no raw stdout file was saved for these three smokes.
- The new focused accounting pytest result has not yet been supplied. Next:
  run that test in the audit worktree with the original checkout's interpreter,
  then prospectively declare any new varied-benign/controlled-kernel runs
  before collecting them. Do not retune the frozen model on already-open data.

### 2026-11-30 — accounting tests passed; independent follow-up declared before capture

- In the separate VM audit worktree, the original checkout's interpreter ran
  `pytest -q tests/test_conditional_accounting_audit.py`: **2 passed in 0.02s**.
  The new accounting audit also independently reported `ACCOUNTING-OK 4`
  on the archived fit/calibration runs. The original VM checkout and opened
  evidence remained in place.
- Declared the uncollected follow-up matrix and stop conditions in
  `CONDITIONAL_FOLLOWUP_PLAN.md`: three independent varied benign runs,
  one matched real-sensor keep-alive/churn diagnostic pair, and separate
  labeled non-chat credential/scraping fallback runs. IDs, seeds, roles,
  duration, unavailable-context handling and the unchanged thresholds are
  fixed before any follow-up traffic. This is a *plan*, not a pass or a
  permission to enable C4. New workload/evaluator implementation, unit
  tests, dry-runs, and fresh VM captures are still pending.
- Began the prospective implementation without collecting traffic:
  `locust/varied_journey.py` fixes twelve browse/chat actions, supported
  agent steps 1/3/5/8, output sizes 64..1,024, and deterministic
  0.5/2.5/5-second gaps with declared keep-alive/close requests.
  `eval/harness.py` records its script hash/step/output/schedule metadata;
  `ml/evaluate_conditional.py` allows the new script hash in *test* loading
  without changing `ml/conditional_spending.py` or the frozen artifact.
  Static syntax/plan checks passed on Windows; VM pytest and dry-run are
  pending. The kernel-pair journey, non-chat fallback and collector are
  **not yet implemented**, so no new run may be opened on this commit.
- The varied-v1 metadata/plan regression checks and root-only harness dry-run
  passed on the VM: **9 focused pytest checks**, five namespace commands with
  two users each, `locust/varied_journey.py`, and no services/reset/traffic.
  This verifies wiring only; it is not an independent benign acceptance run.
- Continued *before any follow-up capture*: the prospective controlled
  `kernel-pair-v1` journey fixes step3/output64/0.5-second cadence. Its churn
  arm opens three additional **real** API TCP sockets per measured chat with
  no HTTP payload; the keep-alive arm opens none. Both archive per-user
  attempted/accepted/failed probe records with UUIDs. The harness rejects
  missing/unmatched or failed probes and hashes their archives. A separate
  offline comparison checks the exact frozen artifact with and without the
  connection input, plus C3, and refuses to call unmatched HTTP/reservation
  context a controlled result. No new sensor values are fabricated. New VM
  regression/dry-run checks are pending; non-chat fallback and the matrix
  collector remain to be implemented before any measured follow-up.
- The VM then reported **11 focused tests passed** at `10d82c7`, and both
  90-second kernel-pair arms dry-ran all five sources/two users per source
  without starting services or collecting data. Its audit-worktree `.venv`
  helper symlink showed as untracked; `.gitignore` now ignores both a
  virtualenv directory and a symlink so future provenance is clean.
- Implemented the remaining prospective *offline* gates, still before any
  follow-up traffic. `ml/evaluate_followup_fallback.py` verifies C1 sensor
  archives, request joins, availability, WAF decisions and zero chat usage;
  separately counts non-chat C3 fallback flags, objective outcomes and
  unavailable sensor rows without calling them conditional detections.
  `scripts/collect_conditional_followup.py` pins the seven IDs/seeds and
  frozen model SHA, refuses scoring-source drift, dirty checkout, prior
  capture changes, unindexed failures, and any measured job out of order;
  it launches **one** requested job per invocation and stores per-file
  hashes and benign accounting audits. The paired evaluator now separates
  source/relative-window connection evidence from matched HTTP/reservation
  context and cannot call a masked flag flip qualifying without a measured
  connection uplift. Windows syntax/whitespace checks passed; Windows has
  no pytest installation. VM regression and seven-job dry-run still need
  verification. No follow-up run has been opened and C4 remains disabled.
- At `765ea6f` the VM ran 14 focused tests successfully and generated the
  deterministic synthetic credential file (`creds_seed42.json`, SHA-256
  `0dad1e8d53d0fb963386ea036e109e46877bbf990ffa101d0e1ce3ecd1278e21`).
  The seven-job collector dry-run **failed before opening any output**:
  `UnboundLocalError` from a local `expected_runs` set shadowing its matrix
  function. Also found an unconditional `out.exists()` refusal that would
  have blocked the second measured invocation. Corrected both and added
  main-level dry-run and existing-plan regression tests. This correction is
  not yet verified on the VM; no measured follow-up is authorized yet.
- At `e952433` the VM reported **16 focused pytest tests passed** and the
  root-only collector dry-ran **all seven** predeclared jobs to
  `DRY RUN COMPLETE`; the benign jobs targeted namespaces 1–5 (two users
  each), the credential job 6–8, and scraping 9–11. No follow-up output
  directory, services, reset or measured traffic were created by the
  dry-run. This completes the prospective command-wiring/dry-run checklist,
  **not** runtime smoke, independent observation, or joint C4 acceptance.
  Next: review the plan and live-run preflight, perform any needed
  isolated DB15 smoke only after refusing nonempty DB15 (never flush it),
  then capture the seven C1+sensor jobs *one at a time*, preserving failures
  and stopping on invalid provenance, readiness, accounting or sensor loss.
  Freeze remains `035b9e3`; report the later collection-code revision
  explicitly, evaluate unchanged scores, and leave C4 disabled.
- First measured follow-up attempt at clean `e008506`:
  `conditional-varied-benign-r1` was captured under ignored
  `eval/runs/conditional-followup-v1/runs/` but the collector **stopped
  without writing `index.json`** because the original accounting gate
  required exact equality between Redis's floating-point API cost and the
  sum of six-decimal client response-header costs. The user preserved the
  failed capture and reported 365 measured chats, manifest `invalid=false`,
  sensor stopped with zero loss, API USD
  `23.01842999999999909`, client-header and exact token-derived USD
  `23.018430`, and mock-after-minus-before USD
  `23.018429999999942007`. API minus client was
  `-0.00000000000000091`; API minus mock `0.000000000000057083`.
  These are far below the *existing* API/mock `0.0000001` tolerance, but
  the initial gate failure remains part of the evidence. No candidate
  scores were opened, no follow-up retry was made, and no new threshold,
  workload or model was chosen from this capture.
- A separate **post-capture audit-code correction** applies the existing
  `0.0000001` USD tolerance to API/client aggregates while keeping integer
  token, call, request UUID and WAF-charge checks exact; the revised audit
  reports both decimal deltas rather than hiding them. Unit tests cover
  a representation-only difference and a material mismatch. This does
  not retroactively erase the collector's original failure or authorize
  resuming the seven-run matrix: first verify the revised audit on the
  preserved bytes, record its source revision and get explicit review
  of how to handle the blocked campaign. C4 remains disabled.
- The user ran the corrected `06113df` audit **read-only** against the
  preserved `e008506` capture: 550 measured attempts (365 chats and 185
  non-chat), 550/550 feature and decision UUID joins, and 1,535 mock
  calls. Revised API/client delta `-9.1E-16` USD and API/mock delta
  `5.7083E-14` USD are each below the previously established `1E-7`
  USD tolerance. The original manifest SHA-256 is
  `3dc1944311f3972300eca163d5cc4988075e1fd35d18a61cc5d67435e0767acb`;
  original collector log SHA-256 is
  `253e35bb87fd89a6f6ff415508e0487c3da1fbad455ff5447adf93712be41c50`.
  This is a separately versioned audit result, **not** a rewritten
  original collector outcome or a pass of the independent varied-benign
  acceptance criterion. The requested VM pytest result has not yet been
  supplied. No new data may be collected until the disposition of the
  interrupted campaign is explicitly reviewed.
- Member B selected the **new independent campaign** rather than an amended
  continuation. Before collecting any new data,
  `CONDITIONAL_FOLLOWUP_V2_PLAN.md` declares seven *new* v2 run IDs in an
  isolated `eval/runs/conditional-followup-v2/` directory, reuses the same
  501/502/503, 611, 701/702 seeds and committed traffic scripts without
  examining model scores, and applies only the precommitted `1E-7` USD
  aggregate-cost tolerance. `scripts/collect_conditional_followup.py`
  now requires explicit `--matrix v2`, refuses the v1 output and binds
  the new plan/IDs and v1 diagnostic hashes before opening traffic.
  Unit coverage checks seven v2 jobs, dry-run wiring and v1-path refusal.
  No v2 captures exist. The user pasted the read-only audit output but
  **not** the VM pytest result for the corrected auditor; focused VM tests
  and a v2 no-traffic dry-run are required before first v2 collection.
- At `074b339` the VM reported **19 focused tests passed** and a complete
  seven-job v2 collector dry-run without opening traffic. Three new varied
  benign captures then passed the collector's real-sensor, 75-second warm-up,
  join/hash/accounting gates (`VALID 1/7`, `2/7`, `3/7`). Run 1 recorded
  550/550 eligible fresh UUID joins, zero sensor loss, 560 feature and
  7,239 sensor-event rows, 25 archived files, manifest SHA-256
  `be2c114e1f015e402d2391c31c4acafedf1680711c4fe33553e631ff22b2ce4f`.
  No detector scores from these captures were opened.
- The sequential loop stopped at the v2 keep-alive diagnostic. Its harness
  reached 90 seconds but marked the run invalid:
  `kernel_probe_evidence:missing, duplicate or unmatched chat/probe request
  UUID`. Read-only counts found ten per-user probe files, 1,695 successful
  chats with 1,695 matching records and no probe errors, **plus one
  `unknown`/`GreenletExit` chat lacking a response UUID and probe**.
  Sensor stopped with zero reported loss. The missing/unknown denominator
  remains explicit; neither this run nor a churn/attack run is accepted in
  v2. Preserve v2 and its index/logs unmodified; do not rerun the failed ID.
- Before any v3 collection, `CONDITIONAL_FOLLOWUP_V3_PLAN.md` declares a
  separate full seven-run matrix, retaining original seeds/model/traffic
  inputs and excluding both interrupted campaigns. The *only new workload
  change* stops kernel-pair task starts 18 seconds before its 90-second
  Locust shutdown (15-second timeout plus drain), stopping a user locally
  rather than quitting every peer's in-flight chat. Both matched arms use
  the same cutoff; the run manifest records it. The v3 collector accepts
  only `--matrix v3` at a new ignored v3 path. Syntax and dry-run wiring
  still require VM verification. This targets unknown shutdown outcomes,
  **not** kernel scores; a new failure must again be preserved and reported.
- At clean `fb09ced`, the VM ran **20 focused tests** and the seven-job v3
  no-traffic dry-run to completion. The first two v3 varied benign captures
  were `VALID (1/7)` and `VALID (2/7)`. The collector then stopped on
  `conditional-v3-varied-benign-r3`: its harness manifest reported no
  invalid reasons, sensor stopped with zero loss, but the strict offline
  attempt audit rejected **two measured `/products` `ConnectionError`s**.
  Ten setup logins, 365 chats and 183 other products requests succeeded.
  These failed requests have no HTTP status and stay in the denominator;
  v3 remains unindexed at run 3. No pair or fallback capture was opened
  and no detector score was inspected.
- Read-only follow-up found the same `varied:browse:26:keepalive` action
  failed from `10.20.0.11` (`ConnectionResetError`) and `10.20.0.12`
  (`RemoteDisconnected`). Their own preceding successful step-8/output-1024
  chats ended **5,004 ms** and **5,002 ms** before the failed browse
  starts. Both failures occurred ~50–53 seconds into the 120-second
  measured run, not at shutdown. This strongly suggests a stale pooled
  HTTP connection at the server's five-second idle keep-alive boundary,
  but the VM's actual Uvicorn timeout and transport behavior still need
  read-only confirmation. Do not change or repeat a held-out run, silently
  discard the errors, or declare another independent matrix merely to
  select valid outcomes. The three campaign directories remain preserved.
- The VM's actual Uvicorn default `timeout_keep_alive` was confirmed as
  **5 seconds**. The two failed users' own prior successful chats ended
  5,004/5,002 ms before their failed keep-alive browse attempts. A
  *post-capture* transport-only preparation is documented in
  `CONDITIONAL_TRANSPORT_REMEDIATION.md`: after a completed varied-journey
  request with a declared next gap of five seconds, retire **that user's**
  Requests connection pool so the next keep-alive-header request opens a
  fresh socket instead of racing the server idle close. Do not retry any
  failed HTTP request, alter steps/seeds/gaps, suppress unknowns or change
  the frozen model. Both branches have a unit regression and the new
  behavior is recorded in journey metadata/script hash. This does not
  validate a new campaign. First verify VM tests and a bounded, isolated
  *non-held-out* transport smoke; another independent matrix requires
  explicit prospective declaration and joint review. All three prior
  campaign trees remain untouched and excluded from any new cohort.
- The bounded component smoke for that fix is
  `scripts/smoke_varied_idle_pool.py`: ephemeral loopback server with a
  five-second idle timeout, no Redis/API/namespace/sensor, asserting two real
  TCP connections after retirement. It is **not** C1 or detector evidence.
  The first VM attempt at `7796157` passed **21** focused tests but the smoke
  aborted before traffic: importing `locust/varied_journey.py` triggers
  Locust's import-time gevent monkey patch, which recursed on Python 3.12
  after `requests`/ssl loaded. That is a smoke-harness import defect, not a
  transport failure. The revised smoke compiles only the declared
  `IDLE_POOL_RETIRE_S` constant and exact `retire_idle_pool` body from the
  same source, importing neither Locust nor gevent; a unit test forbids those
  imports. It still requires a clean VM pass. No fourth matrix is declared
  and no v1/v2/v3 file was scored or modified.
- At `2a207b5` the VM then reported **22 focused tests passed** and
  `IDLE-POOL-SMOKE-OK`: two responses over two real loopback TCP connections
  with a five-second idle timeout, without Redis/API/sensor traffic. That
  verifies the client-side retirement rule only; it is not C1 or detector
  evidence.
- With the transport fix verified, `CONDITIONAL_FOLLOWUP_V4_PLAN.md` now
  prospectively declares a **new seven-run v4 cohort** with new IDs and
  `eval/runs/conditional-followup-v4/`, reusing the same seeds, workloads,
  durations, users, timeouts, prompts and frozen model
  (`f59efb56…`, threshold `-0.6372209587535035`). It binds the current
  varied-journey SHA-256
  `20eed68e6faee7ad07a2b92f556ad05ef656509ceba4dc0570eb7889b559f458`
  and kernel-pair SHA-256
  `40de0ba687e67739064f7804e2e7e07fd302a49faab0362bb43e5d471e9f79d1`.
  The collector requires `--matrix v4` and refuses v1/v2/v3 paths; its plan
  records all three superseded campaigns as excluded. No v4 capture exists.
  A v4 failure for a new reason stops the work: no automatic v5 and no
  retry-until-pass. VM tests, a seven-job no-traffic dry-run and joint review
  still precede any v4 traffic.
- At `2c3187b` the VM passed **23** focused tests and the seven-job v4
  no-traffic dry-run, then collected five indexed, valid v4 runs: three varied
  benign, the keep-alive control and the churn arm. No model scores were
  opened. The loop stopped at `conditional-v4-varied-credential-r1` on
  `non-chat API/mock usage accounting failed`.
- Read-only inspection of that unindexed capture found a clean manifest
  (`invalid_reasons: []`), sensor stopped with zero loss, 5,292 resolved
  measured `/login` attempts (4,779 fail, 513 success), 5,292 observe-mode
  decisions, mock calls unchanged at 9, and API usage `{}` before and after.
  The gate required an explicit `requests` key, but `hgetall` returns `{}`
  when no chat was charged; the intended zero-usage invariant held. The
  fallback gate is corrected in `check_nonchat_usage()` with unit coverage for
  the absent-record pass and every nonzero/unknown rejection.
- **V4 is interrupted at 5/7 and must not be resumed.** The collector binds
  each capture's manifest to the collection revision and revalidates the
  whole index, so a later revision cannot append run 6 or continue to
  scraping; editing `index.json` by hand is forbidden. The credential capture
  remains unindexed and scraping was never started. The five valid captures
  are historical diagnostic evidence, excluded from a complete cohort. No v5
  is declared; the corrected gate is available only for a future,
  prospectively declared and jointly reviewed campaign.
- Member B chose to finish the handoff tasks rather than stop at 5/7. Before
  any new traffic, `CONDITIONAL_FOLLOWUP_V5_PLAN.md` declares the **final**
  seven-run cohort with new IDs and `eval/runs/conditional-followup-v5/`,
  reusing the same seeds, workloads, durations, users, timeouts, prompts and
  frozen model/threshold. The collector requires `--matrix v5`, refuses
  v1–v4, and records all four interrupted campaigns as excluded in
  `plan.json`. A new read-only `scripts/verify_followup_capture.py`
  recomputes every indexed manifest/evidence/log hash and re-runs the join
  and accounting gates against the plan's collection revision. The declared
  scoring uses the unchanged candidate/C3, kernel-pair and non-chat fallback
  evaluators; the benign-only DoW check is explicitly out of scope because
  DoW remains historical. Any v5 failure ends the campaign: no v6.
- **V5 completed at collection revision `82cd003` and is the final cohort.**
  All seven runs are indexed and collector-valid. The read-only verifier
  reported `VERIFY-OK 7/7` with `complete: true` at
  `eval/results/conditional-v5-verification.json`, recomputing every manifest,
  feature, sensor-event, driver-log and archived-file hash plus the join and
  accounting gates. Scoring used the unchanged frozen candidate
  (`f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`,
  threshold `-0.6372209587535035`) and C3. The only later code change,
  `5a025f8`, made the two scoring scripts runnable as direct files without
  changing model or feature code. Full results are in
  `docs/CONDITIONAL_V5_RESULTS.md` and
  `eval/results/conditional-v5-*.json`.
  - Varied benign: **1,061/1,095 candidate flags (96.89%)** versus
    **585/1,095 C3 (53.42%)**; all benign checks fail. Kernel masking
    changed **0/1,095** benign flags, so the false flags come from spending
    and reservation-history inputs, not the connection channel.
  - Kernel pair: control had 0 candidate flags and 0 flag changes; churn had
    1,265/1,335 candidate flags and 1,265 mask flips with measured connection
    uplift, but `controlled: false` (798 context mismatches, 8 relative-window
    shifts, 2 unpaired control rows), so
    `qualifying_flag_flip_observed: false`.
  - Non-chat C3 fallback: credential 5,265/5,301 flags (99.32%), objective
    514/5,301 (9.70%); scraping 8,017/8,053 flags (99.55%), objective
    8,053/8,053 (100%). These are C3 raw observe-mode flags, not augmented
    detections or enforcement results.
  No retuning and no v6. The candidate is not acceptable for the varied benign
  gate; the kernel pair is not qualifying under the predeclared rule; exact-
  candidate integration, IT-1–IT-6, matched C0–C4/G5 and C4 acceptance remain
  joint work with Member B.
- 2026-12-01, Member B follow-up: Started the next **B-owned** work after the
  rejected v5 candidate. `docs/MEMBER_B_POST_V5_MODEL_PROTOCOL.md` records a
  single prospective diverse-benign refit hypothesis, new and disjoint fit,
  calibration and held-out roles, unchanged scorer/threshold recipe, exact
  acceptance and stop rules, and the A-owned traffic review boundary. No v5
  row is eligible for refitting or an independent denominator. No new
  traffic, model, threshold or C4 enablement occurred. Next: implement a
  separate guarded B freeze/evaluator path and tests; reconcile capture
  parameters and the controlled kernel probe with A before VM collection.
- Implemented the B-only prospective freeze entry point at
  `ml/freeze_conditional_v2.py`, separate from historical v1, and synthetic
  guard coverage in `tests/test_conditional_v2_freeze.py`. It refuses old
  roots, unexpected IDs, any opened test directory, mixed revisions,
  overlapping UUIDs, missing step support, dirty captures and existing
  artifacts; `load_test_run` and `audit_run` verify sensor-backed joins,
  journey hashes and API/mock usage before fitting. New artifact/manifest
  names are distinct from v1. Local Python 3.15 has no scikit-learn/pytest
  environment, so focused runtime tests still need the Linux VM; compilation
  and diff checks were the only local checks. No data/model has been opened.
- Added `ml/evaluate_conditional_v2.py` with a fixed, fresh nine-run test
  matrix and synthetic guard coverage. It refuses old roots, incorrect
  frozen split IDs, uncommitted/changed model/C3 artifacts, dirty or
  mismatched revisions and wrong test identity/pace, and checks the frozen
  scoring code across recorded revisions. Varied benign plus DoW determine
  offline acceptance; fixed benign is reported separately. No real test
  data were opened and no score was produced. VM tests and A-owned capture
  preflight are still pending; C4 remains off.
- VM at `5791701` verified the two new B test modules plus scorer and
  follow-up regressions: **42 passed, 1 Locust/gevent import-order warning**,
  no traffic or Redis changes. Review then identified a provenance gap:
  merely checking that the v2 artifact is *currently* tracked does not
  establish that it existed before the test capture. The evaluator now
  requires identical committed model **and manifest** bytes at the
  test-capture revision (`git show <commit>:<path>`); synthetic regression
  checks cover absent and changed blobs. Re-run focused VM tests on this
  revision. No new fit, calibration, test or C4 execution occurred.
- VM at `7dc4a6c` passed **43 focused tests**, with one Locust/gevent
  import-order warning (no runtime smoke, measured traffic or Redis write).
  Read-only B review of A's current harness confirms it can express the
  fixed/varied benign fit/calibration/test roles and the three DoW test
  paces. `docs/MEMBER_B_POST_V5_MODEL_PROTOCOL.md` now pins the proposed
  users, durations, timeouts, journeys, DoW paces, journey hashes and
  fit→freeze/commit→test ordering. The new kernel control is still **blocked**:
  repeating the v5 pair cannot qualify after its 798 context mismatches,
  eight window shifts and two unpaired control rows. No collection is
  authorized by this parameter review; an A-owned single-job matrix,
  controlled-probe redesign, ID/collision checks and joint review remain.
- Deadline handoff: Member A is covering both tracks for review today. The
  local and published feature branch matched at `fda7e1f` before packaging.
  `docs/FINAL_HANDOFF.md` inventories the measured evidence and outstanding
  gates; `docs/FINAL_DEFENSE.md` drafts all 18 slides and links the demo
  walkthrough. Rehearsals and the backup recording were not performed.
  No fresh capture, model or C4 acceptance was claimed.
- Rendered `docs/WalletGuard_Defense.pptx` (18 slides, package integrity
  checked) and produced `docs/WalletGuard_Backup_Walkthrough.mp4` from archived
  screenshots with synthesized narration (audio/video decode checked). This
  is the fallback walkthrough; live rehearsals remain open. Rechecked both
  frozen model hashes, v5 completeness and non-qualification, and the 81
  benchmark CSV rows (27 per C0/C2/C3). The four detailed C4 diagnostic
  reports referenced by the readiness decision were absent from fetched
  origin branch histories. Noninteractive SSH reached the VM but could not
  authenticate, so the original VM worktrees could not be inventoried.
- Member A's read-only VM search returned no matches for the four report
  filenames under `~/walletguard` and `~/walletguard-audit-d54bc9f`.
  `docs/FINAL_HANDOFF.md` records the search scope and separates the
  committed offline compound report from the unverified live summaries.
  No technical gate status changed.
- The broader VM home-directory search found only existing compound-policy
  code, bytecode and evidence directories. Verified the hashes of the
  offline evaluation and freeze metadata against `qualification.json`.
  The readiness decision now labels its earlier live statuses as historical
  summaries with supporting evidence unavailable for this review.
- Added `scripts/collect_conditional_v2_benign.py` for the ten declared
  benign fitting/calibration jobs on the unchanged harness. It dry-runs
  the matrix or collects one ordered ID, pins journey hashes and source
  revision, re-audits previous evidence, and stops on an unindexed attempt.
  The v2 freezer now requires the complete index and checks all raw and
  driver-log hashes before fitting. No live collection or model freeze
  was performed; the Linux preflight and the new regression remain to run.
- At `805bb83` the Linux VM passed nine focused tests and all ten benign
  dry-runs. The fit/calibration campaign stopped at **8/10 indexed** when
  `aug2-cal-varied-r1` reported two BPF perf submission losses and zero
  perf-buffer callback losses, with 64 pages configured. The final varied
  calibration job never started. The protocol records the original index
  and failed evidence hashes; no fit, ID retry or replacement campaign was
  performed. C4 and G5 remain open.
- An isolated varied-benign DB15 smoke (`aug-sensor-smoke-64-r1`) passed
  using the original 64-page sensor setting: zero failed perf submissions,
  zero callback losses, fresh join coverage `1.0`, and successful accounting
  audit. DB15 was checked empty before use and was not flushed. The smoke
  stays outside all model splits and does not explain the earlier loss.
- Following explicit approval, declared the separate `augmented-v2b`
  benign fit/calibration campaign at the unchanged workload, seeds and
  64-page setting. The collector and freezer now accept `--campaign v2b`
  with disjoint IDs, root and model artifact; the collector explicitly
  passes and verifies the page count. Regression coverage checks settings
  parity, cross-campaign refusal and preservation of failed attempts.
  No measured runs started; the Linux unit tests and no-traffic dry-run
  remain the next gate.
- At `27375ae` the VM passed 16 focused tests and ten benign dry-runs,
  then stopped `augmented-v2b` at **0/10 indexed** when the first fitting
  job (`aug2b-fit-fixed-r1`) reported sensor loss. The failed job remains
  unindexed, the remaining nine were not started, and no model was fitted.
  Exact counters and timing context still need read-only inspection;
  do not infer that the earlier and later losses share a cause.
- The v2b sensor log showed four failed perf submissions at line 3, with no
  increase by shutdown and zero callback losses. Recorded all four evidence
  hashes. Added an output gate in `ebpf/bpf/sensor.c` armed only after
  `ebpf/sensor.py` opens the perf buffers; post-arming loss still follows
  the existing accounting and signal-invalidating path. The startup order
  was a plausible contributor, not a proven cause of either loss. Added
  a mocked startup/loss regression; 14 sensor/signals unit tests passed
  locally. Linux BCC compilation and a live benign smoke are pending.
- VM at `7e60746`: 14 focused sensor/signals tests passed. The Unix-socket
  smoke stopped before BCC initialization because the system Redis client
  rejected its socket timeout option. A separate loopback TCP DB15 smoke
  passed on the unchanged revision: BCC armed after perf setup, both loss
  counters were zero, fresh joins were 100%, and accounting passed. The
  original 64-page setting was retained. No new fit/calibration campaign
  or freeze was started.
- After explicit approval, declared `augmented-v2c` with the same ten
  benign fitting/calibration jobs on the revised sensor, new `aug2c-*`
  IDs and a separate root and artifact. Collection and freeze check the
  archived sensor-arming marker without relaxing the zero-loss gate.
  Added matrix parity, isolation and arming-marker tests. No measured
  traffic started; Linux tests and no-traffic preflight are pending.
- At `98554a5`, the VM passed 19 focused tests and all ten preflights.
  The `augmented-v2c` campaign stopped at 4/10 indexed when
  `aug2c-fit-varied-r2` failed the attempt-outcome gate. Its audit had
  reached that gate after sensor verification. No model was fitted and the
  last five jobs did not start. Leave the failed run and index intact;
  inspect raw attempts before classifying the failure.
- The preserved `aug2c-fit-varied-r2` evidence shows 550 successful measured
  requests, ten setup logins, one measured `unknown`, and zero sensor losses.
  The unknown was a chat that ended ~1 ms after start with `GreenletExit`.
  That matches the default lifecycle quitting the runner from inside a user
  task, not sensor or accounting loss. Added opt-in
  `scripts/supervised_harness.py`, which records `supervised_deadline_v1`,
  stops expired users individually and quits from a supervisor greenlet.
  v2c collection and freeze now require the arming and lifecycle markers.
  Added transform/metadata and audit tests. `v2c` stays closed at 4/10; an
  isolated smoke must pass before proposing new campaign IDs.
- Isolated `aug-smoke-supervised-120-r1` passed at `22eb209` on a private
  DB15 loopback Redis: clean non-dirty revision, no invalid reasons, no
  late traffic or overrun, supervised lifecycle with verified driver and
  wrapper hashes, zero sensor losses, 470/470 measured successes with no
  unknowns, 100% fresh join coverage and a passing accounting audit. The
  smoke is excluded from every split. No campaign declared; waiting for
  explicit owner approval of new IDs.
- The owner approved `augmented-v2d`. Declared the same ten benign jobs
  with `aug2d-*` IDs, new root/artifact, supervised lifecycle and the
  same sensor/recipe settings. Collector and freezer now accept v2d and
  require the arming plus lifecycle markers. Matrix parity and guard tests
  extended. No measured traffic started; VM tests and preflight pending.
- `v2d` passed 29 focused tests and all ten preflights at `70540c8`, then
  collected 10/10 valid benign fit/calibration runs in declared order with
  the supervised lifecycle, arming marker and zero sensor loss. Froze on the
  same clean revision before opening test data: model SHA-256
  `6364ce45f30b375c90eb1dc03b2641f97be54d5a1b35e6c7270f2253b84f97ce`,
  threshold `-0.68705738692722`, dataset
  `5045f8eae9fbd233e96ba9ec24c74b82b98f3f79d1a905d33ce23ba3e47e6381`,
  1,906 fit and 1,273 calibration rows. Artifact and manifest committed at
  `8e00d30`. No test capture opened.
- Bound the v2d independent matrix in code before any test traffic:
  `scripts/collect_conditional_v2d_tests.py`, a separate
  `eval/runs/augmented-v2d-test` root, `aug2d-test-*` IDs/seeds, and the
  `--campaign v2d` evaluator path with its own report. The collector verifies
  the frozen bytes, clean checkout, scorer parity and supervised-lifecycle
  markers, and supports a no-traffic `--dry-run`. VM tests and dry-run
  pending.
- `v2d` passed the independent offline gate at capture/scoring revision
  `63a419c`: 9/9 valid test runs with 100% join coverage and zero sensor
  loss; `offline_passed` true with 0/1,106 varied benign false alerts
  versus C3 585/1,106, full DoW recall at all three paces and 0/810 fixed
  benign diagnostics. Report
  `5bea5f48bcac1cd6012c3d747335f8ea6a5a23535e0843bb56264d88b29515b5`
  committed at `838e27c`. Kernel masking changed 0/1,623 chat flags, so
  kernel attribution remains open; non-chat fallback and the acceptance
  decision also remain open. C4 stays disabled.
- Defined the remaining job-1 captures without opening them. `kernel-pair-v2`
  is a new script and journey that keeps both arms on the same keep-alive HTTP
  client and replaces free-running waits with an absolute `start + i × 2.0 s`
  schedule; only the churn arm opens three real unused TCP connections 150 ms
  before each chat. The v1 script and evidence are unchanged. New collector
  `scripts/collect_conditional_v2d_extra.py` covers the two kernel runs and
  the two fresh non-chat C3 fallback runs in separate ignored roots, verifies
  the frozen v2d bytes before creating a directory, and stops on the first
  invalid run. VM tests and dry-runs remain before measured traffic.
- Collected and scored both remaining job-1 groups. All four captures were
  valid. The non-chat C3 fallback ran 5,348 credential rows with 5,312 flags
  and 7,614 scraping rows with 7,578 flags, 100% joins. The
  `kernel-pair-v2` pair was **rejected**: control 360 rows versus churn 370,
  ten unpaired churn chats, 183 context mismatches, 31 relative-window
  shifts, zero churn flag changes, `controlled: false`. Cause was design, not
  evidence: the churn tail check ran at probe start and could chat after the
  cutoff, and a 2.0 s period put the 60 s/10 s features on exact boundaries
  while two users shared each IP. Reports
  `09c4d432e76af62a3762b675186e6b33d1df96a0893c316c61d4d133fbd06b73`
  and `b03e2b104b4b6cee32e79360e2b2d06758bce7979d36c60def5550e420a0b689`,
  committed at `a08367f`. The fallback report records a dirty scoring
  revision because the untracked kernel report existed; the kernel report is
  clean. No v2 ID will be retried. A `kernel-pair-v3` design (one user per
  IP, 2.2 s period, fixed 32 chats) is proposed and awaits owner approval.
- Prepared the declared `kernel-pair-v3` fixed-count benign journey, separate
  capture root and two no-traffic VM readiness checks. The collector requires
  160 fresh joined chats per arm, exact per-source counts, both sensor loss
  counters and accounting. The evaluator verifies the completed index and
  unchanged model inputs before applying the existing attribution rule.
  No v3 data opened; VM tests, readiness and owner capture approval pending.
- At `7906f20`, the VM passed 73 focused tests and both v3 dry-runs. After
  owner approval, both captures were valid and scoring matched all 160 rows
  without context or window differences. Mean measured connections/10 s
  rose from 0.125 to 12.5375; masking changed zero scores and flags in both
  arms. `controlled: true`, `qualifying_flag_flip_observed: false`.
  The report at `1dc3cfb` binds capture index `1cd1d31a…`; report SHA-256
  `02c650b2d9ef6564458b91c4cdff10d109174955a8fe32ef8f48f47557c087d9`.
  v2d did not qualify; C4 stays disabled and G4/G5 remain blocked.

### 2026-12-01 — optional FreeLLMAPI live chat

- Added a loopback-only, opt-in launcher and chat route that sends one bounded
  completion with automatic model routing and displays reported model/usage.
  The live route keeps provider usage out of the synthetic benchmark ledger.
  Documented Windows/Ubuntu SSH forwarding and server-side key entry.
- Applied the runtime update to the Ubuntu demo checkout and verified the
  Windows-to-VM-to-gateway route on port 8002. A single live completion returned
  from `groq/qwen/qwen3.8-27b` with reported input and output token counts.
- Added a live-only list-price estimate for three Groq routes, using the gateway's
  reported token counts and explicit provider/model identity. Unpriced routes
  and incomplete usage show an unavailable estimate. The live request disables
  gateway response caching. Six focused response cases, JavaScript syntax, and
  the deployment patch check passed. Ports 8000 and 8002 remain separate.
- Extended the live launcher to run FreeLLMAPI in both C0 and C3. C3 admits
  requests against the requested output allowance and retains that reservation
  once a model call is dispatched. Actual provider counts and price estimates
  remain on the chat response. The live demo uses Redis DB 14 and keeps its bans
  out of the shared kernel pub/sub channel. Added regression coverage for the
  allowed, blocked, and quota-retention cases. Both modes passed the local ASGI
  check with in-process gateway and Redis substitutes.
- Restarted both live modes on the Ubuntu VM through one SSH session and verified
  them from Windows. C0 returned a live completion at a requested maximum of
  128 tokens. C3 blocked that same request with `wallet_task_exceeds_capacity`,
  recorded the decision in its dashboard, and returned a live completion when
  the same prompt requested at most 32 tokens.
- Added `scripts/show_defense_asr.py` for the defense. It reads the committed
  benchmark CSV, checks the matched repetitions and ASR denominators, and prints
  the credential-stuffing and catalogue-scraping comparison without traffic.
- Added `scripts/check_live_defense.py` for a fresh Windows-side check of both
  FreeLLMAPI demo ports. It checks ordinary sign-in and catalogue access, then
  matches C3's budget denial to its new request ID in dashboard evidence.

### 2026-12-02 — prepare the joint augmented detector

- Added the [prospective joint model protocol](JOINT_AUGMENTED_MODEL_PROTOCOL.md)
  and `ml/joint_spending.py`. The new offline IsolationForest learns separate
  reservation and accepted-connection inputs. The paired ablation uses the
  benign fitting reference for the connection input while holding spending fixed.
- Extended the existing supervised benign collector and freezer with ten
  fresh `joint-v1` fit/calibration groups and separate artifact/capture paths.
  Extended the offline evaluator with nine distinct holdout IDs and a joint
  scorer hash check. C3, v2d, prior reports, WAF defaults, and Member A's source
  files retain their existing revisions.
- Corrected the team checklist to reflect the delivered kernel components and
  completed observe-mode data collection. Updated the deadline handoff with
  the current C0/C2/C3 rehearsal and final playback checks.
- Python compilation and `git diff --check` passed. The focused local suite
  passed 57 tests with only the project's pytest asyncio plugin enabled.
  Initial runs hit Windows DLL load errors during collection. Synthetic tests
  cover the joint forest, a joblib round trip, kernel masking, and freeze
  and holdout provenance.
- The Ubuntu VM responded to SSH but rejected authentication. No traffic was
  started and no candidate artifact was fitted or frozen. Review the new
  declaration and restore VM access before running the benign preflight.

### 2026-12-02 — Ubuntu preflight passed

- The owner ran the uploaded dry-run bundle in a separate Ubuntu checkout
  using the existing Python 3.12.3 environment. The original demo checkout
  contained local changes and was left in place.
- The supplied terminal log records **57 focused tests passed** and all
  **10/10** declared benign fitting/calibration preflights completed. The
  Git line-ending messages were warnings and the run completed.
- The preflight started no workloads and reset no state. No sensor data
  were captured and no model was fitted or frozen. The experiment
  declaration awaits explicit owner approval before measured capture.

- The owner subsequently approved `joint-v1`. The benign capture launcher
  targets the isolated preflight checkout, uses only the declared fitting
  and calibration jobs, stops on the first failed capture, and freezes
  only after all ten runs validate. Automated SSH still requires interactive
  authentication. Capture and freeze remain pending.

### 2026-12-02 — joint-v1 fit and freeze completed on Ubuntu

- The owner's VM log records all ten runs as valid: six fresh benign fitting
  runs and four fresh benign calibration runs. Capture revision
  `d986a7611ff1ceabeb4589c22fc014d442cd143b`.
- The freezer reported threshold `-0.6682571643469567` and model SHA-256
  `9c6a04351fdd6a7a4828c15460430ada00351284a929d10a6337bf8fb13ba026`.
  The model and adjacent manifest are in `ml/artifacts/` in the isolated VM
  checkout. The campaign index and raw evidence are in
  `eval/runs/augmented-joint-v1/` in that same checkout.
- Commit the exact model and manifest in the VM checkout before any independent
  capture. The commit and the independent acceptance results remain pending.

### 2026-12-02 — joint-v1 artifact checkpoint and diagnostics prepared

- The owner verified the model SHA-256 on the VM and committed the model and
  manifest together at `e649fdb1548d55a7bbf0f97bd3f1f92d22fa7bd6`. The checkpoint
  contains the artifact bytes required by the independent evaluator.
- Prepared an external VM launcher for the six declared benign tests and the
  two arms of the controlled kernel test. It checks the checkpoint and artifact
  hashes, runs only the benign diagnostics, validates captures with the existing
  audits, and writes individual diagnostic reports in the test and kernel roots.
  It does not change the checkpoint or the previous campaign.

### 2026-12-03 — joint-v1 kernel attribution passed and benign gate failed

- The owner supplied the VM output for the frozen `e649fdb` checkpoint. All
  eight captures validated, including three fixed benign runs, three varied
  benign runs and both controlled kernel arms.
- The benign report returned `benign_checks_passed=False`. The kernel report
  returned `qualifying_flag_flip_observed=True`, which requires matched
  context and windows, a mask-dependent flag change with measured connection
  uplift, and zero control flag changes.
- The VM retains the reports under `eval/runs/augmented-joint-v1-test/` and
  `eval/runs/augmented-joint-v1-kernel/` as `diagnostic-report.json`. The
  terminal output did not include the detailed counts or failed benign
  subchecks. Retrieve the existing reports for read-only analysis.
- Joint-v1 did not qualify. Leave the frozen model, opened cohorts and raw
  evidence intact. The spending-abuse and fallback checks remain unmeasured
  for this candidate. C4 stays disabled and G4/G5 remain open.

### 2026-12-03 — joint-v1 reports verified and retained

- The [benign report](../eval/results/conditional-joint-v1-benign.json) and
  [kernel report](../eval/results/conditional-joint-v1-kernel.json) were copied
  byte-for-byte from the downloaded reports. Both record the expected capture
  revision, frozen model, manifest, C3 and runner hashes. The runner hash
  also matches the local launcher.
- On varied benign traffic, joint-v1 flagged **38/1,114 (3.41%)**, compared
  with C3's **585/1,114 (52.51%)**. The only failed benign check was the
  one-step group at **38/295 (12.88%)**, above the **10%** per-group limit.
  All one-step flags disappeared when the kernel input was masked. Their
  per-run counts were **14/95**, **24/100** and **0/100**. Joint-v1 flagged
  **0/810** fixed benign chats.
- The controlled kernel test matched **160** rows with no context or window
  mismatches. Mean connections per 10 seconds rose from **0.125** to
  **11.1875**. Masking changed **155/160** flags in the churn arm and **0/160**
  in control. The model demonstrated kernel sensitivity. The benign gate
  still prevents qualification, and the opened data remain out of tuning.

### 2026-12-03 — one-step threshold follow-up prepared

- The owner approved a new [one-step calibration experiment](JOINT_STEP_CALIBRATION_PROTOCOL.md).
  It reuses the committed joint-v1 forest and higher-step cutoffs. Four fresh
  varied-benign runs determine the one-step cutoff. The new artifact and manifest
  must be committed before the fresh benign holdout. The matched kernel holdout
  follows only if the new model passes the benign gate.
- Added the offline calibrator, tests, and a VM launcher that creates a separate
  checkout from the verified parent commit. No prior raw observations are read
  and no measured captures have started for this experiment.
- Both focused calibrator tests passed locally. Python and Bash syntax checks
  passed, and the VM bundle contains the launcher, protocol, scorer, experiment
  driver and tests. The VM SSH endpoint still requires interactive authentication.
- The first VM launch stopped during archive extraction because the launcher
  passed two stray `+` arguments to tar. Fixed the argument list and verified
  extraction by executing the launcher from the replacement archive locally.
  The replacement uses a new VM checkout path. The first attempt did not
  reach measured capture.

### 2026-12-03 — joint-step-v1 passed benign and kernel checks

- The owner supplied the VM output. All 32 focused tests passed, all four
  fresh calibration captures validated, and the calibrated one-step cutoff
  was `-0.7216334402171458`. The new binary SHA-256 is
  `10e6d6c7191c919153d961c617a32392fe51732d6aabfeebb2e7bf5bfb16305a`.
- The model and manifest were committed at
  `d5c695d2691caf670f64263c52283805b11afd7e` before held-out capture. All six
  fresh benign runs and both kernel arms validated. The varied one-step
  cohort recorded **0/296** flags. The summary reports
  `benign_checks_passed=True` and `qualifying_flag_flip_observed=True`.
- The frozen manifest and both diagnostic reports are retained on the VM
  in the `walletguard-joint-step-v1-run` checkout. Their detailed contents
  are pending local archival and review. The spending-abuse and C3 fallback
  checks remain open for this exact candidate. Keep ordinary C4 disabled.

### 2026-12-03 — joint-step-v1 reports verified and retained

- Archived the [freeze manifest](../eval/results/conditional-joint-step-v1-manifest.json),
  [benign report](../eval/results/conditional-joint-step-v1-benign.json), and
  [kernel report](../eval/results/conditional-joint-step-v1-kernel.json) byte
  for byte. The report hashes agree on the frozen model, manifest, C3 baseline
  and source provenance. The runner and calibrator hashes match the local files.
- The cutoff used 385 fresh one-step calibration rows. The fresh holdouts
  yielded **0/296** one-step flags, **0/1,118** varied-benign flags
  versus **585/1,118** for C3, and **0/810** fixed-benign flags.
- The kernel comparison matched **160** rows, with zero context or window
  mismatches. Masking changed **155/160** churn flags and **0/160** control
  flags. The changed-request IDs are disjoint from the earlier joint-v1 report.
  These checks advance the frozen artifact to the remaining independent gates.

### 2026-12-03 — pre-G4 evidence and fallback routing check

- Ran a local offline routing check against the hash-pinned C3 model. On six
  synthetic login and catalogue feature rows, the proposed fallback selected
  C3 for every row and matched all six direct C3 decisions, four of which
  were flags. See the [fixture report](../eval/results/conditional-joint-step-v1-routing-fixtures.json).
- The local workspace has the joint-step-v1 manifest and the benign and kernel
  reports. It contains no eligible spending-abuse or non-chat fallback captures
  for that checkpoint. Its frozen binary and remaining raw artifacts are on
  the VM. Noninteractive SSH reached authentication but was rejected.
- Prepared a read-only VM checker that verifies the exact artifact and can
  score predeclared archived traces or check C3 parity on saved non-chat rows
  from the benign campaign. The fixture check does not close independent
  fallback acceptance or prove live fallback. Both qualification gates and
  G4 remain open.

### 2026-12-03 — verified VM benign fallback parity

- The owner ran the read-only checker on the VM. The checker verified the
  exact committed model and manifest at `d5c695d`. All **1,155/1,155**
  benign non-chat attempts joined to features from six archived holdout runs.
  Offline fallback reproduced all pinned C3 decisions, with zero mismatches.
- The checker found zero spending-abuse or declared non-chat fallback workload
  manifests at this checkpoint in the experiment checkout's run tree. Preserve
  the historical reports and leave both independent workload gates open.
  Ordinary C4 and G4 remain pending.
- Archived the [owner-supplied VM output](../eval/results/conditional-joint-step-v1-routing-inventory.json).

### 2026-12-03 — exact-candidate G4 entry audit

- Added a read-only [entry checker](../scripts/check_g4_entry.py) for the
  archived joint-step-v1 reports. It verifies checkpoint and comparator
  provenance and requires both outstanding workload checks before G4 entry.
- The qualification runtime still uses the earlier compound policy. The
  [readiness review](C4_READINESS_DECISION.md#g4-entry-review--2026-12-03) records
  the live reservation-history feature and exact-candidate routing needed
  during G4. No enforcement settings changed.

### 2026-12-03 — prepare causal reservation observations for G4

- Added a bounded per-source history to the actual ASGI observe path behind
  the opt-in `WAF_OBSERVE_RESERVATION_HISTORY` setting. It accepts
  sensor-backed C1 with ML off, uses the feature event timestamp, excludes
  same-timestamp requests and expires observations at 60 seconds.
- The history is local to one worker. Warm-up, clock rollback and eviction
  of in-window history mark the feature unavailable. There are no new Redis
  keys. Ordinary C4 stays disabled and both independent workload reports
  are still required.
- All 11 reservation-history tests passed, including two in-process ASGI
  cases with fake Redis that verify opt-in and default-off telemetry. The
  G4 entry checker still reports the two independent workload gates missing.

### 2026-12-03 — Member A confirmed the missing G4 entry evidence

- Member A confirmed that the three independent spending-abuse pace runs and
  the two independent non-chat fallback runs were never collected for
  `joint-step-v1` at `d5c695d`. There are no run folders to recover.
- The completed campaign contains four calibration runs, six benign holdout
  runs, and two kernel comparison runs. Keep their evidence and the frozen
  checkpoint. The G4 entry checker must continue to show both independent
  workload gates as missing until eligible evidence is assessed or the
  project’s acceptance scope is formally revised.

### 2026-12-03 — wire the frozen candidate into observe mode

- Confirmed the user owns both tracks. Added opt-in C1 shadow scoring with
  startup checks for the frozen joint-step-v1 manifest, candidate binary,
  and pinned C3 hashes. The scorer runs through the existing bounded queues.
- Fresh supported chat uses the augmented route. Non-chat requests, stale
  telemetry, missing reservation history, unsupported steps, and unavailable
  candidate scores use C3. Feature events show the observed score and route.
  Shadow outcomes have no effect on WAF responses. The two independent
  workload evidence gates remain missing.
- All 20 focused tests passed, including in-process ASGI shadow routing,
  score-failure fallback, timestamp parity, and scoring queue regressions.
  The exact frozen model startup has not yet been exercised on Ubuntu
  with the new observer.

### 2026-12-03 — prepare the Ubuntu observe integration run

- Prepared an isolated checkout from the frozen `d5c695d` candidate for a
  short benign C1 run. The launcher uses its own loopback Redis instance and
  alternate API and mock ports, loads both pinned artifacts and attaches the
  existing real sensor. C4 qualification stays disabled.
- The [report checker](../scripts/check_shadow_smoke.py) compares recorded
  shadow decisions with the loaded model and C3 and checks reservation
  history parity after the first full archived window. The run is G4
  preparation. The five required held-out workload runs remain missing.
- Verified the bundle extraction locally and exercised the report checker
  with passing and mismatched fixture decisions. The VM reached SSH
  authentication and still needs the owner's interactive login.

### 2026-12-03 — Ubuntu observe integration smoke passed

- The owner ran the benign smoke at observe revision
  `edc6b9c510165f3d161739eed32e0a9b21cf3a41`, based on frozen checkpoint
  `d5c695d`. The exact joint-step-v1 and pinned C3 artifacts loaded, the
  real eBPF sensor became ready, and the isolated C1 run completed.
- All **150** measured benign requests succeeded. The report counts **85**
  joint-step-v1 chat scores and **65** non-chat C3 scores, with zero decision
  mismatches. All **15** comparable reservation histories matched the offline
  calculation. The benign traffic exercised zero chat-context fallbacks.
- Enforcement was disabled and zero ban records were archived. Raw evidence
  and the original report remain in the VM checkout's
  `eval/runs/g4-observe/g4-observe-ZwDsPvHR/`. The
  [archived summary](../eval/results/joint-step-v1-ubuntu-observe-smoke.json)
  reproduces the owner-supplied terminal output. This closes the observe
  smoke. The independent workload gates and formal G4 remain open.

### 2026-12-03 — prepare Member B's review branch

- Collected the detector changes, tests, protocols, journal, and archived
  results for review. Added a portable benign Ubuntu observe launcher and
  copied the read-only offline checker into the repository. The
  [handoff](FINAL_HANDOFF.md#member-b-verification) records how to run them.
- The review tests passed all 55 cases. The offline routing fixtures
  matched C3 on all six rows. Bash syntax and Git whitespace checks passed.
- The frozen model binary and raw VM captures remain in the original VM
  checkout. The handoff includes the verified manifest and derived reports.
