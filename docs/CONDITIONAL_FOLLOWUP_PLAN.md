# Prospective independent conditional-detector follow-up (2026-11-30)

**Status: plan only; no follow-up traffic has been captured.** The model
`ml/artifacts/model_conditional_v1.joblib` (SHA-256
`f59efb5686b4aafc31e58ab0ae2b6a6d3af99b638d123009c30bd8595c7bb318`)
and threshold `-0.6372209587535035` remain frozen at `035b9e3`. The
six already-opened `conditional-test-*` runs are reported only as historical
offline evidence. Do not select a new threshold, input, cadence or exclusion
from their outcomes.

This plan addresses the *independently preparable* parts of
`MEMBER_A_AUGMENTED_DETECTOR_HANDOFF.md` and
`CONDITIONAL_SPENDING_PROTOCOL.md`. It cannot grant joint acceptance or
enable C4. Implementation and dry-runs must be reviewed before any
independent follow-up run is opened.

## Gate before collecting anything

1. Preserve the fit/calibration and first independent archives untouched.
   Keep the VM's original untracked `eval/runs/` data in place. Use a clean
   separate checkout for new code; do not pull over the original run tree.
2. Implement a **new** deterministic `varied-v1` benign journey and a
   `kernel-pair-v1` controlled journey. The fixed fit/calibration journey
   `fixed-v1` and the frozen scorer must not change. Record each journey's
   source hash, schedule, intended steps, outputs, cadence, connection mode,
   seed, user/account mapping and measured phase in the run manifest.
3. Extend the *offline* evaluator to accept only an explicitly declared
   journey ID with a matching captured script hash; keep strict sensor
   freshness, per-run UUID joins and source-IP checks. Allow a later
   collection-code revision only with an explicit recorded mismatch from the
   model's freeze revision. Verify the model SHA-256, input order, threshold,
   scikit-learn/NumPy versions and unchanged `ml/conditional_spending.py`
   scoring code. Do not replace the missing-data fallback with fabricated
   zeros. Add unit tests and a no-traffic dry-run for each declared job.
4. Verify DB15 is empty before isolated smokes; no DB flush or concurrent
   measured run. Use real BCC/Redis schema-v2 signals in every measured C1
   capture, with 75 seconds minimum warm-up and XDP detached.

## Predeclared capture matrix

All IDs below are new, never reused. `--sensor` means the C1 observe-only
data-collection variant (`WAF_MODE=observe WAF_ML=0 WAF_EBPF_SIGNALS=1`),
not C4. Separate outputs from `conditional-test-v1`; preserve every manifest,
per-source attempt file, feature stream, sensor-event stream, sensor log and
API/mock usage snapshot.

| Run IDs | Seeds | Label / workload | Users / duration | Purpose |
|---|---|---|---|---|
| `conditional-varied-benign-r1` to `-r3` | 501, 502, 503 | benign / `varied-v1` | 10 / 120 s | Independent varied legitimate chat, browsing and shared-source activity. |
| `conditional-kernel-keepalive-r1` | 611 | benign control / `kernel-pair-v1` | 10 / 90 s | Controlled HTTP/chat schedule with normal pooled connections. |
| `conditional-kernel-churn-r1` | 611 | controlled probe / `kernel-pair-v1` | 10 / 90 s | Same HTTP inputs, sources, accounts, steps and 0.5-second schedule; only client TCP behavior changes. |
| `conditional-varied-credential-r1` | 701 | credential stuffing | 3 / 60 s | Labeled non-chat attack-family C3 fallback, not conditional-chat recall. |
| `conditional-varied-scraping-r1` | 702 | scraping | 3 / 60 s | Labeled non-chat attack-family C3 fallback, not conditional-chat recall. |

The `varied-v1` task definition must be committed **before** the first run:
synthetic prompts of multiple declared lengths, current output requests
covering small/medium/large tasks, explicit steps drawn from the trained
support `{1, 3, 5, 8}`, ordinary browsing, a declared burst segment and
normal idle segments. Keep the login/setup period out of measured
denominators. Use five benign namespace sources and two measured users per
source with disjoint benign accounts. Include both normal connection reuse
and explicit close-style requests as declared parts of the varied journey.
Seeds change deterministic prompt/order choices only within this *fixed*
definition; neither seeds nor traffic settings may be selected from the
already-opened score table.

The `kernel-pair-v1` comparison is **diagnostic**, not an eligible model fit
or threshold calibration. Fix every chat to 3 agent steps and 64 requested
output tokens with a 0.5-second user cadence. The control reuses HTTP
connections; the churn arm explicitly closes its HTTP connection and opens
exactly **three additional TCP connections to the API per measured chat**
without sending HTTP requests. These extra accepted sockets, not synthetic
Redis keys or fabricated feature values, make `accepted connections` differ
from HTTP request counts. Record per-user/per-IP attempted/accepted TCP
probe counts, errors, and archive hashes; refuse a run with lost sensor events
or failed probes. All actual HTTP input fields must remain matched apart
from connection behavior; verify matched measured request counts and
`req_10s`/reservation context before attributing a difference. Quantify
`ebpf_conn_rate_10s` differences by source and time window. Compare
real-sensor scores/flags with the **same frozen model** scored with
`mask_kernel=True`, alongside matched benign controls. If the connection
channel does not produce a qualifying flag flip, report criterion 4 as
unmet; do not search the opened runs for a favorable threshold or repeat
until a favorable outcome appears.

Credential and scraping runs must **not** be passed to the current
chat-only `load_test_run()` as if they contained conditional chat rows.
Implement and test the declared C3 fallback for non-chat routes first.
Count fallback rows and unavailable-context rows separately; do not treat
them as conditional detections. Report their attack-family labels and
objective denominators separately from raw model flags.

## Frozen acceptance and stop conditions

- Benign cohort: report raw candidate and C3 flag counts overall and by
  supported step group; require candidate strictly fewer than C3 and at
  most 10% in each group and overall, with aggregate candidate rate no
  worse than C3 + one percentage point. Report the actual results even
  if any check fails.
- DoW recall at the three already-declared paces remains historical
  evidence for this exact frozen model. For any *new* independent DoW
  matrix, predeclare paces/seeds before capture and require zero C3-only
  detections per pace; do not reuse the opened groups for redesign.
- Report per-family precision/recall and raw versus actual enforcement
  false positives with separate denominators. C1 observe mode cannot
  establish enforcement safety. Report batch scoring time separately
  from client/WAF p50/p95; do not relabel one as the other.
- Every run must be valid with zero reported sensor loss, fresh IP and
  host availability, at least 98% request-ID/fresh join coverage and
  explicit unknown/failed-attempt counts. Stop on readiness, accounting,
  attachment, or provenance failures; preserve the failed run rather
  than silently discarding or replacing it.
- Before any new held-out data are opened, commit the journey, matrix,
  evaluator tests, and expected outcomes/stop conditions to the topic
  branch. Do not refit the existing artifact. A failed gate is a reportable
  result, not authorization to tune on opened data.

## Handoff boundary

Member A can capture and package these independent observations and
controlled probes. Member B and A must jointly review any redesign,
integrate the accepted exact candidate and fallback in the application,
qualify enforcement safety and IT-1..IT-6, and perform matched C0-C4/G5
work. Prior IT diagnostics with the base forest do not qualify this model.
Ordinary C4 remains disabled until that joint gate passes.
