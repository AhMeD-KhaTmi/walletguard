# Conditional spending detector

## Archived failure diagnosis

The archived comparison covers 22,637 saved observations. The diagnostic
verified the archive hashes, joined raw pre-decision feature events and
reconstructed reservation history before rescoring the two frozen models.
It measures raw detector flags.

| Archived group | Requests | C3 flags | History flags | C3 flags with request-rate inputs zeroed |
|---|---:|---:|---:|---:|
| Benign | 3,000 | 120 | 18 | 120 |
| Spending abuse, paced | 126 | 126 | 27 | 126 |
| Spending abuse, other pace | 1,290 | 1,290 | 27 | 1,290 |

With task cost zeroed, rate alone reproduced zero C3 flags in the paced group.
All 120 C3 benign flags appeared on reservations above the history model's
fitted maximum for current task cost. Every spending-abuse reservation in this
archive was within that maximum. A global ceiling based on the fitting maximum
would therefore miss the core distinction. Clipping every history input to its
fitting maximum produced identical history scores on all 22,637 records.
This checks score saturation above the fitted range and leaves the effect of
the joint feature distribution unresolved.

[Hash-verified diagnostic](evidence/augmented_transport/reservation_history/miss_diagnostic.json)

## Replacement design

Fit the new chat IsolationForest on fresh benign observations with real eBPF.
Use the requested agent step count to compare current task reservation and
prior plus current reservation against comparable requests. Derive scales from
the 95th percentile of each channel in the fitting group for that step count.
Include excess accepted connections as an additional channel when HTTP
activity exceeds its matching fitting scale. Use the maximum of the spending
and corroborated connection channels. Require all intended chat step counts
in fitting and calibration. The step count determines the comparison group.

Fit 100 trees with seed 42 on the resulting scalar intensity after log1p.
Use a monotone mapping of the fitted upper-half scores, with more intense
observations beyond the fitted support receiving progressively lower scores.
Set the flag threshold to the lower 0.5th percentile on separate benign
calibration runs. Package the trained forest, scales, score mapping, threshold,
versioned feature manifest, training and calibration hashes and dependency
versions before evaluation. For the system comparison, apply the candidate
to chat with supported context and fresh signals, and use C3 for other routes
or unavailable context. Count those fallbacks and require complete fresh
coverage for the declared comparison. Evaluate deterministic quota enforcement
through its own request and usage records.

Use new, fixed legitimate journeys that include large and varied chat tasks,
ordinary browsing, shared-source activity, and both connection styles. Declare
run IDs, coverage and split roles before collection. Require real sensor
provenance, exact request joins and accounting, and disjoint run and request IDs.
Use new independent benign and labeled threat observations for final evaluation.
Preserve the archived analyses as retrospective evidence.

## Acceptance criteria

1. Match or exceed C3 spending-abuse recall in each independent pace and
   report the count of C3 detections the candidate misses. Require zero
   C3-only detections in each spending-abuse group.
2. Reduce false flags on the declared varied benign chat cohort compared
   with C3. Require at most 10% benign raw flags in each group and overall,
   with aggregate rate within one percentage point of C3.
3. Keep aggregate threat recall within one percentage point of C3 or better.
   Report precision, per-family recall, scoring time and raw versus enforcement
   false positives with counts.
4. Verify the connection channel changes a score and a qualifying flag on
   controlled kernel observations versus masking, with matched benign controls.
   Report the magnitude of its contribution on the independent natural captures.
5. After an offline pass, qualify the exact candidate in the joint integration
   tests and require zero benign autobans and at most 1% enforcement false
   positives in independent benign runs.

The implementation and evaluation criteria are frozen for this study. The
prototype has numerical regression coverage. Fitting, calibration and independent
acceptance await eligible new groups. The prototype is offline.
