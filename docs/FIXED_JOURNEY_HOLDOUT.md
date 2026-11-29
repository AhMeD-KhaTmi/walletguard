# Fresh fixed-journey benign holdout

This offline evaluation uses fresh HTTP responses and scoped eBPF observations
from the owned Linux VM. The offered actions are manually specified demo
journeys. The dataset covers local lab usage with demo accounts and a mock LLM.

Run the same catalogue browsing and shopping-assistant sequence in two
separately reset C1 cells, one with persistent HTTP and one with reconnects.
Each cell has five sources, ten demo accounts, 75 catalogue requests and
25 chat requests. Setup logins are outside the measured set. Both cells use
plan ID 12102. The client does not sample actions, parameters or timing.
The second account starts its first catalogue request 1.05 seconds after
the local journey starts. Later requests follow the fixed 1.9-second cadence.
This keeps both sessions within the server's five-second keep-alive window.
Plan 12101 was stopped after the first session failed its initial catalogue
request on an expired connection. Its original protocol and logs are retained
with that run. It supplied no evaluation rows.

Freeze both trace hashes and the model, protocol and plan hashes before
capture. Require the 60-second clean eBPF window, the existing fixed-offer
250 ms deadline, exact offered identity and payload, full fresh request-ID
joins, zero unknowns and zero sensor loss, and exact API/mock usage. Preserve
any invalid attempt and allow one replacement for instrumentation failure.
Keep the collected rows exclusive to benign evaluation, with no overlap in
run IDs or request IDs with fitting or calibration.

Report raw flags by connection style and route for the frozen history forest
and the current C3 base. For this limited benign check, require at most 10%
candidate flags and at most 1 percentage point above the baseline in each
cell and overall. This protocol has no new labeled threat observations.
Spending-abuse validation and normal C4 admission remain open.
