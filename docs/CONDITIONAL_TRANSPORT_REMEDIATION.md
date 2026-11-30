# Varied-journey transport remediation (diagnostic; no new campaign)

**Status: code and unit-test preparation only.** Do not open another held-out
matrix on this document alone. Preserve the interrupted v1, v2 and v3
capture trees and driver logs byte-for-byte; none supplies a complete
accepted seven-run cohort. All frozen detector inputs, scoring code, model
artifact and threshold remain unchanged. No candidate/C3 scores from the
interrupted follow-up campaigns have been opened for model selection.

## Evidence preceding this change

In v3, the first two varied benign captures passed the original collector.
The third had 10 successful setup logins, 365 successful chats and 183
successful product reads, plus two measured `/products` `ConnectionError`s.
The errors were `ConnectionResetError(104, 'Connection reset by peer')` and
`RemoteDisconnected('Remote end closed connection without response')`.
They occurred on the same `varied:browse:26:keepalive` action from different
source IPs, **5,004 ms** and **5,002 ms** after the preceding step-8 chat
for each affected user. They occurred around 50–53 seconds into a
120-second run, not during shutdown. The VM reported Uvicorn
`timeout_keep_alive=5`; the timing is strongly consistent with a stale
socket at the idle-close boundary. It does not prove the precise packet
sequence. Both attempts remain recorded as errors. V3's manifest itself
reported zero sensor loss but the offline gate rejected the run, correctly.

## Mechanical client fix under review

The `varied-v1` script retains its exact action/order, seed, HTTP fields,
prompt, step/output choices and 0.5/2.5/5-second gaps. **Only after a
completed action whose declared next gap is at least five seconds**, the
Locust user's Requests session retires its pooled connections. This does
not issue an HTTP retry, discard a failed attempt, change a request header,
change the backend timeout, or mask a missing sensor field. The next
keep-alive-labeled action opens a fresh TCP connection; shorter gaps retain
normal pooled reuse. Both browse and chat paths use the same rule. The
manifest records the five-second retirement boundary and the journey script
hash changes, so this revision cannot be silently treated as a prior run.

This is a post-v3 transport correction prompted by **validity failures**,
not detector scores. It changes observed connection behavior after long
idle gaps, and therefore any later independent evaluation requires a
fresh predeclared matrix and explicit joint review; do not treat v1/v2/v3
results as if the revised script produced them. First verify unit tests
and a targeted *non-held-out* transport smoke in an isolated lab (if Redis
is used, only empty DB15, never flush it). Retain smoke logs and failures.
If the transport fix cannot be validated reproducibly without endangering
provenance, stop and hand off the partial evidence honestly rather than
repeating campaigns until all happen to pass.

`scripts/smoke_varied_idle_pool.py` is the bounded component smoke. It binds
an ephemeral loopback port, serves with a five-second idle timeout, and
asserts that a completed request followed by `retire_idle_pool(client, 5.0)`
produces two real TCP connections. It uses **no** Redis DB, API, namespace,
sensor, model or campaign directory, and it prints only a pass line. It is
not C1 evidence and cannot be cited as detector performance. A failure there
blocks any further capture declaration.

Its first VM execution at `7796157` failed before any HTTP traffic: importing
`locust/varied_journey.py` runs Locust's `monkey.patch_all()`, and patching
ssl after `requests`/ssl were loaded raised `RecursionError` on Python 3.12.
That was a smoke-harness import defect, not a transport result. The smoke now
compiles only the declared `IDLE_POOL_RETIRE_S` constant and the exact
`retire_idle_pool` function body from that same source file, so it imports
neither Locust nor gevent. A unit test forbids reintroducing either import
into the smoke. The failed run remains part of the record; it created no
capture, Redis key or service.
