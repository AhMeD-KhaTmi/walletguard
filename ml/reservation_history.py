"""Derive causal spending context from recorded pre-decision feature events."""

from collections import deque
from itertools import groupby


def reservation_history(events):
    """Map request IDs to prior requested tokens in the same run and source."""
    rows = []
    seen = set()
    for event in events:
        request = event["request_id"]
        run, ip = event["run_id"], event["ip"]
        stamp, tokens = int(event["ts_ms"]), int(event["task_token_budget"])
        route = event["route"]
        if (not request or request in seen or not run or not ip or stamp < 0
                or tokens < 0 or (route != "/chat" and tokens)):
            raise ValueError("invalid identity or reserved-token observation")
        seen.add(request)
        rows.append((run, ip, stamp, request, route, tokens))

    result = {}
    for _, group in groupby(sorted(rows), key=lambda r: r[:2]):
        prior = deque()
        total = 0
        for stamp, same_time in groupby(group, key=lambda r: r[2]):
            batch = list(same_time)
            while prior and prior[0][0] <= stamp - 60_000:
                total -= prior.popleft()[1]
            for run, ip, _, request, route, tokens in batch:
                result[request] = dict(run_id=run, ip=ip, route=route, task_token_budget=tokens,
                                       prior_requested_tokens_60s=total)
            # A common timestamp cannot establish order among these requests.
            for _, _, _, _, _, tokens in batch:
                if tokens:
                    prior.append((stamp, tokens))
                    total += tokens
    return result


def join_reservation_history(rows, events):
    """Join measured rows to raw observation identity, retaining prior context."""
    history = reservation_history(events)
    joined = []
    for row in rows:
        request = row["request_id"]
        item = history.get(request)
        if (item is None or any(item[key] != row[key] for key in ("run_id", "ip", "route"))
                or item["task_token_budget"] != int(row["task_token_budget"])):
            raise ValueError(f"reservation history observation mismatch: {request}")
        joined.append({**row, "prior_requested_tokens_60s": item["prior_requested_tokens_60s"]})
    return joined
