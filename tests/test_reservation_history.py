from copy import deepcopy

import pytest

from ml.reservation_history import join_reservation_history, reservation_history


def event(request, stamp, tokens, *, ip="peer-a", run="run-a", route="/chat"):
    return dict(request_id=request, ts_ms=stamp, task_token_budget=tokens, ip=ip,
                run_id=run, route=route)


def test_warmup_entering_window_same_timestamp_and_exact_expiry():
    earlier = event("warmup", 100, 40)
    first = event("first", 59_999, 20)
    peer = event("peer", 59_999, 30)
    expires = event("expiry", 60_100, 10)
    values = reservation_history([expires, peer, first, earlier])
    assert [values[name]["prior_requested_tokens_60s"] for name in
            ("warmup", "first", "peer", "expiry")] == [0, 40, 40, 50]


def test_history_does_not_cross_source_or_run():
    values = reservation_history([event("a", 1, 80),
        event("other-ip", 2, 10, ip="other"),
        event("other-run", 2, 10, run="other"),
        event("same", 2, 10)])
    assert [values[name]["prior_requested_tokens_60s"] for name in
            ("other-ip", "other-run", "same")] == [0, 0, 80]


def test_join_rejects_missing_or_mismatched_data_and_duplicate_observations():
    row = event("request", 10, 80)
    assert join_reservation_history([row], [row])[0]["prior_requested_tokens_60s"] == 0
    for rows, events in (([row], []), ([{**row, "ip": "other"}], [row]),
                         ([{**row, "task_token_budget": 79}], [row]),
                         ([row], [row, deepcopy(row)])):
        with pytest.raises(ValueError):
            join_reservation_history(rows, events)


@pytest.mark.parametrize("tokens", [-1, "unknown"])
def test_bad_spending_is_rejected(tokens):
    with pytest.raises(ValueError):
        reservation_history([event("request", 100, tokens)])
