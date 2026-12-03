import pytest

from ml.reservation_history import reservation_history
from waf.config import Config
from waf.reservation_history import ReservationHistory


def test_live_matches_offline_for_source_order_timestamp_ties_and_expiry():
    live = ReservationHistory(capacity=20, started_ms=0)
    input_rows = [
        ("a", 100, 40),
        ("b", 59_999, 10),
        ("a", 59_999, 20),
        ("a", 60_000, 30),
        ("a", 60_000, 70),
        ("a", 60_100, 10),
        ("b", 60_100, 10),
        ("a", 119_999, 0),
    ]
    events = [
        {"request_id": str(index), "ts_ms": stamp, "task_token_budget": tokens,
         "ip": source, "run_id": "test", "route": "/chat"}
        for index, (source, stamp, tokens) in enumerate(input_rows)
    ]
    offline = reservation_history(events)
    for index, (source, stamp, tokens) in enumerate(input_rows):
        expected = None if stamp < 60_000 else offline[str(index)]["prior_requested_tokens_60s"]
        assert live.observe(source, stamp, tokens) == expected


def test_capacity_loss_is_unavailable_until_evicted_history_expires():
    live = ReservationHistory(capacity=2, started_ms=0)
    assert live.observe("a", 60_000, 3) == 0
    assert live.observe("a", 60_000, 4) == 0
    assert live.observe("b", 60_001, 5) is None
    assert live.observe("a", 119_999, 0) is None
    assert live.observe("b", 120_000, 0) == 5
    assert live.observe("a", 120_000, 0) == 0


def test_clock_rollback_withholds_history_through_the_previous_window():
    live = ReservationHistory(capacity=20, started_ms=0)
    assert live.observe("a", 60_900, 3) == 0
    assert live.observe("a", 60_100, 4) is None
    assert live.observe("a", 120_899, 5) is None
    assert live.observe("a", 120_900, 1) == 5


def test_observation_is_opt_in_for_sensor_backed_c1(monkeypatch):
    monkeypatch.setenv("WAF_OBSERVE_RESERVATION_HISTORY", "1")
    monkeypatch.setenv("WAF_EBPF_SIGNALS", "1")
    monkeypatch.setenv("WAF_ML", "0")
    assert Config.from_env(mode="observe", redis_url=Config.redis_url).observe_reservation_history
    with pytest.raises(ValueError, match="sensor-backed observe"):
        Config.from_env(mode="enforce", redis_url=Config.redis_url)
    with pytest.raises(ValueError, match="sensor-backed observe"):
        Config(mode="observe", observe_reservation_history=True)
    with pytest.raises(ValueError, match="sensor-backed observe"):
        Config(mode="observe", observe_reservation_history=True, use_ebpf_signals=True, enable_ml=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled,shadow", [(False, False), (True, False), (True, True)])
async def test_middleware_observes_opted_in_history_and_shadow_routing(monkeypatch, enabled, shadow):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    import httpx
    from starlette.responses import Response

    from waf import middleware
    from waf.shadow_detector import ShadowDetector
    from waf.state import State

    clock = SimpleNamespace(time=lambda: now_seconds, perf_counter=middleware.time.perf_counter)
    monkeypatch.setattr(middleware, "time", clock)
    now_seconds = 0
    cfg = Config(mode="observe", enable_buckets=False, use_ebpf_signals=True,
                 observe_reservation_history=enabled)
    state = State(cfg)
    state.r = SimpleNamespace(sismember=AsyncMock(return_value=False),
                              zrangebyscore=AsyncMock(return_value=[]),
                              eval=AsyncMock(), xadd=AsyncMock())
    sensor = {"ebpf_conn_rate_10s": 1, "ebpf_egress_bytes_60s": 0, "ebpf_ip_available": 1,
              "ebpf_host_available": 1, "sensor_status": "fresh",
              "sensor_ip_age_ms": 0, "sensor_host_age_ms": 0}
    state.sensor_reader = SimpleNamespace(
        read=AsyncMock(return_value=SimpleNamespace(features=lambda: sensor))
    )
    if shadow:
        candidate = SimpleNamespace(base=SimpleNamespace(scales={1: None}), threshold=0,
                                    score_many=lambda rows: [-1] * len(rows))
        c3 = SimpleNamespace(threshold=0, score_many=lambda rows: [1] * len(rows))
        state.shadow_detector = ShadowDetector(candidate, c3, cfg)
    app = middleware.WAFMiddleware(Response(), state=state)
    transport = httpx.ASGITransport(app=app, client=("10.20.0.11", 1000))
    async with httpx.AsyncClient(transport=transport, base_url="http://walletguard") as client:
        for now_seconds, path in ((59, "/chat"), (60, "/chat"), (60, "/chat"), (61, "/products")):
            response = await client.post(path, json={"prompt": "hello", "agent_steps": 1})
            assert response.status_code == 200
    await state.close_scoring()
    rows = [
        call.args[1] for call in state.r.xadd.await_args_list
        if call.args[0] == cfg.features_stream
    ]
    assert [row["ts_ms"] for row in rows] == [59_000, 60_000, 60_000, 61_000]
    if enabled:
        assert [row.get("reservation_history_available") for row in rows] == [0, 1, 1, None]
        prior = rows[0]["task_token_budget"]
        assert [row.get("prior_requested_tokens_60s") for row in rows] == [None, prior, prior, None]
    else:
        assert all("prior_requested_tokens_60s" not in row
                   and "reservation_history_available" not in row for row in rows)
    if shadow:
        assert [row["shadow_model"] for row in rows] == ["c3", "joint-step-v1", "joint-step-v1", "c3"]
        assert [row["shadow_flag"] for row in rows] == [0, 1, 1, 0]
        assert [row["shadow_fallback_reason"] for row in rows] == [
            "chat_context_unavailable", "", "", "non_chat",
        ]
    else:
        assert all("shadow_model" not in row for row in rows)
