from hashlib import sha256
from types import SimpleNamespace

import pytest

from waf.config import Config
from waf.features import FEATURES_EBPF
from waf.shadow_detector import ShadowDetector, verified_bytes


def test_manifest_option_requires_the_observe_only_history_guard():
    with pytest.raises(ValueError, match="observe-only"):
        Config(shadow_model_manifest="fixture.json")
    with pytest.raises(ValueError, match="sensor-backed observe"):
        Config(mode="enforce", use_ebpf_signals=True, observe_reservation_history=True,
               shadow_model_manifest="fixture.json")


def test_verified_bytes_rejects_changes_before_model_load(tmp_path):
    path = tmp_path / "artifact"
    path.write_bytes(b"fixture")
    expected = sha256(b"fixture").hexdigest()
    assert verified_bytes(path, expected) == b"fixture"
    path.write_bytes(b"different")
    with pytest.raises(ValueError, match="hash mismatch"):
        verified_bytes(path, expected)


@pytest.mark.asyncio
async def test_shadow_fallback_covers_stale_telemetry_unsupported_steps_and_score_errors():
    def fail(rows):
        raise ValueError("invalid input")

    candidate = SimpleNamespace(base=SimpleNamespace(scales={1: None}),
                                threshold=0, score_many=fail)
    c3 = SimpleNamespace(threshold=0, score_many=lambda rows: [-1 for _ in rows])
    shadow = ShadowDetector(candidate, c3, Config(scoring_batch_wait_ms=0))
    row = {**dict.fromkeys(FEATURES_EBPF, 0), "route": "/chat", "agent_steps": 1,
           "sensor_status": "fresh", "sensor_ip_age_ms": 0, "sensor_host_age_ms": 0,
           "ebpf_ip_available": 1, "ebpf_host_available": 1, "reservation_history_available": 1}
    try:
        for changes, reason in (
            ({"sensor_status": "unavailable"}, "sensor_unavailable"),
            ({"agent_steps": 2}, "unsupported_agent_steps"),
            ({}, "candidate_score_unavailable"),
        ):
            report = await shadow.observe({**row, **changes})
            assert report == {"shadow_model": "c3", "shadow_fallback_reason": reason,
                              "shadow_score": -1, "shadow_flag": 1}
        c3.score_many = fail
        assert await shadow.observe({**row, "route": "/products"}) == {
            "shadow_model": "unavailable", "shadow_fallback_reason": "non_chat",
        }
    finally:
        await shadow.close()
