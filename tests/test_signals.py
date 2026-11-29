import asyncio
from dataclasses import replace
import json
import time

import httpx
import pytest
from redis.exceptions import ConnectionError

from app.main import create_app
from app.settings import Settings
from conftest import TEST_REDIS_URL
from waf.config import Config
from waf.signals import IP_FIELDS, HOST_FIELDS, parse_group


def raw(stamp, values):
    return {**{key: str(value) for key, value in values.items()},
            "updated_ms": str(stamp), "available_fields": json.dumps(list(values))}


@pytest.mark.parametrize("age,expected", [(0,"fresh"),(3000,"fresh"),(3001,"stale"),(-1,"future")])
def test_freshness_boundaries_keep_unknown_separate_from_zero(age, expected):
    group = parse_group(raw(10000-age, {"conn_rate_10s":0}), IP_FIELDS,
                        now_ms=10000, max_age_ms=3000)
    assert group.status == expected
    assert group.values["conn_rate_10s"] == (0 if expected == "fresh" else None)
    assert group.values["bytes_in_10s"] is None


@pytest.mark.parametrize("field,value", [("conn_rate_10s","nan"),("conn_rate_10s","-1"),
    ("conn_rate_10s","1.5"),("conn_rate_10s",True),("conn_rate_10s",str(2**53))])
def test_invalid_counter_cannot_become_an_available_measurement(field,value):
    group = parse_group(raw(10000, {field:value}), IP_FIELDS, now_ms=10000, max_age_ms=3000)
    assert group.values[field] is None and field not in group.available_fields


@pytest.mark.parametrize("metadata", ["null", "{}", '["unknown"]', '["conn_rate_10s","conn_rate_10s"]', '[1]'])
def test_malformed_or_unadvertised_fields_are_unknown(metadata):
    row=raw(10000,{"conn_rate_10s":42});row["available_fields"]=metadata
    result=parse_group(row,IP_FIELDS,now_ms=10000,max_age_ms=3000)
    assert result.status=="invalid" and all(value is None for value in result.values.values())


def test_optional_fields_and_clock_tolerance_are_explicit():
    result=parse_group(raw(10010,{"egress_conns_llm_60s":2}), HOST_FIELDS,
                       now_ms=10000,max_age_ms=5000,future_tolerance_ms=20)
    assert result.age_ms==-10 and result.values["egress_conns_llm_60s"]==2
    assert result.values["egress_bytes_llm_60s"] is None
    warm=parse_group(raw(10000,{}),HOST_FIELDS,now_ms=10000,max_age_ms=5000)
    assert warm.status=="warming_up" and all(v is None for v in warm.values.values())


@pytest.fixture
async def observed(redis_db,llm_url):
    policy=Config(mode="observe",redis_url=TEST_REDIS_URL,use_ebpf_signals=True,run_id="sensor-unit")
    app=create_app(Settings(redis_url=TEST_REDIS_URL,llm_base_url=llm_url,waf_mode="observe"),policy)
    async with app.router.lifespan_context(app):
        yield app


def seed(redis_db,*,age=0):
    stamp=int(time.time()*1000)-age
    redis_db.hset("p20:sig:ip:10.20.0.25",mapping=raw(stamp,{"conn_rate_10s":0}))
    redis_db.hset("p20:sig:host",mapping=raw(stamp,{"egress_bytes_llm_60s":248}))


async def test_observe_exports_real_fields_and_distinct_stale_unknowns(observed,redis_db):
    seed(redis_db)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=observed,client=("10.20.0.25",1)),base_url="http://api") as c:
        assert (await c.get("/products",headers={"x-forwarded-for":"203.0.113.1"})).status_code==200
        row=redis_db.xrevrange("p20:stream:waf_features",count=1)[0][1]
        assert row["sensor_status"]=="fresh"
        assert row["ip"]=="10.20.0.25"
        assert row["ebpf_ip_available"]=="1" and row["ebpf_conn_rate_10s"]=="0"
        assert row["ebpf_egress_bytes_60s"]=="248"
        seed(redis_db,age=6000)
        assert (await c.get("/products")).status_code==200
    row=redis_db.xrevrange("p20:stream:waf_features",count=1)[0][1]
    assert row["sensor_status"]=="unavailable" and row["sensor_detail"]=="stale"
    assert row["ebpf_ip_available"]==row["ebpf_host_available"]=="0"
    assert not redis_db.keys("p20:ban:*")
    decision=redis_db.xrevrange("p20:stream:waf_decisions",count=1)[0][1]
    assert decision["sensor_status"]=="unavailable" and decision["sensor_detail"]=="stale"
    assert decision["decision"]=="allow"


async def test_schema_mismatch_and_timeout_withdraw_both_groups(observed,redis_db):
    seed(redis_db)
    state=observed.state.runtime
    redis_db.set("p20:meta:schema_version","1")
    snapshot=await state.sensor_reader.read("10.20.0.25")
    assert snapshot.status=="schema_mismatch" and all(v is None for v in snapshot.host_signal.values.values())
    class Offline:
        def pipeline(self,**kwargs):
            raise ConnectionError("offline")
    original=state.r;state.r=Offline()
    try:
        snapshot=await state.sensor_reader.read("10.20.0.25")
        assert snapshot.status=="redis_unavailable"
    finally:
        state.r=original
    class Hanging:
        def pipeline(self,**kwargs):return self
        async def __aenter__(self):return self
        async def __aexit__(self,*args):pass
        def get(self,*args):return self
        def hgetall(self,*args):return self
        async def execute(self):await asyncio.sleep(10)
    state.r=Hanging()
    try:
        start=time.monotonic();snapshot=await state.sensor_reader.read("10.20.0.25")
        assert snapshot.status=="redis_unavailable" and time.monotonic()-start<1
    finally:state.r=original


async def test_dashboard_and_readiness_recheck_freshness(observed,redis_db):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=observed,client=("127.0.0.1",1)),base_url="http://api") as c:
        assert (await c.get("/health")).status_code==503
        seed(redis_db)
        assert (await c.get("/health")).status_code==200
        await observed.state.runtime.sensor_reader.read("10.20.0.25")
        data=(await c.get("/dashboard/data")).json()
        assert data["integration"]=="sensor_observe" and data["sensor"]["status"]=="fresh"
        assert data["sensor"]["enforcement_enabled"] is False
        seed(redis_db,age=6000)
        data=(await c.get("/dashboard/data")).json()
        assert data["sensor"]["status"]=="stale"
        assert data["sensor"]["host_signal"]["values"]["egress_bytes_llm_60s"] is None
        assert (await c.get("/health")).status_code==503


@pytest.mark.parametrize("mode,ml", [("off",False),("enforce",False),("enforce",True),("observe",True)])
def test_sensor_collection_cannot_accidentally_enable_c4(mode,ml):
    with pytest.raises(ValueError,match="integration is pending"):
        create_app(Settings(waf_mode=mode),Config(mode=mode,use_ebpf_signals=True,enable_ml=ml))
