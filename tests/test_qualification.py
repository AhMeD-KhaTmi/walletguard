from dataclasses import replace
from pathlib import Path
import asyncio,json,time

import httpx
import pytest

from app.main import create_app
from app.settings import Settings
from conftest import TEST_REDIS_URL
from waf.config import Config
from waf.qualification import Qualification,loader_telemetry
from waf.scoring import Scorer
from test_signals import raw

MANIFEST=str(Path(__file__).resolve().parents[1]/'docs/evidence/corroborated_policy/qualification.json')


def config(**kw):
    return replace(Config(mode='enforce',redis_url=TEST_REDIS_URL,use_ebpf_signals=True,
        enable_ml=True,c4_qualify=True,c4_qualification_manifest=MANIFEST),**kw)


@pytest.mark.parametrize('change',[{'enable_ml':False},{'use_ebpf_signals':False},{'mode':'observe'},{'enable_buckets':False},{'enable_honeypot':False},{'c4_qualification_manifest':''}])
def test_incomplete_qualification_is_rejected(change):
    cfg=config(**change)
    with pytest.raises(ValueError):create_app(Settings(waf_mode=cfg.mode,redis_url=cfg.redis_url),cfg)


def test_provenance_and_policy_mutations_rejected(tmp_path):
    base=Scorer(config().model_path)
    Qualification(config(),base)
    for kw in [{'account_pressure_bans':True},{'wallet_capacity':57000},{'strike_limit':4}]:
        with pytest.raises(ValueError):Qualification(config(**kw),base)
    source=Path(MANIFEST);m=json.loads(source.read_text())
    for f in ('frozen_file','evaluation_file'):m[f]=str(source.parent/m[f])
    m['evaluation_sha256']='bad';p=tmp_path/'bad.json';p.write_text(json.dumps(m))
    with pytest.raises(ValueError):Qualification(config(c4_qualification_manifest=str(p)),base)


@pytest.fixture
async def qualified(redis_db,llm_url):
    cfg=config();app=create_app(Settings(waf_mode=cfg.mode,redis_url=cfg.redis_url,llm_base_url=llm_url),cfg)
    async with app.router.lifespan_context(app):yield app


def signals(r,conn=120,age=0):
    stamp=int(time.time()*1000)-age
    r.hset('p20:sig:ip:10.20.0.25',mapping=raw(stamp,{'conn_rate_10s':conn}))
    r.hset('p20:sig:host',mapping=raw(stamp,{'egress_bytes_llm_60s':0}))


async def test_real_middleware_kernel_corroboration_and_raw_score(qualified,redis_db):
    signals(redis_db)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=qualified,client=('10.20.0.25',1)),base_url='http://api') as c:
        statuses=[]
        for i in range(27):
            signals(redis_db);r=await c.get('/products?per_page=1');statuses.append(r.status_code)
            if r.status_code==403:break
    assert statuses[-1]==403 and 429 not in statuses
    decision=redis_db.xrevrange('p20:stream:waf_decisions',count=1)[0][1]
    assert decision['reason']=='anomaly' and decision['qual_corroboration']=='kernel'
    assert decision['qual_kernel_flag']=='1' and decision['qual_combined_flag']=='1'
    assert float(decision['anomaly_score'])<float(decision['qual_threshold'])
    assert not redis_db.exists('p20:strike:ip_budget:10.20.0.25')
    assert json.loads(redis_db.get('p20:ban:10.20.0.25'))['reason']=='anomaly'
    assert qualified.state.runtime.scoring_queue is not None


@pytest.mark.parametrize('conn,age',[(9,0),(120,6000)])
async def test_reconnection_and_stale_signals_cannot_corroborate(qualified,redis_db,conn,age):
    signals(redis_db,conn,age)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=qualified,client=('10.20.0.25',1)),base_url='http://api') as c:
        for _ in range(25):assert (await c.get('/products?per_page=1')).status_code==200
    assert not redis_db.keys('p20:ban:*')
    d=redis_db.xrevrange('p20:stream:waf_decisions',count=1)[0][1]
    assert d['qual_kernel_flag']=='0'
    if age:assert d['qual_selection']=='base_fallback'


async def test_loader_readiness_distinguishes_stale_telemetry(qualified,redis_db):
    state=qualified.state.runtime
    assert (await loader_telemetry(state))['status']=='unavailable'
    redis_db.hset('p20:xdp:drops',mapping={'updated_ms':str(int(time.time()*1000)), 'map_size':'0','total_dropped_pkts':'0'})
    r=await loader_telemetry(state);assert r['status']=='fresh' and r['packet_enforcement_verified'] is False
    redis_db.hset('p20:xdp:drops','updated_ms',str(int(time.time()*1000)-4000))
    assert (await loader_telemetry(state))['status']=='stale'
