import asyncio
from types import SimpleNamespace

import pytest
from redis.exceptions import ConnectionError
from waf.state import State
from waf.config import Config
from waf.buckets import TokenBucket
from waf.bans import BanStore


class Backend:
    def __init__(self):self.calls=0;self.online=False
    async def eval(self,*args):
        self.calls+=1
        await asyncio.sleep(.001)
        if not self.online:raise ConnectionError('owned synthetic outage fixture')
        return 'ok'
    async def exists(self,*args):raise ConnectionError('fixture')


async def test_qualified_outage_keeps_atomic_buckets_refunds_and_strikes_without_retry_queue():
    state=State(Config(c4_qualify=True));state.r=Backend();tb=TokenBucket(state)
    tb._remember('k',10,10,.001)
    results=await asyncio.gather(*(tb.take('k',10,.001,1) for _ in range(20)))
    assert sum(r[0] for r in results)==10 and state.r.calls==1
    await tb.refund('k',10,3)
    assert all([(await tb.take('k',10,.001,1))[0] for _ in range(3)])
    assert not (await tb.take('k',10,.001,1))[0]
    bans=BanStore(state)
    counts=await asyncio.gather(*(bans.strike('10.20.0.19','anomaly') for _ in range(20)))
    assert sorted(counts)==list(range(1,21)) and state.r.calls==1
    assert not await bans.has_budget_strike('10.20.0.19','ip_budget')
    await bans.strike('10.20.0.19','ip_budget')
    assert await bans.has_budget_strike('10.20.0.19','ip_budget')


async def test_cooldown_probes_recovery_and_leaves_ordinary_mode_unchanged(monkeypatch):
    now=[100.0];monkeypatch.setattr('waf.state.time',SimpleNamespace(monotonic=lambda:now[0]))
    state=State(Config(c4_qualify=True));state.r=Backend()
    with pytest.raises(ConnectionError):await state.eval('probe')
    state.r.online=True;now[0]+=.1
    with pytest.raises(ConnectionError):await state.eval('probe')
    assert state.r.calls==1
    now[0]+=.5;assert await state.eval('probe')=='ok' and state.r.calls==2
    ordinary=State(Config());ordinary.r=Backend()
    for _ in range(2):
        with pytest.raises(ConnectionError):await ordinary.eval('probe')
    assert ordinary.r.calls==2
