import asyncio,time
import pytest
from redis.exceptions import ConnectionError
from waf.redis_guard import QualificationRedis


class Backend:
    def __init__(self):self.calls=0;self.slow=True;self.closed=False
    async def get(self,*args):
        self.calls+=1
        if self.slow:await asyncio.sleep(10)
        return 'ok'
    def pipeline(self,*args,**kwargs):return self
    async def __aenter__(self):return self
    async def __aexit__(self,*args):self.closed=True
    async def execute(self):return await self.get()


async def test_deadline_covers_pipeline_setup_and_execute_and_recovery():
    backend=Backend();r=QualificationRedis(backend,timeout_s=.01,cooldown_s=.5)
    start=time.monotonic()
    with pytest.raises(ConnectionError):
        async with r.pipeline() as p:await p.execute()
    assert backend.closed and time.monotonic()-start<.5
    with pytest.raises(ConnectionError):await r.get('key')
    assert backend.calls==1
    backend.slow=False;r.retry_after=0
    assert await r.get('key')=='ok' and backend.calls==2


async def test_outer_cancellation_withdraws_availability_without_becoming_zero():
    backend=Backend();r=QualificationRedis(backend,timeout_s=1,cooldown_s=.5)
    with pytest.raises(asyncio.TimeoutError):await asyncio.wait_for(r.get('key'),.01)
    with pytest.raises(ConnectionError):await r.get('key')
    assert backend.calls==1
