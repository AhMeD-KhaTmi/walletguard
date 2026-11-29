"""Qualification-only operation deadlines and brief outage retry suppression."""
import asyncio,time
from redis.exceptions import ConnectionError,RedisError


class QualificationRedis:
    def __init__(self,client,*,timeout_s,cooldown_s):
        self.client=client;self.timeout_s=timeout_s;self.cooldown_s=cooldown_s;self.retry_after=0.0
    async def run(self,factory):
        if time.monotonic()<self.retry_after:raise ConnectionError('qualification Redis cooldown')
        try:result=await asyncio.wait_for(factory(),self.timeout_s)
        except asyncio.CancelledError:
            self.retry_after=time.monotonic()+self.cooldown_s;raise
        except (RedisError,asyncio.TimeoutError) as exc:
            self.retry_after=time.monotonic()+self.cooldown_s
            raise ConnectionError('qualification Redis operation unavailable') from exc
        self.retry_after=0.0
        return result
    def __getattr__(self,name):
        method=getattr(self.client,name)
        if not callable(method):return method
        async def call(*args,**kwargs):return await self.run(lambda:method(*args,**kwargs))
        return call
    def pipeline(self,*args,**kwargs):return Pipeline(self,self.client.pipeline(*args,**kwargs))
    async def scan_iter(self,**kwargs):
        cursor=0
        while True:
            cursor,keys=await self.scan(cursor=cursor,**kwargs)
            for key in keys:yield key
            if not cursor:break


class Pipeline:
    def __init__(self,owner,pipe):self.owner=owner;self.pipe=pipe
    def __getattr__(self,name):return getattr(self.pipe,name)
    async def execute(self,*args,**kwargs):return await self.owner.run(lambda:self.pipe.execute(*args,**kwargs))
    async def __aenter__(self):await self.pipe.__aenter__();return self
    async def __aexit__(self,*args):return await self.pipe.__aexit__(*args)
