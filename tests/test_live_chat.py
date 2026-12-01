import json

import httpx
import pytest

from app.main import create_app
from app.settings import Settings
from conftest import TEST_REDIS_URL
from waf.config import Config


@pytest.mark.parametrize("mode", ["off", "enforce"])
async def test_live_chat_admission_and_usage(redis_db, monkeypatch, mode):
    sends = []

    def gateway(request):
        sends.append(json.loads(request.content))
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer placeholder"
        return httpx.Response(200, headers={"x-routed-via": "groq/qwen/qwen3.8-27b"}, json={
            "choices": [{"message": {"content": "A live reply"}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 12},
        })

    settings = Settings(redis_url=TEST_REDIS_URL, llm_base_url="http://gateway/v1",
                        waf_mode=mode, freellmapi_key="placeholder")
    policy = Config(mode=mode, redis_url=TEST_REDIS_URL, wallet_capacity=64,
                    wallet_refill_per_s=0.001, wallet_small_capacity=0,
                    wallet_small_refill_per_s=0, wallet_small_task_max=0)
    app = create_app(settings, policy)
    client_type = httpx.AsyncClient
    monkeypatch.setattr("app.main.httpx.AsyncClient", lambda **options: client_type(
        transport=httpx.MockTransport(gateway), **options,
    ))

    async with app.router.lifespan_context(app), client_type(
        base_url="http://target", transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1234)),
    ) as client:
        login = await client.post("/login", json={"username": "user1", "password": "Passw0rd!1"})
        headers = {"authorization": f"Bearer {login.json()['token']}"}
        prompt = {"prompt": "Reply with a greeting.", "agent_steps": 1, "max_output_tokens": 128}
        response = await client.post("/chat/live", headers=headers, json=prompt)

        if mode == "off":
            assert response.status_code == 200
            assert sends[0]["model"] == "auto"
            assert response.json()["estimated_cost_usd"] == "0.000064"
        else:
            assert response.status_code == 400
            assert response.json()["error"] == "wallet_task_exceeds_capacity"
            assert not sends
            allowed = await client.post("/chat/live", headers=headers, json={**prompt, "max_output_tokens": 40})
            assert allowed.status_code == 200
            assert allowed.json()["usage"] == {"prompt_tokens": 20, "completion_tokens": 12}
            denied = await client.post("/chat/live", headers=headers, json={**prompt, "max_output_tokens": 30})
            assert denied.status_code == 429
            assert len(sends) == 1
            decisions = redis_db.xrevrange("p20:stream:waf_decisions")
            assert decisions[0][1]["route"] == "/chat/live"
            assert decisions[0][1]["reason"] == "wallet_tok"
            assert decisions[1][1]["llm_tokens_charged"] == "40"
            assert decisions[1][1]["tokenizer"] == "requested-output-limit"

        assert not redis_db.exists("p20:app:usage:total")
