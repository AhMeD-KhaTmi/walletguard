"""Bounded simulated tool loop with real local HTTP calls and growing context."""

import math
from decimal import Decimal

import httpx
from fastapi import HTTPException
from pydantic import ValidationError

from app.mock_llm import IN_PER_1K, OUT_PER_1K
from app.schemas import AgentCompletion, AgentStep, ChatIn, Completion, Usage
from common.agent import MOCK_OUTPUT_CAP, next_context, tool_result
from common.tokens import TOKENIZER_VERSION, estimate_tokens

# Published Groq Developer Plan prices in USD per million tokens, checked 2026-12-01.
# https://console.groq.com/docs/models
LIVE_LIST_RATES = {
    "groq/qwen/qwen3.8-27b": (Decimal("0.80"), Decimal("4.00")),
    "groq/openai/gpt-oss-20b": (Decimal("0.17"), Decimal("0.36")),
    "groq/openai/gpt-oss-120b": (Decimal("0.33"), Decimal("0.71")),
}


async def run_live_chat(client: httpx.AsyncClient, body: ChatIn, scope: dict) -> dict:
    if body.agent_steps != 1 or body.max_output_tokens > 256 or len(body.prompt) > 2000:
        raise HTTPException(400, "Live chat allows one step, up to 256 output tokens and a 2,000-character prompt")
    scope["p20.live_dispatched"] = True
    try:
        response = await client.post("chat/completions", headers={"X-FreeLLM-Cache": "off"}, json={
            "model": "auto",
            "messages": [{"role": "user", "content": body.prompt}],
            "max_tokens": body.max_output_tokens,
            "stream": False,
        })
        response.raise_for_status()
        payload = response.json()
        reply = payload["choices"][0]["message"]["content"]
        if not isinstance(reply, str) or not reply.strip():
            raise ValueError("empty completion")
    except httpx.TimeoutException as exc:
        raise HTTPException(504, "FreeLLMAPI did not respond in time") from exc
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
        raise HTTPException(502, "FreeLLMAPI could not return a reply. Check the gateway key and enabled providers.") from exc

    raw_usage = payload.get("usage")
    usage = {}
    if isinstance(raw_usage, dict):
        usage = {key: raw_usage[key] for key in ("prompt_tokens", "completion_tokens")
                 if type(raw_usage.get(key)) is int and raw_usage[key] >= 0}
    route = response.headers.get("x-routed-via")
    model = route or payload.get("model")
    rates = LIVE_LIST_RATES.get(route)
    estimate = None
    if rates is not None and len(usage) == 2:
        input_rate, output_rate = rates
        estimate = (usage["prompt_tokens"] * input_rate + usage["completion_tokens"] * output_rate) / 1_000_000
    return {
        "text": reply,
        "model": model if isinstance(model, str) else None,
        "usage": usage,
        "estimated_cost_usd": format(estimate, "f") if estimate is not None else None,
    }


async def run_agent(client: httpx.AsyncClient, body: ChatIn, scope: dict) -> AgentCompletion:
    context = body.prompt
    iterations = []
    totals = {"tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0}
    for step in range(1, body.agent_steps + 1):
        scope["p20.generation"] = "started"
        try:
            response = await client.post("/complete", json={"prompt": context,
                                                          "max_output_tokens": body.max_output_tokens},
                                         headers={"Connection": "close"})
            response.raise_for_status()
            completion = Completion.model_validate(response.json())
            usage = completion.usage
            expected_cost = usage.tokens_in / 1000 * IN_PER_1K + usage.tokens_out / 1000 * OUT_PER_1K
            if (usage.tokens_in != estimate_tokens(context) or usage.tokens_out != estimate_tokens(completion.text)
                    or usage.tokens_out > min(body.max_output_tokens, MOCK_OUTPUT_CAP)
                    or not math.isclose(usage.cost_usd, expected_cost, abs_tol=1e-12)):
                raise ValueError("inconsistent synthetic token accounting")
        except httpx.ConnectError as exc:
            scope["p20.generation"] = "not_generated"
            raise HTTPException(502, "mock LLM unavailable") from exc
        except httpx.TimeoutException as exc:
            raise HTTPException(504, "mock LLM timed out; usage may be uncertain") from exc
        except (httpx.HTTPError, ValidationError, ValueError) as exc:
            raise HTTPException(502, "mock LLM unavailable or invalid response") from exc

        for key, value in usage.model_dump().items():
            totals[key] += value
        iterations.append(AgentStep(iteration=step, tool="catalogue_lookup", usage=usage))
        scope["p20.usage"] = Usage(**totals)
        scope["p20.agent_steps_completed"] = step
        scope["p20.generation"] = "completed"
        context = next_context(context, completion.text, tool_result(body.prompt, step))

    return AgentCompletion(text=completion.text, usage=Usage(**totals), iterations=iterations,
                           agent_steps=len(iterations), tokenizer=TOKENIZER_VERSION)
