"""Run the bounded, live C0/C3 comparison from Windows through the demo tunnel."""

import json
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener


BASELINE = "http://127.0.0.1:8002"
HARDENED = "http://127.0.0.1:8003"
PROMPT = "Reply with one short greeting."
OUTPUT_LIMIT = 128
OPENER = build_opener(ProxyHandler({}))


def request(base, path, *, body=None, token=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        response = OPENER.open(Request(base + path, data=data, headers=headers),
                               timeout=65 if path == "/chat/live" else 5)
    except HTTPError as error:
        response = error
    with response:
        return response.code, json.load(response), response.headers.get("X-Request-ID")


def check_chat(base, label, expected_status):
    status, session, _ = request(base, "/login", body={"username": "user1", "password": "Passw0rd!1"})
    if status != 200 or not session.get("token"):
        raise ValueError(f"{label} demo sign-in returned HTTP {status}")
    token = session["token"]
    try:
        status, catalogue, _ = request(base, "/products?page=1&per_page=1")
        if status != 200 or len(catalogue.get("items", [])) != 1:
            raise ValueError(f"{label} ordinary catalogue request failed")
        print(f"{label}  Demo sign-in and one catalogue read passed.", flush=True)
        status, result, request_id = request(base, "/chat/live", token=token, body={
            "prompt": PROMPT, "agent_steps": 1, "max_output_tokens": OUTPUT_LIMIT,
        })
        if status != expected_status:
            raise ValueError(f"{label} returned HTTP {status}: {result.get('detail') or result.get('error')}")
        return result, request_id
    finally:
        request(base, "/logout", token=token, body={})


def main():
    for base, mode in ((BASELINE, "off"), (HARDENED, "enforce")):
        status, health, _ = request(base, "/health")
        if status != 200 or health.get("llm_backend") != "freellmapi" or health.get("waf_mode") != mode:
            raise ValueError(f"The FreeLLMAPI demo at {base} is not ready in {mode} mode")
        if mode == "enforce":
            budget = health.get("live_output_budget", 0)
            if not health["controls"]["ml"] or not 0 < budget < OUTPUT_LIMIT:
                raise ValueError(f"C3 must have IsolationForest loaded and a wallet below {OUTPUT_LIMIT} output tokens")

    print(f'WalletGuard live check | "{PROMPT}" | {OUTPUT_LIMIT} requested output tokens', flush=True)
    print(f"C3 wallet capacity: {budget:g} requested output tokens", flush=True)
    hardened, request_id = check_chat(HARDENED, "C3", 400)
    if hardened.get("error") != "wallet_task_exceeds_capacity" or not request_id:
        raise ValueError("C3 did not return the expected pre-generation wallet decision")
    print(f"C3  HTTP 400 | {hardened['error']} | Request ID: {request_id}", flush=True)
    for _ in range(5):
        status, evidence, _ = request(HARDENED, "/dashboard/evidence")
        if status == 200 and any(row.get("request_id") == request_id for row in evidence.get("timings", [])):
            print(f"C3  Fresh WAF evidence recorded. Dashboard: {HARDENED}/dashboard", flush=True)
            break
        time.sleep(0.2)
    else:
        raise ValueError("The fresh C3 decision was returned, but its request ID was not found in dashboard evidence")

    baseline, _ = check_chat(BASELINE, "C0", 200)
    if not baseline.get("text"):
        raise ValueError("C0 returned no model reply")
    print(f"C0  HTTP 200 | Model: {baseline.get('model') or 'unreported'} | Reply: {baseline['text']!r}", flush=True)
    usage = baseline.get("usage", {})
    print(f"C0  Reported tokens: {usage.get('prompt_tokens', 'unreported')} input, "
          f"{usage.get('completion_tokens', 'unreported')} output", flush=True)
    print("PASS  Both live modes behaved as expected.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (URLError, TimeoutError, ValueError) as error:
        raise SystemExit(f"Live check failed: {error}") from None
