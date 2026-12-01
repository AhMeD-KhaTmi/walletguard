"""Launch WalletGuard with the HTTP mock or the FreeLLMAPI gateway."""

import argparse
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--mock-port", type=int, default=8001)
    parser.add_argument("--mode", choices=["off", "observe", "enforce"], default="off")
    parser.add_argument("--model", type=Path, help="Load a trained base model in enforce mode (C3)")
    parser.add_argument("--freellmapi", action="store_true", help="Run a standalone live chat demo using the FreeLLMAPI gateway")
    parser.add_argument("--live-output-budget", type=int, help="Override the live WAF wallet capacity in requested output tokens")
    args = parser.parse_args()
    if args.model is not None and args.mode != "enforce":
        parser.error("--model requires --mode enforce")
    if args.model is not None and not args.model.is_file():
        parser.error(f"model file does not exist: {args.model}")
    if args.freellmapi and args.mode == "observe":
        parser.error("--freellmapi supports --mode off or --mode enforce")
    if args.live_output_budget is not None and (
        not args.freellmapi or args.mode != "enforce" or not 1 <= args.live_output_budget <= 256
    ):
        parser.error("--live-output-budget requires --freellmapi --mode enforce and a value from 1 to 256")
    if args.freellmapi and not os.environ.get("FREELLMAPI_API_KEY"):
        parser.error("set FREELLMAPI_API_KEY before launching the live demo")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    env = {**os.environ, "WAF_MODE": args.mode, "WAF_BUCKETS": "0" if args.mode == "off" else "1", "WAF_HONEYPOT": "0" if args.mode == "off" else "1", "WAF_ML": "0", "WAF_EBPF_SIGNALS": "0", "LLM_BASE_URL": f"http://127.0.0.1:{args.mock_port}"}
    env["LLM_BACKEND"] = "freellmapi" if args.freellmapi else "mock"
    if args.freellmapi:
        env.update(LLM_BASE_URL="http://127.0.0.1:31415/v1", LLM_TIMEOUT_S="60",
                   REDIS_URL=os.getenv("FREELLMAPI_REDIS_URL", "redis://127.0.0.1:6379/14"),
                   P20_RUN_ID="freellmapi-live-demo", WAF_SPEND_CAP_MICROUSD="0", WAF_SPEND_PERIOD="")
        if args.live_output_budget is not None:
            env.update(WAF_WALLET_CAPACITY=str(args.live_output_budget), WAF_WALLET_SMALL_CAPACITY="0",
                       WAF_WALLET_SMALL_REFILL_PER_S="0", WAF_WALLET_SMALL_TASK_MAX="0")
    else:
        env.pop("FREELLMAPI_API_KEY", None)
    if args.model is not None:
        env.update(WAF_ML="1", WAF_MODEL_PATH=str(args.model.resolve()))
    processes = []
    try:
        with ExitStack() as stack:
            # Reserve both ports first; never reuse or stop an unrelated server.
            sockets = []
            services = [("app.main:app", args.port)]
            if not args.freellmapi:
                services.insert(0, ("app.llm_service:app", args.mock_port))
            for _, port in services:
                listener = stack.enter_context(socket.socket())
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", port))
                listener.listen(128)
                sockets.append(listener)
            for (module, _), listener in zip(services, sockets):
                processes.append(subprocess.Popen(
                    [sys.executable, "-m", "uvicorn", module, "--fd", str(listener.fileno()), "--no-proxy-headers", "--log-level", "warning"],
                    cwd=ROOT, env=env, pass_fds=(listener.fileno(),),
                ))
            url = f"http://127.0.0.1:{args.port}"
            with httpx.Client(timeout=2 if args.freellmapi else .5, trust_env=False) as client:
                for _ in range(40):
                    if stop.is_set() or any(p.poll() is not None for p in processes):
                        raise RuntimeError("A demo service stopped before readiness")
                    try:
                        if client.get(url + "/health").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(.25)
                else:
                    backend = "FreeLLMAPI tunnel and unified key" if args.freellmapi else "mock"
                    raise RuntimeError(f"Dependencies not ready; check Redis and the {backend}")
            label = {"off": "C0 baseline", "observe": "C1 observe only", "enforce": "C2 application defenses"}[args.mode]
            if args.model is not None:
                label = "C3 application defenses with IsolationForest"
            if args.freellmapi:
                print(f"Demo application: {url}/\nManagement dashboard: {url}/dashboard\n{label}. FreeLLMAPI automatic routing. Ctrl+C stops the demo.", flush=True)
            else:
                print(f"Demo application: {url}/\nManagement dashboard: {url}/dashboard\n{label}, simulated costs. Ctrl+C stops both services. No state was reset automatically.", flush=True)
            while not stop.wait(.25):
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("A demo service exited unexpectedly")
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"Demo stopped: {exc}", file=sys.stderr)
        return 1
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
