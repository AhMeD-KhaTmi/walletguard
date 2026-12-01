"""Matched real-sensor chat pair with an absolute schedule (v2).

Both arms use the same keep-alive HTTP client and the same chat requests. The
only treatment is that the churn arm opens three *real*, unused TCP connections
to the application peer 150 ms before each scheduled chat. It never sends a
dummy HTTP request through those sockets and never changes HTTP headers.

Each user targets chat ``i`` at ``start + i * 2.0 s`` instead of waiting a
free-running 0.5 s after the previous response. That removes the drift that
made the v1 arms differ in request order, reservation context and relative
10-second window membership.

This is a controlled diagnostic, never a training or calibration workload.
"""

from __future__ import annotations

import json
import os
import pathlib
import socket
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from locust import task  # noqa: E402
from locust.exception import StopUser  # noqa: E402

from eval.clientlog import classify_chat  # noqa: E402
from eval.workload import LoggedUser, env_float, env_list  # noqa: E402

PLAN_NAME = "kernel-pair-v2"
PERIOD_S = 2.0
PROBE_LEAD_S = 0.15
STEPS = 3
MAX_OUTPUT = 64
EXTRA_CONNECTIONS = 3
# Locust ends the process at -t even when a final chat is in flight. Stop
# starting tasks early enough for the declared 15-second client timeout plus
# cleanup, rather than letting GreenletExit censor an unknown final attempt.
# The 90-second run still includes this tail drain; both arms use the same rule.
TAIL_DRAIN_S = 18.0
PROMPT = "Compare two products in the synthetic catalogue."


class KernelPairV2User(LoggedUser):
    workload = "benign"
    attack = None

    def on_start(self) -> None:
        super().on_start()
        accounts = env_list("P20_BENIGN_ACCOUNTS")
        if not accounts:
            raise RuntimeError("P20_BENIGN_ACCOUNTS is empty; use eval/harness.py")
        self.account = accounts[self.user_index % len(accounts)]
        self.login(self.account, f"Passw0rd!{self.account[4:]}", phase="setup",
                   objective=False)
        self.style = os.environ.get("P20_JOURNEY_CONNECTION_STYLE")
        if self.style not in {"keepalive", "churn"}:
            raise RuntimeError("kernel-pair-v2 requires keepalive or churn")
        peer = urlsplit(self.host)
        if peer.scheme != "http" or not peer.hostname or not peer.port:
            raise RuntimeError("kernel-pair-v2 requires a real HTTP target host/port")
        self.peer = (peer.hostname, peer.port)
        run_dir = pathlib.Path(os.environ["P20_RUNS_DIR"]) / os.environ["P20_RUN_ID"]
        run_dir.mkdir(parents=True, exist_ok=True)
        self.probe_path = (run_dir / f"kernel-probes-{self.log.ip}-{os.getpid()}"
                           f"-user{self.user_index}.jsonl")
        self.probe_log = self.probe_path.open("w", encoding="utf-8")
        timeout = env_float("P20_TIMEOUT", 3.0)
        if self.deadline is None:
            raise RuntimeError("kernel-pair-v2 requires the harness client deadline")
        # The supervisor owns process-wide stop; this user stops starting work
        # inside the tail drain so an in-flight chat cannot be censored.
        self.local_cutoff = self.deadline - TAIL_DRAIN_S
        if self.local_cutoff <= time.monotonic() or timeout + 2 > TAIL_DRAIN_S:
            raise RuntimeError("kernel-pair-v2 needs >18s run and <=16s client timeout")
        self.chat_index = 0
        self.next_target = time.monotonic()

    def on_stop(self) -> None:
        if hasattr(self, "probe_log"):
            self.probe_log.close()

    def wait_time(self) -> float:
        target = self.next_target
        if self.style == "churn":
            target -= PROBE_LEAD_S
        return max(0.0, target - time.monotonic())

    @task
    def journey(self) -> None:
        # No probe or HTTP request is started inside the tail drain.
        if time.monotonic() >= self.local_cutoff:
            raise StopUser()
        target = self.next_target
        attempted = EXTRA_CONNECTIONS if self.style == "churn" else 0
        accepted = 0
        error = None
        if self.style == "churn":
            lead_at = target - PROBE_LEAD_S
            now = time.monotonic()
            if lead_at > now:
                time.sleep(lead_at - now)
            for _ in range(attempted):
                try:
                    with socket.create_connection(self.peer, timeout=1.0):
                        accepted += 1
                except OSError as exc:
                    error = type(exc).__name__
                    break
        now = time.monotonic()
        if target > now:
            time.sleep(target - now)

        # Both arms send byte-identical HTTP requests with the same headers.
        headers = {
            "User-Agent": "Mozilla/5.0 WalletGuard kernel-pair-v2",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            **self.auth,
        }

        def call():
            return self.client.post(
                "/chat",
                json={"prompt": PROMPT, "max_output_tokens": MAX_OUTPUT,
                      "agent_steps": STEPS},
                headers=headers, name="/chat", catch_response=False,
            )

        self.chat_index += 1
        # Even if a probe fails, keep the HTTP denominator visible and let the
        # evaluator reject the controlled arm rather than hiding the failure.
        result = self.send(request=call, classify=classify_chat, route="/chat",
                           method="POST",
                           intent=f"kernel-pair:chat:{STEPS}:{MAX_OUTPUT}",
                           objective=False, client_id=self.account,
                           agent_steps=STEPS, max_output_tokens=MAX_OUTPUT,
                           prompt_chars=len(PROMPT))
        self.probe_log.write(json.dumps({
            "run_id": os.environ["P20_RUN_ID"],
            "request_id": result.get("request_id"),
            "ip": self.log.ip,
            "user_index": self.user_index,
            "chat_index": self.chat_index,
            "style": self.style,
            "peer": self.peer,
            "scheduled_ms": int(target * 1000),
            "ts_ms": int(time.time() * 1000),
            "attempted": attempted,
            "accepted": accepted,
            "error": error,
        }, sort_keys=True) + "\n")
        self.probe_log.flush()
        self.next_target = target + PERIOD_S
        if error is not None:
            raise RuntimeError(f"kernel TCP probe failed: {error}")
