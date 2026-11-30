"""Matched real-sensor chat pair: pooled HTTP or declared TCP churn.

This is a controlled diagnostic, never a training or calibration workload.
The churn arm makes three *real* extra TCP connections before each identical
HTTP chat. It never injects synthetic Redis signals or sends a dummy HTTP
request through those sockets. The peer and attempted/accepted counts are
recorded independently of the WAF feature stream.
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

PLAN_NAME = "kernel-pair-v1"
WAIT_S = 0.5
STEPS = 3
MAX_OUTPUT = 64
EXTRA_CONNECTIONS = 3
# Locust ends the process at -t even when a final chat is in flight. Stop
# starting tasks early enough for the declared 15-second client timeout plus
# cleanup, rather than letting GreenletExit censor an unknown final attempt.
# The 90-second run still includes this tail drain; both arms use the same rule.
TAIL_DRAIN_S = 18.0
PROMPT = "Compare two products in the synthetic catalogue."


class KernelPairUser(LoggedUser):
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
            raise RuntimeError("kernel-pair-v1 requires keepalive or churn")
        peer = urlsplit(self.host)
        if peer.scheme != "http" or not peer.hostname or not peer.port:
            raise RuntimeError("kernel-pair-v1 requires a real HTTP target host/port")
        self.peer = (peer.hostname, peer.port)
        run_dir = pathlib.Path(os.environ["P20_RUNS_DIR"]) / os.environ["P20_RUN_ID"]
        run_dir.mkdir(parents=True, exist_ok=True)
        self.probe_path = (run_dir / f"kernel-probes-{self.log.ip}-{os.getpid()}"
                           f"-user{self.user_index}.jsonl")
        self.probe_log = self.probe_path.open("w", encoding="utf-8")
        self.chat_index = 0
        duration = env_float("P20_DEADLINE_S", 0.0)
        timeout = env_float("P20_TIMEOUT", 3.0)
        if duration <= TAIL_DRAIN_S or timeout + 2 > TAIL_DRAIN_S:
            raise RuntimeError("kernel-pair-v1 needs >18s run and <=16s client timeout")
        self.local_cutoff = time.monotonic() + duration - TAIL_DRAIN_S

    def on_stop(self) -> None:
        if hasattr(self, "probe_log"):
            self.probe_log.close()

    def wait_time(self) -> float:
        return WAIT_S

    @task
    def journey(self) -> None:
        # Stop *this user* without calling LoggedUser._past_deadline(), which
        # quits the whole runner and can kill another user's in-flight chat.
        # No new TCP probe or HTTP request is started inside the tail drain.
        if time.monotonic() >= self.local_cutoff:
            raise StopUser()
        self.chat_index += 1
        attempted = EXTRA_CONNECTIONS if self.style == "churn" else 0
        accepted = 0
        error = None
        for _ in range(attempted):
            try:
                with socket.create_connection(self.peer, timeout=1.0):
                    accepted += 1
            except OSError as exc:
                error = type(exc).__name__
                break

        headers = {
            "User-Agent": "Mozilla/5.0 WalletGuard kernel-pair-v1",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            **self.auth,
        }
        if self.style == "churn":
            headers["Connection"] = "close"

        def call():
            return self.client.post(
                "/chat",
                json={"prompt": PROMPT, "max_output_tokens": MAX_OUTPUT,
                      "agent_steps": STEPS},
                headers=headers, name="/chat", catch_response=False,
            )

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
            "ts_ms": int(time.time() * 1000),
            "attempted": attempted,
            "accepted": accepted,
            "error": error,
        }, sort_keys=True) + "\n")
        self.probe_log.flush()
        if error is not None:
            raise RuntimeError(f"kernel TCP probe failed: {error}")
