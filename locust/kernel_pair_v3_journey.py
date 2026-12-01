"""Fixed-count benign chat pair for real-sensor attribution."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from locust import task
from locust.exception import StopUser

from eval.clientlog import classify_chat
from eval.workload import LoggedUser, env_list

PERIOD_S = 2.2
PROBE_LEAD_S = 0.15
CHAT_COUNT = 32
TAIL_DRAIN_S = 18.0
STEPS = 3
MAX_OUTPUT = 64
PROMPT = "Compare two products in the synthetic catalogue."


class KernelPairV3User(LoggedUser):
    workload = "benign"
    attack = None

    def on_start(self) -> None:
        super().on_start()
        accounts = env_list("P20_BENIGN_ACCOUNTS")
        if self.user_index != 0 or not accounts:
            raise RuntimeError("kernel-pair-v3 requires one user per benign source")
        self.account = accounts[0]
        self.login(self.account, f"Passw0rd!{self.account[4:]}", phase="setup",
                   objective=False)
        if not self.token:
            raise RuntimeError("kernel-pair-v3 login did not succeed")
        self.style = os.environ["P20_JOURNEY_CONNECTION_STYLE"]
        peer = urlsplit(self.host)
        if (self.style not in {"keepalive", "churn"}
                or peer.scheme != "http" or not peer.hostname or not peer.port):
            raise RuntimeError("kernel-pair-v3 requires a declared style and HTTP peer")
        self.peer = (peer.hostname, peer.port)
        self.first_target = time.monotonic() + PROBE_LEAD_S
        self.chat_index = 0
        self.run_id = os.environ["P20_RUN_ID"]
        run_dir = Path(os.environ["P20_RUNS_DIR"]) / self.run_id
        self.probe_log = (run_dir / f"kernel-probes-{self.log.ip}-{os.getpid()}"
                         "-user0.jsonl").open("x", encoding="utf-8")
        if (self.deadline is None
                or self.first_target + (CHAT_COUNT - 1) * PERIOD_S
                >= self.deadline - TAIL_DRAIN_S):
            raise RuntimeError("kernel-pair-v3 schedule does not fit before tail drain")

    def on_stop(self) -> None:
        if hasattr(self, "probe_log"):
            self.probe_log.close()

    def wait_time(self) -> float:
        return 0.0

    @task
    def journey(self) -> None:
        if self.chat_index == CHAT_COUNT:
            raise StopUser()
        target = self.first_target + self.chat_index * PERIOD_S
        attempted = 3 if self.style == "churn" else 0
        accepted = 0
        error = None
        time.sleep(max(0.0, target - PROBE_LEAD_S - time.monotonic()))
        for _ in range(attempted):
            remaining = target - time.monotonic()
            if remaining <= 0:
                error = "probe_deadline"
                break
            try:
                with socket.create_connection(self.peer, timeout=remaining):
                    accepted += 1
            except OSError as exc:
                error = type(exc).__name__
                break
        time.sleep(max(0.0, target - time.monotonic()))

        def call():
            return self.client.post(
                "/chat", name="/chat", catch_response=False,
                json={"prompt": PROMPT, "max_output_tokens": MAX_OUTPUT, "agent_steps": STEPS},
                headers={"User-Agent": "Mozilla/5.0 WalletGuard kernel-pair-v3",
                         "Accept": "application/json", "Accept-Language": "en-US,en;q=0.9",
                         **self.auth},
            )

        result = self.send(request=call, classify=classify_chat, route="/chat", method="POST",
                           intent=f"kernel-pair:chat:{STEPS}:{MAX_OUTPUT}",
                           objective=False, client_id=self.account, agent_steps=STEPS,
                           max_output_tokens=MAX_OUTPUT, prompt_chars=len(PROMPT))
        self.chat_index += 1
        self.probe_log.write(json.dumps({
            "run_id": self.run_id, "request_id": result.get("request_id"),
            "ip": self.log.ip, "user_index": self.user_index, "chat_index": self.chat_index,
            "style": self.style, "peer": self.peer, "scheduled_ms": int(target * 1000),
            "ts_ms": int(time.time() * 1000), "attempted": attempted,
            "accepted": accepted, "error": error,
        }, sort_keys=True) + "\n")
        self.probe_log.flush()
        if error is not None:
            raise StopUser()
