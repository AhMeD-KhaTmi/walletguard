"""Prospectively declared varied-v1 benign journey; never used for fitting.

The complete schedule and connection styles were fixed in
docs/CONDITIONAL_FOLLOWUP_PLAN.md before any varied-v1 capture. Two users per
benign source use disjoint accounts; the harness records the script SHA-256.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from locust import task  # noqa: E402

from eval.clientlog import classify_chat, classify_products  # noqa: E402
from eval.workload import LoggedUser, env_list  # noqa: E402

# (action, steps, output tokens, next gap seconds, connection style).
# The short segments exercise shared-source bursts without making the entire
# legitimate journey a single overload. Every chat step is in frozen support.
PLAN_NAME = "varied-v1"
IDLE_POOL_RETIRE_S = 5.0
PLAN = (
    ("browse", 0, 20, 2.5, "keepalive"),
    ("chat", 1, 64, 2.5, "keepalive"),
    ("chat", 3, 192, 0.5, "keepalive"),
    ("browse", 0, 20, 0.5, "keepalive"),
    ("chat", 5, 320, 0.5, "close"),
    ("chat", 8, 768, 5.0, "close"),
    ("browse", 0, 20, 2.5, "keepalive"),
    ("chat", 1, 192, 2.5, "close"),
    ("chat", 3, 480, 0.5, "keepalive"),
    ("browse", 0, 20, 0.5, "close"),
    ("chat", 5, 768, 2.5, "keepalive"),
    ("chat", 8, 1024, 5.0, "keepalive"),
)
PROMPTS = (
    "Compare two catalogue items.",
    "Explain whether the bottle on page two has a warranty and list useful accessories.",
    "Build a synthetic shopping checklist: find in-stock products, compare materials, "
    "describe the tradeoffs, and give a short recommendation for a student on a budget.",
    "For a made-up shopper choosing between several travel accessories, summarize "
    "the catalogue information and provide a thorough comparison of size, availability, "
    "warranty and suitability for a week-long trip. Use only the local sample catalogue.",
)


def retire_idle_pool(client, next_gap_s: float) -> bool:
    """Discard an idle socket before the server's five-second close boundary.

    Requests/Locust can pick a connection while Uvicorn is closing it at its
    default five-second keep-alive timeout. Session.close() retires pooled
    adapters without retrying or hiding the completed HTTP attempt. The next
    action still uses its declared headers and starts a fresh TCP connection.
    Shorter gaps retain normal connection reuse.
    """
    if next_gap_s < IDLE_POOL_RETIRE_S:
        return False
    client.close()
    return True


class VariedJourneyUser(LoggedUser):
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
        self.position = self.user_index % len(PLAN)
        self.next_gap = 2.5

    def wait_time(self) -> float:
        return self.next_gap

    def _headers(self, style: str) -> dict[str, str]:
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) WalletGuard varied-v1",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if style == "close":
            headers["Connection"] = "close"
        return headers

    @task
    def journey(self) -> None:
        action, steps, max_out, gap, style = PLAN[self.position % len(PLAN)]
        self.position += 1
        self.next_gap = gap
        if action == "browse":
            page = 1 + (self.position % 40)

            def call():
                return self.client.get(
                    "/products", params={"page": page, "per_page": 20},
                    headers=self._headers(style), name="/products",
                    catch_response=False,
                )

            self.send(request=call, classify=classify_products, route="/products",
                      method="GET", intent=f"varied:browse:{page}:{style}",
                      objective=False, client_id=self.account,
                      connection_style=style)
            retire_idle_pool(self.client, gap)
            return

        # Locally seeded LoggedUser.rng makes repetition choices reproducible
        # without choosing any value based on the already-opened score table.
        prompt = self.rng.choice(PROMPTS)

        def call():
            return self.client.post(
                "/chat",
                json={"prompt": prompt, "max_output_tokens": max_out,
                      "agent_steps": steps},
                headers={**self._headers(style), **self.auth}, name="/chat",
                catch_response=False,
            )

        self.send(request=call, classify=classify_chat, route="/chat",
                  method="POST", intent=f"varied:chat:{steps}:{max_out}:{style}",
                  objective=False, client_id=self.account, agent_steps=steps,
                  max_output_tokens=max_out, prompt_chars=len(prompt),
                  connection_style=style)
        retire_idle_pool(self.client, gap)
