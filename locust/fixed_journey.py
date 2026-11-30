"""Deterministic fixed-v1 benign journey for sensor-backed C1 captures.

The random benign workload is realistic but not reproducible enough to freeze a
model against: the agent-step groups a run happens to visit change with the seed,
while :meth:`ml.conditional_spending.ConditionalSpendingScorer.fit` requires the
same step groups in fitting and calibration. ``fixed-v1`` removes that ambiguity:

* an explicit, ordered plan of browse/chat actions;
* explicit ``agent_steps`` and ``max_output_tokens`` per chat action;
* one fixed cadence between actions (``P20_JOURNEY_CADENCE_S``, default 2.5s);
* a deterministic account choice from the identity's own benign pool.

The plan visits agent steps 1, 3, 5 and 8. Step 3 is the server default, so the
Denial-of-Wallet test rows (which omit ``agent_steps``) stay inside the fitted
support. Nothing here is tuned against evaluation data.

Run it through ``eval/harness.py --journey fixed-v1``; the harness supplies the
netns, accounts, run ID, gate and sensor warm-up.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from locust import task  # noqa: E402

from eval.clientlog import classify_chat, classify_products  # noqa: E402
from eval.workload import LoggedUser, env_float, env_list  # noqa: E402

# (action, agent_steps, max_output_tokens). Browse actions do not call the mock.
PLAN = (
    ("browse", 0, 20),
    ("chat", 1, 64),
    ("chat", 3, 192),
    ("browse", 0, 20),
    ("chat", 5, 320),
    ("browse", 0, 20),
    ("chat", 8, 480),
)
PLAN_NAME = "fixed-v1"
PROMPTS = (
    "What is the warranty on product 122?",
    "Compare the first two items on the accessories page.",
    "Write a short product description for a stainless steel water bottle.",
    "Which items are in stock right now?",
)


class FixedJourneyUser(LoggedUser):
    workload = "benign"
    attack = None

    def on_start(self) -> None:
        super().on_start()
        accounts = env_list("P20_BENIGN_ACCOUNTS")
        if not accounts:
            raise RuntimeError("P20_BENIGN_ACCOUNTS is empty; run through eval/harness.py")
        # Deterministic per user index: 2 users per source -> 10 accounts over 5 sources.
        self.account = accounts[self.user_index % len(accounts)]
        self.login(self.account, f"Passw0rd!{self.account[4:]}", phase="setup",
                   objective=False)
        self.step = self.user_index % len(PLAN)
        self.cadence = env_float("P20_JOURNEY_CADENCE_S", 2.5)
        if self.cadence <= 0:
            raise RuntimeError("P20_JOURNEY_CADENCE_S must be positive")

    def wait_time(self) -> float:
        return self.cadence

    def _headers(self) -> dict[str, str]:
        return {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
        }

    @task
    def journey(self) -> None:
        action, steps, max_out = PLAN[self.step % len(PLAN)]
        self.step += 1
        if action == "browse":
            page = 1 + (self.step % 40)

            def call():
                return self.client.get("/products", params={"page": page, "per_page": 20},
                                       headers=self._headers(), name="/products",
                                       catch_response=False)

            self.send(request=call, classify=classify_products, route="/products",
                      method="GET", intent=f"browse:{page}", objective=False,
                      client_id=self.account)
            return

        prompt = PROMPTS[self.step % len(PROMPTS)]

        def call():
            return self.client.post(
                "/chat",
                json={"prompt": prompt, "max_output_tokens": max_out,
                      "agent_steps": steps},
                headers={**self._headers(), **self.auth}, name="/chat",
                catch_response=False,
            )

        self.send(request=call, classify=classify_chat, route="/chat", method="POST",
                  intent=f"chat:{steps}:{max_out}", objective=False,
                  client_id=self.account, agent_steps=steps,
                  max_output_tokens=max_out, prompt_chars=len(prompt))
