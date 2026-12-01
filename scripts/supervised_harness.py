"""Run the evaluation harness with the recorded supervised worker lifecycle.

The default worker calls ``runner.quit()`` from inside a user task when its
deadline expires. That can interrupt a different user's in-flight request with
``GreenletExit``, which the join step correctly rejects as ``unknown``. The
supervised driver stops only the expired user and quits the runner from a
separate greenlet, so in-flight requests drain inside ``--stop-timeout``.

This wrapper is opt-in: only campaigns that explicitly declare it use the
alternate lifecycle. It is the same driver already recorded as
``supervised_deadline_v1`` by the budget, robustness and remedy harnesses.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __package__ in {None, ""}:
    sys.path.insert(0, str(ROOT))

from eval import harness  # noqa: E402

DRIVER = ROOT / "scripts/locust_deadline_driver.py"
WRAPPER = Path(__file__).resolve()
STOP_TIMEOUT_S = 5
LIFECYCLE = "supervised_deadline_v1"


def transform(command: list[str], env: dict, duration) -> list[str]:
    """Replace the worker entry point and let the supervisor own the stop."""
    command = [*command, "--stop-timeout", str(STOP_TIMEOUT_S)]
    executable = command.index("-f") - 1
    command[executable:executable + 1] = [sys.executable, str(DRIVER)]
    if env.get("P20_SETUP_GATE") == "0":
        command[command.index("-t") + 1] = f"{harness._seconds(duration) + 10:g}s"
    return command


def driver_sha256() -> str:
    return hashlib.sha256(DRIVER.read_bytes()).hexdigest()


def wrapper_sha256() -> str:
    return hashlib.sha256(WRAPPER.read_bytes()).hexdigest()


def metadata(original, digest: str, wrapper: str | None = None):
    def build(args):
        return {
            **original(args),
            "worker_lifecycle": LIFECYCLE,
            "worker_stop_timeout_s": STOP_TIMEOUT_S,
            "worker_driver_sha256": digest,
            "worker_wrapper_sha256": wrapper if wrapper is not None else wrapper_sha256(),
        }
    return build


def main() -> int:
    original_command = harness.workload_command
    original_metadata = harness.workload_metadata

    def command(args, entry, run_dir):
        argv, env, log = original_command(args, entry, run_dir)
        return transform(argv, env, args.duration), env, log

    harness.workload_command = command
    harness.workload_metadata = metadata(original_metadata, driver_sha256(),
                                         wrapper_sha256())
    return harness.main()


if __name__ == "__main__":
    raise SystemExit(main())
