"""The supervised lifecycle is opt-in and leaves the harness rules intact."""

from types import SimpleNamespace

from scripts import supervised_harness as supervised


def test_command_replaces_only_the_worker_entry_point():
    command = ["ip", "netns", "exec", "ns1", "locust", "-f", "locust/fixed_journey.py",
               "--headless", "-t", "120s", "--stop-timeout", "26", "--host",
               "http://10.20.0.1:8000"]
    env = {"P20_SETUP_GATE": "0"}
    result = supervised.transform(command, env, "120s")
    assert result[:4] == ["ip", "netns", "exec", "ns1"]
    assert result[4:6] == [supervised.sys.executable, str(supervised.DRIVER)]
    assert result[result.index("-t") + 1] == "130s"
    assert result[-2:] == ["--stop-timeout", "5"]


def test_gated_workload_keeps_its_generous_run_time():
    command = ["locust", "-f", "locust/dow_journey.py", "-t", "240s",
               "--stop-timeout", "26"]
    result = supervised.transform(command, {"P20_SETUP_GATE": "1"}, "100s")
    assert result[result.index("-t") + 1] == "240s"


def test_metadata_records_the_lifecycle_and_hashes():
    original = lambda args: {"journey": "fixed-v1"}  # noqa: E731
    merged = supervised.metadata(original, "abc", "def")(
        SimpleNamespace(journey="fixed-v1"))
    assert merged == {"journey": "fixed-v1",
                      "worker_lifecycle": "supervised_deadline_v1",
                      "worker_stop_timeout_s": 5,
                      "worker_driver_sha256": "abc",
                      "worker_wrapper_sha256": "def"}
