"""Local no-Redis component smoke for five-second varied-journey pool retirement.

Uses an isolated ephemeral loopback port and a disposable HTTP server with
the VM's five-second idle timeout. It is not C1 sensor, DB15, or independent
detector evidence. No API, namespaces, model, Redis key or capture is touched.

    .venv/bin/python scripts/smoke_varied_idle_pool.py
"""

from __future__ import annotations

import http.server
import importlib.util
from pathlib import Path
import sys
import threading
import time

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.accepted = 0

    def get_request(self):
        sock, address = super().get_request()
        self.accepted += 1
        return sock, address


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(5.0)

    def do_GET(self):
        data = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def main() -> int:
    spec = importlib.util.spec_from_file_location(
        "p20_varied_journey_smoke", ROOT / "locust/varied_journey.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("varied journey source is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    server = Server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with requests.Session() as client:
            url = f"http://127.0.0.1:{server.server_port}/products"
            first = client.get(url, timeout=2)
            if first.status_code != 200 or first.content != b"ok":
                raise RuntimeError("first keep-alive request failed")
            if server.accepted != 1:
                raise RuntimeError("first request did not use one TCP connection")
            if not module.retire_idle_pool(client, 5.0):
                raise RuntimeError("five-second idle pool was not retired")
            time.sleep(5.01)
            second = client.get(url, timeout=2)
            if second.status_code != 200 or second.content != b"ok":
                raise RuntimeError("second keep-alive request failed")
            if server.accepted != 2:
                raise RuntimeError(f"expected fresh TCP connection, got {server.accepted}")
        print("IDLE-POOL-SMOKE-OK: two responses, two real loopback TCP connections; "
              "no Redis/API/sensor traffic")
        return 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main())
