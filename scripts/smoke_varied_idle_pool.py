"""Local no-Redis component smoke for five-second varied-journey pool retirement.

Uses an isolated ephemeral loopback port and a disposable HTTP server with
the VM's five-second idle timeout. It is not C1 sensor, DB15, or independent
detector evidence. No API, namespaces, model, Redis key or capture is touched.

The journey file cannot be imported here: Locust calls ``monkey.patch_all()``
at import time, and patching ssl after ``requests``/ssl are loaded recurses on
Python 3.12. This smoke therefore compiles only the declared constant and the
``retire_idle_pool`` function body from the same source file, so it still
exercises the real implementation without importing Locust or gevent.

    .venv/bin/python scripts/smoke_varied_idle_pool.py
"""

from __future__ import annotations

import ast
import http.server
from pathlib import Path
import threading
import time

import requests

ROOT = Path(__file__).resolve().parents[1]
JOURNEY = ROOT / "locust/varied_journey.py"


def load_retirement():
    """Compile only the declared boundary and the exact retirement function."""
    source = JOURNEY.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(JOURNEY))
    constant = next(
        (node for node in tree.body if isinstance(node, ast.Assign)
         and any(isinstance(target, ast.Name)
                 and target.id == "IDLE_POOL_RETIRE_S"
                 for target in node.targets)),
        None,
    )
    function = next(
        (node for node in tree.body if isinstance(node, ast.FunctionDef)
         and node.name == "retire_idle_pool"),
        None,
    )
    if constant is None or function is None:
        raise RuntimeError("journey source lacks the declared retirement rule")
    module = ast.Module(body=[constant, function], type_ignores=[])
    ast.fix_missing_locations(module)
    namespace: dict[str, object] = {}
    exec(compile(module, str(JOURNEY), "exec"), namespace)  # noqa: S102
    boundary = namespace["IDLE_POOL_RETIRE_S"]
    retire = namespace["retire_idle_pool"]
    if boundary != 5.0:
        raise RuntimeError(f"unexpected retirement boundary {boundary!r}")
    return retire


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
    retire_idle_pool = load_retirement()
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
            if not retire_idle_pool(client, 5.0):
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
