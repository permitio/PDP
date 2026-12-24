"""The part of OPA's HTTP API that OPAL's offline mode uses, in memory like OPA's own store.

OPAL runs it as its policy engine: ``opa_stand_in.py run --server --addr=127.0.0.1:<port>``.
"""

import json
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import override


class Handler(BaseHTTPRequestHandler):
    """Stores policies and the root data document, and lists the policies."""

    protocol_version = "HTTP/1.1"
    # Send an answer as one write, as OPA does.
    wbufsize = -1
    policies: dict[str, str]

    def do_GET(self) -> None:
        """Answer the health check and list the policies."""
        if self.path == "/health":
            self._answer(HTTPStatus.OK, {})
        else:
            listed = [{"id": name, "raw": raw} for name, raw in self.policies.items()]
            self._answer(HTTPStatus.OK, {"result": listed})

    def do_PUT(self) -> None:
        """Store a policy, or accept the data, which OPAL keeps a copy of itself."""
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path.startswith("/v1/policies/"):
            self.policies[self.path.removeprefix("/v1/policies/")] = body
            self._answer(HTTPStatus.OK, {})
        else:
            self._answer(HTTPStatus.NO_CONTENT)

    def do_PATCH(self) -> None:
        """Accept a change of the data."""
        self.rfile.read(int(self.headers["Content-Length"]))
        self._answer(HTTPStatus.NO_CONTENT)

    def do_DELETE(self) -> None:
        """Forget a policy."""
        self.policies.pop(self.path.removeprefix("/v1/policies/"), None)
        self._answer(HTTPStatus.OK, {})

    def _answer(self, status: HTTPStatus, body: object = None) -> None:
        content = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    @override
    def log_message(self, format: str, *args: object) -> None: ...


def server(port: int, policies: dict[str, str]) -> ThreadingHTTPServer:
    """An OPA that keeps its policies in ``policies``."""
    handler = type("Store", (Handler,), {"policies": policies})
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


if __name__ == "__main__":
    [address] = [arg.removeprefix("--addr=") for arg in sys.argv if arg.startswith("--addr=")]
    with server(int(address.rpartition(":")[2]), {}) as opa:
        opa.serve_forever()
