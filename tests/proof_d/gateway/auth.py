"""Proof-D gateway authentication sidecar.

Minimal Python stdlib HTTP service used only by the disposable proof-D stack
via nginx `auth_request`. It never logs request headers or the expected key.

Security behaviour:
  * exact, constant-time comparison of X-LeadFlow-Workflow-Key
  * reject duplicate header names (case-insensitive) including the key header
  * reject comma-joined key values and case-variant values
  * reject credential-bearing headers (Authorization, Cookie, Proxy-Authorization)
  * fail closed on missing/short expected key
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
import sys

EXPECTED_KEY = os.getenv("PROOF_WORKFLOW_KEY", "")
KEY_HEADER = "x-leadflow-workflow-key"
FORBIDDEN_HEADERS = frozenset(
    {"authorization", "cookie", "proxy-authorization"}
)


def _raw_headers(handler: BaseHTTPRequestHandler) -> list[tuple[str, str]]:
    headers = handler.headers
    raw_items = getattr(headers, "raw_items", None)
    if callable(raw_items):
        return [(str(name), str(value)) for name, value in raw_items()]
    return [(str(name), str(value)) for name, value in headers.items()]


def _decision(handler: BaseHTTPRequestHandler) -> tuple[bool, str]:
    expected = EXPECTED_KEY
    if len(expected) < 32:
        return False, "unconfigured_key"

    raw = _raw_headers(handler)
    lower_names = [name.lower() for name, _ in raw]

    for forbidden in FORBIDDEN_HEADERS:
        if forbidden in lower_names:
            return False, "forbidden_credential_header"

    key_values = [value for name, value in raw if name.lower() == KEY_HEADER]
    if len(key_values) != 1:
        return False, "missing_or_duplicate_key"
    supplied = key_values[0]
    if not supplied or "," in supplied or any(ch.isspace() for ch in supplied):
        return False, "malformed_key_value"
    try:
        matched = hmac.compare_digest(supplied, expected)
    except TypeError:
        return False, "invalid_key_encoding"
    return (True, "ok") if matched else (False, "mismatch")


class AuthHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "proof-d-auth"
    sys_version = ""

    def _respond(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _handle(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._respond(200, b"ok\n")
            self.log_message("health status=200")
            return
        if path != "/auth":
            self._respond(404)
            self.log_message("decision status=404")
            return
        allowed, reason = _decision(self)
        if allowed:
            self._respond(204)
            self.log_message("decision status=204 allowed=true")
        else:
            self._respond(403)
            self.log_message(
                "decision status=403 allowed=false reason=%s" % reason
            )

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def log_message(self, fmt: str, *args: object) -> None:
        # Only fixed, value-free messages from this file are emitted; never
        # include raw headers, query strings, or request line details.
        message = fmt % args if args else fmt
        sys.stdout.write(json.dumps({"component": "gateway-auth", "msg": message}) + "\n")
        sys.stdout.flush()

    def log_error(self, fmt: str, *args: object) -> None:
        # Malformed-request diagnostics may contain client-supplied request
        # lines; never echo them.
        sys.stdout.write(json.dumps({"component": "gateway-auth", "msg": "request_error"}) + "\n")
        sys.stdout.flush()


def main() -> None:
    host = os.getenv("PROOF_AUTH_HOST", "0.0.0.0")
    port = int(os.getenv("PROOF_AUTH_PORT", "9000"))
    server = ThreadingHTTPServer((host, port), AuthHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
