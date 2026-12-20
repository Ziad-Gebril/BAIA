"""Fail-closed, value-free authentication sidecar for the n8n webhook gateway."""

from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
import sys

EXPECTED_KEY = os.getenv("LEADFLOW_WORKFLOW_API_KEY", "")
KEY_HEADER = "x-leadflow-workflow-key"
FORBIDDEN_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})


def decide(headers: list[tuple[str, str]]) -> tuple[bool, str]:
    """Validate raw header multiplicity and compare the one key in constant time."""
    expected = EXPECTED_KEY
    if len(expected) < 32:
        return False, "unconfigured_key"

    names = [name.lower() for name, _ in headers]
    if any(count > 1 for count in Counter(names).values()):
        return False, "duplicate_header"
    if FORBIDDEN_HEADERS.intersection(names):
        return False, "forbidden_credential_header"

    supplied_values = [value for name, value in headers if name.lower() == KEY_HEADER]
    if len(supplied_values) != 1:
        return False, "missing_or_duplicate_key"
    supplied = supplied_values[0]
    if not supplied or "," in supplied or any(char.isspace() for char in supplied):
        return False, "malformed_key"
    try:
        matched = hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))
    except (UnicodeEncodeError, TypeError):
        return False, "invalid_key_encoding"
    return (True, "ok") if matched else (False, "mismatch")


class AuthHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "n8n-webhook-auth"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._respond(200, "health")
            return
        if self.path != "/auth":
            self._respond(404, "not_found")
            return
        raw_items = getattr(self.headers, "raw_items", None)
        headers = list(raw_items()) if callable(raw_items) else list(self.headers.items())
        allowed, reason = decide([(str(name), str(value)) for name, value in headers])
        self._respond(204 if allowed else 403, reason)

    def _respond(self, status: int, reason: str) -> None:
        body = b"" if status == 204 else (reason + "\n").encode("ascii")
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.log_message("decision status=%d reason=%s", status, reason)

    def log_message(self, fmt: str, *args: object) -> None:
        # Only fixed decision codes and status are logged, never request data.
        message = fmt % args if args else fmt
        sys.stdout.write(json.dumps({"component": "n8n-webhook-auth", "msg": message}) + "\n")
        sys.stdout.flush()

    def log_error(self, _fmt: str, *_args: object) -> None:
        sys.stdout.write('{"component":"n8n-webhook-auth","msg":"request_error"}\n')
        sys.stdout.flush()


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 9000), AuthHandler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
