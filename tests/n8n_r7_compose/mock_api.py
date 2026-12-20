"""In-memory API stand-in; retains header names and boolean outcomes only."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
import re

MAX_BODY_BYTES = 65536
WORKFLOW_KEY = os.getenv("R7_TEST_WORKFLOW_KEY", "")
INTERNAL_KEY = os.getenv("R7_TEST_INTERNAL_KEY", "")
UUID = r"[0-9a-fA-F-]{36}"
ROUTES = (
    ("GET", re.compile(rf"^/internal/workflow/leads/{UUID}$"), "workflow"),
    ("POST", re.compile(rf"^/internal/leads/{UUID}/crm-sync$"), "crm"),
    ("POST", re.compile(rf"^/leads/{UUID}/follow-ups$"), "follow_up"),
)
SECRET_HEADERS = frozenset(
    {
        "x-leadflow-workflow-key",
        "x-leadflow-internal-key",
        "authorization",
        "cookie",
        "proxy-authorization",
    }
)
UNTRUSTED_HEADERS = frozenset(
    {
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-forwarded-prefix",
        "x-forwarded-server",
        "x-real-ip",
        "x-arbitrary",
        "x-untrusted",
    }
)
RECORDS: list[dict[str, object]] = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._respond(200, {"ok": True})
        elif self.path == "/__mock/summary":
            self._respond(200, {"count": len(RECORDS), "records": list(RECORDS)})
        else:
            route = next(
                (label for method, pattern, label in ROUTES if method == "GET" and pattern.fullmatch(self.path)),
                None,
            )
            self._record(route)

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/__mock/reset":
            RECORDS.clear()
            self._respond(200, {"reset": True})
            return

        route = next(
            (label for method, pattern, label in ROUTES if method == "POST" and pattern.fullmatch(self.path)),
            None,
        )
        self._record(route)

    def _record(self, route: str | None) -> None:
        if route is None:
            self._respond(404, {"ok": False})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._respond(400, {"ok": False})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._respond(413 if length > MAX_BODY_BYTES else 400, {"ok": False})
            return
        remaining = length
        while remaining:
            chunk = self.rfile.read(min(16384, remaining))
            if not chunk:
                self._respond(400, {"ok": False})
                return
            remaining -= len(chunk)
            del chunk

        raw = list(self.headers.raw_items())
        names = sorted(name.lower() for name, _ in raw)
        name_set = set(names)
        workflow_values = [value for name, value in raw if name.lower() == "x-leadflow-workflow-key"]
        internal_values = [value for name, value in raw if name.lower() == "x-leadflow-internal-key"]
        workflow_valid = (
            len(workflow_values) == 1
            and bool(WORKFLOW_KEY)
            and hmac.compare_digest(workflow_values[0].encode(), WORKFLOW_KEY.encode())
        )
        internal_valid = (
            len(internal_values) == 1
            and bool(INTERNAL_KEY)
            and hmac.compare_digest(internal_values[0].encode(), INTERNAL_KEY.encode())
        )
        RECORDS.append(
            {
                "header_names": names,
                "workflow_key_valid": workflow_valid,
                "internal_key_valid": internal_valid,
                "credentials_absent": not bool(name_set & {"authorization", "cookie", "proxy-authorization"}),
                "untrusted_absent": not bool(name_set & UNTRUSTED_HEADERS),
            }
        )
        del RECORDS[:-64]
        self._respond(200, {"ok": True})

    def _respond(self, status: int, value: dict[str, object]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def log_error(self, _fmt: str, *_args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
