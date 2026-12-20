"""In-memory n8n stand-in; retains header names and boolean outcomes only."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import time

MAX_BODY_BYTES = 65536
DELAY_MARKER = b'{"test_delay":true}'
ALLOWED_HEADERS = frozenset({"host", "content-length", "content-type", "accept"})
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
            self._respond(404, {"ok": False})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/__mock/reset":
            RECORDS.clear()
            self._respond(200, {"reset": True})
            return
        if self.path not in {
            "/webhook/leadflow-new-lead",
            "/webhook/leadflow-crm-sync",
        }:
            self._respond(404, {"ok": False})
            return

        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            self._respond(400, {"ok": False})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._respond(413 if length > MAX_BODY_BYTES else 400, {"ok": False})
            return
        payload = self.rfile.read(length) if length else b""
        delayed = payload == DELAY_MARKER
        del payload

        names = sorted(name.lower() for name, _ in self.headers.raw_items())
        name_set = set(names)
        RECORDS.append(
            {
                "header_names": names,
                "secrets_absent": not bool(name_set & SECRET_HEADERS),
                "untrusted_absent": not bool(name_set & UNTRUSTED_HEADERS),
                "allowlisted": name_set <= ALLOWED_HEADERS,
                "slow_marker_seen": delayed,
            }
        )
        del RECORDS[:-64]

        if delayed:
            time.sleep(50)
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
    server = ThreadingHTTPServer(("0.0.0.0", 5678), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
