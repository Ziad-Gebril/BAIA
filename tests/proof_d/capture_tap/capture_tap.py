"""Disposable in-memory observation tap between the gateway and n8n."""

from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import sys
import threading

WEBHOOK_PATHS = frozenset(
    {
        "/webhook/leadflow-new-lead",
        "/webhook/leadflow-crm-sync",
    }
)
UPSTREAM_HOST = "n8n"
UPSTREAM_PORT = 5678
UPSTREAM_TIMEOUT_SECONDS = 9.0
MAX_REQUEST_BODY_BYTES = 65536
MAX_CAPTURE_RECORDS = 512
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class CaptureStore:
    """Keep only request method, fixed path, and lowercased header names."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: list[dict[str, object]] = []

    def record(self, method: str, path: str, header_names: list[str]) -> None:
        record = {
            "method": method,
            "path": path,
            "header_names": sorted(header_names),
        }
        with self._lock:
            self._records.append(record)
            del self._records[:-MAX_CAPTURE_RECORDS]

    def summary(self) -> dict[str, object]:
        with self._lock:
            records = [dict(record) for record in self._records]
        return {"count": len(records), "records": records}

    def reset(self) -> None:
        with self._lock:
            self._records.clear()


CAPTURES = CaptureStore()


class TapHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "proof-capture-tap"
    sys_version = ""

    def do_POST(self) -> None:  # noqa: N802
        path = self.path
        if path not in WEBHOOK_PATHS:
            self._respond(404)
            return

        raw_headers = list(self.headers.raw_items())
        content_lengths = [
            value for name, value in raw_headers if name.lower() == "content-length"
        ]
        transfer_encodings = [
            value for name, value in raw_headers if name.lower() == "transfer-encoding"
        ]
        # This tap forwards a bounded Content-Length body. Reject chunked or
        # unframed requests instead of stripping their framing and dropping data.
        if len(content_lengths) != 1 or transfer_encodings:
            self._respond(400)
            return
        try:
            content_length = int(content_lengths[0])
        except ValueError:
            self._respond(400)
            return
        if content_length < 0:
            self._respond(400)
            return
        if content_length > MAX_REQUEST_BODY_BYTES:
            self._respond(413)
            return

        names = [name.lower() for name, _ in raw_headers]
        CAPTURES.record(self.command, path, names)

        upstream: HTTPConnection | None = None
        try:
            self.connection.settimeout(UPSTREAM_TIMEOUT_SECONDS)
            upstream = HTTPConnection(
                UPSTREAM_HOST, UPSTREAM_PORT, timeout=UPSTREAM_TIMEOUT_SECONDS
            )
            upstream.putrequest(
                self.command,
                path,
                skip_host=True,
                skip_accept_encoding=True,
            )
            for name, value in raw_headers:
                if name.lower() not in HOP_BY_HOP_HEADERS:
                    upstream.putheader(name, value)
            upstream.endheaders()

            remaining = content_length
            while remaining:
                chunk = self.rfile.read(min(16384, remaining))
                if not chunk:
                    raise ConnectionError("request body ended early")
                upstream.send(chunk)
                remaining -= len(chunk)

            response = upstream.getresponse()
            response_body = response.read(MAX_REQUEST_BODY_BYTES + 1)
            if len(response_body) > MAX_REQUEST_BODY_BYTES:
                self._respond(502)
                return

            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() not in HOP_BY_HOP_HEADERS | {"content-length"}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if response_body:
                self.wfile.write(response_body)
        except (OSError, socket.timeout, ConnectionError):
            self._respond(502)
        finally:
            if upstream is not None:
                upstream.close()

    def do_GET(self) -> None:  # noqa: N802
        self._respond(405)

    def _respond(self, status: int) -> None:
        body = b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        # Never emit request lines, header values, or body contents.
        return

    def log_error(self, fmt: str, *args: object) -> None:
        # Malformed client requests can contain untrusted input; emit nothing.
        return


class ControlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "proof-capture-control"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/__proof/health":
            self._json_response(200, {"ok": True})
        elif self.path == "/__proof/summary":
            self._json_response(200, CAPTURES.summary())
        else:
            self._json_response(404, {"ok": False})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/__proof/reset":
            self._json_response(404, {"ok": False})
            return
        CAPTURES.reset()
        self._json_response(200, {"reset": True})

    def _json_response(self, status: int, value: dict[str, object]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def log_error(self, fmt: str, *args: object) -> None:
        return


def run_control(action: str) -> int:
    if action == "summary":
        method = "GET"
        path = "/__proof/summary"
    elif action == "reset":
        method = "POST"
        path = "/__proof/reset"
    elif action == "health":
        method = "GET"
        path = "/__proof/health"
    else:
        return 2

    connection = HTTPConnection("127.0.0.1", 8081, timeout=2)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        if response.status < 200 or response.status >= 300:
            return 1
        sys.stdout.buffer.write(response.read())
        sys.stdout.buffer.write(b"\n")
        return 0
    except (OSError, HTTPException):
        return 1
    finally:
        connection.close()


def serve() -> None:
    control = ThreadingHTTPServer(("127.0.0.1", 8081), ControlHandler)
    control.daemon_threads = True
    control_thread = threading.Thread(target=control.serve_forever, daemon=True)
    control_thread.start()

    tap = ThreadingHTTPServer(("0.0.0.0", 8080), TapHandler)
    tap.daemon_threads = True
    tap.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in {"health", "reset", "summary"}:
        raise SystemExit(run_control(sys.argv[1]))
    serve()
