"""Disposable mock HubSpot HTTPS server for proof D.

Only synthetic data is stored in /runtime and returned to the proof API. The
server requires a test-only bearer key via PROOF_HUBSPOT_KEY, never logs header
values, and reads failure-injection instructions from /runtime/hubspot_mode.json.

State file: /runtime/hubspot_state.json
Mode file:  /runtime/hubspot_mode.json
  {"fail_next_get_500": 0, "always_401": false, "always_500": false}
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
import ssl
import sys
import threading
import urllib.parse

RUNTIME_DIR = os.getenv("PROOF_RUNTIME_DIR_CONTAINER", "/runtime")
STATE_PATH = os.path.join(RUNTIME_DIR, "hubspot_state.json")
MODE_PATH = os.path.join(RUNTIME_DIR, "hubspot_mode.json")
SERVICE_KEY = os.getenv("PROOF_HUBSPOT_KEY", "")
API_VERSION = "2026-09"
CONTACTS_PREFIX = f"/crm/objects/{API_VERSION}/contacts"

LOCK = threading.Lock()
STATE: dict[str, object] = {"contacts": {}, "requests": [], "next_id": 1}


def _load_state() -> None:
    try:
        with open(STATE_PATH, encoding="utf-8") as handle:
            loaded = json.load(handle)
        if isinstance(loaded, dict):
            STATE["contacts"] = loaded.get("contacts", {}) or {}
            STATE["requests"] = loaded.get("requests", []) or []
            STATE["next_id"] = int(loaded.get("next_id", 1))
    except (OSError, ValueError, TypeError):
        pass


def _save_state() -> None:
    temp = STATE_PATH + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        json.dump(STATE, handle, sort_keys=True)
    os.replace(temp, STATE_PATH)


def _read_mode() -> dict[str, object]:
    defaults: dict[str, object] = {
        "fail_next_get_500": 0,
        "always_401": False,
        "always_500": False,
    }
    try:
        with open(MODE_PATH, encoding="utf-8") as handle:
            loaded = json.load(handle)
        if isinstance(loaded, dict):
            defaults.update(loaded)
    except (OSError, ValueError):
        pass
    return defaults


def _write_mode(mode: dict[str, object]) -> None:
    temp = MODE_PATH + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        json.dump(mode, handle, sort_keys=True)
    os.replace(temp, MODE_PATH)


def _record_request(method: str, kind: str, auth_ok: bool, properties: object = None) -> None:
    STATE["requests"].append(
        {
            "method": method,
            "kind": kind,
            "auth_ok": auth_ok,
            "properties": properties if isinstance(properties, dict) else {},
        }
    )
    _save_state()


def _log(component: str, message: str) -> None:
    sys.stdout.write(json.dumps({"component": component, "msg": message}) + "\n")
    sys.stdout.flush()


class HubSpotHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "proof-d-mock-hubspot"
    sys_version = ""

    def _respond(self, status: int, payload: object | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _auth_ok(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {SERVICE_KEY}"
        if not SERVICE_KEY:
            return False
        try:
            return supplied == expected and hmac.compare_digest(supplied, expected)
        except (TypeError, ValueError):
            return False

    def _require_auth(self, method: str, kind: str) -> bool:
        ok = self._auth_ok()
        if not ok:
            with LOCK:
                _record_request(method, kind, False)
            self._respond(401, {"status": "error", "message": "unauthorized"})
            self.log_message("%s %s auth=false status=401", method, kind)
            return False
        return True

    def _parse_json_body(self) -> dict[str, object] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            document = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return document if isinstance(document, dict) else None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/healthz":
            self._respond(200, {"status": "ok"})
            return
        if not parsed.path.startswith(CONTACTS_PREFIX + "/"):
            self._respond(404, {"status": "error"})
            return
        if not self._require_auth("GET", "find_contact"):
            return
        with LOCK:
            mode = _read_mode()
            if mode.get("always_401"):
                _record_request("GET", "find_contact", True)
                self._respond(401, {"status": "error", "message": "injected_auth_error"})
                return
            if mode.get("always_500"):
                _record_request("GET", "find_contact", True)
                self._respond(500, {"status": "error", "message": "injected_server_error"})
                return
            fail_next = int(mode.get("fail_next_get_500", 0) or 0)
            if fail_next > 0:
                mode["fail_next_get_500"] = fail_next - 1
                _write_mode(mode)
                _record_request("GET", "find_contact", True)
                self._respond(500, {"status": "error", "message": "injected_retryable_error"})
                self.log_message("GET find_contact status=500 injected=true")
                return
            email = urllib.parse.unquote(parsed.path[len(CONTACTS_PREFIX) + 1:])
            contact = STATE["contacts"].get(email.lower())
            _record_request("GET", "find_contact", True)
            if contact is None:
                self._respond(404, {"status": "error", "message": "not_found"})
                self.log_message("GET find_contact status=404")
                return
            self._respond(200, contact)
            self.log_message("GET find_contact status=200")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != CONTACTS_PREFIX:
            self._respond(404, {"status": "error"})
            return
        if not self._require_auth("POST", "create_contact"):
            return
        body = self._parse_json_body()
        properties = body.get("properties") if isinstance(body, dict) else None
        if not isinstance(properties, dict):
            self._respond(400, {"status": "error"})
            return
        email = str(properties.get("email", "")).lower()
        with LOCK:
            mode = _read_mode()
            if mode.get("always_401"):
                _record_request("POST", "create_contact", True, properties)
                self._respond(401, {"status": "error", "message": "injected_auth_error"})
                return
            if mode.get("always_500"):
                _record_request("POST", "create_contact", True, properties)
                self._respond(500, {"status": "error", "message": "injected_server_error"})
                return
            if not email:
                _record_request("POST", "create_contact", True, properties)
                self._respond(400, {"status": "error"})
                return
            if email in STATE["contacts"]:
                _record_request("POST", "create_contact", True, properties)
                self._respond(409, {"status": "error", "message": "conflict"})
                return
            contact_id = f"proof-hs-{STATE['next_id']}"
            STATE["next_id"] = int(STATE["next_id"]) + 1
            contact = {"id": contact_id, "properties": properties}
            STATE["contacts"][email] = contact
            _record_request("POST", "create_contact", True, properties)
            self._respond(201, contact)
            self.log_message("POST create_contact status=201")

    def do_PATCH(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if not parsed.path.startswith(CONTACTS_PREFIX + "/"):
            self._respond(404, {"status": "error"})
            return
        if not self._require_auth("PATCH", "update_contact"):
            return
        contact_id = urllib.parse.unquote(parsed.path[len(CONTACTS_PREFIX) + 1:])
        body = self._parse_json_body()
        properties = body.get("properties") if isinstance(body, dict) else None
        if not isinstance(properties, dict):
            self._respond(400, {"status": "error"})
            return
        with LOCK:
            mode = _read_mode()
            if mode.get("always_401"):
                _record_request("PATCH", "update_contact", True, properties)
                self._respond(401, {"status": "error", "message": "injected_auth_error"})
                return
            if mode.get("always_500"):
                _record_request("PATCH", "update_contact", True, properties)
                self._respond(500, {"status": "error", "message": "injected_server_error"})
                return
            found_email = None
            for email, contact in STATE["contacts"].items():
                if contact.get("id") == contact_id:
                    found_email = email
                    break
            if found_email is None:
                _record_request("PATCH", "update_contact", True, properties)
                self._respond(404, {"status": "error", "message": "not_found"})
                return
            updated = {"id": contact_id, "properties": properties}
            STATE["contacts"][found_email] = updated
            _record_request("PATCH", "update_contact", True, properties)
            self._respond(200, updated)
            self.log_message("PATCH update_contact status=200")

    def log_message(self, fmt: str, *args: object) -> None:
        message = fmt % args if args else fmt
        # Only value-free fixed messages are used by this handler.
        _log("mock-hubspot", message)

    def log_error(self, fmt: str, *args: object) -> None:
        _log("mock-hubspot", "request_error")


def main() -> None:
    _load_state()
    host = os.getenv("PROOF_HUBSPOT_HOST", "0.0.0.0")
    port = int(os.getenv("PROOF_HUBSPOT_PORT", "443"))
    cert_file = os.getenv("PROOF_HUBSPOT_CERT", "/certs/server.crt")
    key_file = os.getenv("PROOF_HUBSPOT_TLS_KEY", "/certs/server.key")
    server = ThreadingHTTPServer((host, port), HubSpotHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    _log("mock-hubspot", f"listening port={port} tls=true key_configured={bool(SERVICE_KEY)}")
    server.serve_forever()


if __name__ == "__main__":
    main()
