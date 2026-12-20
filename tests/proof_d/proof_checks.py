"""Disposable proof-D test matrix.

Stdlib-only host-side test driver. It talks to the proof gateway on
127.0.0.1:${PROOF_GATEWAY_PORT}, uses `docker compose exec` to query the
disposable PostgreSQL databases, and never prints secrets, raw logs, raw
execution data, or response bodies.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

PROJECT = "baia-proof-d"
GATEWAY_HOST = "127.0.0.1"
EXPECTED_CONTAINERS = (
    "baia-proof-d-postgres",
    "baia-proof-d-mock-hubspot",
    "baia-proof-d-api",
    "baia-proof-d-n8n",
    "baia-proof-d-capture-tap",
    "baia-proof-d-gateway-auth",
    "baia-proof-d-gateway",
    "baia-proof-d-api-egress",
)
INTERNAL_NETWORKS = (
    "baia-proof-d-api-db",
    "baia-proof-d-n8n-db",
    "baia-proof-d-gateway-tap",
    "baia-proof-d-tap-n8n",
    "baia-proof-d-w1-gateway",
    "baia-proof-d-gateway-auth",
    "baia-proof-d-api-gateway",
    "baia-proof-d-hubspot",
    "baia-proof-d-n8n-egress",
    "baia-proof-d-api-egress-net",
)
FORBIDDEN_CAPTURED_HEADERS = frozenset(
    {
        "x-leadflow-workflow-key",
        "x-leadflow-internal-key",
        "authorization",
        "cookie",
        "proxy-authorization",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-forwarded-prefix",
        "x-forwarded-server",
        "x-real-ip",
        "x-arbitrary",
        "user-agent",
    }
)
ALLOWED_CAPTURED_HEADERS = frozenset({"host", "content-type", "accept"})


def collect_header_maps(value: object) -> list[dict[str, object]]:
    """Find header dictionaries, including JSON-serialized nested values."""
    collected: list[dict[str, object]] = []

    def decode_json_strings(current: object) -> object:
        while isinstance(current, str):
            serialized = current.strip()
            if not serialized.startswith(("{", "[", '"')):
                break
            try:
                decoded = json.loads(serialized)
            except (TypeError, ValueError):
                break
            if decoded == current:
                break
            current = decoded
        return current

    def visit(current: object) -> None:
        if isinstance(current, dict):
            for key, child in current.items():
                if str(key).lower() == "headers":
                    decoded_headers = decode_json_strings(child)
                    if isinstance(decoded_headers, dict):
                        collected.append(decoded_headers)
                visit(child)
        elif isinstance(current, list):
            for child in current:
                visit(child)
        elif isinstance(current, str):
            decoded = decode_json_strings(current)
            if decoded != current:
                visit(decoded)

    visit(value)
    return collected


def captured_tap_header_metrics(
    header_name_lists: list[list[str]],
) -> tuple[int, int, int, int, int, bool]:
    """Check app headers separately from the one required framing header."""
    relevant = 0
    forbidden = 0
    missing_required = 0
    framing_errors = 0
    unexpected_names: set[str] = set()
    names_are_lowercase = True
    for names in header_name_lists:
        lowered = [name.lower() for name in names]
        names_are_lowercase = names_are_lowercase and names == lowered
        name_set = set(lowered)
        if name_set & ALLOWED_CAPTURED_HEADERS:
            relevant += 1
        if name_set & FORBIDDEN_CAPTURED_HEADERS:
            forbidden += 1
        if not ALLOWED_CAPTURED_HEADERS <= name_set:
            missing_required += 1
        if lowered.count("content-length") != 1:
            framing_errors += 1
        unexpected_names.update(
            name
            for name in name_set
            if name not in ALLOWED_CAPTURED_HEADERS | {"content-length"}
        )
    return (
        relevant,
        forbidden,
        missing_required,
        framing_errors,
        len(unexpected_names),
        names_are_lowercase,
    )


def no_host_port_bindings(completed: subprocess.CompletedProcess[str]) -> tuple[bool, bool | None]:
    if completed.returncode != 0:
        return False, None
    try:
        bindings = json.loads(completed.stdout)
    except (TypeError, ValueError):
        return False, None
    if bindings is None:
        return True, False
    if not isinstance(bindings, dict):
        return False, None
    has_host_bindings = any(bool(values) for values in bindings.values())
    return not has_host_bindings, has_host_bindings


def inspected_network_names(completed: subprocess.CompletedProcess[str]) -> set[str] | None:
    if completed.returncode != 0:
        return None
    try:
        networks = json.loads(completed.stdout)
    except (TypeError, ValueError):
        return None
    return set(networks) if isinstance(networks, dict) else None


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


class Proof:
    def __init__(self, root: Path, runtime_dir: Path, gateway_port: int) -> None:
        self.root = root
        self.runtime_dir = runtime_dir
        self.gateway_port = gateway_port
        self.compose_file = root / "tests/proof_d/compose.yaml"
        self.env_file = runtime_dir / "proof.env"
        self.env = parse_env_file(self.env_file)
        self.keys = [
            self.env["PROOF_WORKFLOW_KEY"],
            self.env["PROOF_INTERNAL_KEY"],
            self.env["PROOF_HUBSPOT_KEY"],
        ]
        # Include hex encodings so scans also catch bytea/escaped column output.
        self.scan_needles = self.keys + [key.encode("utf-8").hex() for key in self.keys]
        self.wf_key = self.env["PROOF_WORKFLOW_KEY"]
        self.results: list[tuple[str, bool, str]] = []
        self._last_event_id = ""
        self._last_email = ""

    # ---------- infrastructure helpers ----------
    def compose_cmd(self) -> list[str]:
        return [
            "docker",
            "compose",
            "--env-file",
            str(self.env_file),
            "--project-name",
            PROJECT,
            "--file",
            str(self.compose_file),
        ]

    def compose(
        self,
        args: list[str],
        *,
        timeout: int = 90,
        check: bool = False,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        completed = subprocess.run(
            self.compose_cmd() + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
        )
        if check and completed.returncode != 0:
            raise RuntimeError("compose command failed: " + " ".join(args[:3]))
        return completed

    def docker(self, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker"] + args, capture_output=True, text=True, timeout=timeout
        )

    def psql(self, database: str, sql: str, timeout: int = 60) -> str:
        script = (
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -U "$POSTGRES_USER" '
            '-d "$1" -At -F "|" -c "$2"'
        )
        completed = self.compose(
            ["exec", "-T", "postgres", "sh", "-c", script, "sh", database, sql],
            timeout=timeout,
        )
        if completed.returncode != 0:
            raise RuntimeError(f"psql failed for database {database}")
        return completed.stdout

    def psql_scalar(self, database: str, sql: str) -> str:
        return self.psql(database, sql).strip()

    def wait_healthy(self, container: str, timeout: float = 120.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            completed = self.docker(
                [
                    "inspect",
                    "--format",
                    "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                    container,
                ]
            )
            status = completed.stdout.strip()
            if status == "healthy":
                return
            if status in {"exited", "dead", "missing"}:
                raise RuntimeError(f"{container} is {status}")
            time.sleep(2)
        raise RuntimeError(f"timeout waiting for {container} healthy")

    # ---------- HTTP helpers ----------
    def raw_http(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: list[tuple[str, str]] | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            GATEWAY_HOST, self.gateway_port, timeout=timeout
        )
        try:
            connection.putrequest(method, path, skip_accept_encoding=True)
            header_list = list(headers or [])
            lower_names = {name.lower() for name, _ in header_list}
            if body is not None and "content-length" not in lower_names:
                header_list.append(("Content-Length", str(len(body))))
            for name, value in header_list:
                connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            data = response.read()
            response_headers = {k.lower(): v for k, v in response.getheaders()}
            return response.status, response_headers, data
        finally:
            connection.close()

    def post_json(
        self,
        path: str,
        payload: object,
        *,
        headers: list[tuple[str, str]] | None = None,
        timeout: float = 20.0,
        include_key: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        body = json.dumps(payload).encode("utf-8")
        request_headers = [("Content-Type", "application/json")]
        if include_key:
            request_headers.append(("X-LeadFlow-Workflow-Key", self.wf_key))
        if headers:
            request_headers.extend(headers)
        return self.raw_http("POST", path, body=body, headers=request_headers, timeout=timeout)

    # ---------- mock HubSpot state ----------
    def mock_state(self) -> dict:
        state_path = self.runtime_dir / "hubspot_state.json"
        if not state_path.exists():
            return {"contacts": {}, "requests": [], "next_id": 1}
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            return loaded if isinstance(loaded, dict) else {"contacts": {}, "requests": [], "next_id": 1}
        except (OSError, ValueError):
            return {"contacts": {}, "requests": [], "next_id": 1}

    def set_mock_mode(
        self, *, fail_next_get_500: int = 0, always_401: bool = False, always_500: bool = False
    ) -> None:
        mode_path = self.runtime_dir / "hubspot_mode.json"
        temp = self.runtime_dir / "hubspot_mode.json.tmp"
        temp.write_text(
            json.dumps(
                {
                    "fail_next_get_500": fail_next_get_500,
                    "always_401": always_401,
                    "always_500": always_500,
                }
            ),
            encoding="utf-8",
        )
        os.replace(temp, mode_path)

    # ---------- DB helpers ----------
    def seed_lead(self, *, with_outbox: bool = False, email_suffix: str | None = None) -> str:
        lead_id = str(uuid.uuid4())
        email = f"proof-{uuid.uuid4().hex[:10]}@example.invalid"
        event_id = str(uuid.uuid4())
        original = {
            "full_name": "Proof Synthetic Lead",
            "email": email,
            "company": "Proof Synthetic Co",
            "phone": "+1-555-0100",
            "message": "Synthetic disposability proof lead",
        }
        sql = (
            "BEGIN;"
            f"INSERT INTO leads (id, full_name, email, company, phone, message, original_submission) "
            f"VALUES ('{lead_id}', 'Proof Synthetic Lead', '{email}', 'Proof Synthetic Co', "
            f"'+1-555-0100', 'Synthetic disposability proof lead', "
            f"'{json.dumps(original)}'::jsonb);"
            f"INSERT INTO lead_classifications (lead_id, lead_type, urgency, intent, summary, "
            f"requires_human_review, confidence, source, model) "
            f"VALUES ('{lead_id}', 'repair', 'low', 'service_request', 'Synthetic proof classification', "
            f"false, 0.9, 'fallback', 'proof-d');"
            f"INSERT INTO lead_crm_sync_state (lead_id, sync_status) VALUES ('{lead_id}', 'eligible') "
            f"ON CONFLICT (lead_id) DO NOTHING;"
        )
        if with_outbox:
            payload = json.dumps(
                {
                    "event_type": "lead.created",
                    "lead_id": lead_id,
                    "event_id": event_id,
                }
            )
            sql += (
                f"INSERT INTO workflow_event_outbox (id, lead_id, event_type, event_payload) "
                f"VALUES ('{event_id}', '{lead_id}', 'lead.created', '{payload}'::jsonb);"
            )
        sql += "COMMIT;"
        self.psql("leadflow", sql)
        self._last_event_id = event_id
        self._last_email = email
        return lead_id

    def lead_state(self, lead_id: str) -> dict[str, object]:
        output = self.psql_scalar(
            "leadflow",
            "SELECT sync_status, COALESCE(hubspot_contact_id,''), attempt_count, "
            f"COALESCE(error_code,'') FROM lead_crm_sync_state WHERE lead_id = '{lead_id}';",
        )
        parts = output.split("|") if output else []
        if len(parts) != 4:
            return {"sync_status": "missing", "hubspot_contact_id": "", "attempt_count": 0, "error_code": ""}
        return {
            "sync_status": parts[0],
            "hubspot_contact_id": parts[1],
            "attempt_count": int(parts[2] or 0),
            "error_code": parts[3],
        }

    def outbox_status(self, event_id: str) -> str:
        return self.psql_scalar(
            "leadflow",
            f"SELECT status FROM workflow_event_outbox WHERE id = '{event_id}';",
        )

    def follow_up_count(self, lead_id: str) -> int:
        return int(
            self.psql_scalar(
                "leadflow",
                f"SELECT count(*) FROM lead_follow_up_actions WHERE lead_id = '{lead_id}';",
            )
            or 0
        )

    def execution_count(self) -> int:
        tables = self.psql_scalar(
            "n8n",
            "SELECT string_agg(table_name, ',') FROM information_schema.tables "
            "WHERE table_schema='public' AND table_name IN ('execution_entity','execution_data');",
        )
        if "execution_entity" in tables:
            value = self.psql_scalar("n8n", "SELECT count(*) FROM execution_entity;")
        elif "execution_data" in tables:
            value = self.psql_scalar("n8n", "SELECT count(*) FROM execution_data;")
        else:
            value = "0"
        return int(value or 0)

    def execution_data_count(self) -> int:
        return int(self.psql_scalar("n8n", "SELECT count(*) FROM execution_data;") or 0)

    def execution_data_rows(self) -> list[str]:
        output = self.psql(
            "n8n", "SELECT row_to_json(t)::text FROM execution_data t;", timeout=90
        )
        return [line for line in output.splitlines() if line.strip()]

    def capture_tap_control(self, action: str) -> dict[str, object]:
        if action not in {"summary", "reset"}:
            raise ValueError("Unsupported capture-tap control action")
        completed = self.compose(
            ["exec", "-T", "capture-tap", "python", "/app/capture_tap.py", action],
            timeout=15,
        )
        if completed.returncode != 0:
            raise RuntimeError("capture-tap control request failed")
        try:
            result = json.loads(completed.stdout)
        except (TypeError, ValueError) as error:
            raise RuntimeError("capture-tap returned invalid control data") from error
        if not isinstance(result, dict):
            raise RuntimeError("capture-tap returned invalid control data")
        return result

    def wait_until(self, predicate, timeout: float, interval: float = 1.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return False

    # ---------- check recording ----------
    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        ok = bool(condition)
        self.results.append((name, ok, detail))
        print(f"CHECK {name} {'PASS' if ok else 'FAIL'} {detail}".rstrip())
        return ok

    def run_test(self, name: str, function) -> None:
        try:
            function()
        except Exception as error:  # noqa: BLE001
            self.results.append((name, False, f"error_type={type(error).__name__}"))
            print(f"CHECK {name} ERROR error_type={type(error).__name__}")

    # ---------- tests ----------
    def test_isolation_and_compose(self) -> None:
        configured = self.compose(["config", "--quiet"], timeout=60)
        self.check("compose_config_valid", configured.returncode == 0)

        names = [
            line.strip()
            for line in self.docker(["ps", "-a", "--format", "{{.Names}}"]).stdout.splitlines()
            if line.strip().startswith("baia-proof-d-")
        ]
        self.check(
            "only_proof_d_containers",
            set(names) == set(EXPECTED_CONTAINERS),
            f"count={len(names)}",
        )

        n8n_inspect = self.docker(
            ["inspect", "--format", "{{json .HostConfig.PortBindings}}", "baia-proof-d-n8n"]
        )
        not_published, n8n_has_host_bindings = no_host_port_bindings(n8n_inspect)
        self.check(
            "n8n_not_published",
            not_published,
            f"inspect_ok={n8n_inspect.returncode == 0} "
            f"has_host_bindings={n8n_has_host_bindings}",
        )

        tap_inspect = self.docker(
            [
                "inspect",
                "--format",
                "{{json .HostConfig.PortBindings}}",
                "baia-proof-d-capture-tap",
            ]
        )
        tap_not_published, tap_has_host_bindings = no_host_port_bindings(tap_inspect)
        self.check(
            "capture_tap_not_published",
            tap_not_published,
            f"inspect_ok={tap_inspect.returncode == 0} "
            f"has_host_bindings={tap_has_host_bindings}",
        )
        tap_mounts_result = self.docker(
            ["inspect", "--format", "{{json .Mounts}}", "baia-proof-d-capture-tap"]
        )
        try:
            tap_mounts = json.loads(tap_mounts_result.stdout)
            tap_volume_free = tap_mounts_result.returncode == 0 and tap_mounts == []
        except (TypeError, ValueError):
            tap_volume_free = False
        self.check(
            "capture_tap_volume_free",
            tap_volume_free,
            f"inspect_ok={tap_mounts_result.returncode == 0} volume_free={tap_volume_free}",
        )
        tap_security = self.docker(
            [
                "inspect",
                "--format",
                "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapDrop}}",
                "baia-proof-d-capture-tap",
            ]
        )
        try:
            tap_user, tap_readonly, tap_cap_drop = tap_security.stdout.strip().split("|", 2)
            dropped_caps = json.loads(tap_cap_drop)
            tap_unprivileged = (
                tap_security.returncode == 0
                and tap_user == "65534:65534"
                and tap_readonly.lower() == "true"
                and isinstance(dropped_caps, list)
                and "ALL" in dropped_caps
            )
        except (TypeError, ValueError):
            tap_unprivileged = False
        self.check(
            "capture_tap_unprivileged_readonly",
            tap_unprivileged,
            f"inspect_ok={tap_security.returncode == 0} unprivileged={tap_unprivileged}",
        )

        gateway_networks = inspected_network_names(
            self.docker(
                [
                    "inspect",
                    "--format",
                    "{{json .NetworkSettings.Networks}}",
                    "baia-proof-d-gateway",
                ]
            )
        )
        n8n_networks = inspected_network_names(
            self.docker(
                [
                    "inspect",
                    "--format",
                    "{{json .NetworkSettings.Networks}}",
                    "baia-proof-d-n8n",
                ]
            )
        )
        tap_networks = inspected_network_names(
            self.docker(
                [
                    "inspect",
                    "--format",
                    "{{json .NetworkSettings.Networks}}",
                    "baia-proof-d-capture-tap",
                ]
            )
        )
        network_path_valid = (
            gateway_networks is not None
            and n8n_networks is not None
            and tap_networks is not None
            and "baia-proof-d-gateway-tap" in gateway_networks
            and "baia-proof-d-tap-n8n" not in gateway_networks
            and "baia-proof-d-gateway-tap" not in n8n_networks
            and "baia-proof-d-tap-n8n" in n8n_networks
            and gateway_networks.isdisjoint(n8n_networks)
            and {"baia-proof-d-gateway-tap", "baia-proof-d-tap-n8n"} <= tap_networks
        )
        self.check(
            "gateway_n8n_webhook_path_uses_tap_networks",
            network_path_valid,
            f"inspect_ok={gateway_networks is not None and n8n_networks is not None and tap_networks is not None} "
            f"path_valid={network_path_valid}",
        )

        gateway_ports = self.docker(
            ["ps", "-a", "--filter", "name=^baia-proof-d-gateway$", "--format", "{{.Ports}}"]
        ).stdout.strip()
        self.check(
            "gateway_loopback_only",
            "127.0.0.1:" in gateway_ports and "0.0.0.0:" not in gateway_ports,
        )

        policies = {}
        for container in (
            "baia-proof-d-gateway",
            "baia-proof-d-gateway-auth",
            "baia-proof-d-n8n",
            "baia-proof-d-capture-tap",
            "baia-proof-d-api",
            "baia-proof-d-postgres",
            "baia-proof-d-mock-hubspot",
            "baia-proof-d-api-egress",
        ):
            policies[container] = self.docker(
                ["inspect", "--format", "{{.HostConfig.RestartPolicy.Name}}", container]
            ).stdout.strip()
        self.check(
            "restart_policies",
            all(value == "unless-stopped" for value in policies.values()),
        )

        volumes = [
            line.strip()
            for line in self.docker(["volume", "ls", "--format", "{{.Name}}"]).stdout.splitlines()
            if line.strip().startswith("baia-proof-d")
        ]
        self.check("no_proof_d_volumes", len(volumes) == 0, f"count={len(volumes)}")

        internal_values = {}
        for network in INTERNAL_NETWORKS:
            internal_values[network] = self.docker(
                ["network", "inspect", "--format", "{{.Internal}}", network]
            ).stdout.strip()
        self.check(
            "proof_networks_internal",
            all(value == "true" for value in internal_values.values()),
        )

        resolve_api_to_n8n = self.compose(
            [
                "exec",
                "-T",
                "api",
                "python",
                "-c",
                "import socket; socket.setdefaulttimeout(2)\n"
                "try:\n"
                "  socket.gethostbyname('n8n'); print('resolved')\n"
                "except OSError:\n"
                "  print('not_resolved')",
            ],
            timeout=30,
        ).stdout.strip()
        self.check(
            "api_cannot_resolve_n8n",
            resolve_api_to_n8n == "not_resolved",
            f"state={resolve_api_to_n8n}",
        )

        n8n_resolves_api = self.compose(
            [
                "exec",
                "-T",
                "n8n",
                "node",
                "-e",
                "require('dns').lookup('api',(e,a)=>{console.log(e?'error':'resolved');});",
            ],
            timeout=30,
        ).stdout.strip()
        self.check(
            "n8n_resolves_api_egress_alias",
            n8n_resolves_api == "resolved",
            f"state={n8n_resolves_api}",
        )

    def test_negative_auth_matrix(self) -> None:
        before = self.execution_count()
        payload = {
            "event_type": "lead.created",
            "lead_id": str(uuid.uuid4()),
            "event_id": str(uuid.uuid4()),
        }
        path = "/webhook/leadflow-new-lead"
        key = self.wf_key
        cases: list[tuple[str, list[tuple[str, str]]]] = [
            ("missing_key", [("Content-Type", "application/json")]),
            ("wrong_key", [("Content-Type", "application/json"), ("X-LeadFlow-Workflow-Key", "wrong-" + "x" * 40)]),
            ("case_variant_value", [("Content-Type", "application/json"), ("X-LeadFlow-Workflow-Key", key.upper())]),
            ("comma_joined", [("Content-Type", "application/json"), ("X-LeadFlow-Workflow-Key", key + "," + key)]),
            ("comma_suffix", [("Content-Type", "application/json"), ("X-LeadFlow-Workflow-Key", key + ",x")]),
            (
                "duplicate_exact",
                [
                    ("Content-Type", "application/json"),
                    ("X-LeadFlow-Workflow-Key", key),
                    ("X-LeadFlow-Workflow-Key", key),
                ],
            ),
            (
                "duplicate_case_variant_names",
                [
                    ("Content-Type", "application/json"),
                    ("X-LeadFlow-Workflow-Key", key),
                    ("x-leadflow-workflow-key", key),
                ],
            ),
            (
                "duplicate_good_and_wrong",
                [
                    ("Content-Type", "application/json"),
                    ("X-LeadFlow-Workflow-Key", key),
                    ("X-LeadFlow-Workflow-Key", "wrong-" + "y" * 40),
                ],
            ),
            (
                "authorization_rejected",
                [
                    ("Content-Type", "application/json"),
                    ("X-LeadFlow-Workflow-Key", key),
                    ("Authorization", "Bearer synthetic-proof-token"),
                ],
            ),
            (
                "cookie_rejected",
                [
                    ("Content-Type", "application/json"),
                    ("X-LeadFlow-Workflow-Key", key),
                    ("Cookie", "proof=1"),
                ],
            ),
            (
                "proxy_authorization_rejected",
                [
                    ("Content-Type", "application/json"),
                    ("X-LeadFlow-Workflow-Key", key),
                    ("Proxy-Authorization", "Basic synthetic"),
                ],
            ),
            ("empty_key", [("Content-Type", "application/json"), ("X-LeadFlow-Workflow-Key", "")]),
        ]
        body = json.dumps(payload).encode("utf-8")
        for name, headers in cases:
            status, _, _ = self.raw_http("POST", path, body=body, headers=headers)
            self.check(f"auth_{name}", status == 403, f"status={status}")
        time.sleep(1)
        after = self.execution_count()
        self.check("auth_rejections_no_execution", after == before, f"delta={after - before}")

    def test_auth_sidecar_fail_closed(self) -> None:
        before = self.execution_count()
        self.compose(["stop", "gateway-auth"], check=True, timeout=30)
        status, _, _ = self.post_json(
            "/webhook/leadflow-new-lead",
            {"event_type": "invalid", "lead_id": "x", "event_id": "y"},
        )
        self.check("auth_sidecar_down_fail_closed", 500 <= status < 600, f"status={status}")
        time.sleep(1)
        after = self.execution_count()
        self.check("auth_sidecar_down_no_execution", after == before, f"delta={after - before}")
        self.compose(["start", "gateway-auth"], check=True, timeout=30)
        self.wait_healthy("baia-proof-d-gateway-auth", timeout=60)
        status, _, _ = self.post_json(
            "/webhook/leadflow-new-lead",
            {"event_type": "invalid", "lead_id": "x", "event_id": "y"},
        )
        self.check("auth_sidecar_recovery_400", status == 400, f"status={status}")

    def test_path_scoping_and_editor_loopback(self) -> None:
        before = self.execution_count()
        key_headers = [("Content-Type", "application/json"), ("X-LeadFlow-Workflow-Key", self.wf_key)]
        cases = [
            ("webhook_test_post", "POST", "/webhook-test/leadflow-new-lead"),
            ("webhook_waiting_post", "POST", "/webhook-waiting/abc"),
            ("rest_login_get", "GET", "/rest/login"),
            ("rest_login_post", "POST", "/rest/login"),
            ("rest_workflows_get", "GET", "/rest/workflows"),
            ("root_get", "GET", "/"),
            ("webhook_get_method", "GET", "/webhook/leadflow-new-lead"),
            ("webhook_query_string", "POST", "/webhook/leadflow-new-lead?x=1"),
            ("webhook_unknown_path", "POST", "/webhook/other"),
        ]
        body = b"{}"
        for name, method, path in cases:
            status, _, _ = self.raw_http(
                method,
                path,
                body=body if method == "POST" else None,
                headers=key_headers if method == "POST" else [("X-LeadFlow-Workflow-Key", self.wf_key)],
            )
            self.check(f"path_{name}", status == 403, f"status={status}")
        time.sleep(1)
        after = self.execution_count()
        self.check("path_denials_no_execution", after == before, f"delta={after - before}")

        # n8n has no host publication in proof D; editor loopback is exercised
        # inside the n8n container only (not through the external gateway).
        editor = self.compose(
            [
                "exec",
                "-T",
                "n8n",
                "node",
                "-e",
                "fetch('http://127.0.0.1:5678/rest/login').then(r=>console.log('status='+r.status)).catch(()=>{console.error('fetch_error');process.exit(1);});",
            ],
            timeout=30,
        )
        editor_line = editor.stdout.strip()
        self.check(
            "editor_loopback_reachable",
            editor.returncode == 0 and editor_line.startswith("status=") and "status=403" != editor_line,
            f"line={editor_line}",
        )

    def test_header_allowlist_and_capture(self) -> None:
        reset_result = self.capture_tap_control("reset")
        self.check("capture_tap_reset", reset_result.get("reset") is True)
        before_rows = self.execution_data_count()
        status, _, _ = self.post_json(
            "/webhook/leadflow-crm-sync",
            {"lead_id": "not-a-uuid"},
            headers=[
                ("X-Forwarded-For", "198.51.100.7"),
                ("X-Forwarded-Host", "untrusted.invalid"),
                ("X-Forwarded-Proto", "https"),
                ("X-Forwarded-Port", "443"),
                ("X-Forwarded-Prefix", "/untrusted"),
                ("X-Forwarded-Server", "injected"),
                ("X-Real-IP", "198.51.100.8"),
                ("Forwarded", "for=198.51.100.7"),
                ("X-Arbitrary", "should-not-forward"),
                ("X-Untrusted", "injected"),
                ("User-Agent", "injected-user-agent"),
            ],
        )
        self.check("injected_headers_request_reaches_w2", status == 200, f"status={status}")
        self.check(
            "w2_invalid_event_error_persisted",
            self.wait_until(lambda: self.execution_data_count() > before_rows, 20),
        )
        capture = self.capture_tap_control("summary")
        records = capture.get("records")
        if not isinstance(records, list):
            records = []
        record_shape_valid = all(
            isinstance(record, dict)
            and set(record) == {"method", "path", "header_names"}
            for record in records
        )
        relevant_records = [
            record
            for record in records
            if isinstance(record, dict)
            and record.get("method") == "POST"
            and record.get("path") == "/webhook/leadflow-crm-sync"
        ]
        header_name_lists: list[list[str]] = []
        names_are_lowercase = True
        for record in relevant_records:
            names = record.get("header_names")
            if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
                names_are_lowercase = False
                continue
            names_are_lowercase = names_are_lowercase and all(
                name == name.lower() for name in names
            )
            header_name_lists.append(names)
        (
            relevant_maps,
            forbidden_maps,
            required_missing_maps,
            content_length_errors,
            other_unexpected_name_count,
            helper_names_are_lowercase,
        ) = captured_tap_header_metrics(header_name_lists)
        names_are_lowercase = names_are_lowercase and helper_names_are_lowercase
        self.check(
            "capture_tap_metadata_only",
            record_shape_valid and capture.get("count") == len(records),
            f"records={len(records)} shape_valid={record_shape_valid}",
        )
        self.check(
            "captured_headers_present",
            relevant_maps > 0,
            f"relevant_maps={relevant_maps}",
        )
        self.check(
            "captured_headers_required_allowlist_present",
            relevant_maps > 0 and required_missing_maps == 0,
            f"relevant_maps={relevant_maps} missing_required_maps={required_missing_maps}",
        )
        self.check(
            "captured_headers_allowlisted",
            relevant_maps > 0 and other_unexpected_name_count == 0,
            f"relevant_maps={relevant_maps} other_unexpected_name_count={other_unexpected_name_count}",
        )
        self.check(
            "captured_content_length_once",
            relevant_maps > 0 and content_length_errors == 0,
            f"relevant_maps={relevant_maps} framing_error_maps={content_length_errors}",
        )
        self.check(
            "captured_headers_lowercased",
            relevant_maps > 0 and names_are_lowercase,
            f"relevant_maps={relevant_maps} names_lowercase={names_are_lowercase}",
        )
        self.check(
            "captured_headers_no_credentials_or_injection",
            relevant_maps > 0 and forbidden_maps == 0,
            f"relevant_maps={relevant_maps} forbidden_maps={forbidden_maps}",
        )

    def test_w1_invalid_event_400(self) -> None:
        status, _, body = self.post_json(
            "/webhook/leadflow-new-lead",
            {"event_type": "proof.invalid", "lead_id": "not-a-uuid", "event_id": "not-a-uuid"},
        )
        parsed = None
        try:
            parsed = json.loads(body)
        except ValueError:
            pass
        self.check(
            "w1_invalid_event_400",
            status == 400 and isinstance(parsed, dict) and parsed.get("status") == "rejected" and parsed.get("reason") == "invalid_event",
            f"status={status}",
        )

    def test_success_flow(self) -> None:
        # A. Outbox -> gateway -> W1 -> API -> gateway -> W2 -> API -> mock HubSpot.
        lead_id = self.seed_lead(with_outbox=True)
        event_id = self._last_event_id
        email = self._last_email
        delivered = self.wait_until(lambda: self.outbox_status(event_id) == "delivered", 45)
        self.check("outbox_delivered", delivered, f"status={self.outbox_status(event_id)}")
        synced = self.wait_until(lambda: self.lead_state(lead_id)["sync_status"] == "synced", 45)
        state = self.lead_state(lead_id)
        self.check("api_worker_w1_w2_synced", synced, f"sync_status={state['sync_status']}")
        self.check("follow_up_recorded", self.follow_up_count(lead_id) == 1)
        contacts = self.mock_state().get("contacts", {})
        contact = contacts.get(email.lower()) if isinstance(contacts, dict) else None
        props = contact.get("properties", {}) if isinstance(contact, dict) else {}
        self.check(
            "mock_hubspot_received_expected_lead",
            isinstance(contact, dict)
            and props.get("email") == email.lower()
            and props.get("firstname") == "Proof"
            and props.get("lastname") == "Synthetic Lead"
            and props.get("company") == "Proof Synthetic Co"
            and props.get("phone") == "+1-555-0100",
            f"contact_present={isinstance(contact, dict)}",
        )

        # B. Direct gateway W1 call proves synchronous responseNode semantics.
        sync_lead = self.seed_lead(with_outbox=False)
        event_payload = {
            "event_type": "lead.created",
            "lead_id": sync_lead,
            "event_id": str(uuid.uuid4()),
        }
        start = time.monotonic()
        status, _, body = self.post_json("/webhook/leadflow-new-lead", event_payload, timeout=30)
        elapsed = time.monotonic() - start
        parsed = None
        try:
            parsed = json.loads(body)
        except ValueError:
            pass
        self.check(
            "w1_synchronous_response_node",
            status == 200
            and elapsed < 8
            and isinstance(parsed, dict)
            and parsed.get("status") == "queued"
            and parsed.get("workflow_key") == "workflow_001_new_lead_processing",
            f"status={status} elapsed_lt_8={elapsed < 8}",
        )

    def test_w1_api_error_502(self) -> None:
        unknown = str(uuid.uuid4())
        status, _, body = self.post_json(
            "/webhook/leadflow-new-lead",
            {
                "event_type": "lead.created",
                "lead_id": unknown,
                "event_id": str(uuid.uuid4()),
            },
            timeout=30,
        )
        parsed = None
        try:
            parsed = json.loads(body)
        except ValueError:
            pass
        self.check(
            "w1_api_failure_502",
            status == 502
            and isinstance(parsed, dict)
            and parsed.get("status") == "retry"
            and parsed.get("reason") == "upstream_failure",
            f"status={status}",
        )
        self.check("w1_api_failure_no_side_effect", self.follow_up_count(unknown) == 0)

    def test_w2_retry_wait_resume(self) -> None:
        lead_id = self.seed_lead(with_outbox=False)
        email = self._last_email
        self.set_mock_mode(fail_next_get_500=1)
        start = time.monotonic()
        status, _, _ = self.post_json(
            "/webhook/leadflow-crm-sync", {"lead_id": lead_id}, timeout=20
        )
        elapsed = time.monotonic() - start
        self.check(
            "w2_async_on_received",
            status == 200 and elapsed < 3,
            f"status={status} elapsed_lt_3={elapsed < 3}",
        )
        retrying = self.wait_until(
            lambda: self.lead_state(lead_id)["sync_status"] == "retrying"
            and self.lead_state(lead_id)["attempt_count"] == 1,
            20,
        )
        retry_state = self.lead_state(lead_id)
        self.check(
            "w2_retry_state_recorded",
            retrying and retry_state["error_code"] == "hubspot_server_error",
            f"sync_status={retry_state['sync_status']} attempts={retry_state['attempt_count']}",
        )
        # Disposable-DB-only timestamp nudge: n8n's Wait node still wakes at the
        # original next_retry_at returned by the API, but this prevents a clock
        # race where the resumed call arrives microseconds before that instant.
        self.psql(
            "leadflow",
            f"UPDATE lead_crm_sync_state SET next_retry_at = now() - interval '1 second' "
            f"WHERE lead_id = '{lead_id}';",
        )
        resumed = self.wait_until(
            lambda: self.lead_state(lead_id)["sync_status"] == "synced"
            and self.lead_state(lead_id)["attempt_count"] >= 2,
            80,
            interval=2.0,
        )
        final_state = self.lead_state(lead_id)
        self.check(
            "wait_node_resume_retry_success",
            resumed
            and final_state["sync_status"] == "synced"
            and final_state["attempt_count"] >= 2,
            f"sync_status={final_state['sync_status']} attempts={final_state['attempt_count']} elapsed_ge_25={time.monotonic() - start >= 25}",
        )
        contacts = self.mock_state().get("contacts", {})
        self.check("retry_contact_present", isinstance(contacts, dict) and email.lower() in contacts)

    def test_w2_failure_auth_error(self) -> None:
        lead_id = self.seed_lead(with_outbox=False)
        self.set_mock_mode(always_401=True)
        status, _, _ = self.post_json("/webhook/leadflow-crm-sync", {"lead_id": lead_id}, timeout=20)
        self.check("w2_failure_request_accepted_async", status == 200, f"status={status}")
        failed = self.wait_until(
            lambda: self.lead_state(lead_id)["sync_status"] == "auth_error", 20
        )
        state = self.lead_state(lead_id)
        self.check(
            "w2_failure_auth_error_surfaced",
            failed and state["sync_status"] == "auth_error" and state["error_code"] == "hubspot_auth_error",
            f"sync_status={state['sync_status']} attempts={state['attempt_count']}",
        )
        time.sleep(4)
        self.check(
            "w2_failure_no_unbounded_retry",
            self.lead_state(lead_id)["attempt_count"] == 1,
        )
        self.set_mock_mode()

    def test_timeout_and_no_proxy_retry(self) -> None:
        # Config evidence that nginx does not retry another upstream.
        config_text = (self.root / "tests/proof_d/gateway/nginx.conf").read_text(encoding="utf-8")
        self.check(
            "nginx_proxy_next_upstream_off",
            config_text.count("proxy_next_upstream off;") >= 2
            and config_text.count("proxy_next_upstream_tries 1;") >= 2,
        )

        before_executions = self.execution_count()
        before_log_count = self._gateway_uri_log_count("/webhook/leadflow-new-lead")
        tap_reset = self.capture_tap_control("reset")
        self.check("timeout_capture_reset", tap_reset.get("reset") is True)
        self.compose(["pause", "n8n"], check=True, timeout=30)
        try:
            status, _, _ = self.post_json(
                "/webhook/leadflow-new-lead",
                {"event_type": "proof.invalid", "lead_id": "x", "event_id": "y"},
                timeout=25,
            )
        finally:
            self.compose(["unpause", "n8n"], timeout=30)
        after_log_count = self._gateway_uri_log_count("/webhook/leadflow-new-lead")
        self.check("upstream_timeout_504", status == 504, f"status={status}")
        time.sleep(2)
        self.wait_healthy("baia-proof-d-n8n", timeout=60)
        after_executions = self.execution_count()
        tap_capture = self.capture_tap_control("summary")
        tap_records = tap_capture.get("records")
        matching_tap_requests = [
            record
            for record in tap_records
            if isinstance(record, dict)
            and record.get("method") == "POST"
            and record.get("path") == "/webhook/leadflow-new-lead"
        ] if isinstance(tap_records, list) else []
        self.check(
            "timeout_single_tap_handoff_no_proxy_retry",
            tap_capture.get("count") == 1 and len(matching_tap_requests) == 1,
            f"tap_count={tap_capture.get('count', 0)} matching_requests={len(matching_tap_requests)} exec_delta={after_executions - before_executions} delayed_execution_observed={after_executions > before_executions}",
        )
        self.check(
            "timeout_single_gateway_request_logged",
            after_log_count - before_log_count == 1,
            f"log_delta={after_log_count - before_log_count}",
        )

        # Upstream down (connection failure) also fails closed with no retry.
        before_stop_executions = self.execution_count()
        self.compose(["stop", "n8n"], check=True, timeout=30)
        try:
            down_status, _, _ = self.post_json(
                "/webhook/leadflow-new-lead",
                {"event_type": "proof.invalid", "lead_id": "x", "event_id": "y"},
                timeout=15,
            )
        finally:
            self.compose(["start", "n8n"], timeout=30)
        self.check("upstream_down_fail_closed", down_status in {502, 503, 504}, f"status={down_status}")
        time.sleep(2)
        self.wait_healthy("baia-proof-d-n8n", timeout=60)
        time.sleep(2)
        self.check(
            "upstream_down_no_retry_execution",
            self.execution_count() == before_stop_executions,
            f"exec_delta={self.execution_count() - before_stop_executions}",
        )

    def _gateway_uri_log_count(self, uri: str) -> int:
        logs = self.compose(
            ["logs", "--no-color", "gateway"], timeout=30
        ).stdout
        return sum(1 for line in logs.splitlines() if f"uri={uri}" in line)

    def test_gateway_restart_recovery(self) -> None:
        self.compose(["restart", "gateway", "gateway-auth"], check=True, timeout=60)
        self.wait_healthy("baia-proof-d-gateway-auth", timeout=60)
        self.wait_healthy("baia-proof-d-gateway", timeout=60)
        status_missing, _, _ = self.raw_http(
            "POST",
            "/webhook/leadflow-new-lead",
            body=b"{}",
            headers=[("Content-Type", "application/json")],
        )
        self.check("gateway_restart_policy_still_enforced", status_missing == 403, f"status={status_missing}")
        status_invalid, _, _ = self.post_json(
            "/webhook/leadflow-new-lead",
            {"event_type": "proof.invalid", "lead_id": "x", "event_id": "y"},
        )
        self.check("gateway_restart_ingress_recovered", status_invalid == 400, f"status={status_invalid}")

    def test_n8n_restart_recovery(self) -> None:
        self.compose(["restart", "n8n"], check=True, timeout=60)
        self.wait_healthy("baia-proof-d-n8n", timeout=90)
        deadline = time.monotonic() + 30
        status_invalid = 0
        attempts = 0
        transient_404s = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            attempts += 1
            status_invalid, _, _ = self.post_json(
                "/webhook/leadflow-new-lead",
                {"event_type": "proof.invalid", "lead_id": "x", "event_id": "y"},
                timeout=min(3.0, remaining),
            )
            if status_invalid != 404:
                break
            transient_404s += 1
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.5, remaining))
        timed_out = status_invalid != 400 and time.monotonic() >= deadline
        self.check(
            "n8n_restart_webhook_recovered",
            status_invalid == 400,
            f"status={status_invalid} attempts={attempts} transient_404s={transient_404s} "
            f"timed_out={timed_out}",
        )
        lead_id = self.seed_lead(with_outbox=True)
        event_id = self._last_event_id
        delivered = self.wait_until(lambda: self.outbox_status(event_id) == "delivered", 45)
        synced = self.wait_until(lambda: self.lead_state(lead_id)["sync_status"] == "synced", 45)
        self.check(
            "n8n_restart_full_flow_recovered",
            delivered and synced,
            f"delivered={delivered} synced={synced}",
        )

    def test_secret_persistence_scan(self) -> None:
        tables = set(
            line.strip()
            for line in self.psql_scalar(
                "n8n",
                "SELECT string_agg(table_name, ',') FROM information_schema.tables "
                "WHERE table_schema='public' AND table_name IN "
                "('execution_data','execution_entity','workflow_entity','credentials_entity');",
            ).split(",")
            if line.strip()
        )
        row_counts: dict[str, int] = {}
        key_hits: dict[str, int] = {}
        for table in sorted(tables):
            rows = [
                line
                for line in self.psql("n8n", f"SELECT row_to_json(t)::text FROM {table} t;", timeout=90).splitlines()
                if line.strip()
            ]
            row_counts[table] = len(rows)
            key_hits[table] = sum(
                1 for row in rows if any(key in row for key in self.scan_needles)
            )

        execution_rows = [
            line
            for line in self.psql(
                "n8n", "SELECT row_to_json(t)::text FROM execution_data t;", timeout=90
            ).splitlines()
            if line.strip()
        ]
        header_maps: list[dict[str, object]] = []
        for row in execution_rows:
            try:
                header_maps.extend(collect_header_maps(json.loads(row)))
            except ValueError:
                continue
        captured_key = 0
        for headers in header_maps:
            for value in headers.values():
                text = str(value)
                if any(key in text for key in self.scan_needles):
                    captured_key += 1

        total_key_hits = sum(key_hits.values())
        execution_matches = key_hits.get("execution_data", 0)
        self.check(
            "secret_scan_execution_data_boolean",
            row_counts.get("execution_data", 0) > 0 and execution_matches == 0,
            f"rows_scanned={row_counts.get('execution_data', 0)} matches={'true' if execution_matches else 'false'}",
        )
        self.check(
            "secret_scan_all_n8n_tables_boolean",
            total_key_hits == 0,
            f"tables={len(tables)} rows_scanned={sum(row_counts.values())} matches={'true' if total_key_hits else 'false'}",
        )
        self.check(
            "execution_data_header_values_key_scan_boolean",
            captured_key == 0,
            f"header_maps={len(header_maps)} key_hits_count={captured_key}",
        )

        log_services = (
            "n8n",
            "api",
            "gateway",
            "gateway-auth",
            "capture-tap",
            "mock-hubspot",
            "postgres",
        )
        log_matches = 0
        log_lines = 0
        for service in log_services:
            completed = self.compose(
                ["logs", "--no-color", "--timestamps", service], timeout=60
            )
            text = completed.stdout + completed.stderr
            log_lines += len(text.splitlines())
            if any(key in text for key in self.scan_needles):
                log_matches += 1
        self.check(
            "secret_scan_logs_boolean",
            log_matches == 0,
            f"services={len(log_services)} lines_scanned={log_lines} matches={'true' if log_matches else 'false'}",
        )

    # ---------- summary ----------
    def finish(self) -> None:
        passed = sum(1 for _, ok, _ in self.results if ok)
        failed = len(self.results) - passed
        print(f"PROOF_D_CHECKS total={len(self.results)} passed={passed} failed={failed}")
        if failed:
            for name, ok, detail in self.results:
                if not ok:
                    print(f"FAILED_CHECK {name} {detail}".rstrip())
            raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--gateway-port", type=int, required=True)
    args = parser.parse_args()

    proof = Proof(args.root, args.runtime_dir, args.gateway_port)
    for name, function in (
        ("isolation_and_compose", proof.test_isolation_and_compose),
        ("negative_auth_matrix", proof.test_negative_auth_matrix),
        ("auth_sidecar_fail_closed", proof.test_auth_sidecar_fail_closed),
        ("path_scoping_and_editor_loopback", proof.test_path_scoping_and_editor_loopback),
        ("header_allowlist_and_capture", proof.test_header_allowlist_and_capture),
        ("w1_invalid_event_400", proof.test_w1_invalid_event_400),
        ("success_flow", proof.test_success_flow),
        ("w1_api_error_502", proof.test_w1_api_error_502),
        ("w2_retry_wait_resume", proof.test_w2_retry_wait_resume),
        ("w2_failure_auth_error", proof.test_w2_failure_auth_error),
        ("timeout_and_no_proxy_retry", proof.test_timeout_and_no_proxy_retry),
        ("gateway_restart_recovery", proof.test_gateway_restart_recovery),
        ("n8n_restart_recovery", proof.test_n8n_restart_recovery),
        ("secret_persistence_scan", proof.test_secret_persistence_scan),
    ):
        proof.run_test(name, function)
    proof.finish()


if __name__ == "__main__":
    main()
