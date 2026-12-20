"""Safe Compose-only checks; output is limited to result names and booleans/counts."""

from http.client import HTTPConnection, HTTPException
import json
import os
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

WORKFLOW_KEY = os.getenv("R7_TEST_WORKFLOW_KEY", "")
INTERNAL_KEY = os.getenv("R7_TEST_INTERNAL_KEY", "")
SYNTHETIC_ID = "11111111-1111-4111-8111-111111111111"
GATEWAY_ALLOWED = frozenset({"host", "content-length", "content-type", "accept"})
UNTRUSTED = (
    ("X-Forwarded-For", "synthetic"),
    ("X-Forwarded-Host", "synthetic.invalid"),
    ("X-Forwarded-Proto", "https"),
    ("X-Arbitrary", "synthetic"),
    ("X-Untrusted", "synthetic"),
)


def check(name: str, ok: bool, **counts: int | bool) -> None:
    details = " ".join(f"{key}={str(value).lower() if isinstance(value, bool) else value}" for key, value in counts.items())
    print(f"CHECK {name} {'PASS' if ok else 'FAIL'} {details}".rstrip())
    if not ok:
        raise SystemExit(1)


def request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes | None = None,
    timeout: float = 5,
) -> int:
    connection = HTTPConnection(host, port, timeout=timeout)
    try:
        connection.putrequest(method, path, skip_accept_encoding=True)
        names = {name.lower() for name, _ in headers or []}
        if body is not None and "content-length" not in names:
            headers = list(headers or []) + [("Content-Length", str(len(body)))]
        for name, value in headers or []:
            connection.putheader(name, value)
        connection.endheaders(body)
        response = connection.getresponse()
        status = response.status
        response.read()
        return status
    except HTTPError as error:
        return error.code
    except (OSError, HTTPException, URLError, TimeoutError):
        return 0
    finally:
        connection.close()


def json_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes | None = None,
    timeout: float = 5,
) -> tuple[int, object | None]:
    connection = HTTPConnection(host, port, timeout=timeout)
    try:
        connection.putrequest(method, path, skip_accept_encoding=True)
        header_list = list(headers or [])
        names = {name.lower() for name, _ in header_list}
        if body is not None and "content-length" not in names:
            header_list.append(("Content-Length", str(len(body))))
        for name, value in header_list:
            connection.putheader(name, value)
        connection.endheaders(body)
        response = connection.getresponse()
        status = response.status
        payload = response.read(131073)
        try:
            return status, json.loads(payload)
        except (ValueError, TypeError):
            return status, None
    except (OSError, HTTPException, URLError, TimeoutError):
        return 0, None
    finally:
        connection.close()


def mock_summary(host: str, port: int) -> dict[str, object]:
    status, value = json_request(host, port, "GET", "/__mock/summary")
    if status != 200 or not isinstance(value, dict):
        return {"count": -1, "records": []}
    return value


def reset_mock(host: str, port: int) -> bool:
    status, value = json_request(host, port, "POST", "/__mock/reset")
    return status == 200 and isinstance(value, dict) and value.get("reset") is True


def captured_record(host: str, port: int) -> dict[str, object] | None:
    value = mock_summary(host, port)
    records = value.get("records")
    if value.get("count") != 1 or not isinstance(records, list) or len(records) != 1:
        return None
    record = records[0]
    return record if isinstance(record, dict) else None


def gateway_request(path: str, key: str | None, *, extra_headers=(), body=b'{"synthetic":true}', timeout=5) -> int:
    headers = [("Content-Type", "application/json"), ("Accept", "application/json")]
    if key is not None:
        headers.append(("X-LeadFlow-Workflow-Key", key))
    headers.extend(extra_headers)
    return request("gateway", 8080, "POST", path, headers=headers, body=body, timeout=timeout)


def call_readiness() -> None:
    checks = (
        ("n8n", 5678, "/healthz"),
        ("api-egress", 8081, "/healthz"),
        ("gateway", 8081, "/healthz"),
    )
    deadline = time.monotonic() + 45
    ready = False
    while time.monotonic() < deadline:
        if all(request(host, port, "GET", path) == 200 for host, port, path in checks):
            ready = True
            break
        time.sleep(1)
    check("internal_services_ready", ready)


def run_baseline() -> None:
    call_readiness()

    # Valid W1/W2 ingress plus header stripping. Mock n8n returns metadata only.
    for path, name in (
        ("/webhook/leadflow-new-lead", "gateway_w1_valid_auth"),
        ("/webhook/leadflow-crm-sync", "gateway_w2_valid_auth"),
    ):
        check("mock_n8n_reset", reset_mock("n8n", 5678))
        status = gateway_request(path, WORKFLOW_KEY, extra_headers=UNTRUSTED)
        record = captured_record("n8n", 5678)
        check(name, status == 200 and record is not None)
        if record is not None:
            names = record.get("header_names")
            names_set = set(names) if isinstance(names, list) else set()
            check(
                f"{name}_header_stripping",
                record.get("secrets_absent") is True
                and record.get("untrusted_absent") is True
                and record.get("allowlisted") is True
                and names_set <= GATEWAY_ALLOWED,
            )

    # Invalid auth cases must fail before any mock n8n request is recorded.
    invalid_headers = [
        [],
        [("X-LeadFlow-Workflow-Key", "synthetic-wrong-key")],
        [("X-LeadFlow-Workflow-Key", WORKFLOW_KEY + ",extra")],
        [("X-LeadFlow-Workflow-Key", " ")],
        [
            ("X-LeadFlow-Workflow-Key", WORKFLOW_KEY),
            ("x-leadflow-workflow-key", WORKFLOW_KEY),
        ],
        [("X-LeadFlow-Workflow-Key", WORKFLOW_KEY), ("Authorization", "synthetic")],
        [("X-LeadFlow-Workflow-Key", WORKFLOW_KEY), ("Cookie", "synthetic")],
        [("X-LeadFlow-Workflow-Key", WORKFLOW_KEY), ("Proxy-Authorization", "synthetic")],
    ]
    check("mock_n8n_reset", reset_mock("n8n", 5678))
    denied = 0
    for case in invalid_headers:
        merged = [("Content-Type", "application/json"), *case]
        status = request(
            "gateway",
            8080,
            "POST",
            "/webhook/leadflow-new-lead",
            headers=merged,
            body=b'{"synthetic":true}',
        )
        denied += status == 403
    check("gateway_invalid_auth_denied", denied == len(invalid_headers), denied=denied, cases=len(invalid_headers))
    check("gateway_invalid_auth_no_upstream", mock_summary("n8n", 5678).get("count") == 0)

    # The broker permits only the narrow workflow, CRM, and follow-up routes.
    allowed_routes = (
        (
            "GET",
            f"/internal/workflow/leads/{SYNTHETIC_ID}",
            [("X-LeadFlow-Workflow-Key", WORKFLOW_KEY)],
            None,
            "workflow_key_valid",
        ),
        (
            "POST",
            f"/internal/leads/{SYNTHETIC_ID}/crm-sync",
            [("X-LeadFlow-Internal-Key", INTERNAL_KEY), ("Content-Type", "application/json")],
            b'{"synthetic":true}',
            "internal_key_valid",
        ),
        (
            "POST",
            f"/leads/{SYNTHETIC_ID}/follow-ups",
            [("X-LeadFlow-Workflow-Key", WORKFLOW_KEY), ("Content-Type", "application/json")],
            b'{"synthetic":true}',
            "workflow_key_valid",
        ),
    )
    for method, path, route_headers, body, credential_outcome in allowed_routes:
        check("mock_api_reset", reset_mock("api-origin", 8000))
        injected = route_headers + [
            ("Authorization", "synthetic"),
            ("Cookie", "synthetic"),
            ("Proxy-Authorization", "synthetic"),
            ("X-Forwarded-For", "synthetic"),
            ("X-Arbitrary", "synthetic"),
        ]
        status = request("api-egress", 8080, method, path, headers=injected, body=body)
        record = captured_record("api-origin", 8000)
        check(f"api_egress_{credential_outcome}", status == 200 and record is not None)
        if record is not None:
            check(
                f"api_egress_{credential_outcome}_strips_injection",
                record.get(credential_outcome) is True
                and record.get("credentials_absent") is True
                and record.get("untrusted_absent") is True,
            )

    check("mock_api_reset", reset_mock("api-origin", 8000))
    denied = 0
    denied += request("api-egress", 8080, "GET", f"/leads/{SYNTHETIC_ID}") == 403
    denied += request("api-egress", 8080, "POST", f"/internal/workflow/leads/{SYNTHETIC_ID}") == 403
    denied += request("api-egress", 8080, "GET", f"/internal/workflow/leads/{SYNTHETIC_ID}?x=1") == 403
    check("api_egress_unapproved_routes_denied", denied == 3, denied=denied, cases=3)
    check("api_egress_denials_no_api_request", mock_summary("api-origin", 8000).get("count") == 0)



def reset_n8n_for_probe() -> None:
    check("mock_n8n_reset", reset_mock("n8n", 5678))


def run_n8n_w1_w2_probe() -> None:
    # This runs in mock n8n, attached to n8n_egress and gateway_n8n, not api_egress.
    status = request(
        "api",
        8080,
        "POST",
        "/webhook/leadflow-crm-sync",
        headers=[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("X-LeadFlow-Workflow-Key", WORKFLOW_KEY),
        ],
        body=b'{"synthetic":true}',
    )
    check("n8n_side_w1_w2_probe", status == 200, status=status)


def verify_n8n_w1_w2_probe() -> None:
    record = captured_record("n8n", 5678)
    names = record.get("header_names") if record is not None else None
    names_set = set(names) if isinstance(names, list) else set()
    required = {"host", "content-type", "accept"}
    check(
        "n8n_side_w1_w2_gateway_capture",
        record is not None
        and required <= names_set
        and names_set <= GATEWAY_ALLOWED
        and record.get("secrets_absent") is True
        and record.get("untrusted_absent") is True
        and record.get("allowlisted") is True,
        captured_records=1 if record is not None else 0,
        required_headers_present=required <= names_set,
        allowlisted=record.get("allowlisted") is True if record is not None else False,
        secrets_absent=record.get("secrets_absent") is True if record is not None else False,
        untrusted_absent=record.get("untrusted_absent") is True if record is not None else False,
    )


def assert_no_n8n_execution() -> None:
    count = mock_summary("n8n", 5678).get("count", -1)
    check("mock_n8n_no_execution", count == 0, execution_count=count)


def run_same_bridge_control() -> None:
    check("mock_n8n_reset", reset_mock("n8n", 5678))
    status = request(
        "n8n",
        5678,
        "POST",
        "/webhook/leadflow-new-lead",
        headers=[("Content-Type", "application/json")],
        body=b'{"synthetic":true}',
    )
    record = captured_record("n8n", 5678)
    check(
        "same_bridge_control_unaffected",
        status == 200 and record is not None,
        captured_records=1 if record is not None else 0,
    )


def run_auth_down() -> None:
    check("mock_n8n_reset", reset_mock("n8n", 5678))
    status = gateway_request("/webhook/leadflow-new-lead", WORKFLOW_KEY)
    check("gateway_auth_outage_fails_closed", status >= 500, status=status)
    check("gateway_auth_outage_no_upstream", mock_summary("n8n", 5678).get("count") == 0)


def run_recovery() -> None:
    deadline = time.monotonic() + 20
    status = 0
    while time.monotonic() < deadline:
        status = gateway_request("/webhook/leadflow-new-lead", WORKFLOW_KEY)
        if status == 200:
            break
        time.sleep(1)
    record = captured_record("n8n", 5678)
    check("gateway_auth_recovery", status == 200 and record is not None)


def run_timeout() -> None:
    check("mock_n8n_reset", reset_mock("n8n", 5678))
    status = gateway_request(
        "/webhook/leadflow-new-lead",
        WORKFLOW_KEY,
        body=b'{"test_delay":true}',
        timeout=60,
    )
    record = captured_record("n8n", 5678)
    request_count = mock_summary("n8n", 5678).get("count", -1)
    check("gateway_timeout_bounded", status == 504, status=status)
    check(
        "gateway_timeout_single_upstream_request",
        request_count == 1 and record is not None and record.get("slow_marker_seen") is True,
        request_count=request_count,
    )
    recovery_status = gateway_request("/webhook/leadflow-new-lead", WORKFLOW_KEY)
    check("gateway_timeout_recovery", recovery_status == 200)


def main() -> None:
    if len(sys.argv) != 2:
        check("driver_mode_supplied", False)
    mode = sys.argv[1]
    if mode == "baseline":
        run_baseline()
    elif mode == "auth-down":
        run_auth_down()
    elif mode == "recovery":
        run_recovery()
    elif mode == "timeout":
        run_timeout()
    elif mode == "reset-n8n-for-probe":
        reset_n8n_for_probe()
    elif mode == "n8n-w1-w2-probe":
        run_n8n_w1_w2_probe()
    elif mode == "verify-n8n-w1-w2-probe":
        verify_n8n_w1_w2_probe()
    elif mode == "assert-no-n8n-execution":
        assert_no_n8n_execution()
    elif mode == "same-bridge-control":
        run_same_bridge_control()
    else:
        check("driver_mode_valid", False)


if __name__ == "__main__":
    main()
