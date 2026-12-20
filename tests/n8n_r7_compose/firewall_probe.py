"""Tiny synthetic client used only by the native-host baseline profile."""

import http.client
import socket
import sys
import time

TARGET = "baseline-n8n"
PORT = 5678


def health() -> int:
    connection = http.client.HTTPConnection(TARGET, PORT, timeout=3)
    try:
        connection.request("GET", "/healthz")
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def open_flow() -> None:
    # Mimic api-egress's service source port on a direct n8n connection.
    client = socket.create_connection((TARGET, PORT), timeout=3, source_address=("0.0.0.0", 8080))
    client.settimeout(25)
    client.sendall(
        b"POST /webhook/leadflow-new-lead HTTP/1.1\r\n"
        b"Host: n8n\r\nContent-Length: 18\r\n\r\n"
        b'{"synthetic":'
    )
    time.sleep(12)
    try:
        client.sendall(b"true}")
        client.recv(1024)
    except OSError:
        # The host policy should drop the continuation of this established flow.
        pass
    finally:
        client.close()


def fresh_flow() -> bool:
    client = None
    try:
        client = socket.create_connection((TARGET, PORT), timeout=3)
        client.settimeout(4)
        client.sendall(
            b"POST /webhook/leadflow-new-lead HTTP/1.1\r\n"
            b"Host: n8n\r\nContent-Length: 18\r\nConnection: close\r\n\r\n"
            b'{"synthetic":true}'
        )
        response = client.recv(1024)
    except OSError:
        return False
    finally:
        if client is not None:
            client.close()
    return response.startswith(b"HTTP/1.1 200")


def other_path() -> bool:
    try:
        client = socket.create_connection((TARGET, 5679), timeout=3)
    except OSError:
        return False
    client.close()
    return True


def no_execution(host: str = TARGET) -> int:
    status, body = http_get("/__mock/summary", host=host)
    if status != 200:
        return -1
    marker = b'"count":'
    offset = body.find(marker)
    if offset < 0:
        return -1
    start = offset + len(marker)
    end = body.find(b",", start)
    try:
        return int(body[start:end])
    except (ValueError, TypeError):
        return -1


def http_get(path: str, host: str = TARGET) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(host, PORT, timeout=3)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read(4096)
    finally:
        connection.close()


def main() -> int:
    if len(sys.argv) != 2:
        print("CHECK baseline_probe_mode FAIL")
        return 2
    mode = sys.argv[1]
    if mode == "health":
        status = health()
        print(f"CHECK baseline_direct_health {'PASS' if status == 200 else 'FAIL'} status={status}")
        return 0 if status == 200 else 1
    if mode == "open-flow":
        open_flow()
        print("CHECK baseline_open_flow_started PASS")
        return 0
    if mode == "fresh-flow":
        reachable = fresh_flow()
        print(f"CHECK fresh_flow_blocked {'FAIL' if reachable else 'PASS'}")
        return 1 if reachable else 0
    if mode == "other-path":
        reachable = other_path()
        print(f"CHECK other_path_blocked {'FAIL' if reachable else 'PASS'}")
        return 1 if reachable else 0
    if mode == "no-execution":
        count = no_execution()
        print(f"CHECK no_mock_execution {'PASS' if count == 0 else 'FAIL'} execution_count={count}")
        return 0 if count == 0 else 1
    if mode == "no-execution-local":
        count = no_execution("127.0.0.1")
        print(f"CHECK no_mock_execution {'PASS' if count == 0 else 'FAIL'} execution_count={count}")
        return 0 if count == 0 else 1
    print("CHECK baseline_probe_mode FAIL")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
