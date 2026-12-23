"""Read-only, exact-run R7 recovery evidence summary.

This reporter deliberately does not import or call recovery orchestration,
completion, Compose, cleanup, or environment-content verification helpers.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Callable

import baseline_guard
import recovery_state

ROOT = Path("/var/lib/baia-n8n-r7/runs")
RUN_RE = re.compile(r"^n8n-r7-host-[a-f0-9]{12}$")
ID_RE = re.compile(r"^[a-f0-9]{64}$")
TIMEOUT = 10


class ReportBlocked(Exception):
    """A fixed safe reason category; never contains subprocess output."""


def _run(command: list[str]) -> str:
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, timeout=TIMEOUT,
                            shell=False)
    if not isinstance(result.stdout, str):
        raise ReportBlocked("command_invalid_output")
    return result.stdout.strip()


def _ids(output: str) -> list[str]:
    rows = output.splitlines()
    if any(not ID_RE.fullmatch(value) for value in rows) or len(set(rows)) != len(rows):
        raise ReportBlocked("inventory_malformed")
    return rows


def _validate_daemon(manifest: dict, runner: Callable[[list[str]], str],
                     stat_fn: Callable = os.stat, environ: dict | None = None) -> str:
    context = manifest.get("docker_context")
    socket_path = manifest.get("docker_socket_path")
    socket_identity = manifest.get("docker_socket_identity")
    env = os.environ if environ is None else environ
    if (context != "default" or socket_path not in {"/run/docker.sock", "/var/run/docker.sock"}
            or not re.fullmatch(r"[0-9]+:[0-9]+", str(socket_identity))
            or any(name.startswith("DOCKER_") for name in env)):
        raise ReportBlocked("daemon_identity_mismatch")
    endpoint = runner(["docker", "--context", context, "context", "inspect", context,
                       "--format", "{{.Endpoints.docker.Host}}"])
    if endpoint != f"unix://{socket_path}":
        raise ReportBlocked("daemon_identity_mismatch")
    try:
        metadata = stat_fn(socket_path)
    except OSError:
        raise ReportBlocked("daemon_identity_mismatch") from None
    if not stat.S_ISSOCK(metadata.st_mode) or f"{metadata.st_dev}:{metadata.st_ino}" != socket_identity:
        raise ReportBlocked("daemon_identity_mismatch")
    return context


def _inventory(project: str, runner: Callable[[list[str]], str], context: str = "default") -> tuple[list[dict], list[dict]]:
    # Both independent filters are exact manifest-derived project scopes.
    prefix = ["docker", "--context", context]
    label_c = _ids(runner(prefix + ["ps", "-aq", "--no-trunc", "--filter",
                           f"label=com.docker.compose.project={project}"]))
    name_c = _ids(runner(prefix + ["ps", "-aq", "--no-trunc", "--filter",
                          f"name={project}-"]))
    label_n = _ids(runner(prefix + ["network", "ls", "-q", "--no-trunc", "--filter",
                           f"label=com.docker.compose.project={project}"]))
    name_n = _ids(runner(prefix + ["network", "ls", "-q", "--no-trunc", "--filter",
                          f"name={project}_"]))
    if not set(name_c).issubset(label_c) or not set(name_n).issubset(label_n):
        raise ReportBlocked("inventory_scope_mismatch")
    cfmt = '{{.Id}}|{{.Name}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{json .NetworkSettings.Networks}}'
    nfmt = '{{.Id}}|{{.Name}}|{{index .Labels "com.docker.compose.project"}}|{{index .Labels "com.docker.compose.network"}}|{{.Driver}}|{{.Internal}}|{{.EnableIPv6}}|{{index .Options "com.docker.network.bridge.name"}}|{{json .IPAM.Config}}|{{json .Containers}}'
    containers = []
    for ident in label_c:
        raw = runner(prefix + ["inspect", "--type", "container", "--format", cfmt, ident])
        fields = raw.split("|", 4)
        if len(fields) != 5 or fields[0] != ident:
            raise ReportBlocked("container_inspect_invalid")
        try:
            networks = json.loads(fields[4])
        except (ValueError, TypeError):
            raise ReportBlocked("container_inspect_invalid") from None
        if not isinstance(networks, dict):
            raise ReportBlocked("container_inspect_invalid")
        containers.append({"id": fields[0], "name": fields[1], "project": fields[2],
                           "service": fields[3], "networks": networks})
    networks = []
    for ident in label_n:
        raw = runner(prefix + ["network", "inspect", "--format", nfmt, ident])
        fields = raw.split("|", 9)
        if len(fields) != 10 or fields[0] != ident:
            raise ReportBlocked("network_inspect_invalid")
        try:
            ipam, endpoints = json.loads(fields[8]), json.loads(fields[9])
        except (ValueError, TypeError):
            raise ReportBlocked("network_inspect_invalid") from None
        if not isinstance(ipam, list) or not isinstance(endpoints, dict):
            raise ReportBlocked("network_inspect_invalid")
        networks.append({"id": fields[0], "name": fields[1], "project": fields[2],
                         "logical": fields[3], "driver": fields[4], "internal": fields[5],
                         "ipv6": fields[6], "bridge": fields[7], "ipam": ipam,
                         "endpoints": endpoints})
    return containers, networks


def _attestation_matches(manifest: dict, containers: list[dict], networks: list[dict]) -> bool:
    expected = manifest["resource_attestations"].get("baseline")
    if not isinstance(expected, dict) or len(containers) != 2 or len(networks) != 1:
        return False
    project = manifest["project"]
    expected_services = {"baseline-n8n", "baseline-api-egress-probe"}
    if {c["service"] for c in containers} != expected_services:
        return False
    records = []
    for c in containers:
        if c["project"] != project or c["name"] != f"/{project}-{c['service']}-1":
            return False
        if set(c["networks"]) != {manifest["network"]}:
            return False
        endpoint = c["networks"][manifest["network"]]
        if not isinstance(endpoint, dict) or not endpoint.get("EndpointID") or not endpoint.get("IPAddress"):
            return False
        records.append({"id": c["id"], "name": c["name"].lstrip("/"), "service": c["service"],
                        "attachments": {"n8n_egress": {"endpoint_id": endpoint["EndpointID"],
                                                          "ipv4": endpoint["IPAddress"]}}})
    net = networks[0]
    if (net["project"] != project or net["name"] != manifest["network"] or
            net["logical"] != "n8n_egress" or net["driver"] != "bridge" or
            net["internal"] != "true" or net["ipv6"] != "false" or
            net["bridge"] != manifest["bridge"]):
        return False
    expected_endpoints = {c["id"] for c in containers}
    if set(net["endpoints"]) != expected_endpoints:
        return False
    for c in containers:
        live = net["endpoints"].get(c["id"])
        attached = c["networks"][manifest["network"]]
        if (not isinstance(live, dict) or live.get("EndpointID") != attached.get("EndpointID") or
                str(live.get("IPv4Address", "")).split("/", 1)[0] != attached.get("IPAddress")):
            return False
    subnets = [x.get("Subnet") for x in net["ipam"] if isinstance(x, dict)]
    network_record = {"id": net["id"], "name": net["name"], "logical": net["logical"],
                      "project_label": net["project"], "logical_label": net["logical"],
                      "bridge_name": net["bridge"], "subnets": subnets,
                      "ipv6_enabled": False,
                      "endpoints": sorted([{"container_id": c["id"], "name": c["name"].lstrip("/"),
                                             "ipv4": c["networks"][manifest["network"]]["IPAddress"]}
                                            for c in containers], key=lambda x: x["container_id"])}
    return (expected.get("profile") == "baseline" and
            sorted(expected.get("containers", []), key=lambda x: x.get("id", "")) ==
            sorted(records, key=lambda x: x["id"]) and expected.get("networks") == [network_record])


def _snapshot_matches(run_dir: Path, baseline_manifest: dict, expected_uid: int = 0) -> bool:
    if not RUN_RE.fullmatch(run_dir.name):
        raise ReportBlocked("snapshot_unsafe")
    path = run_dir / baseline_guard.SNAPSHOT_NAME
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ReportBlocked("snapshot_unsafe") from None
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != expected_uid
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
            raise ReportBlocked("snapshot_unsafe")
        with os.fdopen(descriptor, "r", encoding="utf-8", closefd=False) as stream:
            value = json.load(stream)
    finally:
        os.close(descriptor)
    expected = baseline_guard._snapshot(
        baseline_manifest["resource_attestations"]["baseline"], baseline_manifest["run_id"]
    )
    return value == expected


def build_report(run_id: str, root: Path = ROOT, runner: Callable[[list[str]], str] = _run,
                 expected_uid: int = 0, stat_fn: Callable = os.stat,
                 environ: dict | None = None) -> dict:
    if not isinstance(run_id, str) or not RUN_RE.fullmatch(run_id):
        return _report("blocked", "run_id_invalid")
    candidate_container_count = None
    candidate_network_count = None
    manifest_status = "unknown"
    baseline_up_checkpoint = "unknown"
    try:
        run_dir = root / run_id
        manifest_path = run_dir / recovery_state.MANIFEST_NAME
        if manifest_path.is_symlink() and not manifest_path.exists():
            return _report("blocked", "completion_cleanup_incomplete")
        try:
            manifest = recovery_state.load_manifest(run_dir, run_id, expected_uid, verify_env=False)
        except FileNotFoundError:
            if manifest_path.is_symlink():
                return _report("blocked", "completion_cleanup_incomplete")
            if manifest_path.exists():
                raise
            try:
                receipt = recovery_state.validate_completion_receipt(run_dir, run_id, expected_uid)
            except (OSError, ValueError, json.JSONDecodeError):
                return _report("blocked", "completion_receipt_invalid")
            if receipt is None:
                return _report("blocked", "local_evidence_unavailable")
            transient_names = (recovery_state.MANIFEST_NAME, recovery_state.ENV_NAME,
                               recovery_state.V4_NAME, recovery_state.V6_NAME)
            if any((run_dir / name).exists() or (run_dir / name).is_symlink() for name in transient_names):
                return _report("blocked", "completion_cleanup_incomplete")
            return _report("recovery_completed", "none", attestation="not_assessed",
                           snapshot="not_assessed", baseline="not_assessed",
                           cleanup_checkpoint="complete")
        manifest_status = _manifest_status(manifest)
        baseline_up_checkpoint = _checkpoint(manifest, "compose_baseline_up")
        if manifest.get("run_id") != run_id or manifest.get("project") != run_id:
            raise ReportBlocked("manifest_identity")
        baseline_run_id = baseline_guard.active_baseline_id(root, expected_uid)
        baseline_dir = root / baseline_run_id
        baseline_manifest = recovery_state.load_manifest(baseline_dir, baseline_run_id,
                                                         expected_uid, verify_env=False)
        if baseline_manifest.get("run_id") != baseline_run_id:
            raise ReportBlocked("baseline_identity")
        if any(baseline_manifest.get(key) != manifest.get(key) for key in
               ("docker_context", "docker_socket_path", "docker_socket_identity")):
            raise ReportBlocked("daemon_identity_mismatch")
        context = _validate_daemon(manifest, runner, stat_fn, environ)
        snapshot_match = _snapshot_matches(run_dir, baseline_manifest, expected_uid)
        candidate_c, candidate_n = _inventory(run_id, runner, context)
        candidate_container_count, candidate_network_count = len(candidate_c), len(candidate_n)
        attested = _attestation_matches(manifest, candidate_c, candidate_n)
        base_c, base_n = _inventory(baseline_manifest["project"], runner, context)
        baseline_match = _attestation_matches(baseline_manifest, base_c, base_n)
        return _report("complete", "none", candidate_container_count, candidate_network_count,
                       _state(attested), _state(snapshot_match), _state(baseline_match),
                       _checkpoint(manifest, "compose_cleanup"), manifest_status,
                       baseline_up_checkpoint)
    except ReportBlocked as error:
        return _report("blocked", str(error) if str(error) in _CATEGORIES else "internal",
                       candidate_container_count, candidate_network_count,
                       manifest_status=manifest_status, baseline_up_checkpoint=baseline_up_checkpoint)
    except subprocess.TimeoutExpired:
        return _report("blocked", "command_timeout", candidate_container_count, candidate_network_count,
                       manifest_status=manifest_status, baseline_up_checkpoint=baseline_up_checkpoint)
    except subprocess.CalledProcessError:
        return _report("blocked", "command_failed", candidate_container_count, candidate_network_count,
                       manifest_status=manifest_status, baseline_up_checkpoint=baseline_up_checkpoint)
    except OSError:
        return _report("blocked", "local_evidence_unavailable", candidate_container_count, candidate_network_count,
                       manifest_status=manifest_status, baseline_up_checkpoint=baseline_up_checkpoint)
    except Exception:
        return _report("blocked", "internal", candidate_container_count, candidate_network_count,
                       manifest_status=manifest_status, baseline_up_checkpoint=baseline_up_checkpoint)


_CATEGORIES = {"run_id_invalid", "manifest_identity", "baseline_identity", "inventory_malformed",
               "inventory_scope_mismatch", "container_inspect_invalid", "network_inspect_invalid",
               "command_invalid_output", "command_timeout", "command_failed",
               "daemon_identity_mismatch", "snapshot_unsafe", "local_evidence_unavailable",
               "completion_receipt_invalid", "completion_cleanup_incomplete", "internal"}


def _state(value: bool) -> str:
    return "match" if value else "mismatch"


def _manifest_status(manifest: dict) -> str:
    value = manifest.get("status")
    return value if value in {"active", "complete"} else "unknown"


def _checkpoint(manifest: dict, operation: str = "compose_cleanup") -> str:
    value = manifest.get("operations", {}).get(operation)
    if value is None:
        return "absent"
    if not isinstance(value, dict):
        return "unknown"
    phase = value.get("phase")
    return phase if phase in {"complete", "intent"} else "unknown"


def _report(status: str, reason: str, containers: int | None = None, networks: int | None = None,
            attestation: str = "unknown", snapshot: str = "unknown", baseline: str = "unknown",
            cleanup_checkpoint: str = "absent", manifest_status: str = "unknown",
            baseline_up_checkpoint: str = "unknown") -> dict:
    return {"status": status, "reason": reason, "candidate_container_count": containers,
            "candidate_network_count": networks, "candidate_attestation": attestation,
            "preserved_snapshot": snapshot, "preserved_baseline_resource_attestation": baseline,
            "full_baseline_integrity": "not_assessed",
            "manifest_status": manifest_status, "compose_baseline_up_checkpoint": baseline_up_checkpoint,
            "cleanup_checkpoint": cleanup_checkpoint, "cleanup_succeeded": False,
            "test_env_content_integrity": "unchecked", "test_env_content_read": False,
            "recovery_preflight": "not_assessed", "recovery_authorized": False,
            "recovery_invoked": False, "cleanup_authorized": False}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args(argv)
    report = build_report(args.run_id)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] in {"complete", "recovery_completed"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
