"""One-off, read-only candidate evidence collector for an R7 native-host run.

This module is intentionally not imported by the validation wrapper. It is run
as the invoking non-root user and never performs cleanup or authorizes it.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

import host_firewall_checks
import recovery_state

RUN_RE = re.compile(r"^n8n-r7-host-[a-f0-9]{12}$")
ROOT = Path("/var/lib/baia-n8n-r7/runs")
EXPECTED_SERVICES = {"baseline-n8n", "baseline-api-egress-probe"}
EXPECTED_NETWORK = "n8n_egress"
EVIDENCE_FILES = ("manifest.json", "iptables.before", "ip6tables.before", "containers.before", "networks.before")
BLOCKED_CHECKS = {
    "preflight": frozenset({"configuration", "tool_availability", "listener_presence", "internal"}),
    "evidence_collection": frozenset({
        "owner_command", "owner_field", "process_identity", "namespace_validation",
        "root_evidence", "socket_identity", "docker_compose_versions", "security_options",
        "resource_inspection_attestation", "internal",
    }),
    "report": frozenset({"report_construction", "report_write"}),
}


class Blocked(Exception):
    """Expected fail-closed candidate refusal; message is a fixed safe code."""


def validate_identity(uid: int, euid: int, environ: dict[str, str], context: str, endpoint: str) -> None:
    if uid == 0 or euid == 0 or uid != euid:
        raise Blocked("invoking_user_identity")
    if any(name.startswith("DOCKER_") for name in environ):
        raise Blocked("docker_environment_override")
    if context != "default" or endpoint != "unix:///var/run/docker.sock":
        raise Blocked("docker_context_not_expected_local_socket")


def _digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_manifest(manifest: object, run_id: str) -> dict:
    if not RUN_RE.fullmatch(run_id) or not isinstance(manifest, dict):
        raise Blocked("manifest_identity")
    required = {
        "schema", "run_id", "project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet",
        "engine_version", "compose_version", "docker_context", "docker_socket_path", "docker_socket_identity",
        "backend", "policy_rules", "status", "env", "snapshots", "docker_inventory", "resource_attestations", "operations",
    }
    if set(manifest) != required or manifest.get("schema") != 2 or manifest.get("status") != "active":
        raise Blocked("manifest_schema_or_status")
    suffix = run_id.removeprefix("n8n-r7-host-")
    expected = {
        "run_id": run_id, "project": run_id, "network": f"{run_id}_n8n_egress",
        "bridge": f"r7{suffix}", "chain": f"BR7_{suffix.upper()}",
        "backend": "iptables", "engine_version": "29.1.3", "docker_context": "default",
        "docker_socket_path": "/var/run/docker.sock",
    }
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise Blocked("manifest_run_topology")
    try:
        recovery_state.validate_pinned_topology(
            manifest.get("api_ip"), manifest.get("n8n_ip"), manifest.get("subnet")
        )
    except ValueError:
        raise Blocked("manifest_run_topology") from None
    if not isinstance(manifest.get("compose_version"), str) or not manifest["compose_version"]:
        raise Blocked("manifest_compose_version")
    if not re.fullmatch(r"[0-9]+:[0-9]+", str(manifest.get("docker_socket_identity", ""))):
        raise Blocked("manifest_socket_identity")
    attestations = manifest.get("resource_attestations")
    if not isinstance(attestations, dict) or set(attestations) != {"baseline"}:
        raise Blocked("baseline_resource_attestation_missing")
    if manifest.get("policy_rules") != host_firewall_checks.expected_policy_rules(
        manifest["chain"], manifest["bridge"], manifest["api_ip"], manifest["n8n_ip"]
    ):
        raise Blocked("manifest_policy")
    if not isinstance(manifest.get("operations"), dict) or manifest["operations"].get("compose_baseline_up", {}).get("phase") != "complete":
        raise Blocked("baseline_start_not_complete")
    for operation, state in manifest["operations"].items():
        if (not re.fullmatch(r"[a-z0-9_-]{1,64}", operation) or not isinstance(state, dict)
                or state.get("phase") not in {"intent", "complete"}
                or not isinstance(state.get("time_ns"), int)):
            raise Blocked("operation_metadata")
    env = manifest.get("env")
    if not isinstance(env, dict) or set(env) != {"path", "sha256"} or env.get("path") != "test.env" or not re.fullmatch(r"[a-f0-9]{64}", str(env.get("sha256", ""))):
        raise Blocked("environment_metadata")
    snapshots = manifest.get("snapshots")
    inventories = manifest.get("docker_inventory")
    if not isinstance(snapshots, dict) or set(snapshots) != {"iptables.before", "ip6tables.before"}:
        raise Blocked("snapshot_metadata")
    if not isinstance(inventories, dict) or set(inventories) != {"containers.before", "networks.before"}:
        raise Blocked("inventory_metadata")
    for metadata_map in (snapshots, inventories):
        if any(not isinstance(value, dict) or set(value) != {"sha256"} or not re.fullmatch(r"[a-f0-9]{64}", str(value.get("sha256", ""))) for value in metadata_map.values()):
            raise Blocked("evidence_digest_metadata")
    return manifest


def validate_baseline_resources(
    containers: list[dict], networks: list[dict], run_id: str, topology: dict[str, str]
) -> list[str]:
    if len(containers) != 2:
        raise Blocked("baseline_container_count")
    found_services: set[str] = set()
    ids: list[str] = []
    for container in containers:
        labels = container.get("labels")
        service = labels.get("com.docker.compose.service") if isinstance(labels, dict) else None
        if (labels.get("com.docker.compose.project") != run_id or service not in EXPECTED_SERVICES
                or container.get("name") != f"/{run_id}-{service}-1" or service in found_services):
            raise Blocked("baseline_container_identity")
        if not re.fullmatch(r"[a-f0-9]{64}", str(container.get("id", ""))):
            raise Blocked("baseline_container_id")
        found_services.add(service)
        ids.append(container["id"])
        if container.get("network_names") != [f"{run_id}_{EXPECTED_NETWORK}"]:
            raise Blocked("baseline_container_attachments")
        if container.get("privileged") is not False or container.get("cap_add") not in ([], None):
            raise Blocked("baseline_container_privilege")
        if (container.get("port_bindings") not in ({}, None)
                or container.get("pid_mode") not in ("", None)
                or container.get("ipc_mode") not in ("", "private", None)
                or container.get("userns_mode") not in ("", "private", None)):
            raise Blocked("baseline_container_host_access")
        if container.get("readonly_rootfs") is not True or container.get("user") != "65534:65534":
            raise Blocked("baseline_container_runtime_identity")
        if container.get("cap_drop") != ["ALL"] or container.get("security_opt") != ["no-new-privileges:true"]:
            raise Blocked("baseline_container_security_options")
        if container.get("network_mode") != f"{run_id}_n8n_egress" or container.get("state") != "running":
            raise Blocked("baseline_container_state")
        if container.get("mounts") != container.get("expected_mounts"):
            raise Blocked("baseline_container_mounts")
        expected_ip = topology["n8n_ip"] if service == "baseline-n8n" else topology["api_ip"]
        if container.get("network_ips") != {f"{run_id}_n8n_egress": expected_ip}:
            raise Blocked("baseline_container_ip")
        if container.get("image_tag") != "python:3.12-slim":
            raise Blocked("baseline_image_tag")
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", str(container.get("image_id", ""))):
            raise Blocked("baseline_image_identity")
    if found_services != EXPECTED_SERVICES or len(networks) != 1:
        raise Blocked("baseline_topology")
    network = networks[0]
    if (network.get("id") == "" or network.get("name") != f"{run_id}_{EXPECTED_NETWORK}"
            or network.get("project") != run_id or network.get("logical") != EXPECTED_NETWORK
            or network.get("driver") != "bridge" or network.get("internal") is not True
            or network.get("ipv6") is not False or network.get("bridge") != f"r7{run_id.removeprefix('n8n-r7-host-')}"
            or network.get("subnets") != [topology["subnet"]]
            or set(network.get("endpoint_container_ids", [])) != set(ids)):
        raise Blocked("baseline_network_identity")
    if not re.fullmatch(r"[a-f0-9]{64}", str(network.get("id", ""))):
        raise Blocked("baseline_network_id")
    return sorted(ids)


def validate_network_endpoints(network: dict, containers: list[dict], run_id: str) -> None:
    actual = network.get("endpoints")
    if not isinstance(actual, dict):
        raise Blocked("network_endpoint_shape")
    expected = {}
    for container in containers:
        endpoint = (container.get("network_details") or {}).get(f"{run_id}_n8n_egress")
        if not isinstance(endpoint, dict):
            raise Blocked("container_endpoint_missing")
        expected[container["id"]] = {
            "name": container["name"].lstrip("/"),
            "endpoint_id": endpoint.get("EndpointID"),
            "ipv4": endpoint.get("IPAddress"),
        }
    if set(actual) != set(expected):
        raise Blocked("network_endpoint_set_mismatch")
    for container_id, expected_endpoint in expected.items():
        row = actual.get(container_id)
        if not isinstance(row, dict):
            raise Blocked("network_endpoint_shape")
        observed = {
            "name": str(row.get("Name", "")).lstrip("/"),
            "endpoint_id": row.get("EndpointID"),
            "ipv4": str(row.get("IPv4Address", "")).split("/", 1)[0],
        }
        if observed != expected_endpoint:
            raise Blocked("network_endpoint_identity_mismatch")


def validate_root_evidence(run_dir: Path, run_id: str, read_fixed: callable, stat_path: callable, digest_path: callable) -> dict:
    if run_dir != ROOT / run_id:
        raise Blocked("evidence_path")
    metadata = stat_path(run_dir)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise Blocked("evidence_directory_permissions")
    records: dict[str, bytes] = {}
    for filename in EVIDENCE_FILES:
        path = run_dir / filename
        info = stat_path(path)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise Blocked("evidence_file_permissions")
        records[filename] = read_fixed(path)
    # Deliberately do not open, hash, parse, or print test.env. Only its fixed
    # name and digest format in the manifest are checked in this collector.
    manifest = validate_manifest(json.loads(records["manifest.json"]), run_id)
    for filename, metadata in {**manifest["snapshots"], **manifest["docker_inventory"]}.items():
        if _digest_bytes(records[filename]) != metadata["sha256"]:
            raise Blocked("evidence_digest_mismatch")
    try:
        recovery_state.validate_pre_run_inventory(
            records["containers.before"].decode("utf-8"), records["networks.before"].decode("utf-8"),
            run_id, manifest["bridge"],
        )
    except (ValueError, UnicodeDecodeError):
        raise Blocked("pre_run_inventory_invalid") from None
    env_info = stat_path(run_dir / "test.env")
    if not stat.S_ISREG(env_info.st_mode) or env_info.st_uid != 0 or stat.S_IMODE(env_info.st_mode) != 0o600:
        raise Blocked("environment_file_permissions")
    if digest_path(run_dir / "test.env") != manifest["env"]["sha256"]:
        raise Blocked("environment_digest_mismatch")
    return manifest


def atomic_report(report: dict, output_dir: Path = Path("/tmp")) -> Path:
    output_dir = output_dir.resolve(strict=True)
    descriptor, temporary = tempfile.mkstemp(prefix="baia-r7-candidate-", suffix=".tmp", dir=output_dir)
    path = Path(temporary)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(report, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        final = path.with_suffix(".json")
        os.replace(path, final)
        return final
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _read_fixed_root_file(path: Path) -> bytes:
    # Fixed paths and a single approved privileged read primitive only.
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "/usr/bin/cat", str(path)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    return result.stdout


def _stat_fixed_root_file(path: Path):
    if path.parent != ROOT and path.parent.parent != ROOT:
        raise Blocked("evidence_path")
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "/usr/bin/stat", "-c", "%f|%u|%a|%i", "--", str(path)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10,
    )
    fields = result.stdout.strip().split("|")
    if len(fields) != 4 or not all(re.fullmatch(r"[0-9a-fA-F]+", value) for value in fields):
        raise Blocked("evidence_metadata_unavailable")
    return type("Metadata", (), {
        "st_mode": int(fields[0], 16), "st_uid": int(fields[1]),
        "st_ino": int(fields[3]),
    })()


def _digest_fixed_root_file(path: Path) -> str:
    if path != ROOT / path.parent.name / "test.env" or not RUN_RE.fullmatch(path.parent.name):
        raise Blocked("environment_path")
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "/usr/bin/sha256sum", "--", str(path)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10,
    )
    match = re.fullmatch(r"([a-f0-9]{64})\s+.*\n?", result.stdout)
    if not match:
        raise Blocked("environment_digest_unavailable")
    return match.group(1)


def _run_readonly(command: list[str]) -> str:
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10)
    return result.stdout.strip()


def _read_socket_listeners() -> str:
    """Read socket ownership with a fixed privileged command, keeping Python unprivileged."""
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/ss", "-lxnp"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=10,
        )
    except OSError:
        raise Blocked("owner_command_os_error") from None
    except subprocess.CalledProcessError:
        raise Blocked("owner_command_nonzero_exit") from None
    except subprocess.TimeoutExpired:
        raise Blocked("owner_command_timeout") from None
    if not isinstance(result.stdout, str):
        raise Blocked("owner_command_invalid_stdout")
    return result.stdout


def _candidate_id_set(output: str, code: str) -> set[str]:
    rows = output.splitlines()
    if (not rows or any(not re.fullmatch(r"[a-f0-9]{64}", item) for item in rows)
            or len(set(rows)) != len(rows)):
        raise Blocked(code)
    return set(rows)


def collect_validated_resources(run_id: str, manifest: dict, runner=_run_readonly) -> list[str]:
    """Inspect only selected non-environment fields; return IDs after validation."""
    project = run_id
    label_ids = _candidate_id_set(runner([
        "docker", "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}",
    ]), "baseline_container_candidates")
    name_ids = _candidate_id_set(runner([
        "docker", "ps", "-aq", "--no-trunc", "--filter", f"name={project}-",
    ]), "baseline_container_candidates")
    if (not label_ids or not name_ids or not name_ids.issubset(label_ids)
            or len(label_ids) != 2 or any(not re.fullmatch(r"[a-f0-9]{64}", value) for value in label_ids)):
        raise Blocked("baseline_container_candidates")
    candidate_ids = sorted(label_ids)
    container_format = (
        '{{.Id}}|{{.Name}}|{{index .Config.Labels "com.docker.compose.project"}}|'
        '{{index .Config.Labels "com.docker.compose.service"}}|{{json .NetworkSettings.Networks}}|'
        '{{json .Mounts}}|{{.HostConfig.Privileged}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.CapDrop}}|'
        '{{json .HostConfig.PortBindings}}|{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|'
        '{{.HostConfig.UsernsMode}}|{{.HostConfig.NetworkMode}}|'
        '{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.SecurityOpt}}|{{.Config.User}}|{{.Image}}|'
        '{{.Config.Image}}|{{.State.Status}}'
    )
    containers = []
    source_dir = Path(__file__).resolve().parent
    for identifier in candidate_ids:
        output = runner(["docker", "inspect", "--format", container_format, identifier])
        fields = output.split("|", 19)
        if len(fields) != 20:
            raise Blocked("container_inspect_shape")
        (actual_id, name, owner, service, network_raw, mounts_raw, privileged, cap_add_raw,
         cap_drop_raw, ports_raw, pid_mode, ipc_mode, userns_mode, network_mode, readonly, security_raw, user,
         image_id, image_tag, state) = fields
        if actual_id != identifier:
            raise Blocked("container_inspect_identity")
        try:
            network_map = json.loads(network_raw)
            mounts_data = json.loads(mounts_raw)
            cap_add, cap_drop = json.loads(cap_add_raw), json.loads(cap_drop_raw)
            ports, security = json.loads(ports_raw), json.loads(security_raw)
        except (ValueError, TypeError):
            raise Blocked("container_inspect_fields") from None
        mount_specs = {
            "baseline-n8n": {("mock_n8n.py", "/app/mock_n8n.py"), ("firewall_probe.py", "/app/firewall_probe.py")},
            "baseline-api-egress-probe": {("firewall_probe.py", "/app/firewall_probe.py")},
        }
        if service not in mount_specs or not isinstance(mounts_data, list):
            raise Blocked("container_mount_shape")
        expected_mounts = sorted([
            {"type": "bind", "source": str(source_dir / source), "target": target, "rw": False}
            for source, target in mount_specs[service]
        ], key=lambda item: item["target"])
        mounts = []
        for item in mounts_data:
            if not isinstance(item, dict):
                raise Blocked("container_mount_shape")
            mounts.append({"type": item.get("Type"), "source": item.get("Source"), "target": item.get("Destination"), "rw": item.get("RW")})
        network_ips = {}
        if isinstance(network_map, dict):
            for network_name, item in network_map.items():
                if not isinstance(item, dict):
                    raise Blocked("container_network_shape")
                network_ips[network_name] = item.get("IPAddress")
        containers.append({
            "id": actual_id, "name": name, "labels": {"com.docker.compose.project": owner, "com.docker.compose.service": service},
            "network_names": list(network_ips), "network_ips": network_ips,
            "mounts": sorted(mounts, key=lambda item: str(item.get("target"))), "expected_mounts": expected_mounts,
            "privileged": privileged == "true", "cap_add": cap_add, "cap_drop": cap_drop,
            "port_bindings": ports, "pid_mode": pid_mode, "ipc_mode": ipc_mode,
            "userns_mode": userns_mode, "network_mode": network_mode,
            "readonly_rootfs": readonly == "true", "security_opt": security, "user": user,
            "image_id": image_id, "image_tag": image_tag, "state": state,
            "network_details": network_map,
        })
    network_label_ids = _candidate_id_set(runner([
        "docker", "network", "ls", "-q", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}",
    ]), "baseline_network_candidates")
    network_name_ids = _candidate_id_set(runner([
        "docker", "network", "ls", "-q", "--no-trunc", "--filter", f"name={project}_",
    ]), "baseline_network_candidates")
    if (not network_label_ids or not network_name_ids or not network_name_ids.issubset(network_label_ids)
            or len(network_label_ids) != 1
            or any(not re.fullmatch(r"[a-f0-9]{64}", value) for value in network_label_ids)):
        raise Blocked("baseline_network_candidates")
    network_id_candidate = next(iter(network_label_ids))
    network_format = (
        '{{.Id}}|{{.Name}}|{{index .Labels "com.docker.compose.project"}}|'
        '{{index .Labels "com.docker.compose.network"}}|{{.Driver}}|{{.Internal}}|{{.EnableIPv6}}|'
        '{{index .Options "com.docker.network.bridge.name"}}|{{json .IPAM.Config}}|{{json .Containers}}'
    )
    fields = runner(["docker", "network", "inspect", "--format", network_format, network_id_candidate]).split("|", 9)
    if len(fields) != 10:
        raise Blocked("network_inspect_shape")
    network_id, name, owner, logical, driver, internal, ipv6, bridge, ipam_raw, endpoints_raw = fields
    if network_id != network_id_candidate:
        raise Blocked("network_inspect_identity")
    try:
        ipam, endpoints = json.loads(ipam_raw), json.loads(endpoints_raw)
    except (ValueError, TypeError):
        raise Blocked("network_inspect_fields") from None
    endpoint_ids = list(endpoints) if isinstance(endpoints, dict) else []
    subnets = [item.get("Subnet") for item in ipam if isinstance(item, dict)] if isinstance(ipam, list) else []
    networks = [{
        "id": network_id, "name": name, "project": owner, "logical": logical,
        "driver": driver, "internal": internal == "true", "ipv6": ipv6 == "true",
        "bridge": bridge, "subnets": subnets, "endpoint_container_ids": endpoint_ids,
        "endpoints": endpoints,
    }]
    topology = recovery_state.validate_pinned_topology(
        manifest["api_ip"], manifest["n8n_ip"], manifest["subnet"]
    )
    validated_ids = validate_baseline_resources(containers, networks, run_id, topology)
    validate_network_endpoints(networks[0], containers, run_id)
    attestation = manifest["resource_attestations"].get("baseline")
    expected_container_records = []
    for item in containers:
        attachments = {}
        for network_name, endpoint in item["network_details"].items():
            attachments[network_name.removeprefix(run_id + "_")] = {
                "endpoint_id": endpoint.get("EndpointID"), "ipv4": endpoint.get("IPAddress"),
            }
        expected_container_records.append({
            "id": item["id"], "name": item["name"].lstrip("/"),
            "service": item["labels"]["com.docker.compose.service"], "attachments": attachments,
        })
    expected_network_endpoints = []
    for item in expected_container_records:
        attachment = item["attachments"]["n8n_egress"]
        expected_network_endpoints.append({
            "container_id": item["id"], "name": item["name"], "ipv4": attachment["ipv4"],
        })
    expected_network_records = [{
        "id": network_id, "name": name, "logical": logical,
        "project_label": owner, "logical_label": logical,
        "bridge_name": bridge, "subnets": subnets, "ipv6_enabled": ipv6 == "true",
        "endpoints": sorted(expected_network_endpoints, key=lambda item: item["container_id"]),
    }]
    if (not isinstance(attestation, dict)
            or attestation.get("profile") != "baseline"
            or sorted(attestation.get("containers", []), key=lambda item: item.get("id", ""))
               != sorted(expected_container_records, key=lambda item: item["id"])
            or attestation.get("networks") != expected_network_records):
        raise Blocked("baseline_resource_attestation_mismatch")
    return {"container_ids": validated_ids, "network_id": network_id}


def _safe_blocked(
    code: str = "preflight_or_evidence_check",
    stage: str = "preflight",
    check: str = "internal",
) -> dict:
    if (not isinstance(stage, str) or stage not in BLOCKED_CHECKS
            or not isinstance(check, str) or check not in BLOCKED_CHECKS[stage]):
        stage, check = "preflight", "internal"
    return {
        "status": "CANDIDATE_PREFLIGHT_BLOCKED",
        "reason": code,
        "cleanup_authorized": False,
        "stage": stage,
        "check": check,
    }


def _emit_report(report: dict) -> Path:
    return atomic_report(report)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or not RUN_RE.fullmatch(args[0]):
        print(
            "CANDIDATE_PREFLIGHT_BLOCKED reason=run_id_format "
            "stage=preflight check=configuration cleanup_authorized=false"
        )
        return 2
    run_id = args[0]
    stage = "preflight"
    check = "internal"
    try:
        check = "configuration"
        if os.getuid() == 0 or os.geteuid() == 0 or os.getuid() != os.geteuid():
            raise Blocked("invoking_user_identity")
        if any(name.startswith("DOCKER_") for name in os.environ):
            raise Blocked("docker_environment_override")
        check = "tool_availability"
        try:
            context = _run_readonly(["docker", "context", "show"])
            endpoint = _run_readonly([
                "docker", "context", "inspect", context,
                "--format", "{{.Endpoints.docker.Host}}",
            ])
        except Exception:
            raise Blocked("tool_unavailable") from None
        check = "configuration"
        validate_identity(os.getuid(), os.geteuid(), dict(os.environ), context, endpoint)
        check = "listener_presence"
        try:
            socket_metadata = os.stat("/var/run/docker.sock")
        except OSError:
            raise Blocked("local_docker_socket_unavailable") from None
        if not stat.S_ISSOCK(socket_metadata.st_mode):
            raise Blocked("local_docker_socket_unavailable")

        stage = "evidence_collection"
        check = "owner_command"
        listeners = _read_socket_listeners()
        check = "owner_field"
        try:
            host_firewall_checks.validate_current_docker_socket(listeners, "/var/run/docker.sock", Path("/proc"))
        except ValueError as error:
            # Validator messages here are fixed, sanitized category codes. Do
            # not expose exception text from any other preflight operation.
            reason = str(error)
            if reason in {
                "dockerd_process_identity_mismatch",
                "dockerd_process_metadata_unavailable",
                "dockerd_process_identity_changed",
            }:
                check = "process_identity"
            elif reason in {
                "dockerd_namespace_invalid_owner",
                "dockerd_namespace_invalid_pid",
                "dockerd_namespace_invalid_name",
                "dockerd_namespace_invalid_path",
                "dockerd_namespace_mismatch:net",
                "dockerd_namespace_mismatch:pid",
                "dockerd_namespace_mismatch:user",
                "dockerd_namespace_mismatch:mnt",
                "dockerd_namespace_owner_metadata_unavailable:net",
                "dockerd_namespace_owner_metadata_unavailable:pid",
                "dockerd_namespace_owner_metadata_unavailable:user",
                "dockerd_namespace_owner_metadata_unavailable:mnt",
                "dockerd_namespace_reference_metadata_unavailable:net",
                "dockerd_namespace_reference_metadata_unavailable:pid",
                "dockerd_namespace_reference_metadata_unavailable:user",
                "dockerd_namespace_reference_metadata_unavailable:mnt",
            } or any(
                reason == f"dockerd_namespace_stat_{failure}:{namespace}"
                for namespace in host_firewall_checks.DOCKER_NAMESPACE_NAMES
                for failure in ("os_error", "nonzero_exit", "timeout", "invalid_output")
            ):
                check = "namespace_validation"
            elif reason == "listener_missing" or re.fullmatch(r"invalid_listener:[1-9][0-9]*", reason):
                check = "owner_field"
            else:
                check = "internal"
                reason = "preflight_or_evidence_check"
            raise Blocked(reason) from None

        check = "root_evidence"
        run_dir = ROOT / run_id
        manifest = validate_root_evidence(run_dir, run_id, _read_fixed_root_file,
                                          _stat_fixed_root_file, _digest_fixed_root_file)
        check = "socket_identity"
        if manifest["docker_socket_identity"] != f"{socket_metadata.st_dev}:{socket_metadata.st_ino}":
            raise Blocked("docker_socket_identity_changed")
        if socket_metadata.st_uid != 0:
            raise Blocked("docker_socket_owner")
        check = "docker_compose_versions"
        server_version = _run_readonly(["docker", "version", "--format", "{{.Server.Version}}"])
        compose_version = _run_readonly(["docker", "compose", "version"])
        if server_version != manifest["engine_version"] or compose_version != manifest["compose_version"]:
            raise Blocked("docker_version_mismatch")
        check = "security_options"
        security_options = json.loads(_run_readonly(["docker", "info", "--format", "{{json .SecurityOptions}}"] ))
        if not isinstance(security_options, list) or any("rootless" in str(value).casefold() for value in security_options):
            raise Blocked("docker_daemon_security_mode")
        check = "resource_inspection_attestation"
        resource_ids = collect_validated_resources(run_id, manifest)
        stage = "report"
        check = "report_construction"
        report = {
            "status": "CANDIDATE_PREFLIGHT_PASS",
            "run_id": run_id,
            "container_ids": resource_ids["container_ids"],
            "network_id": resource_ids["network_id"],
            "cleanup_authorized": False,
            "scope": "candidate_identification_only",
        }
        check = "report_write"
        try:
            report_path = _emit_report(report)
        except Exception:
            print("CANDIDATE_PREFLIGHT_BLOCKED reason=report_write_failed stage=report check=report_write report_saved=false cleanup_authorized=false")
            return 1
        print(f"CANDIDATE_PREFLIGHT_PASS containers=2 networks=1 cleanup_authorized=false report={report_path}")
        return 0
    except Blocked as error:
        blocked = _safe_blocked(str(error), stage, check)
        try:
            report_path = _emit_report(blocked)
        except Exception:
            print(
                f"CANDIDATE_PREFLIGHT_BLOCKED reason={blocked['reason']} "
                "stage=report check=report_write "
                "report_saved=false cleanup_authorized=false"
            )
            return 1
        print(
            f"CANDIDATE_PREFLIGHT_BLOCKED reason={blocked['reason']} "
            f"stage={blocked['stage']} check={blocked['check']} "
            f"report={report_path} cleanup_authorized=false"
        )
        return 1
    except Exception:
        # No exception text, command output, path, resource identity, or secret.
        blocked = _safe_blocked("preflight_or_evidence_check", stage, check)
        try:
            report_path = _emit_report(blocked)
        except Exception:
            print(
                "CANDIDATE_PREFLIGHT_BLOCKED reason=preflight_or_evidence_check "
                "stage=report check=report_write "
                "report_saved=false cleanup_authorized=false"
            )
            return 1
        print(
            f"CANDIDATE_PREFLIGHT_BLOCKED reason=preflight_or_evidence_check "
            f"stage={blocked['stage']} check={blocked['check']} "
            f"report={report_path} cleanup_authorized=false"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
