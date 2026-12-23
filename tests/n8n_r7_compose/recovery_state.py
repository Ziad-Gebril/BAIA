"""Durable, secret-free run metadata for the native-host validation handoff."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import sys
import tempfile
import calendar
import time

import host_firewall_checks

RUN_ID_RE = re.compile(r"^n8n-r7-host-[a-f0-9]{12}$")
MANIFEST_NAME = "manifest.json"
V4_NAME = "iptables.before"
V6_NAME = "ip6tables.before"
ENV_NAME = "test.env"
CONTAINERS_NAME = "containers.before"
NETWORKS_NAME = "networks.before"
FAILURE_NAME = "failure.json"
LATE_ATTESTATION_NAME = "late-attestation.json"
ENGINE_VERSION = "29.1.3"
FAILURE_STAGES = {"candidate_ipam"}
FAILURE_CATEGORIES = {"overlap", "invalid_inventory"}
PINNED_NETWORK_TOPOLOGIES = (
    ("172.30.240.10", "172.30.240.20", "172.30.240.0/24"),
    ("10.253.240.10", "10.253.240.20", "10.253.240.0/24"),
    ("10.253.241.10", "10.253.241.20", "10.253.241.0/24"),
    ("10.253.242.10", "10.253.242.20", "10.253.242.0/24"),
)


def validate_pinned_topology(api_ip: str, n8n_ip: str, subnet: str) -> dict[str, str]:
    candidate = (api_ip, n8n_ip, subnet)
    if candidate not in PINNED_NETWORK_TOPOLOGIES:
        raise ValueError("R7 network topology is not one of the pinned tuples")
    return {"api_ip": api_ip, "n8n_ip": n8n_ip, "subnet": subnet}


def topology_for_subnet(subnet: str) -> dict[str, str]:
    matches = [topology for topology in PINNED_NETWORK_TOPOLOGIES if topology[2] == subnet]
    if len(matches) != 1:
        raise ValueError("R7 subnet is not one of the pinned tuples")
    api_ip, n8n_ip, pinned_subnet = matches[0]
    return {"api_ip": api_ip, "n8n_ip": n8n_ip, "subnet": pinned_subnet}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temporary)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        _fsync_dir(path.parent)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def atomic_create(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically create a protected file without replacing existing state."""
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temporary)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp_path, path, follow_symlinks=False)
        temp_path.unlink()
        _fsync_dir(path.parent)
    except BaseException:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def create_root(root: Path, require_root: bool = True) -> None:
    base = root.parent
    if base.is_symlink() or root.is_symlink():
        raise ValueError("recovery state directories may not be symlinks")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.mkdir(mode=0o700, exist_ok=True)
    for directory in (base, root):
        metadata = directory.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or stat.S_IMODE(metadata.st_mode) != 0o700
            or (require_root and metadata.st_uid != 0)
        ):
            raise ValueError("recovery root permissions or ownership are unsafe")
    _fsync_dir(base.parent)
    _fsync_dir(base)


def create_run_dir(root: Path, run_id: str, require_root: bool = True) -> Path:
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError("invalid run identifier")
    if require_root and os.geteuid() != 0:
        raise ValueError("recovery state requires root")
    create_root(root, require_root)
    run_dir = root / run_id
    run_dir.mkdir(mode=0o700)
    os.chmod(run_dir, 0o700)
    _fsync_dir(root)
    return run_dir


def create_staging_dir(root: Path, run_id: str, require_root: bool = True) -> Path:
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError("invalid run identifier")
    if require_root and os.geteuid() != 0:
        raise ValueError("recovery state requires root")
    create_root(root, require_root)
    if (root / run_id).exists():
        raise ValueError("run identifier already has durable state")
    stage = root / f".{run_id}.stage-{secrets.token_hex(6)}"
    stage.mkdir(mode=0o700)
    _fsync_dir(root)
    return stage


def initialize_manifest(
    run_dir: Path,
    fields: dict[str, str],
    env_path: Path,
    baseline_v4: Path,
    baseline_v6: Path,
    containers_before: Path,
    networks_before: Path,
    require_root: bool = True,
) -> None:
    if require_root and os.geteuid() != 0:
        raise ValueError("recovery state requires root")
    run_stat = run_dir.stat(follow_symlinks=False)
    if not stat.S_ISDIR(run_stat.st_mode) or stat.S_IMODE(run_stat.st_mode) != 0o700 or (require_root and run_stat.st_uid != 0):
        raise ValueError("run directory must be mode 0700")
    if env_path.parent != run_dir or env_path.name != ENV_NAME:
        raise ValueError("test environment must be separate inside the run directory")
    env_stat = env_path.stat(follow_symlinks=False)
    if not stat.S_ISREG(env_stat.st_mode) or stat.S_IMODE(env_stat.st_mode) != 0o600 or (require_root and env_stat.st_uid != 0):
        raise ValueError("test environment must be mode 0600")
    manifest = {
        "schema": 2,
        **fields,
        "backend": "iptables",
        "policy_rules": host_firewall_checks.expected_policy_rules(
            fields["chain"], fields["bridge"], fields["api_ip"], fields["n8n_ip"]
        ),
        "status": "active",
        "env": {"path": ENV_NAME, "sha256": _sha256(env_path)},
        "snapshots": {
            V4_NAME: {"sha256": _sha256(baseline_v4)},
            V6_NAME: {"sha256": _sha256(baseline_v6)},
        },
        "docker_inventory": {
            CONTAINERS_NAME: {"sha256": _sha256(containers_before)},
            NETWORKS_NAME: {"sha256": _sha256(networks_before)},
        },
        "resource_attestations": {},
        "operations": {},
    }
    required = {
        "run_id", "project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet",
        "engine_version", "compose_version", "docker_context", "docker_socket_path", "docker_socket_identity",
    }
    if set(fields) != required or not RUN_ID_RE.fullmatch(fields["run_id"]):
        raise ValueError("run identity fields are incomplete or inconsistent")
    validate_pinned_topology(fields["api_ip"], fields["n8n_ip"], fields["subnet"])
    validate_pre_run_inventory(
        containers_before.read_text(), networks_before.read_text(), fields["project"], fields["bridge"]
    )
    # Explicit schema construction prevents any accidental key/value or extra
    # caller data from entering the durable manifest.
    atomic_write(run_dir / V4_NAME, baseline_v4.read_bytes(), 0o600)
    atomic_write(run_dir / V6_NAME, baseline_v6.read_bytes(), 0o600)
    atomic_write(run_dir / CONTAINERS_NAME, containers_before.read_bytes(), 0o600)
    atomic_write(run_dir / NETWORKS_NAME, networks_before.read_bytes(), 0o600)
    atomic_write(run_dir / MANIFEST_NAME, (json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o600)
    _fsync_dir(run_dir)


def publish_staging_dir(stage: Path, root: Path, run_id: str, require_root: bool = True) -> Path:
    if require_root and os.geteuid() != 0:
        raise ValueError("recovery state requires root")
    if stage.parent != root or not re.fullmatch(rf"\.{re.escape(run_id)}\.stage-[a-f0-9]{{12}}", stage.name):
        raise ValueError("staging directory identity is invalid")
    destination = root / run_id
    if destination.exists():
        raise ValueError("run identifier already has durable state")
    stage_metadata = stage.stat(follow_symlinks=False)
    if not stat.S_ISDIR(stage_metadata.st_mode) or stage_metadata.st_uid != (0 if require_root else os.geteuid()) or stat.S_IMODE(stage_metadata.st_mode) != 0o700:
        raise ValueError("staging directory ownership or mode is unsafe")
    manifest = json.loads((stage / MANIFEST_NAME).read_text())
    if manifest.get("run_id") != run_id:
        raise ValueError("staging manifest identity mismatch")
    for name in (MANIFEST_NAME, ENV_NAME, V4_NAME, V6_NAME, CONTAINERS_NAME, NETWORKS_NAME):
        _secure_file(stage / name, 0 if require_root else os.geteuid())
    if _sha256(stage / ENV_NAME) != manifest["env"]["sha256"]:
        raise ValueError("staging environment digest mismatch")
    for name in (V4_NAME, V6_NAME):
        if _sha256(stage / name) != manifest["snapshots"][name]["sha256"]:
            raise ValueError("staging snapshot digest mismatch")
    for name in (CONTAINERS_NAME, NETWORKS_NAME):
        if _sha256(stage / name) != manifest["docker_inventory"][name]["sha256"]:
            raise ValueError("staging Docker inventory digest mismatch")
    os.rename(stage, destination)
    _fsync_dir(root)
    return destination


def _secure_file(path: Path, expected_uid: int) -> None:
    metadata = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != expected_uid or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise ValueError("recovery file ownership or mode is unsafe")


def load_manifest(run_dir: Path, run_id: str, expected_uid: int = 0, verify_env: bool = True) -> dict:
    if not RUN_ID_RE.fullmatch(run_id) or run_dir.name != run_id:
        raise ValueError("run identifier does not match recovery directory")
    directory_stat = run_dir.stat(follow_symlinks=False)
    if not stat.S_ISDIR(directory_stat.st_mode) or directory_stat.st_uid != expected_uid or stat.S_IMODE(directory_stat.st_mode) != 0o700:
        raise ValueError("recovery directory ownership or mode is unsafe")
    recovery_root = run_dir.parent
    recovery_base = recovery_root.parent
    for directory in (recovery_base, recovery_root):
        metadata = directory.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise ValueError("recovery root ownership or mode is unsafe")
    manifest_path = run_dir / MANIFEST_NAME
    _secure_file(manifest_path, expected_uid)
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema") != 2 or manifest.get("run_id") != run_id or manifest.get("status") != "active":
        raise ValueError("recovery manifest identity or status is invalid")
    expected_keys = {
        "schema", "run_id", "project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet",
        "engine_version", "compose_version", "docker_context", "docker_socket_path", "docker_socket_identity",
        "backend", "policy_rules", "status", "env", "snapshots", "docker_inventory", "resource_attestations", "operations",
    }
    if set(manifest) != expected_keys:
        raise ValueError("recovery manifest fields are incomplete or unexpected")
    if manifest.get("backend") != "iptables":
        raise ValueError("recovery manifest backend is unsupported")
    identity_keys = (
        "project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet", "engine_version", "compose_version",
        "docker_context", "docker_socket_path", "docker_socket_identity",
    )
    if any(not isinstance(manifest.get(key), str) for key in identity_keys):
        raise ValueError("recovery identity fields are malformed")
    try:
        validate_pinned_topology(manifest.get("api_ip"), manifest.get("n8n_ip"), manifest.get("subnet"))
    except ValueError:
        raise ValueError("recovery run identity or topology does not match this harness") from None
    if (
        manifest.get("project") != run_id
        or manifest.get("network") != f"{run_id}_n8n_egress"
        or manifest.get("bridge") != f"r7{run_id.removeprefix('n8n-r7-host-')}"
        or manifest.get("chain") != f"BR7_{run_id.removeprefix('n8n-r7-host-').upper()}"
        or manifest.get("engine_version") != ENGINE_VERSION
        or not manifest.get("compose_version")
        or manifest.get("docker_socket_path") not in {"/run/docker.sock", "/var/run/docker.sock"}
        or not re.fullmatch(r"[0-9]+:[0-9]+", manifest.get("docker_socket_identity", ""))
    ):
        raise ValueError("recovery run identity or topology does not match this harness")
    expected_policy = host_firewall_checks.expected_policy_rules(
        manifest["chain"], manifest["bridge"], manifest["api_ip"], manifest["n8n_ip"]
    )
    if manifest.get("policy_rules") != expected_policy:
        raise ValueError("recovery policy fingerprint differs from this harness")
    env_meta = manifest.get("env")
    if not isinstance(env_meta, dict) or set(env_meta) != {"path", "sha256"} or env_meta.get("path") != ENV_NAME:
        raise ValueError("recovery environment reference is invalid")
    if not re.fullmatch(r"[a-f0-9]{64}", str(env_meta.get("sha256", ""))):
        raise ValueError("recovery environment digest is malformed")
    env_path = run_dir / ENV_NAME
    _secure_file(env_path, expected_uid)
    if verify_env and _sha256(env_path) != env_meta.get("sha256"):
        raise ValueError("recovery environment digest mismatch")
    snapshots = manifest.get("snapshots")
    if not isinstance(snapshots, dict) or set(snapshots) != {V4_NAME, V6_NAME}:
        raise ValueError("baseline snapshot metadata is incomplete")
    for name, metadata in snapshots.items():
        if not isinstance(metadata, dict) or set(metadata) != {"sha256"} or not re.fullmatch(r"[a-f0-9]{64}", str(metadata.get("sha256", ""))):
            raise ValueError("baseline snapshot digest metadata is malformed")
        path = run_dir / name
        _secure_file(path, expected_uid)
        if _sha256(path) != metadata.get("sha256"):
            raise ValueError("baseline snapshot digest mismatch")
    docker_inventory = manifest.get("docker_inventory")
    if not isinstance(docker_inventory, dict) or set(docker_inventory) != {CONTAINERS_NAME, NETWORKS_NAME}:
        raise ValueError("pre-run Docker inventory metadata is incomplete")
    for name, metadata in docker_inventory.items():
        if not isinstance(metadata, dict) or set(metadata) != {"sha256"} or not re.fullmatch(r"[a-f0-9]{64}", str(metadata.get("sha256", ""))):
            raise ValueError("pre-run Docker inventory digest metadata is malformed")
        path = run_dir / name
        _secure_file(path, expected_uid)
        if _sha256(path) != metadata.get("sha256"):
            raise ValueError("pre-run Docker inventory digest mismatch")
    attestations = manifest.get("resource_attestations")
    if not isinstance(attestations, dict) or set(attestations) - {"baseline", "full"}:
        raise ValueError("resource attestation metadata is malformed")
    if any(not isinstance(value, dict) for value in attestations.values()):
        raise ValueError("resource attestation entry is malformed")
    operations = manifest.get("operations")
    if not isinstance(operations, dict) or any(
        not re.fullmatch(r"[a-z0-9_-]{1,64}", name)
        or not isinstance(state, dict)
        or state.get("phase") not in {"intent", "complete"}
        or not isinstance(state.get("time_ns"), int)
        for name, state in operations.items()
    ):
        raise ValueError("recovery operation checkpoints are invalid")
    return manifest


def checkpoint(run_dir: Path, run_id: str, operation: str, phase: str, expected_uid: int = 0) -> None:
    if not re.fullmatch(r"[a-z0-9_-]{1,64}", operation) or phase not in {"intent", "complete"}:
        raise ValueError("invalid mutation checkpoint")
    manifest = load_manifest(run_dir, run_id, expected_uid)
    operations = manifest.get("operations")
    if not isinstance(operations, dict):
        raise ValueError("mutation checkpoint state is invalid")
    operations[operation] = {"phase": phase, "time_ns": time.time_ns()}
    atomic_write(run_dir / MANIFEST_NAME, (json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o600)


def record_failure_receipt(
    run_dir: Path, run_id: str, stage: str, category: str, evidence_sha256: str,
    expected_uid: int = 0, require_root: bool = True,
) -> None:
    if require_root and (os.geteuid() != 0 or expected_uid != 0):
        raise ValueError("failure receipt requires root ownership")
    if stage not in FAILURE_STAGES or category not in FAILURE_CATEGORIES:
        raise ValueError("failure receipt category is invalid")
    if not isinstance(evidence_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", evidence_sha256):
        raise ValueError("failure receipt digest is invalid")
    load_manifest(run_dir, run_id, expected_uid)
    receipt = {
        "schema": 1,
        "run_id": run_id,
        "stage": stage,
        "category": category,
        "evidence_sha256": evidence_sha256,
    }
    atomic_create(run_dir / FAILURE_NAME, (json.dumps(receipt, sort_keys=True) + "\n").encode(), 0o600)


def load_failure_receipt(run_dir: Path, run_id: str, expected_uid: int = 0) -> dict:
    if not RUN_ID_RE.fullmatch(run_id) or run_dir.name != run_id:
        raise ValueError("failure receipt run identifier is invalid")
    directory_stat = run_dir.stat(follow_symlinks=False)
    if not stat.S_ISDIR(directory_stat.st_mode) or directory_stat.st_uid != expected_uid or stat.S_IMODE(directory_stat.st_mode) != 0o700:
        raise ValueError("failure receipt directory ownership or mode is unsafe")
    path = run_dir / FAILURE_NAME
    _secure_file(path, expected_uid)
    receipt = json.loads(path.read_text())
    expected = {"schema", "run_id", "stage", "category", "evidence_sha256"}
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected
        or type(receipt.get("schema")) is not int
        or receipt.get("schema") != 1
        or receipt.get("run_id") != run_id
        or not isinstance(receipt.get("stage"), str)
        or receipt.get("stage") not in FAILURE_STAGES
        or not isinstance(receipt.get("category"), str)
        or receipt.get("category") not in FAILURE_CATEGORIES
        or not isinstance(receipt.get("evidence_sha256"), str)
        or not re.fullmatch(r"[a-f0-9]{64}", receipt["evidence_sha256"])
    ):
        raise ValueError("failure receipt is invalid")
    return receipt


def complete_run(run_dir: Path, run_id: str, expected_uid: int = 0) -> None:
    manifest = load_manifest(run_dir, run_id, expected_uid)
    failure_path = run_dir / FAILURE_NAME
    if failure_path.exists() or failure_path.is_symlink():
        load_failure_receipt(run_dir, run_id, expected_uid)
    receipt = {
        "schema": 1,
        "run_id": run_id,
        "status": "cleaned",
        "completed_ns": time.time_ns(),
        "engine_version": manifest["engine_version"],
        "compose_version": manifest["compose_version"],
        "docker_inventory": manifest["docker_inventory"],
        "resource_attestations": manifest["resource_attestations"],
    }
    atomic_write(run_dir / "completion.json", (json.dumps(receipt, sort_keys=True) + "\n").encode(), 0o600)
    for name in (MANIFEST_NAME, ENV_NAME, V4_NAME, V6_NAME):
        (run_dir / name).unlink()
    _fsync_dir(run_dir)


def validate_completion_receipt(run_dir: Path, run_id: str, expected_uid: int = 0) -> dict | None:
    """Validate a completion receipt and its retained inventory without changing files."""
    if not RUN_ID_RE.fullmatch(run_id) or run_dir.name != run_id:
        raise ValueError("completion receipt run identifier is invalid")
    receipt_path = run_dir / "completion.json"
    if not receipt_path.exists():
        return None
    metadata = run_dir.stat(follow_symlinks=False)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != expected_uid or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError("completion directory ownership or mode is unsafe")
    for directory in (run_dir.parent.parent, run_dir.parent):
        parent_stat = directory.stat(follow_symlinks=False)
        if not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid != expected_uid or stat.S_IMODE(parent_stat.st_mode) != 0o700:
            raise ValueError("completion root ownership or mode is unsafe")
    _secure_file(receipt_path, expected_uid)
    receipt = json.loads(receipt_path.read_text())
    expected = {"schema", "run_id", "status", "completed_ns", "engine_version", "compose_version", "docker_inventory", "resource_attestations"}
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected
        or type(receipt.get("schema")) is not int
        or receipt.get("schema") != 1
        or receipt.get("run_id") != run_id
        or receipt.get("status") != "cleaned"
        or type(receipt.get("completed_ns")) is not int
        or receipt.get("completed_ns") <= 0
    ):
        raise ValueError("completion receipt is invalid")
    docker_inventory = receipt.get("docker_inventory")
    if not isinstance(docker_inventory, dict) or set(docker_inventory) != {CONTAINERS_NAME, NETWORKS_NAME}:
        raise ValueError("completion Docker inventory metadata is invalid")
    for name, inventory_metadata in docker_inventory.items():
        if (not isinstance(inventory_metadata, dict) or set(inventory_metadata) != {"sha256"}
                or not isinstance(inventory_metadata.get("sha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", inventory_metadata["sha256"])):
            raise ValueError("completion Docker inventory digest is invalid")
        inventory_path = run_dir / name
        _secure_file(inventory_path, expected_uid)
        if _sha256(inventory_path) != inventory_metadata["sha256"]:
            raise ValueError("completion Docker inventory digest mismatch")
    attestations = receipt.get("resource_attestations")
    if not isinstance(attestations, dict) or set(attestations) - {"baseline", "full"}:
        raise ValueError("completion resource attestation is invalid")
    for name in (MANIFEST_NAME, ENV_NAME, V4_NAME, V6_NAME):
        path = run_dir / name
        if path.exists():
            _secure_file(path, expected_uid)
    return receipt


def finalize_receipt(run_dir: Path, run_id: str, expected_uid: int = 0) -> bool:
    receipt = validate_completion_receipt(run_dir, run_id, expected_uid)
    if receipt is None:
        return False
    for name in (MANIFEST_NAME, ENV_NAME, V4_NAME, V6_NAME):
        path = run_dir / name
        if path.exists():
            _secure_file(path, expected_uid)
            path.unlink()
    _fsync_dir(run_dir)
    return True


def validate_pre_run_inventory(containers_text: str, networks_text: str, project: str, bridge: str) -> None:
    expected_network_names = {f"{project}_{name}" for name in FULL_NETWORKS}
    seen_container_ids: set[str] = set()
    seen_container_names: set[str] = set()
    container_lines = containers_text.splitlines()
    network_lines = networks_text.splitlines()
    if any(not line for line in container_lines + network_lines):
        raise ValueError("pre-run Docker inventory contains a blank record")
    for line in container_lines:
        fields = line.split("|")
        if len(fields) != 3 or not all(fields[:2]) or fields[0] in seen_container_ids or fields[1] in seen_container_names:
            raise ValueError("pre-run container inventory is malformed or duplicated")
        container_id, name, project_label = fields
        if project_label == project or name.startswith(project + "-"):
            raise ValueError("run project container identity already exists")
        seen_container_ids.add(container_id)
        seen_container_names.add(name)

    seen_network_ids: set[str] = set()
    seen_network_names: set[str] = set()
    for line in network_lines:
        fields = line.split("|")
        if len(fields) != 5 or not fields[0] or not fields[1] or fields[0] in seen_network_ids or fields[1] in seen_network_names:
            raise ValueError("pre-run network inventory is malformed or duplicated")
        network_id, name, project_label, _logical_label, bridge_option = fields
        if (project_label == project or name.startswith(project + "_") or name in expected_network_names
                or bridge_option == bridge):
            raise ValueError("run project or expected network name already exists")
        seen_network_ids.add(network_id)
        seen_network_names.add(name)


def format_recovery_command(run_dir: Path, run_id: str, script_path: str, expected_uid: int = 0) -> str:
    manifest = load_manifest(run_dir, run_id, expected_uid)
    return "sudo env R7_VERIFIED_COMPOSE_VERSION=" + shlex.quote(manifest["compose_version"]) + " " + shlex.quote(script_path) + " --recover " + shlex.quote(run_id)


BASELINE_NETWORKS = {"n8n_egress"}
FULL_NETWORKS = {
    "gateway_n8n", "gateway_auth", "gateway_client", "n8n_egress", "api_egress", "w1_gateway",
}


def expected_network_labels(profile: str) -> dict[str, str]:
    if profile == "baseline":
        logical_names = BASELINE_NETWORKS
    elif profile == "full":
        logical_names = FULL_NETWORKS
    else:
        raise ValueError("recovery network profile is unsupported")
    return {name: name for name in logical_names}


def validate_project_inventory(
    containers: list[dict], networks: list[dict], project: str, profile: str, expected_network: str,
    require_complete: bool = False,
) -> None:
    allowed_services = {
        "n8n", "api", "gateway-auth", "gateway", "api-egress", "test-driver",
        "same-bridge-control", "baseline-n8n", "baseline-api-egress-probe",
    }
    container_ids: set[str] = set()
    for container in containers:
        labels = ((container.get("Config") or {}).get("Labels") or {})
        service = labels.get("com.docker.compose.service")
        name = str(container.get("Name", "")).lstrip("/")
        if (
            labels.get("com.docker.compose.project") != project
            or service not in allowed_services
            or not name.startswith(project + "-")
        ):
            raise ValueError("recovery found an unowned or unexpected project container")
        if isinstance(container.get("Id"), str):
            container_ids.add(container["Id"])
    expected_labels = expected_network_labels(profile)
    seen_networks: set[str] = set()
    for network in networks:
        labels = network.get("Labels") or {}
        name = network.get("Name")
        prefix = project + "_"
        logical_name = name[len(prefix):] if isinstance(name, str) and name.startswith(prefix) else ""
        if (logical_name not in expected_labels or logical_name in seen_networks
                or labels.get("com.docker.compose.project") != project
                or labels.get("com.docker.compose.network") != expected_labels.get(logical_name)):
            raise ValueError("recovery found an unowned or unexpected project network")
        endpoints = network.get("Containers") or {}
        if not isinstance(endpoints, dict) or any(endpoint_id not in container_ids for endpoint_id in endpoints):
            raise ValueError("recovery found a foreign or uninspected network endpoint")
        seen_networks.add(logical_name)
    # Cleanup/recovery permits known subsets after an interrupted Compose up.
    # A successful profile startup separately requires the complete topology.
    if require_complete and seen_networks != set(expected_labels):
        raise ValueError("recovery found an incomplete project network set")
    if "n8n_egress" in seen_networks and expected_network != f"{project}_n8n_egress":
        raise ValueError("recovery n8n network name does not match the run")


PROFILE_SERVICES = {
    "baseline": {
        "baseline-n8n": {"n8n_egress"},
        "baseline-api-egress-probe": {"n8n_egress"},
    },
    "full": {
        "n8n": {"gateway_n8n", "n8n_egress"},
        # Must mirror compose.yaml exactly (enforced by test_full_profile_services_match_compose_yaml):
        # api sits only behind api-egress; api-egress is the n8n_egress member at the pinned api_ip.
        "api": {"api_egress"},
        "gateway-auth": {"gateway_auth"},
        "gateway": {"gateway_n8n", "gateway_auth", "gateway_client", "w1_gateway"},
        "api-egress": {"n8n_egress", "api_egress", "w1_gateway"},
        "test-driver": {"gateway_client", "n8n_egress", "api_egress"},
        "same-bridge-control": {"n8n_egress"},
    },
}


def parse_container_inventory(text: str) -> list[dict]:
    containers = []
    seen_ids: set[str] = set()
    for line in text.splitlines():
        fields = line.split("|", 4)
        if len(fields) != 5 or not all(fields[:4]) or fields[0] in seen_ids:
            raise ValueError("sanitized container inspection record is malformed or duplicated")
        identifier, name, project_label, service, attachment_text = fields
        attachments = {}
        if attachment_text:
            for entry in attachment_text.rstrip(";").split(";"):
                values = entry.split("=", 2)
                if len(values) != 3 or not all(values) or values[0] in attachments:
                    raise ValueError("sanitized container attachment record is malformed")
                network_name, endpoint_id, ipv4 = values
                attachments[network_name] = {"EndpointID": endpoint_id, "IPAddress": ipv4}
        containers.append({
            "Id": identifier,
            "Name": name,
            "Config": {"Labels": {
                "com.docker.compose.project": project_label,
                "com.docker.compose.service": service,
            }},
            "NetworkSettings": {"Networks": attachments},
        })
        seen_ids.add(identifier)
    return containers


def parse_network_inventory(text: str) -> list[dict]:
    networks = []
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    for line in text.splitlines():
        fields = line.split("|", 7)
        if len(fields) != 8 or not fields[0] or not fields[1] or fields[0] in seen_ids or fields[1] in seen_names:
            raise ValueError("sanitized network inspection record is malformed or duplicated")
        identifier, name, project_label, logical_label, bridge, subnets_text, ipv6_text, endpoints_text = fields
        if ipv6_text not in {"true", "false"}:
            raise ValueError("sanitized network IPv6 state is malformed")
        endpoints = {}
        if endpoints_text:
            for entry in endpoints_text.rstrip(";").split(";"):
                endpoint_fields = entry.split("=", 3)
                if len(endpoint_fields) != 4 or not all(endpoint_fields) or endpoint_fields[0] in endpoints:
                    raise ValueError("sanitized network endpoint record is malformed")
                endpoint_id, endpoint_name, endpoint_token, ipv4 = endpoint_fields
                endpoints[endpoint_id] = {
                    "Name": endpoint_name,
                    "EndpointID": endpoint_token,
                    "IPv4Address": ipv4,
                }
        networks.append({
            "Id": identifier,
            "Name": name,
            "Labels": {
                "com.docker.compose.project": project_label,
                "com.docker.compose.network": logical_label,
            },
            "Options": {"com.docker.network.bridge.name": bridge} if bridge else {},
            "IPAM": {"Config": [{"Subnet": subnet} for subnet in subnets_text.rstrip(";").split(";") if subnet]},
            "EnableIPv6": ipv6_text == "true",
            "Containers": endpoints,
        })
        seen_ids.add(identifier)
        seen_names.add(name)
    return networks


def build_resource_attestation(
    containers: list[dict], networks: list[dict], project: str, profile: str,
    expected_network: str, bridge: str, subnet: str,
) -> dict:
    expected_services = PROFILE_SERVICES.get(profile)
    if expected_services is None:
        raise ValueError("resource attestation profile is unsupported")
    topology = topology_for_subnet(subnet)
    expected_logicals = set().union(*expected_services.values())
    validate_project_inventory(containers, networks, project, profile, expected_network, require_complete=True)
    if len(containers) != len(expected_services):
        raise ValueError("resource attestation container count is incomplete")

    by_id: dict[str, dict] = {}
    service_records: dict[str, dict] = {}
    for item in containers:
        labels = ((item.get("Config") or {}).get("Labels") or {})
        service = labels.get("com.docker.compose.service")
        identifier = item.get("Id")
        name = str(item.get("Name", "")).lstrip("/")
        expected_name = f"{project}-{service}-1"
        network_map = ((item.get("NetworkSettings") or {}).get("Networks") or {})
        expected_attachments = expected_services.get(service)
        if (
            service not in expected_services or not isinstance(identifier, str) or not identifier
            or identifier in by_id or name != expected_name or not isinstance(network_map, dict)
        ):
            raise ValueError("resource attestation found an unexpected container identity")
        attachments: dict[str, dict[str, str]] = {}
        for network_name, endpoint in network_map.items():
            prefix = project + "_"
            logical = network_name[len(prefix):] if isinstance(network_name, str) and network_name.startswith(prefix) else ""
            if logical not in expected_logicals or logical in attachments or not isinstance(endpoint, dict):
                raise ValueError("resource attestation found an unexpected container network attachment")
            endpoint_id = endpoint.get("EndpointID")
            ipv4 = endpoint.get("IPAddress")
            if not isinstance(endpoint_id, str) or not endpoint_id or not isinstance(ipv4, str) or not ipv4:
                raise ValueError("resource attestation endpoint identity is incomplete")
            attachments[logical] = {"endpoint_id": endpoint_id, "ipv4": ipv4}
        if set(attachments) != expected_attachments:
            raise ValueError("resource attestation container attachments do not match the profile")
        expected_ip = None
        if profile == "baseline":
            expected_ip = {
                "baseline-n8n": topology["n8n_ip"],
                "baseline-api-egress-probe": topology["api_ip"],
            }.get(service)
        elif service == "n8n":
            expected_ip = topology["n8n_ip"]
        elif service == "api-egress":
            expected_ip = topology["api_ip"]
        if expected_ip is not None and attachments.get("n8n_egress", {}).get("ipv4") != expected_ip:
            raise ValueError("resource attestation endpoint address does not match the pinned topology")
        record = {"id": identifier, "name": name, "service": service, "attachments": attachments}
        by_id[identifier] = record
        service_records[service] = record

    if set(service_records) != set(expected_services):
        raise ValueError("resource attestation service set does not match the profile")

    expected_network = f"{project}_n8n_egress"
    validate_project_network(networks, project, expected_network, bridge, subnet)
    network_records: list[dict] = []
    seen_logicals: set[str] = set()
    for item in networks:
        labels = item.get("Labels") or {}
        network_name = item.get("Name")
        logical = network_name[len(project) + 1:] if isinstance(network_name, str) and network_name.startswith(project + "_") else ""
        identifier = item.get("Id") or item.get("ID")
        if logical not in expected_logicals or logical in seen_logicals or not isinstance(identifier, str) or not identifier:
            raise ValueError("resource attestation found an unexpected network identity")
        endpoint_map = item.get("Containers") or {}
        expected_endpoint_ids = {container_id for container_id, record in by_id.items() if logical in record["attachments"]}
        if not isinstance(endpoint_map, dict) or set(endpoint_map) != expected_endpoint_ids:
            raise ValueError("resource attestation network endpoint set does not match containers")
        endpoints = []
        for endpoint_id in sorted(endpoint_map):
            endpoint = endpoint_map[endpoint_id]
            container_record = by_id[endpoint_id]
            expected_attachment = container_record["attachments"][logical]
            endpoint_name = str(endpoint.get("Name", "")).lstrip("/")
            endpoint_ipv4 = str(endpoint.get("IPv4Address", "")).split("/", 1)[0]
            if (
                endpoint_name != container_record["name"]
                or endpoint_ipv4 != expected_attachment["ipv4"]
                or endpoint.get("EndpointID") != expected_attachment["endpoint_id"]
            ):
                raise ValueError("resource attestation network endpoint identity drifted")
            endpoints.append({"container_id": endpoint_id, "name": endpoint_name, "ipv4": endpoint_ipv4})
        config = ((item.get("IPAM") or {}).get("Config") or [])
        record = {
            "id": identifier,
            "name": network_name,
            "logical": logical,
            "project_label": labels.get("com.docker.compose.project"),
            "logical_label": labels.get("com.docker.compose.network"),
            "bridge_name": (item.get("Options") or {}).get("com.docker.network.bridge.name", ""),
            "subnets": sorted(str(row.get("Subnet", "")) for row in config),
            "ipv6_enabled": bool(item.get("EnableIPv6", False)),
            "endpoints": endpoints,
        }
        network_records.append(record)
        seen_logicals.add(logical)
    if seen_logicals != expected_logicals:
        raise ValueError("resource attestation network set does not match the profile")

    return {
        "profile": profile,
        "containers": [service_records[service] for service in sorted(service_records)],
        "networks": sorted(network_records, key=lambda record: record["logical"]),
    }


def record_resource_attestation(
    run_dir: Path, run_id: str, profile: str, containers: list[dict], networks: list[dict],
    bridge: str, subnet: str, expected_uid: int = 0,
) -> dict:
    manifest = load_manifest(run_dir, run_id, expected_uid)
    if bridge != manifest["bridge"] or subnet != manifest["subnet"]:
        raise ValueError("resource attestation topology differs from the run manifest")
    operation_name = "compose_baseline_up" if profile == "baseline" else "compose_full_up"
    operation = manifest["operations"].get(operation_name)
    if not isinstance(operation, dict) or operation.get("phase") != "complete":
        raise ValueError("profile startup must complete before resource attestation")
    attestation = build_resource_attestation(
        containers, networks, run_id, profile, manifest["network"], bridge, subnet
    )
    attestations = manifest["resource_attestations"]
    attestations[profile] = attestation
    atomic_write(run_dir / MANIFEST_NAME, (json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o600)
    return attestation


def verify_resource_attestation(
    run_dir: Path, run_id: str, profile: str, containers: list[dict], networks: list[dict],
    bridge: str, subnet: str, expected_uid: int = 0,
) -> None:
    manifest = load_manifest(run_dir, run_id, expected_uid)
    if bridge != manifest["bridge"] or subnet != manifest["subnet"]:
        raise ValueError("resource attestation topology differs from the run manifest")
    operation_name = "compose_baseline_up" if profile == "baseline" else "compose_full_up"
    operation = manifest["operations"].get(operation_name)
    if not isinstance(operation, dict) or operation.get("phase") != "complete":
        raise ValueError("profile startup is not verified for resource cleanup")
    attestation = manifest["resource_attestations"].get(profile)
    if not isinstance(attestation, dict):
        raise ValueError("exact resource attestation is missing for this profile")
    current = build_resource_attestation(
        containers, networks, run_id, profile, manifest["network"], bridge, subnet
    )
    if current != attestation:
        raise ValueError("exact resource attestation does not match current inventory")


# --- Late attestation ------------------------------------------------------
# A run whose full-profile attestation could not be recorded (the original
# PROFILE_SERVICES table had api/api-egress swapped) is left blocked: recovery
# refuses to remove resources it never attested. This records that attestation
# after the fact, only when the live resources provably are the ones this run
# created, and always alongside a durable record that the validation FAILED.
# It never deletes, stops or changes any Docker resource or firewall rule.

LATE_ATTESTATION_FAILED_CHECK = "exact_resource_attestation_record"
LATE_ATTESTATION_CLEANUP_CHECK = "exact_resource_attestation_mismatch"
LATE_ATTESTATION_POLICY_STATE = "5 true true"
# Any of these after compose_full_up means the run kept mutating resources, so
# the live state would no longer be the state compose_full_up produced.
LATE_ATTESTATION_FORBIDDEN_OPERATIONS = re.compile(
    r"^(gateway_auth_stop|gateway_auth_start|compose_down_before_recreate|compose_cleanup|"
    r"recovery_compose_down|firewall_jump_delete|firewall_delete_rule_[0-9]+|firewall_chain_delete)$"
)
_DOCKER_CREATED_RE = re.compile(
    r'^"?([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})'
    r'(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})"?$'
)


def parse_docker_created_ns(value: str) -> int:
    match = _DOCKER_CREATED_RE.fullmatch(value.strip())
    if match is None:
        raise ValueError("Docker creation timestamp is malformed")
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    seconds = calendar.timegm((int(year), int(month), int(day), int(hour), int(minute), int(second), 0, 0, 0))
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        seconds -= sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    return seconds * 1_000_000_000 + int((fraction or "0").ljust(9, "0"))


def parse_created_inventory(text: str) -> dict[tuple[str, str], int]:
    created: dict[tuple[str, str], int] = {}
    for line in text.splitlines():
        fields = line.split("|", 2)
        if len(fields) != 3 or fields[0] not in {"container", "network"} or not fields[1]:
            raise ValueError("creation-time record is malformed")
        key = (fields[0], fields[1])
        if key in created:
            raise ValueError("creation-time record is duplicated")
        created[key] = parse_docker_created_ns(fields[2])
    return created


def _attestation_sha256(attestation: dict) -> str:
    return hashlib.sha256(json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def plan_late_attestation(
    run_dir: Path, run_id: str, profile: str, containers: list[dict], networks: list[dict],
    bridge: str, subnet: str, created_text: str, policy_state: str, expected_uid: int = 0,
) -> tuple[dict, dict, dict]:
    """Run every check and return (manifest, attestation, late_record) without writing."""
    if profile != "full":
        raise ValueError("late attestation is limited to the full profile")
    if policy_state.strip() != LATE_ATTESTATION_POLICY_STATE:
        raise ValueError("owned policy is not the complete run-owned chain and jump")
    if (run_dir / "completion.json").exists():
        raise ValueError("run is already cleaned")
    manifest = load_manifest(run_dir, run_id, expected_uid)
    if bridge != manifest["bridge"] or subnet != manifest["subnet"]:
        raise ValueError("late attestation topology differs from the run manifest")
    if profile in manifest["resource_attestations"]:
        raise ValueError("full-profile attestation already exists; refusing to overwrite")
    if "baseline" not in manifest["resource_attestations"]:
        raise ValueError("run has no baseline attestation; its lifecycle is not the expected one")

    operations = manifest["operations"]
    required_complete = (
        "compose_baseline_up", "firewall_chain_create", "firewall_rule_1", "firewall_rule_2",
        "firewall_rule_3", "firewall_rule_4", "firewall_rule_5", "firewall_jump",
        "compose_down_before_full", "compose_full_up",
    )
    for name in required_complete:
        state = operations.get(name)
        if not isinstance(state, dict) or state.get("phase") != "complete":
            raise ValueError(f"required lifecycle step is not complete: {name}")
    forbidden = sorted(name for name in operations if LATE_ATTESTATION_FORBIDDEN_OPERATIONS.fullmatch(name))
    if forbidden:
        raise ValueError("run mutated resources after full startup: " + ",".join(forbidden))
    full_up_ns = operations["compose_full_up"]["time_ns"]
    down_ns = operations["compose_down_before_full"]["time_ns"]
    latest = max(operations, key=lambda name: operations[name]["time_ns"])
    if latest != "compose_full_up" or not down_ns < full_up_ns:
        raise ValueError("compose_full_up is not the last recorded lifecycle step")

    # Same identity checks a normal attestation uses: labels, names, exact service
    # set, exact attachments, pinned api/n8n addresses, n8n bridge and subnet.
    attestation = build_resource_attestation(
        containers, networks, run_id, profile, manifest["network"], bridge, subnet
    )

    created = parse_created_inventory(created_text)
    expected_keys = {("container", record["id"]) for record in attestation["containers"]}
    expected_keys |= {("network", record["id"]) for record in attestation["networks"]}
    if set(created) != expected_keys:
        raise ValueError("creation times do not cover exactly the attested resources")
    for key, created_ns in created.items():
        if not down_ns < created_ns <= full_up_ns:
            raise ValueError(f"{key[0]} was not created inside this run's full startup window")

    late_record = {
        "schema": 1,
        "run_id": run_id,
        "profile": profile,
        "validation_outcome": "failed",
        "failed_check": LATE_ATTESTATION_FAILED_CHECK,
        "cleanup_check_failed": LATE_ATTESTATION_CLEANUP_CHECK,
        "failure_cause": "PROFILE_SERVICES api/api-egress network attachments were swapped relative to compose.yaml",
        "attestation_timing": "late",
        "attestation_sha256": _attestation_sha256(attestation),
        "compose_down_before_full_complete_ns": down_ns,
        "compose_full_up_complete_ns": full_up_ns,
        "resources_created_window_verified": True,
        "owned_policy_state": LATE_ATTESTATION_POLICY_STATE,
        "container_count": len(attestation["containers"]),
        "network_count": len(attestation["networks"]),
        "note": "Recorded after the run failed, solely to let guarded recovery remove this run's own "
                "resources. This run did NOT pass validation.",
    }
    return manifest, attestation, late_record


def load_late_attestation_record(run_dir: Path, run_id: str, expected_uid: int = 0) -> dict:
    path = run_dir / LATE_ATTESTATION_NAME
    _secure_file(path, expected_uid)
    record = json.loads(path.read_text())
    if (not isinstance(record, dict) or record.get("schema") != 1 or record.get("run_id") != run_id
            or record.get("validation_outcome") != "failed" or record.get("attestation_timing") != "late"
            or not re.fullmatch(r"[a-f0-9]{64}", str(record.get("attestation_sha256", "")))):
        raise ValueError("late attestation record is invalid")
    return record


def record_late_attestation(
    run_dir: Path, run_id: str, profile: str, containers: list[dict], networks: list[dict],
    bridge: str, subnet: str, created_text: str, policy_state: str, expected_uid: int = 0,
    now_ns: int | None = None,
) -> dict:
    manifest, attestation, late_record = plan_late_attestation(
        run_dir, run_id, profile, containers, networks, bridge, subnet, created_text, policy_state, expected_uid
    )
    late_record["recorded_ns"] = time.time_ns() if now_ns is None else now_ns
    path = run_dir / LATE_ATTESTATION_NAME
    if path.exists() or path.is_symlink():
        # Resume only an interrupted earlier attempt for the very same attestation.
        existing = load_late_attestation_record(run_dir, run_id, expected_uid)
        if existing.get("attestation_sha256") != late_record["attestation_sha256"]:
            raise ValueError("an existing late attestation record describes different resources")
    else:
        # The FAILED outcome is written first, so an attestation can never exist
        # without the record saying this run did not pass.
        atomic_create(path, (json.dumps(late_record, sort_keys=True) + "\n").encode(), 0o600)
    manifest["resource_attestations"][profile] = attestation
    atomic_write(run_dir / MANIFEST_NAME, (json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o600)
    return late_record


def recovery_status(run_dir: Path, run_id: str, expected_uid: int = 0) -> str:
    if finalize_receipt(run_dir, run_id, expected_uid):
        return "cleaned"
    directory_stat = run_dir.stat(follow_symlinks=False)
    if not stat.S_ISDIR(directory_stat.st_mode) or directory_stat.st_uid != expected_uid or stat.S_IMODE(directory_stat.st_mode) != 0o700:
        raise ValueError("recovery directory ownership or mode is unsafe")
    for directory in (run_dir.parent.parent, run_dir.parent):
        parent_stat = directory.stat(follow_symlinks=False)
        if not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid != expected_uid or stat.S_IMODE(parent_stat.st_mode) != 0o700:
            raise ValueError("recovery root ownership or mode is unsafe")
    manifest_path = run_dir / MANIFEST_NAME
    _secure_file(manifest_path, expected_uid)
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema") != 2 or "resource_attestations" not in manifest:
        return "blocked:legacy_exact_resource_attestation_missing"
    active = load_manifest(run_dir, run_id, expected_uid)
    operations = active["operations"]
    profile = "full" if any(name.startswith("compose_full_") for name in operations) else "baseline"
    operation_name = "compose_full_up" if profile == "full" else "compose_baseline_up"
    operation = operations.get(operation_name)
    if (not isinstance(operation, dict) or operation.get("phase") != "complete"
            or not active["resource_attestations"].get(profile)):
        return "blocked:exact_resource_attestation_missing"
    return "active"


def recovery_profile(run_dir: Path, run_id: str, expected_uid: int = 0) -> str:
    manifest = load_manifest(run_dir, run_id, expected_uid)
    operations = manifest.get("operations")
    if not isinstance(operations, dict):
        raise ValueError("recovery operation state is malformed")
    return "full" if any(name.startswith("compose_full_") for name in operations) else "baseline"


def validate_project_network(networks: list[dict], project: str, network: str, bridge: str, subnet: str) -> None:
    if not networks:
        return
    matches = [item for item in networks if item.get("Name") == network]
    if len(matches) != 1:
        raise ValueError("recovery n8n network metadata is missing or duplicated")
    item = matches[0]
    labels = item.get("Labels") or {}
    options = item.get("Options") or {}
    configs = ((item.get("IPAM") or {}).get("Config") or [])
    if not isinstance(configs, list) or len(configs) != 1 or not isinstance(configs[0], dict):
        raise ValueError("recovery network IPAM identity is malformed")
    subnets = [configs[0].get("Subnet")]
    if (
        item.get("Name") != network
        or labels.get("com.docker.compose.project") != project
        or labels.get("com.docker.compose.network") != "n8n_egress"
        or options.get("com.docker.network.bridge.name") != bridge
        or subnets != [subnet]
        or item.get("EnableIPv6", False)
    ):
        raise ValueError("recovery network identity does not match the run manifest")


def main(argv: list[str]) -> int:
    try:
        mode = argv[1]
        if mode == "init" and len(argv) == 20:
            run_dir = Path(argv[2])
            fields = dict(zip(
                ("run_id", "project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet", "engine_version", "compose_version", "docker_context", "docker_socket_path", "docker_socket_identity"),
                argv[3:16], strict=True,
            ))
            initialize_manifest(
                run_dir, fields, run_dir / ENV_NAME, Path(argv[16]), Path(argv[17]),
                Path(argv[18]), Path(argv[19]),
            )
        elif mode == "checkpoint" and len(argv) == 5:
            checkpoint(Path(argv[2]), argv[3], argv[4], sys.stdin.read().strip())
        elif mode == "validate" and len(argv) == 4:
            load_manifest(Path(argv[2]), argv[3])
        elif mode == "config" and len(argv) == 4:
            manifest = load_manifest(Path(argv[2]), argv[3])
            for key in ("project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet", "engine_version", "compose_version", "docker_context", "docker_socket_path", "docker_socket_identity"):
                print(manifest[key])
        elif mode == "status" and len(argv) == 4:
            run_dir = Path(argv[2])
            print(recovery_status(run_dir, argv[3], os.geteuid()))
        elif mode == "complete" and len(argv) == 4:
            complete_run(Path(argv[2]), argv[3])
        elif mode == "failure-receipt" and len(argv) == 7:
            record_failure_receipt(Path(argv[2]), argv[3], argv[4], argv[5], argv[6])
        elif mode == "inventory" and len(argv) == 8:
            containers = parse_container_inventory(Path(argv[6]).read_text())
            networks = parse_network_inventory(Path(argv[7]).read_text())
            if argv[5] not in {"true", "false"}:
                raise ValueError("inventory completeness flag is invalid")
            validate_project_inventory(containers, networks, argv[2], argv[3], argv[4], argv[5] == "true")
        elif mode in {"attest", "verify-attestation"} and len(argv) == 9:
            run_dir, run_id, profile = Path(argv[2]), argv[3], argv[4]
            containers = parse_container_inventory(Path(argv[5]).read_text())
            networks = parse_network_inventory(Path(argv[6]).read_text())
            if mode == "attest":
                record_resource_attestation(run_dir, run_id, profile, containers, networks, argv[7], argv[8], os.geteuid())
            else:
                verify_resource_attestation(run_dir, run_id, profile, containers, networks, argv[7], argv[8], os.geteuid())
        elif mode in {"late-attest", "late-attest-check"} and len(argv) == 11:
            run_dir, run_id, profile = Path(argv[2]), argv[3], argv[4]
            containers = parse_container_inventory(Path(argv[5]).read_text())
            networks = parse_network_inventory(Path(argv[6]).read_text())
            created_text = Path(argv[9]).read_text()
            if mode == "late-attest-check":
                plan_late_attestation(run_dir, run_id, profile, containers, networks,
                                      argv[7], argv[8], created_text, argv[10], os.geteuid())
            else:
                record_late_attestation(run_dir, run_id, profile, containers, networks,
                                        argv[7], argv[8], created_text, argv[10], os.geteuid())
        elif mode == "late-attestation-outcome" and len(argv) == 4:
            run_dir, run_id = Path(argv[2]), argv[3]
            if (run_dir / LATE_ATTESTATION_NAME).exists():
                record = load_late_attestation_record(run_dir, run_id, os.geteuid())
                print(f"validation_outcome={record['validation_outcome']} failed_check={record['failed_check']} attestation_timing=late")
            else:
                print("none")
        elif mode == "pre-run-inventory" and len(argv) == 6:
            validate_pre_run_inventory(Path(argv[2]).read_text(), Path(argv[3]).read_text(), argv[4], argv[5])
        elif mode == "recovery-command" and len(argv) == 5:
            print(format_recovery_command(Path(argv[2]), argv[3], argv[4], os.geteuid()))
        elif mode == "profile" and len(argv) == 4:
            print(recovery_profile(Path(argv[2]), argv[3], os.geteuid()))
        elif mode == "network" and len(argv) == 7:
            validate_project_network(parse_network_inventory(Path(argv[6]).read_text()), *argv[2:6])
        elif mode == "create-dir" and len(argv) == 4:
            print(create_run_dir(Path(argv[2]), argv[3]))
        elif mode == "stage" and len(argv) == 4:
            print(create_staging_dir(Path(argv[2]), argv[3]))
        elif mode == "publish" and len(argv) == 5:
            print(publish_staging_dir(Path(argv[2]), Path(argv[3]), argv[4]))
        else:
            return 2
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
