"""One-run, fail-closed baseline attestation completion for preserved R7 evidence."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

# `sudo /usr/bin/python3 -I -B path/to/this_file.py` omits ambient import
# locations. Add only this script's repository-owned sibling directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import evidence_collector
import recovery_state
import host_firewall_checks

RUN_ID = "n8n-r7-host-433287df8cae"
RUN_ROOT = Path("/var/lib/baia-n8n-r7/runs")
TEMP_ROOT = Path("/tmp")
SOCKET_PATH = "/var/run/docker.sock"
EXPECTED_ATTESTATION_SHA256 = "4e08c40fcc4670ba4b18d24597a05efb7b9472fd96c95ed1f51b3acf42478d0d"
BACKUP_NAME = "manifest.before-baseline-attestation"
SNAPSHOT_FILES = (
    "iptables.preflight", "ip6tables.preflight", "containers.before", "networks.before",
    "project-containers.tsv", "project-networks.json",
)
PRE_RUN_NAMES = (
    ("iptables.preflight", recovery_state.V4_NAME),
    ("ip6tables.preflight", recovery_state.V6_NAME),
    ("containers.before", recovery_state.CONTAINERS_NAME),
    ("networks.before", recovery_state.NETWORKS_NAME),
)
DOCKER_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "DOCKER_CONFIG": "/root/.docker", "LC_ALL": "C"}
DOCKER_ENDPOINT = "unix:///var/run/docker.sock"


class Refusal(Exception):
    """Fixed safe failure category."""


def _canonical_digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _lstat_regular(path: Path, uid: int, mode: int) -> os.stat_result:
    try:
        info = path.stat(follow_symlinks=False)
    except OSError:
        raise Refusal("evidence_metadata_unavailable") from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != mode:
        raise Refusal("evidence_file_permissions")
    return info


def _read_regular(path: Path, uid: int) -> bytes:
    info = _lstat_regular(path, uid, 0o600)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != uid or stat.S_IMODE(opened.st_mode) != 0o600
                    or opened.st_ino != info.st_ino or opened.st_dev != info.st_dev):
                raise Refusal("evidence_file_changed")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                return stream.read()
        finally:
            os.close(descriptor)
    except OSError:
        raise Refusal("evidence_read_failed") from None


def _secure_run_dir(path: Path, uid: int) -> None:
    try:
        info = path.stat(follow_symlinks=False)
    except OSError:
        raise Refusal("recovery_directory_unavailable") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise Refusal("recovery_directory_permissions")


def _open_lock(run_dir: Path, uid: int) -> int:
    _secure_run_dir(run_dir, uid)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(run_dir, flags)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            os.close(descriptor)
            raise Refusal("recovery_directory_permissions")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            raise Refusal("run_lock_busy") from None
        return descriptor
    except OSError:
        raise Refusal("run_lock_unavailable") from None


def _read_manifest_bytes(run_dir: Path, uid: int) -> tuple[bytes, os.stat_result]:
    path = run_dir / recovery_state.MANIFEST_NAME
    info = _lstat_regular(path, uid, 0o600)
    return _read_regular(path, uid), info


def _backup_original(run_dir: Path, original: bytes, uid: int) -> None:
    path = run_dir / BACKUP_NAME
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        if _read_regular(path, uid) != original:
            raise Refusal("manifest_backup_mismatch") from None
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600:
                raise Refusal("manifest_backup_permissions")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        directory_fd = os.open(run_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return
    except OSError:
        raise Refusal("manifest_backup_create_failed") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refusal("manifest_backup_permissions")
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(original)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)
    directory_fd = os.open(run_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _snapshot_attestation(directory: Path, manifest: dict, uid: int) -> dict:
    contents = {name: _read_regular(directory / name, uid) for name in SNAPSHOT_FILES}
    for temporary_name, durable_name in PRE_RUN_NAMES:
        if hashlib.sha256(contents[temporary_name]).hexdigest() != manifest["snapshots" if durable_name in {recovery_state.V4_NAME, recovery_state.V6_NAME} else "docker_inventory"][durable_name]["sha256"]:
            raise Refusal("startup_snapshot_mismatch")
    try:
        containers = recovery_state.parse_container_inventory(contents["project-containers.tsv"].decode("utf-8"))
        networks = recovery_state.parse_network_inventory(contents["project-networks.json"].decode("utf-8"))
        attestation = recovery_state.build_resource_attestation(
            containers, networks, RUN_ID, "baseline", manifest["network"], manifest["bridge"], manifest["subnet"],
        )
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise Refusal("startup_snapshot_invalid") from None
    if _canonical_digest(attestation) != EXPECTED_ATTESTATION_SHA256:
        raise Refusal("startup_attestation_fingerprint_mismatch")
    return attestation


def _target_project_marker(directory: Path, uid: int) -> bool:
    marker_found = False
    for name, project_index in (("project-containers.tsv", 2), ("project-networks.json", 2)):
        path = directory / name
        try:
            info = path.stat(follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError:
            raise Refusal("startup_snapshot_metadata_unavailable") from None
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refusal("startup_snapshot_permissions")
        raw = _read_regular(path, uid)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            if RUN_ID.encode() in raw:
                raise Refusal("startup_snapshot_invalid") from None
            continue
        for line in text.splitlines():
            fields = line.split("|", 7 if name == "project-networks.json" else 4)
            if len(fields) > project_index and fields[project_index] == RUN_ID:
                marker_found = True
    return marker_found


def _find_unique_startup_attestation(tmp_root: Path, manifest: dict, uid: int) -> tuple[dict, Path]:
    candidates: list[tuple[dict, Path]] = []
    try:
        entries = sorted(tmp_root.iterdir())
    except OSError:
        raise Refusal("startup_snapshot_search_failed") from None
    for directory in entries:
        if not re.fullmatch(r"n8n-r7-host\.[A-Za-z0-9]{6}", directory.name):
            continue
        try:
            info = directory.stat(follow_symlinks=False)
        except OSError:
            raise Refusal("startup_snapshot_directory_unavailable") from None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise Refusal("startup_snapshot_directory_permissions")
        if not _target_project_marker(directory, uid):
            continue
        paths = [directory / name for name in SNAPSHOT_FILES]
        if not all(path.exists() for path in paths):
            raise Refusal("startup_snapshot_incomplete")
        attestation = _snapshot_attestation(directory, manifest, uid)
        candidates.append((attestation, directory))
    if len(candidates) != 1:
        raise Refusal("startup_snapshot_not_unique")
    return candidates[0]


def _validate_socket_and_host(manifest: dict, stat_socket=os.stat, host_check=host_firewall_checks.validate_current_native_context) -> None:
    if manifest.get("docker_socket_path") != SOCKET_PATH:
        raise Refusal("docker_socket_path_mismatch")
    try:
        socket_info = stat_socket(SOCKET_PATH, follow_symlinks=False)
    except OSError:
        raise Refusal("docker_socket_unavailable") from None
    if not stat.S_ISSOCK(socket_info.st_mode) or socket_info.st_uid != 0:
        raise Refusal("docker_socket_identity_invalid")
    if manifest.get("docker_socket_identity") != f"{socket_info.st_dev}:{socket_info.st_ino}":
        raise Refusal("docker_socket_identity_changed")
    try:
        host_check()
    except (OSError, ValueError):
        raise Refusal("native_host_context_invalid") from None


def _validate_namespace_context() -> None:
    for namespace in ("net", "pid", "user", "mnt"):
        try:
            current = os.stat(f"/proc/self/ns/{namespace}", follow_symlinks=True).st_ino
            pid1 = os.stat(f"/proc/1/ns/{namespace}", follow_symlinks=True).st_ino
        except OSError:
            raise Refusal("native_host_context_invalid") from None
        if current != pid1:
            raise Refusal("native_host_context_invalid")


def _validate_bridge_link(bridge: str, run_process=subprocess.run) -> None:
    try:
        result = run_process(
            ["/usr/sbin/ip", "-j", "-d", "link", "show", "dev", bridge],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10,
            env=dict(DOCKER_ENV),
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise Refusal("bridge_link_unavailable") from None
    if not isinstance(getattr(result, "stdout", None), str):
        raise Refusal("bridge_link_invalid")
    try:
        host_firewall_checks.validate_bridge_link(result.stdout, bridge)
    except (ValueError, TypeError):
        raise Refusal("bridge_link_invalid") from None


def _readonly_runner(allowed_container_ids: set[str], allowed_network_id: str, run_process=subprocess.run):
    project_filter = f"label=com.docker.compose.project={RUN_ID}"
    name_filter = f"name={RUN_ID}-"
    network_name_filter = f"name={RUN_ID}_"

    def run(command: list[str]) -> str:
        if not isinstance(command, list) or not command or command[0] != "docker":
            raise evidence_collector.Blocked("readonly_command_rejected")
        args = command[1:]
        allowed = (
            args == ["ps", "-aq", "--no-trunc", "--filter", project_filter]
            or args == ["ps", "-aq", "--no-trunc", "--filter", name_filter]
            or args == ["network", "ls", "-q", "--no-trunc", "--filter", project_filter]
            or args == ["network", "ls", "-q", "--no-trunc", "--filter", network_name_filter]
            or (len(args) == 4 and args[:2] == ["inspect", "--format"] and args[3] in allowed_container_ids)
            or (len(args) == 5 and args[:3] == ["network", "inspect", "--format"] and args[4] == allowed_network_id)
        )
        if not allowed:
            raise evidence_collector.Blocked("readonly_command_rejected")
        try:
            result = run_process(
                ["/usr/bin/docker", "--host", DOCKER_ENDPOINT, *args], check=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10, env=dict(DOCKER_ENV),
            )
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise evidence_collector.Blocked("readonly_docker_query_failed") from None
        if not isinstance(getattr(result, "stdout", None), str):
            raise evidence_collector.Blocked("readonly_docker_output_invalid")
        return result.stdout.strip()

    return run


def _validate_state(manifest: dict) -> None:
    operations = manifest.get("operations")
    if not isinstance(operations, dict) or set(operations) != {"compose_baseline_up"}:
        raise Refusal("baseline_only_operation_state_required")
    if operations["compose_baseline_up"].get("phase") != "complete":
        raise Refusal("baseline_start_not_complete")
    attestations = manifest.get("resource_attestations")
    if not isinstance(attestations, dict) or attestations:
        raise Refusal("preexisting_attestation_rejected")


def _validate_collector_result(result: object, attestation: dict) -> None:
    expected = {
        "container_ids": sorted(item["id"] for item in attestation["containers"]),
        "network_id": attestation["networks"][0]["id"],
    }
    if result != expected:
        raise Refusal("live_resource_result_mismatch")


def complete_preserved_baseline(
    *, run_root: Path = RUN_ROOT, tmp_root: Path = TEMP_ROOT, expected_uid: int = 0,
    collector=evidence_collector.collect_validated_resources,
    runner_factory=_readonly_runner, host_check=_validate_namespace_context, bridge_check=_validate_bridge_link,
    stat_socket=os.stat, manifest_loader=recovery_state.load_manifest, atomic_write=recovery_state.atomic_write,
) -> str:
    run_dir = run_root / RUN_ID
    lock_fd = _open_lock(run_dir, expected_uid)
    try:
        original_bytes, manifest_info = _read_manifest_bytes(run_dir, expected_uid)
        try:
            manifest = manifest_loader(run_dir, RUN_ID, expected_uid=expected_uid, verify_env=False)
        except (OSError, ValueError, TypeError, KeyError):
            raise Refusal("recovery_manifest_invalid") from None
        try:
            if json.loads(original_bytes) != manifest:
                raise Refusal("manifest_read_changed")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise Refusal("recovery_manifest_invalid") from None
        if manifest.get("schema") != 2 or manifest.get("run_id") != RUN_ID or manifest.get("status") != "active":
            raise Refusal("recovery_manifest_identity_invalid")
        existing = manifest.get("resource_attestations")
        if existing:
            if set(existing) != {"baseline"}:
                raise Refusal("preexisting_attestation_rejected")
            backup = _read_regular(run_dir / BACKUP_NAME, expected_uid)
            current, _ = _read_manifest_bytes(run_dir, expected_uid)
            try:
                expected_original = json.loads(backup)
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise Refusal("manifest_backup_invalid") from None
            if expected_original.get("resource_attestations"):
                raise Refusal("manifest_backup_invalid")
            _validate_state(expected_original)
            if (not isinstance(manifest.get("operations"), dict)
                    or set(manifest["operations"]) != {"compose_baseline_up"}
                    or manifest["operations"]["compose_baseline_up"].get("phase") != "complete"):
                raise Refusal("baseline_only_operation_state_required")
            attestation, _ = _find_unique_startup_attestation(tmp_root, manifest, expected_uid)
            if (existing["baseline"] != attestation or _canonical_digest(attestation) != EXPECTED_ATTESTATION_SHA256
                    or current != (json.dumps({**expected_original, "resource_attestations": {"baseline": attestation}}, sort_keys=True) + "\n").encode()):
                raise Refusal("idempotent_manifest_mismatch")
            _validate_socket_and_host(manifest, stat_socket, host_check)
            bridge_check(manifest["bridge"])
            runner = runner_factory(set(item["id"] for item in attestation["containers"]), attestation["networks"][0]["id"])
            try:
                live_result = collector(RUN_ID, manifest, runner=runner)
            except (evidence_collector.Blocked, OSError, ValueError, TypeError):
                raise Refusal("live_resource_validation_failed") from None
            _validate_collector_result(live_result, attestation)
            _validate_socket_and_host(manifest, stat_socket, host_check)
            bridge_check(manifest["bridge"])
            return "unchanged"

        _validate_state(manifest)
        attestation, _ = _find_unique_startup_attestation(tmp_root, manifest, expected_uid)
        if _canonical_digest(attestation) != EXPECTED_ATTESTATION_SHA256:
            raise Refusal("startup_attestation_fingerprint_mismatch")
        _validate_socket_and_host(manifest, stat_socket, host_check)
        bridge_check(manifest["bridge"])
        candidate_manifest = {**manifest, "resource_attestations": {"baseline": attestation}}
        allowed_ids = {item["id"] for item in attestation["containers"]}
        allowed_network_id = attestation["networks"][0]["id"]
        runner = runner_factory(allowed_ids, allowed_network_id)
        try:
            live_result = collector(RUN_ID, candidate_manifest, runner=runner)
        except (evidence_collector.Blocked, OSError, ValueError, TypeError):
            raise Refusal("live_resource_validation_failed") from None
        _validate_collector_result(live_result, attestation)

        _validate_socket_and_host(manifest, stat_socket, host_check)
        bridge_check(manifest["bridge"])
        _backup_original(run_dir, original_bytes, expected_uid)
        current_bytes, current_info = _read_manifest_bytes(run_dir, expected_uid)
        if current_bytes != original_bytes or current_info.st_ino != manifest_info.st_ino or current_info.st_dev != manifest_info.st_dev:
            raise Refusal("manifest_changed_before_write")
        candidate_bytes = (json.dumps(candidate_manifest, sort_keys=True) + "\n").encode()
        try:
            atomic_write(run_dir / recovery_state.MANIFEST_NAME, candidate_bytes, 0o600)
        except Exception:
            raise Refusal("manifest_atomic_update_failed") from None
        written_bytes, _ = _read_manifest_bytes(run_dir, expected_uid)
        if written_bytes != candidate_bytes:
            raise Refusal("manifest_atomic_update_unverified")
        return "updated"
    finally:
        os.close(lock_fd)


def main(argv: list[str] | None = None) -> int:
    if list(sys.argv[1:] if argv is None else argv):
        print("PRESERVED_BASELINE_ATTESTATION_BLOCKED reason=arguments_not_allowed cleanup_authorized=false")
        return 2
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        print("PRESERVED_BASELINE_ATTESTATION_BLOCKED reason=isolated_python_required cleanup_authorized=false")
        return 1
    if os.geteuid() != 0:
        print("PRESERVED_BASELINE_ATTESTATION_BLOCKED reason=root_required cleanup_authorized=false")
        return 1
    try:
        result = complete_preserved_baseline()
    except Refusal as error:
        reason = str(error)
        if not re.fullmatch(r"[a-z0-9_]{1,64}", reason):
            reason = "internal"
        print(f"PRESERVED_BASELINE_ATTESTATION_BLOCKED reason={reason} cleanup_authorized=false")
        return 1
    except KeyboardInterrupt:
        print("PRESERVED_BASELINE_ATTESTATION_BLOCKED reason=interrupted cleanup_authorized=false")
        return 130
    except Exception:
        print("PRESERVED_BASELINE_ATTESTATION_BLOCKED reason=internal cleanup_authorized=false")
        return 1
    print(f"PRESERVED_BASELINE_ATTESTATION_PASS result={result} cleanup_authorized=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
