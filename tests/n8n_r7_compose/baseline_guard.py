"""Read-only identity guard for the preserved native R7 baseline."""
from __future__ import annotations

import sys
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

import evidence_collector

BASELINE_RUN_ID = "n8n-r7-host-433287df8cae"
SNAPSHOT_NAME = "preserved-baseline.json"
ACTIVE_PIN_NAME = "active-baseline.json"
GENERATIONS_DIR = "baseline-generations"
RUN_ID_RE = re.compile(r"^n8n-r7-host-[a-f0-9]{12}$")


def _secure_directory(path: Path, expected_uid: int) -> None:
    metadata = path.stat(follow_symlinks=False)
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise evidence_collector.Blocked("baseline_pin_directory_permissions")


def _secure_file(path: Path, expected_uid: int) -> bytes:
    try:
        metadata = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        raise evidence_collector.Blocked("baseline_pin_missing") from None
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
        raise evidence_collector.Blocked("baseline_pin_file_permissions")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(descriptor)


def _active_pin(root: Path, expected_uid: int = 0) -> tuple[str, dict]:
    _secure_directory(root, expected_uid)
    pin_path = root / ACTIVE_PIN_NAME
    pin_data = _secure_file(pin_path, expected_uid)
    try:
        pin = json.loads(pin_data)
    except (ValueError, UnicodeDecodeError):
        raise evidence_collector.Blocked("baseline_pin_invalid") from None
    if (not isinstance(pin, dict) or set(pin) != {"schema", "run_id", "generation_sha256"}
            or type(pin.get("schema")) is not int or pin["schema"] != 1
            or not isinstance(pin.get("run_id"), str) or not RUN_ID_RE.fullmatch(pin["run_id"])
            or not isinstance(pin.get("generation_sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", pin["generation_sha256"])):
        raise evidence_collector.Blocked("baseline_pin_invalid")
    generation_dir = root / GENERATIONS_DIR
    _secure_directory(generation_dir, expected_uid)
    generation_path = generation_dir / f"{pin['run_id']}.json"
    generation_data = _secure_file(generation_path, expected_uid)
    if hashlib.sha256(generation_data).hexdigest() != pin["generation_sha256"]:
        raise evidence_collector.Blocked("baseline_pin_digest_mismatch")
    try:
        generation = json.loads(generation_data)
    except (ValueError, UnicodeDecodeError):
        raise evidence_collector.Blocked("baseline_generation_invalid") from None
    if (not isinstance(generation, dict) or set(generation) != {"schema", "run_id", "attestation_sha256"}
            or type(generation.get("schema")) is not int or generation["schema"] != 1
            or generation.get("run_id") != pin["run_id"]
            or not isinstance(generation.get("attestation_sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", generation["attestation_sha256"])):
        raise evidence_collector.Blocked("baseline_generation_invalid")
    return pin["run_id"], generation


def _active_baseline_id(root: Path, expected_uid: int = 0) -> str:
    return _active_pin(root, expected_uid)[0]


def active_baseline_id(root: Path = Path("/var/lib/baia-n8n-r7/runs"), expected_uid: int = 0) -> str:
    """Return the ID only after validating the pin and sealed manifest binding."""
    return _sealed_manifest(root, expected_uid=expected_uid)["run_id"]


def _sealed_manifest(root: Path, run_id: str | None = None, expected_uid: int = 0) -> dict:
    active_generation = None
    if run_id is None:
        run_id, active_generation = _active_pin(root, expected_uid)
    run_dir = root / run_id
    manifest = evidence_collector.validate_root_evidence(
        run_dir, run_id, evidence_collector._read_fixed_root_file,
        evidence_collector._stat_fixed_root_file, evidence_collector._digest_fixed_root_file,
    )
    operation = manifest.get("operations", {}).get("compose_baseline_up")
    attestation = manifest.get("resource_attestations", {}).get("baseline")
    if (not isinstance(operation, dict) or operation.get("phase") != "complete"
            or any(name.startswith("compose_full_") for name in manifest.get("operations", {}))
            or not isinstance(attestation, dict)):
        raise evidence_collector.Blocked("baseline_generation_not_attested")
    if active_generation is not None:
        encoded = json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(encoded).hexdigest() != active_generation["attestation_sha256"]:
            raise evidence_collector.Blocked("baseline_generation_attestation_mismatch")
    return manifest


def _snapshot(attestation: dict, run_id: str) -> dict:
    encoded = json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode()
    return {
        "schema": 1,
        "baseline_run_id": run_id,
        "attestation_sha256": hashlib.sha256(encoded).hexdigest(),
        "container_ids": sorted(record["id"] for record in attestation["containers"]),
        "network_id": attestation["networks"][0]["id"],
    }


def write_snapshot(new_run_dir: Path, root: Path = Path("/var/lib/baia-n8n-r7/runs")) -> None:
    if os.geteuid() != 0:
        raise evidence_collector.Blocked("baseline_snapshot_requires_root")
    manifest = _sealed_manifest(root)
    run_id = manifest["run_id"]
    attestation = manifest["resource_attestations"]["baseline"]
    path = new_run_dir / SNAPSHOT_NAME
    data = (json.dumps(_snapshot(attestation, run_id), sort_keys=True) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def verify_baseline(new_run_dir: Path | None = None, root: Path = Path("/var/lib/baia-n8n-r7/runs"), runner=evidence_collector._run_readonly, expected_uid: int = 0) -> None:
    """Validate the sealed baseline evidence and every live resource identity."""
    run_id, _ = _active_pin(root, expected_uid)
    run_dir = root / run_id
    manifest = _sealed_manifest(root, expected_uid=expected_uid)
    attestation = manifest["resource_attestations"]["baseline"]
    if new_run_dir is not None:
        path = new_run_dir / SNAPSHOT_NAME
        metadata = path.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != expected_uid
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
            raise evidence_collector.Blocked("baseline_snapshot_permissions")
        snapshot = json.loads(path.read_text())
        if snapshot != _snapshot(attestation, run_id):
            raise evidence_collector.Blocked("baseline_snapshot_mismatch")
    result = evidence_collector.collect_validated_resources(run_id, manifest, runner=runner)
    expected_ids = sorted(record["id"] for record in attestation["containers"])
    if result["container_ids"] != expected_ids or result["network_id"] != attestation["networks"][0]["id"]:
        raise evidence_collector.Blocked("preserved_baseline_identity_mismatch")


def activate_baseline(run_id: str, root: Path = Path("/var/lib/baia-n8n-r7/runs"),
                      runner=evidence_collector._run_readonly, expected_uid: int = 0) -> None:
    """Pin a freshly attested generation without replacing its or older evidence."""
    if not RUN_ID_RE.fullmatch(run_id):
        raise evidence_collector.Blocked("baseline_generation_id_invalid")
    if os.geteuid() != expected_uid:
        raise evidence_collector.Blocked("baseline_generation_requires_root")
    manifest = _sealed_manifest(root, run_id)
    attestation = manifest["resource_attestations"]["baseline"]
    result = evidence_collector.collect_validated_resources(run_id, manifest, runner=runner)
    expected_ids = sorted(record["id"] for record in attestation["containers"])
    if result["container_ids"] != expected_ids or result["network_id"] != attestation["networks"][0]["id"]:
        raise evidence_collector.Blocked("preserved_baseline_identity_mismatch")
    _secure_directory(root, expected_uid)
    generation_dir = root / GENERATIONS_DIR
    try:
        os.mkdir(generation_dir, 0o700)
    except FileExistsError:
        pass
    _secure_directory(generation_dir, expected_uid)
    encoded_attestation = json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode()
    generation_data = (json.dumps({"schema": 1, "run_id": run_id,
                                   "attestation_sha256": hashlib.sha256(encoded_attestation).hexdigest()},
                                  sort_keys=True) + "\n").encode()
    generation_path = generation_dir / f"{run_id}.json"
    descriptor = os.open(generation_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(generation_data)
        stream.flush()
        os.fsync(stream.fileno())
    generation_fd = os.open(generation_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(generation_fd)
    finally:
        os.close(generation_fd)
    pin = {"schema": 1, "run_id": run_id,
           "generation_sha256": hashlib.sha256(generation_data).hexdigest()}
    pin_data = (json.dumps(pin, sort_keys=True) + "\n").encode()
    descriptor, temporary = tempfile.mkstemp(prefix=f".{ACTIVE_PIN_NAME}.", dir=root)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(pin_data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, root / ACTIVE_PIN_NAME)
        directory_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "seal":
            write_snapshot(Path(sys.argv[2]))
        elif len(sys.argv) == 3 and sys.argv[1] == "verify":
            verify_baseline(Path(sys.argv[2]))
        elif len(sys.argv) == 4 and sys.argv[1] == "activate":
            activate_baseline(sys.argv[2], Path(sys.argv[3]))
        else:
            raise evidence_collector.Blocked("baseline_guard_arguments")
    except Exception:
        print("PRESERVED_BASELINE_GUARD_FAIL")
        return 1
    print("PRESERVED_BASELINE_GUARD_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
