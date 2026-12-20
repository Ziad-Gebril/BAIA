"""Offline tests for one-run preserved baseline attestation completion."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import complete_preserved_baseline as complete
import evidence_collector
import host_firewall_checks
import recovery_state


class CompletePreservedBaselineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.run_root = self.base / "runs"
        self.run_id = complete.RUN_ID
        self.run_dir = recovery_state.create_run_dir(self.run_root, self.run_id, require_root=False)
        self.env_file = self.run_dir / recovery_state.ENV_NAME
        self.env_file.write_text("R7_TEST_WORKFLOW_KEY=private-sentinel\n")
        self.env_file.chmod(0o600)
        self.v4 = self.base / "v4.snapshot"
        self.v6 = self.base / "v6.snapshot"
        self.v4.write_text("*filter\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -j RETURN\nCOMMIT\n")
        self.v6.write_text("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
        self.containers_before = self.base / "containers.before"
        self.networks_before = self.base / "networks.before"
        self.containers_before.write_text("pre-id|unrelated-service|other-project\n")
        self.networks_before.write_text("pre-net|other_net|other-project|default|\n")
        suffix = self.run_id.removeprefix("n8n-r7-host-")
        self.bridge = f"r7{suffix}"
        fields = {
            "run_id": self.run_id, "project": self.run_id,
            "network": f"{self.run_id}_n8n_egress", "bridge": self.bridge,
            "chain": f"BR7_{suffix.upper()}", "api_ip": "10.253.240.10",
            "n8n_ip": "10.253.240.20", "subnet": "10.253.240.0/24",
            "engine_version": "29.1.3", "compose_version": "Docker Compose version test",
            "docker_context": "default", "docker_socket_path": complete.SOCKET_PATH,
            "docker_socket_identity": "1:2",
        }
        recovery_state.initialize_manifest(
            self.run_dir, fields, self.env_file, self.v4, self.v6,
            self.containers_before, self.networks_before, require_root=False,
        )
        recovery_state.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "complete", os.geteuid())
        self.tmp_root = self.base / "tmp"
        self.tmp_root.mkdir(mode=0o700)
        self.snapshot_dir = self.tmp_root / "n8n-r7-host.ABC123"
        self.snapshot_dir.mkdir(mode=0o700)
        self._write_startup_snapshots(self.snapshot_dir)
        self.attestation = self._build_attestation()
        self.fingerprint = complete._canonical_digest(self.attestation)
        self.collector = Mock(return_value={
            "container_ids": sorted(item["id"] for item in self.attestation["containers"]),
            "network_id": self.attestation["networks"][0]["id"],
        })
        self.stat_socket = lambda path, follow_symlinks=False: SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_dev=1, st_ino=2
        )

    def _container_snapshot(self):
        suffix = self.run_id.removeprefix("n8n-r7-host-")
        lines = []
        for service, token, ip in (
            ("baseline-n8n", "1", "10.253.240.20"),
            ("baseline-api-egress-probe", "2", "10.253.240.10"),
        ):
            identifier = token * 64
            lines.append(
                f"{identifier}|/{self.run_id}-{service}-1|{self.run_id}|{service}|"
                f"{self.run_id}_n8n_egress=endpoint-{token}={ip};"
            )
        return "\n".join(lines) + "\n"

    def _network_snapshot(self):
        endpoints = []
        for service, token, ip in (
            ("baseline-n8n", "1", "10.253.240.20"),
            ("baseline-api-egress-probe", "2", "10.253.240.10"),
        ):
            endpoint_container_id = "1" * 64 if token == "1" else "2" * 64
            endpoints.append(
                f"{endpoint_container_id}=/{self.run_id}-{service}-1=endpoint-{token}={ip}/24"
            )
        return (
            f"{'a' * 64}|{self.run_id}_n8n_egress|{self.run_id}|n8n_egress|{self.bridge}|"
            f"10.253.240.0/24;|false|{';'.join(endpoints)};\n"
        )

    def _write_startup_snapshots(self, directory):
        values = {
            "iptables.preflight": self.v4.read_bytes(), "ip6tables.preflight": self.v6.read_bytes(),
            "containers.before": self.containers_before.read_bytes(), "networks.before": self.networks_before.read_bytes(),
            "project-containers.tsv": self._container_snapshot().encode(),
            "project-networks.json": self._network_snapshot().encode(),
        }
        for name, data in values.items():
            path = directory / name
            path.write_bytes(data)
            path.chmod(0o600)

    def _build_attestation(self):
        containers = recovery_state.parse_container_inventory(self._container_snapshot())
        networks = recovery_state.parse_network_inventory(self._network_snapshot())
        return recovery_state.build_resource_attestation(
            containers, networks, self.run_id, "baseline", f"{self.run_id}_n8n_egress",
            self.bridge, "10.253.240.0/24",
        )

    def run_helper(self, **overrides):
        options = {
            "run_root": self.run_root, "tmp_root": self.tmp_root, "expected_uid": os.geteuid(),
            "collector": self.collector,
            "runner_factory": lambda ids, network_id: lambda command: "",
            "host_check": lambda: None, "bridge_check": lambda bridge: self.assertEqual(bridge, self.bridge),
            "stat_socket": self.stat_socket,
        }
        options.update(overrides)
        with patch.object(complete, "EXPECTED_ATTESTATION_SHA256", self.fingerprint):
            return complete.complete_preserved_baseline(**options)

    def test_success_preserves_original_bytes_and_writes_only_baseline_attestation(self):
        original = (self.run_dir / recovery_state.MANIFEST_NAME).read_bytes()
        self.assertEqual(self.run_helper(), "updated")
        backup = self.run_dir / complete.BACKUP_NAME
        self.assertEqual(backup.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(backup.stat().st_uid, os.geteuid())
        manifest = recovery_state.load_manifest(self.run_dir, self.run_id, os.geteuid(), verify_env=False)
        self.assertEqual(manifest["resource_attestations"], {"baseline": self.attestation})
        self.collector.assert_called_once()
        self.assertNotIn("private-sentinel", json.dumps(manifest))

    def test_identical_repeat_is_noop_only_with_exact_original_backup(self):
        self.assertEqual(self.run_helper(), "updated")
        self.assertEqual(self.run_helper(), "unchanged")
        self.assertEqual(self.collector.call_count, 2)

    def test_unrelated_temp_snapshots_are_ignored_and_test_env_is_not_hashed_or_read(self):
        unrelated = self.tmp_root / "n8n-r7-host.GHI789"
        unrelated.mkdir(mode=0o700)
        for name in complete.SNAPSHOT_FILES:
            path = unrelated / name
            path.write_text("unrelated snapshot\n")
            path.chmod(0o600)
        original_hash = recovery_state._sha256
        hashed_paths = []
        opened_paths = []
        original_open = Path.open

        def record_hash(path):
            hashed_paths.append(Path(path))
            return original_hash(Path(path))

        def track_open(path, *args, **kwargs):
            opened_paths.append(Path(path))
            if Path(path) == self.env_file:
                raise AssertionError("test.env content must not be opened")
            return original_open(path, *args, **kwargs)

        with patch.object(recovery_state, "_sha256", side_effect=record_hash), patch.object(Path, "open", track_open):
            self.assertEqual(self.run_helper(), "updated")
        self.assertNotIn(self.env_file, hashed_paths)
        self.assertNotIn(self.env_file, opened_paths)
        self.assertNotIn("private-sentinel", (self.run_dir / recovery_state.MANIFEST_NAME).read_text())

    def test_missing_unsafe_ambiguous_and_malformed_startup_snapshots_refuse(self):
        (self.snapshot_dir / "project-networks.json").unlink()
        with self.assertRaisesRegex(complete.Refusal, "startup_snapshot_incomplete"):
            self.run_helper()

        self.setUp()
        (self.snapshot_dir / "project-containers.tsv").chmod(0o640)
        with self.assertRaisesRegex(complete.Refusal, "startup_snapshot_permissions"):
            self.run_helper()

        self.setUp()
        duplicate = self.tmp_root / "n8n-r7-host.DEF456"
        shutil.copytree(self.snapshot_dir, duplicate)
        with self.assertRaisesRegex(complete.Refusal, "startup_snapshot_not_unique"):
            self.run_helper()

        self.setUp()
        (self.snapshot_dir / "project-containers.tsv").write_text("malformed\n")
        (self.snapshot_dir / "project-containers.tsv").chmod(0o600)
        with self.assertRaisesRegex(complete.Refusal, "startup_snapshot_invalid"):
            self.run_helper()

        self.setUp()
        (self.snapshot_dir / "containers.before").write_text("changed inventory\n")
        (self.snapshot_dir / "containers.before").chmod(0o600)
        with self.assertRaisesRegex(complete.Refusal, "startup_snapshot_mismatch"):
            self.run_helper()

    def test_digest_state_identity_and_live_drift_all_fail_closed(self):
        (self.run_dir / recovery_state.V4_NAME).write_text("changed")
        with self.assertRaisesRegex(complete.Refusal, "recovery_manifest_invalid"):
            self.run_helper()

        self.setUp()
        recovery_state.checkpoint(self.run_dir, self.run_id, "firewall_policy", "intent", os.geteuid())
        with self.assertRaisesRegex(complete.Refusal, "baseline_only_operation_state_required"):
            self.run_helper()

        self.setUp()
        bad_socket = lambda path, follow_symlinks=False: SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_dev=1, st_ino=3
        )
        with self.assertRaisesRegex(complete.Refusal, "docker_socket_identity_changed"):
            self.run_helper(stat_socket=bad_socket)

        self.setUp()
        self.collector.side_effect = evidence_collector.Blocked("fixture_drift")
        with self.assertRaisesRegex(complete.Refusal, "live_resource_validation_failed"):
            self.run_helper()
        self.assertFalse((self.run_dir / complete.BACKUP_NAME).exists())

        self.setUp()
        self.collector.return_value = {"container_ids": [], "network_id": "wrong"}
        with self.assertRaisesRegex(complete.Refusal, "live_resource_result_mismatch"):
            self.run_helper()
        self.assertFalse((self.run_dir / complete.BACKUP_NAME).exists())

    def test_lock_busy_and_interrupted_atomic_update_preserve_recovery_state(self):
        import fcntl

        descriptor = os.open(self.run_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(complete.Refusal, "run_lock_busy"):
                self.run_helper()
        finally:
            os.close(descriptor)

        original = (self.run_dir / recovery_state.MANIFEST_NAME).read_bytes()
        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_helper(atomic_write=interrupted)
        self.assertEqual((self.run_dir / recovery_state.MANIFEST_NAME).read_bytes(), original)
        self.assertEqual((self.run_dir / complete.BACKUP_NAME).read_bytes(), original)
        self.assertEqual(self.run_helper(), "updated")

    def test_scoped_runner_pins_endpoint_and_rejects_non_readonly_commands(self):
        process = Mock(return_value=SimpleNamespace(stdout="fixture-output\n"))
        runner = complete._readonly_runner({"1" * 64}, "a" * 64, process)
        self.assertEqual(runner(["docker", "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={self.run_id}"]), "fixture-output")
        args, kwargs = process.call_args
        self.assertEqual(args[0][:3], ["/usr/bin/docker", "--host", complete.DOCKER_ENDPOINT])
        self.assertNotIn("DOCKER_HOST", kwargs["env"])
        with self.assertRaises(evidence_collector.Blocked):
            runner(["docker", "rm", "-f", "1" * 64])
        self.assertEqual(process.call_count, 1)

    def test_bridge_check_is_fixed_readonly_and_rejects_wrong_link_kind(self):
        process = Mock(return_value=SimpleNamespace(
            stdout=json.dumps([{"ifname": self.bridge, "linkinfo": {"info_kind": "bridge"}}])
        ))
        complete._validate_bridge_link(self.bridge, process)
        args, kwargs = process.call_args
        self.assertEqual(args[0], ["/usr/sbin/ip", "-j", "-d", "link", "show", "dev", self.bridge])
        self.assertEqual(kwargs["env"], complete.DOCKER_ENV)
        process.return_value.stdout = json.dumps([{"ifname": self.bridge, "linkinfo": {"info_kind": "veth"}}])
        with self.assertRaisesRegex(complete.Refusal, "bridge_link_invalid"):
            complete._validate_bridge_link(self.bridge, process)

    def test_manifest_backup_mismatch_and_nonbaseline_existing_attestation_refuse(self):
        backup = self.run_dir / complete.BACKUP_NAME
        backup.write_text("unexpected")
        backup.chmod(0o600)
        with self.assertRaisesRegex(complete.Refusal, "manifest_backup_mismatch"):
            self.run_helper()

        self.setUp()
        manifest_path = self.run_dir / recovery_state.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text())
        manifest["resource_attestations"] = {"full": {}}
        manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        manifest_path.chmod(0o600)
        with self.assertRaisesRegex(complete.Refusal, "preexisting_attestation_rejected"):
            self.run_helper()

    def test_canonical_digest_uses_default_sorted_json_separators(self):
        value = {"z": [True, "stable"], "a": {"count": 3}}
        self.assertEqual(
            complete._canonical_digest(value),
            "d28acc81259c074e4b71f8c88b3027be03fbbd3a8339a8094992d2c8c8f15d79",
        )

    def test_runtime_entry_point_rejects_any_run_id_argument(self):
        from contextlib import redirect_stdout
        import io

        output = io.StringIO()
        with redirect_stdout(output):
            result = complete.main(["n8n-r7-host-000000000000"])
        self.assertEqual(result, 2)
        self.assertEqual(output.getvalue(), "PRESERVED_BASELINE_ATTESTATION_BLOCKED reason=arguments_not_allowed cleanup_authorized=false\n")


if __name__ == "__main__":
    unittest.main()
