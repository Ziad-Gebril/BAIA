"""Offline-only tests for durable native-host recovery state."""

import json
import contextlib
import copy
import subprocess
import shlex
import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import host_firewall_checks as firewall
import recovery_state as recovery


class RecoveryStateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "runs"
        self.run_id = "n8n-r7-host-a1b2c3d4e5f6"
        self.run_dir = recovery.create_run_dir(self.root, self.run_id, require_root=False)
        self.env = self.run_dir / recovery.ENV_NAME
        self.env.write_text("R7_TEST_WORKFLOW_KEY=synthetic-secret-value\nR7_TEST_INTERNAL_KEY=synthetic-internal-value\n")
        self.env.chmod(0o600)
        self.v4 = self.base / "v4.snapshot"
        self.v6 = self.base / "v6.snapshot"
        self.v4.write_text("*filter\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -j RETURN\nCOMMIT\n")
        self.v6.write_text("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
        self.containers_before = self.base / "containers.before"
        self.networks_before = self.base / "networks.before"
        self.containers_before.write_text("before-id|unrelated-service|unrelated-project\n")
        self.networks_before.write_text("before-net|unrelated_net|unrelated-project|default|\n")
        fields = {
            "run_id": self.run_id,
            "project": self.run_id,
            "network": f"{self.run_id}_n8n_egress",
            "bridge": "r7a1b2c3d4e5f6",
            "chain": "BR7_A1B2C3D4E5F6",
            "api_ip": "172.30.240.10",
            "n8n_ip": "172.30.240.20",
            "subnet": "172.30.240.0/24",
            "engine_version": "29.1.3",
            "compose_version": "Docker Compose version v2.test",
            "docker_context": "default",
            "docker_socket_path": "/run/docker.sock",
            "docker_socket_identity": "8:12345",
        }
        recovery.initialize_manifest(self.run_dir, fields, self.env, self.v4, self.v6, self.containers_before, self.networks_before, require_root=False)

    def test_atomic_manifest_is_mode_restricted_and_contains_no_environment_values(self):
        manifest_path = self.run_dir / recovery.MANIFEST_NAME
        manifest = manifest_path.read_text()
        self.assertEqual(stat.S_IMODE(self.run_dir.stat().st_mode), 0o700)
        for path in (manifest_path, self.env, self.run_dir / recovery.V4_NAME, self.run_dir / recovery.V6_NAME,
                     self.run_dir / recovery.CONTAINERS_NAME, self.run_dir / recovery.NETWORKS_NAME):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn("synthetic-secret-value", manifest)
        self.assertNotIn("synthetic-internal-value", manifest)
        self.assertNotIn("unrelated-service", manifest)
        self.assertNotIn("unrelated_net", manifest)
        self.assertIn("containers.before", manifest)
        self.assertIn("networks.before", manifest)
        self.assertEqual(recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())["backend"], "iptables")

    def test_schema_two_manifest_accepts_only_complete_pinned_topology_tuples(self):
        manifest_path = self.run_dir / recovery.MANIFEST_NAME
        original = json.loads(manifest_path.read_text())
        alternate = copy.deepcopy(original)
        alternate.update({
            "api_ip": "10.253.240.10", "n8n_ip": "10.253.240.20", "subnet": "10.253.240.0/24",
        })
        alternate["policy_rules"] = firewall.expected_policy_rules(
            alternate["chain"], alternate["bridge"], alternate["api_ip"], alternate["n8n_ip"]
        )
        manifest_path.write_text(json.dumps(alternate))
        manifest_path.chmod(0o600)
        self.assertEqual(recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())["subnet"], "10.253.240.0/24")
        mixed = copy.deepcopy(alternate)
        mixed["n8n_ip"] = "172.30.240.20"
        mixed["policy_rules"] = firewall.expected_policy_rules(
            mixed["chain"], mixed["bridge"], mixed["api_ip"], mixed["n8n_ip"]
        )
        manifest_path.write_text(json.dumps(mixed))
        manifest_path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "topology"):
            recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())
        manifest_path.write_text(json.dumps(original))
        manifest_path.chmod(0o600)

    def test_new_disposable_topology_is_pinned_and_mixed_addresses_are_rejected(self):
        self.assertEqual(
            recovery.validate_pinned_topology("10.253.241.10", "10.253.241.20", "10.253.241.0/24"),
            {"api_ip": "10.253.241.10", "n8n_ip": "10.253.241.20", "subnet": "10.253.241.0/24"},
        )
        self.assertEqual(
            recovery.validate_pinned_topology("10.253.242.10", "10.253.242.20", "10.253.242.0/24"),
            {"api_ip": "10.253.242.10", "n8n_ip": "10.253.242.20", "subnet": "10.253.242.0/24"},
        )
        with self.assertRaisesRegex(ValueError, "pinned"):
            recovery.validate_pinned_topology("10.253.241.10", "10.253.240.20", "10.253.241.0/24")

    def test_initial_state_is_published_atomically_as_a_complete_directory(self):
        stage_id = "n8n-r7-host-112233445566"
        stage = recovery.create_staging_dir(self.root, stage_id, require_root=False)
        stage_env = stage / recovery.ENV_NAME
        stage_env.write_text("R7_TEST_WORKFLOW_KEY=stage-only-secret\n")
        stage_env.chmod(0o600)
        fields = {
            "run_id": stage_id,
            "project": stage_id,
            "network": f"{stage_id}_n8n_egress",
            "bridge": "r7112233445566",
            "chain": "BR7_112233445566",
            "api_ip": "172.30.240.10",
            "n8n_ip": "172.30.240.20",
            "subnet": "172.30.240.0/24",
            "engine_version": "29.1.3",
            "compose_version": "Docker Compose version v2.test",
            "docker_context": "default",
            "docker_socket_path": "/run/docker.sock",
            "docker_socket_identity": "8:12345",
        }
        recovery.initialize_manifest(stage, fields, stage_env, self.v4, self.v6, self.containers_before, self.networks_before, require_root=False)
        self.assertFalse((self.root / stage_id).exists())
        published = recovery.publish_staging_dir(stage, self.root, stage_id, require_root=False)
        self.assertEqual(published, self.root / stage_id)
        self.assertEqual(recovery.load_manifest(published, stage_id, os.geteuid())["run_id"], stage_id)

    def test_each_mutation_checkpoint_is_atomic_and_recoverable_as_intent_or_complete(self):
        recovery.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "intent", os.geteuid())
        self.assertEqual(recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())["operations"]["compose_baseline_up"]["phase"], "intent")
        recovery.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "complete", os.geteuid())
        self.assertEqual(recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())["operations"]["compose_baseline_up"]["phase"], "complete")

    def test_missing_corrupt_manifest_or_environment_digest_fails_closed(self):
        manifest_path = self.run_dir / recovery.MANIFEST_NAME
        original = manifest_path.read_bytes()
        manifest_path.unlink()
        with self.assertRaises((FileNotFoundError, ValueError)):
            recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())
        manifest_path.write_bytes(original)
        manifest_path.chmod(0o600)
        self.env.write_text("R7_TEST_WORKFLOW_KEY=changed\n")
        self.env.chmod(0o600)
        with self.assertRaises(ValueError):
            recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())

    def test_corrupt_manifest_and_missing_baseline_snapshots_fail_closed(self):
        manifest_path = self.run_dir / recovery.MANIFEST_NAME
        manifest_path.write_text("not-json")
        manifest_path.chmod(0o600)
        with self.assertRaises(json.JSONDecodeError):
            recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())
        manifest_path.unlink()
        self.v4.write_text("*filter\nCOMMIT\n")
        fields = {
            "run_id": self.run_id,
            "project": self.run_id,
            "network": f"{self.run_id}_n8n_egress",
            "bridge": "r7a1b2c3d4e5f6",
            "chain": "BR7_A1B2C3D4E5F6",
            "api_ip": "172.30.240.10",
            "n8n_ip": "172.30.240.20",
            "subnet": "172.30.240.0/24",
            "engine_version": "29.1.3",
            "compose_version": "Docker Compose version v2.test",
            "docker_context": "default",
            "docker_socket_path": "/run/docker.sock",
            "docker_socket_identity": "8:12345",
        }
        recovery.initialize_manifest(self.run_dir, fields, self.env, self.v4, self.v6, self.containers_before, self.networks_before, require_root=False)
        (self.run_dir / recovery.V6_NAME).unlink()
        with self.assertRaises(FileNotFoundError):
            recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())

    def test_completion_keeps_sanitized_receipt_and_pre_run_inventory_evidence(self):
        recovery.complete_run(self.run_dir, self.run_id, os.geteuid())
        receipt = json.loads((self.run_dir / "completion.json").read_text())
        self.assertEqual(receipt["status"], "cleaned")
        self.assertNotIn("synthetic-secret-value", (self.run_dir / "completion.json").read_text())
        for name in (recovery.MANIFEST_NAME, recovery.ENV_NAME, recovery.V4_NAME, recovery.V6_NAME):
            self.assertFalse((self.run_dir / name).exists())
        for name in (recovery.CONTAINERS_NAME, recovery.NETWORKS_NAME):
            self.assertTrue((self.run_dir / name).exists())
            self.assertEqual(stat.S_IMODE((self.run_dir / name).stat().st_mode), 0o600)

        self.env.write_text("R7_TEST_WORKFLOW_KEY=leftover-secret\n")
        self.env.chmod(0o600)
        self.assertTrue(recovery.finalize_receipt(self.run_dir, self.run_id, os.geteuid()))
        self.assertFalse(self.env.exists())
        self.assertTrue((self.run_dir / recovery.CONTAINERS_NAME).exists())

    def test_completion_receipt_validation_is_read_only_after_manifest_removal(self):
        recovery.complete_run(self.run_dir, self.run_id, os.geteuid())
        receipt_path = self.run_dir / "completion.json"
        inventory_paths = [self.run_dir / recovery.CONTAINERS_NAME, self.run_dir / recovery.NETWORKS_NAME]
        before = {path: path.read_bytes() for path in [receipt_path, *inventory_paths]}

        receipt = recovery.validate_completion_receipt(self.run_dir, self.run_id, os.geteuid())

        self.assertEqual(receipt["status"], "cleaned")
        self.assertEqual(receipt["run_id"], self.run_id)
        self.assertEqual({path: path.read_bytes() for path in before}, before)
        for name in (recovery.MANIFEST_NAME, recovery.ENV_NAME, recovery.V4_NAME, recovery.V6_NAME):
            self.assertFalse((self.run_dir / name).exists())

    def test_completion_receipt_validation_rejects_wrong_identity_digest_and_missing_inventory(self):
        recovery.complete_run(self.run_dir, self.run_id, os.geteuid())
        receipt_path = self.run_dir / "completion.json"
        original = json.loads(receipt_path.read_text())
        for mutate, remove_inventory in (
            (lambda value: value.update(run_id="n8n-r7-host-000000000000"), None),
            (lambda value: value["docker_inventory"][recovery.CONTAINERS_NAME].update(sha256="x" * 64), None),
            (lambda value: value["docker_inventory"][recovery.CONTAINERS_NAME].update(sha256="0" * 64), None),
            (lambda value: None, recovery.NETWORKS_NAME),
        ):
            receipt_path.write_text(json.dumps(original))
            receipt_path.chmod(0o600)
            mutate_receipt = json.loads(receipt_path.read_text())
            mutate(mutate_receipt)
            receipt_path.write_text(json.dumps(mutate_receipt))
            receipt_path.chmod(0o600)
            if remove_inventory:
                (self.run_dir / remove_inventory).unlink()
            with self.assertRaises((ValueError, OSError)):
                recovery.validate_completion_receipt(self.run_dir, self.run_id, os.geteuid())
            if remove_inventory:
                (self.run_dir / remove_inventory).write_text("restored inventory\n")
                (self.run_dir / remove_inventory).chmod(0o600)

    def test_completion_receipt_validation_rejects_unsafe_permissions(self):
        recovery.complete_run(self.run_dir, self.run_id, os.geteuid())
        receipt_path = self.run_dir / "completion.json"
        receipt_path.chmod(0o644)
        with self.assertRaises(ValueError):
            recovery.validate_completion_receipt(self.run_dir, self.run_id, os.geteuid())
        receipt_path.chmod(0o600)
        (self.run_dir / recovery.CONTAINERS_NAME).chmod(0o644)
        with self.assertRaises(ValueError):
            recovery.validate_completion_receipt(self.run_dir, self.run_id, os.geteuid())

    def test_ipam_failure_receipt_is_strict_root_only_and_survives_completion(self):
        digest = "a" * 64
        recovery.record_failure_receipt(
            self.run_dir, self.run_id, "candidate_ipam", "overlap", digest, os.geteuid(), require_root=False
        )
        receipt_path = self.run_dir / recovery.FAILURE_NAME
        receipt = recovery.load_failure_receipt(self.run_dir, self.run_id, os.geteuid())
        self.assertEqual(receipt, {
            "schema": 1,
            "run_id": self.run_id,
            "stage": "candidate_ipam",
            "category": "overlap",
            "evidence_sha256": digest,
        })
        self.assertEqual(stat.S_IMODE(receipt_path.stat().st_mode), 0o600)
        self.assertEqual(receipt_path.stat().st_uid, os.geteuid())
        self.assertNotIn("synthetic-secret-value", receipt_path.read_text())
        self.assertNotIn("before-id", receipt_path.read_text())
        with self.assertRaises(FileExistsError):
            recovery.record_failure_receipt(
                self.run_dir, self.run_id, "candidate_ipam", "invalid_inventory", "b" * 64,
                os.geteuid(), require_root=False,
            )

        recovery.complete_run(self.run_dir, self.run_id, os.geteuid())
        self.assertTrue(receipt_path.exists())
        self.assertFalse(self.env.exists())
        self.assertEqual(recovery.load_failure_receipt(self.run_dir, self.run_id, os.geteuid()), receipt)

    def test_ipam_failure_receipt_rejects_untrusted_fields_and_permissions(self):
        with patch.object(recovery.os, "geteuid", return_value=1000), self.assertRaises(ValueError):
            recovery.record_failure_receipt(
                self.run_dir, self.run_id, "candidate_ipam", "overlap", "a" * 64, 1000
            )
        for stage, category, digest in (
            ("other", "overlap", "a" * 64),
            ("candidate_ipam", "unknown", "a" * 64),
            ("candidate_ipam", "overlap", "A" * 64),
            ("candidate_ipam", "overlap", "a" * 63),
        ):
            with self.subTest(stage=stage, category=category, digest_length=len(digest)), self.assertRaises(ValueError):
                recovery.record_failure_receipt(
                    self.run_dir, self.run_id, stage, category, digest, os.geteuid(), require_root=False
                )
        with self.assertRaises(ValueError):
            recovery.record_failure_receipt(
                self.run_dir, "not-a-run-id", "candidate_ipam", "overlap", "a" * 64,
                os.geteuid(), require_root=False,
            )
        recovery.record_failure_receipt(
            self.run_dir, self.run_id, "candidate_ipam", "invalid_inventory", "c" * 64,
            os.geteuid(), require_root=False,
        )
        receipt_path = self.run_dir / recovery.FAILURE_NAME
        receipt_path.chmod(0o644)
        with self.assertRaises(ValueError):
            recovery.load_failure_receipt(self.run_dir, self.run_id, os.geteuid())
        receipt_path.chmod(0o600)
        invalid_receipts = (
            {
                "schema": 1, "run_id": self.run_id, "stage": "candidate_ipam",
                "category": "invalid_inventory", "evidence_sha256": "c" * 64, "extra": "rejected",
            },
            {
                "schema": True, "run_id": self.run_id, "stage": "candidate_ipam",
                "category": "invalid_inventory", "evidence_sha256": "c" * 64,
            },
            [],
        )
        for invalid in invalid_receipts:
            receipt_path.write_text(json.dumps(invalid))
            with self.subTest(receipt_type=type(invalid).__name__), self.assertRaises(ValueError):
                recovery.load_failure_receipt(self.run_dir, self.run_id, os.geteuid())

    def test_pre_run_inventory_rejects_project_and_all_six_expected_network_collisions(self):
        project = self.run_id
        recovery.validate_pre_run_inventory(
            "base-id|unrelated-service|unrelated-project\n",
            "base-net|unrelated_net|unrelated-project|default|\n",
            project, "r7a1b2c3d4e5f6",
        )
        with self.assertRaises(ValueError):
            recovery.validate_pre_run_inventory(
                f"owned-id|unrelated-service|{project}\n", "", project, "r7a1b2c3d4e5f6",
            )
        with self.assertRaises(ValueError):
            recovery.validate_pre_run_inventory(
                f"base-id|{project}-residual|other-project\n", "", project, "r7a1b2c3d4e5f6",
            )
        for logical in recovery.FULL_NETWORKS:
            with self.subTest(logical=logical), self.assertRaises(ValueError):
                recovery.validate_pre_run_inventory(
                    "",
                    f"network-id|{project}_{logical}|other-project|other-network|\n",
                    project, "r7a1b2c3d4e5f6",
                )
        with self.assertRaises(ValueError):
            recovery.validate_pre_run_inventory("malformed-row\n", "", project, "r7a1b2c3d4e5f6")
        with self.assertRaises(ValueError):
            recovery.validate_pre_run_inventory(
                "", "network-id|other_net|other-project|other-network|r7a1b2c3d4e5f6\n",
                project, "r7a1b2c3d4e5f6",
            )

    def test_recovery_command_is_exact_shell_quoted_and_contains_no_secret(self):
        script = "/tmp/BAIA test/run_native_host_validation.sh"
        command = recovery.format_recovery_command(self.run_dir, self.run_id, script, os.geteuid())
        self.assertEqual(
            command,
            "sudo env R7_VERIFIED_COMPOSE_VERSION='Docker Compose version v2.test' "
            "'/tmp/BAIA test/run_native_host_validation.sh' --recover " + self.run_id,
        )
        self.assertNotIn("synthetic-secret-value", command)
        self.assertNotIn("synthetic-internal-value", command)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = recovery.main(["recovery_state.py", "recovery-command", str(self.run_dir), self.run_id, script])
        self.assertEqual(result, 0)
        self.assertEqual(output.getvalue(), command + "\n")

    def test_pre_run_inventory_is_persisted_and_checked_on_recovery(self):
        inventory_path = self.run_dir / recovery.NETWORKS_NAME
        inventory_path.write_text("tampered-network|other|foreign|x\n")
        inventory_path.chmod(0o600)
        with self.assertRaises(ValueError):
            recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())

    def baseline_attestation_fixture(self, topology=("172.30.240.10", "172.30.240.20", "172.30.240.0/24")):
        project = self.run_id
        api_ip, n8n_ip, subnet = topology
        service_specs = [
            ("baseline-n8n", "container-n8n", "endpoint-n8n", n8n_ip),
            ("baseline-api-egress-probe", "container-probe", "endpoint-probe", api_ip),
        ]
        containers = []
        network_endpoints = {}
        for service, container_id, endpoint_id, ipv4 in service_specs:
            name = f"{project}-{service}-1"
            containers.append({
                "Id": container_id,
                "Name": "/" + name,
                "Config": {"Labels": {
                    "com.docker.compose.project": project,
                    "com.docker.compose.service": service,
                }},
                "NetworkSettings": {"Networks": {
                    f"{project}_n8n_egress": {"EndpointID": endpoint_id, "IPAddress": ipv4},
                }},
            })
            network_endpoints[container_id] = {
                "Name": name,
                "EndpointID": endpoint_id,
                "IPv4Address": ipv4 + "/24",
            }
        networks = [{
            "Id": "network-n8n-egress",
            "Name": f"{project}_n8n_egress",
            "Labels": {"com.docker.compose.project": project, "com.docker.compose.network": "n8n_egress"},
            "Options": {"com.docker.network.bridge.name": "r7a1b2c3d4e5f6"},
            "IPAM": {"Config": [{"Subnet": subnet}]},
            "EnableIPv6": False,
            "Containers": network_endpoints,
        }]
        return containers, networks

    def test_exact_baseline_resource_attestation_round_trips(self):
        containers, networks = self.baseline_attestation_fixture()
        with self.assertRaises(ValueError):
            recovery.record_resource_attestation(
                self.run_dir, self.run_id, "baseline", containers, networks,
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )
        recovery.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "complete", os.geteuid())
        created = recovery.record_resource_attestation(
            self.run_dir, self.run_id, "baseline", containers, networks,
            "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
        )
        self.assertEqual(len(created["containers"]), 2)
        self.assertEqual(len(created["networks"]), 1)
        recovery.verify_resource_attestation(
            self.run_dir, self.run_id, "baseline", containers, networks,
            "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
        )

    def test_new_topology_attestation_round_trips_and_rejects_manifest_tuple_mismatch(self):
        values = ("10.253.240.10", "10.253.240.20", "10.253.240.0/24")
        containers, networks = self.baseline_attestation_fixture(values)
        manifest_path = self.run_dir / recovery.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text())
        manifest.update({"api_ip": values[0], "n8n_ip": values[1], "subnet": values[2]})
        manifest["policy_rules"] = firewall.expected_policy_rules(
            manifest["chain"], manifest["bridge"], values[0], values[1]
        )
        manifest_path.write_text(json.dumps(manifest))
        manifest_path.chmod(0o600)
        recovery.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "complete", os.geteuid())
        recovery.record_resource_attestation(
            self.run_dir, self.run_id, "baseline", containers, networks,
            "r7a1b2c3d4e5f6", values[2], os.geteuid(),
        )
        recovery.verify_resource_attestation(
            self.run_dir, self.run_id, "baseline", containers, networks,
            "r7a1b2c3d4e5f6", values[2], os.geteuid(),
        )
        with self.assertRaisesRegex(ValueError, "topology differs"):
            recovery.verify_resource_attestation(
                self.run_dir, self.run_id, "baseline", containers, networks,
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )

    def test_sanitized_inspect_parsers_exclude_environment_data(self):
        containers, networks = self.baseline_attestation_fixture()
        container_lines = []
        for item in containers:
            labels = item["Config"]["Labels"]
            attachments = item["NetworkSettings"]["Networks"]
            network_name, endpoint = next(iter(attachments.items()))
            container_lines.append(
                f"{item['Id']}|{item['Name']}|{labels['com.docker.compose.project']}|"
                f"{labels['com.docker.compose.service']}|{network_name}={endpoint['EndpointID']}={endpoint['IPAddress']};"
            )
        network = networks[0]
        network_endpoints = network["Containers"]
        endpoint_text = ";".join(
            f"{identifier}={item['Name']}={item['EndpointID']}={item['IPv4Address']}"
            for identifier, item in network_endpoints.items()
        ) + ";"
        network_text = (
            f"{network['Id']}|{network['Name']}|{network['Labels']['com.docker.compose.project']}|"
            f"{network['Labels']['com.docker.compose.network']}|"
            f"{network['Options']['com.docker.network.bridge.name']}|172.30.240.0/24;|false|{endpoint_text}\n"
        )
        parsed_containers = recovery.parse_container_inventory("\n".join(container_lines) + "\n")
        parsed_networks = recovery.parse_network_inventory(network_text)
        attestation = recovery.build_resource_attestation(
            parsed_containers, parsed_networks, self.run_id, "baseline", f"{self.run_id}_n8n_egress",
            "r7a1b2c3d4e5f6", "172.30.240.0/24",
        )
        self.assertEqual(len(attestation["containers"]), 2)
        self.assertTrue(all("Env" not in item for item in parsed_containers))

    def test_wrong_or_missing_container_ids_and_network_id_drift_block_teardown(self):
        containers, networks = self.baseline_attestation_fixture()
        recovery.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "complete", os.geteuid())
        recovery.record_resource_attestation(
            self.run_dir, self.run_id, "baseline", containers, networks,
            "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
        )

        missing = copy.deepcopy(containers[:-1])
        with self.assertRaises(ValueError):
            recovery.verify_resource_attestation(
                self.run_dir, self.run_id, "baseline", missing, networks,
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )

        wrong_ids = copy.deepcopy(containers)
        wrong_ids[0]["Id"] = "replacement-container"
        endpoint = networks[0]["Containers"].pop("container-n8n")
        networks[0]["Containers"]["replacement-container"] = endpoint
        with self.assertRaises(ValueError):
            recovery.verify_resource_attestation(
                self.run_dir, self.run_id, "baseline", wrong_ids, networks,
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )

        networks = copy.deepcopy(self.baseline_attestation_fixture()[1])
        networks[0]["Id"] = "replacement-network"
        with self.assertRaises(ValueError):
            recovery.verify_resource_attestation(
                self.run_dir, self.run_id, "baseline", containers, networks,
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )

        drifted = copy.deepcopy(self.baseline_attestation_fixture())
        drifted[1][0]["Containers"]["container-n8n"]["IPv4Address"] = "172.30.240.99/24"
        with self.assertRaises(ValueError):
            recovery.verify_resource_attestation(
                self.run_dir, self.run_id, "baseline", drifted[0], drifted[1],
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )

    def test_attestation_mismatch_blocks_before_down_and_preserves_recovery_state(self):
        containers, networks = self.baseline_attestation_fixture()
        recovery.checkpoint(self.run_dir, self.run_id, "compose_baseline_up", "complete", os.geteuid())
        recovery.record_resource_attestation(
            self.run_dir, self.run_id, "baseline", containers, networks,
            "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
        )
        manifest_before = recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())
        changed = copy.deepcopy(containers)
        changed[0]["Id"] = "unexpected-container-id"

        with self.assertRaises(ValueError):
            recovery.verify_resource_attestation(
                self.run_dir, self.run_id, "baseline", changed, networks,
                "r7a1b2c3d4e5f6", "172.30.240.0/24", os.geteuid(),
            )

        self.assertTrue((self.run_dir / recovery.MANIFEST_NAME).is_file())
        self.assertTrue(self.env.is_file())
        manifest_after = recovery.load_manifest(self.run_dir, self.run_id, os.geteuid())
        self.assertEqual(manifest_after["resource_attestations"], manifest_before["resource_attestations"])

        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        recover_start = script.index("recover_run() {")
        recover_end = script.index("\n}", recover_start)
        recover_body = script[recover_start:recover_end]
        self.assertLess(
            recover_body.index("verify_resource_attestation"),
            recover_body.index("compose_project_down || fail recovery_scoped_compose_down"),
        )

    def test_unexpected_full_services_wrong_labels_and_attachments_block_baseline_attestation(self):
        containers, networks = self.baseline_attestation_fixture()
        full_service = copy.deepcopy(containers[0])
        full_service["Config"]["Labels"]["com.docker.compose.service"] = "gateway"
        containers_with_full = containers + [full_service]
        with self.assertRaises(ValueError):
            recovery.build_resource_attestation(
                containers_with_full, networks, self.run_id, "baseline", f"{self.run_id}_n8n_egress",
                "r7a1b2c3d4e5f6", "172.30.240.0/24",
            )

        wrong_label = copy.deepcopy(self.baseline_attestation_fixture())
        wrong_label[1][0]["Labels"]["com.docker.compose.project"] = "other-project"
        with self.assertRaises(ValueError):
            recovery.build_resource_attestation(
                wrong_label[0], wrong_label[1], self.run_id, "baseline", f"{self.run_id}_n8n_egress",
                "r7a1b2c3d4e5f6", "172.30.240.0/24",
            )

        wrong_attachment = copy.deepcopy(self.baseline_attestation_fixture())
        wrong_attachment[0][0]["NetworkSettings"]["Networks"][f"{self.run_id}_gateway_auth"] = {
            "EndpointID": "unexpected", "IPAddress": "172.30.241.2",
        }
        with self.assertRaises(ValueError):
            recovery.build_resource_attestation(
                wrong_attachment[0], wrong_attachment[1], self.run_id, "baseline", f"{self.run_id}_n8n_egress",
                "r7a1b2c3d4e5f6", "172.30.240.0/24",
            )

    def test_legacy_manifest_without_exact_attestation_is_blocked_without_env_read(self):
        path = self.run_dir / recovery.MANIFEST_NAME
        manifest = json.loads(path.read_text())
        manifest["schema"] = 1
        manifest.pop("resource_attestations")
        path.write_text(json.dumps(manifest))
        path.chmod(0o600)
        self.assertEqual(
            recovery.recovery_status(self.run_dir, self.run_id, os.geteuid()),
            "blocked:legacy_exact_resource_attestation_missing",
        )
        self.assertTrue(self.env.exists())

    def test_new_run_without_attestation_is_blocked_before_recovery(self):
        self.assertEqual(
            recovery.recovery_status(self.run_dir, self.run_id, os.geteuid()),
            "blocked:exact_resource_attestation_missing",
        )
        self.assertTrue(self.env.exists())

    def test_down_paths_verify_attestation_before_scoped_compose_down(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        down_start = script.index("down_project() {")
        down_end = script.index("\n}", down_start)
        down_body = script[down_start:down_end]
        self.assertLess(down_body.index("verify_resource_attestation"), down_body.index("run_mutation \"$operation\" compose_project_down"))
        recover_start = script.index("recover_run() {")
        recover_end = script.index("\n}", recover_start)
        recover_body = script[recover_start:recover_end]
        self.assertLess(recover_body.index("verify_resource_attestation"), recover_body.index("compose_project_down || fail recovery_scoped_compose_down"))
        blocked_status = script.index('if [[ "$recovery_status" == blocked:* ]]; then')
        runtime_setup = script.index('runtime_dir="$(mktemp -d', blocked_status)
        self.assertLess(blocked_status, runtime_setup)
        self.assertIn('RECOVERY_BLOCKED run_id=%s reason=%s action=none', script)

    def test_attestation_calls_use_the_sanitized_container_inventory_path(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        self.assertIn('local containers_json="$runtime_dir/project-containers.tsv"', script)
        for function_name, mode in (("record_resource_attestation() {", "attest"), ("verify_resource_attestation() {", "verify-attestation")):
            start = script.index(function_name)
            end = script.index("\n}", start)
            body = script[start:end]
            self.assertIn(f'recovery_state.py" {mode}', body)
            self.assertIn('"$runtime_dir/project-containers.tsv"', body)
            self.assertIn('"$runtime_dir/project-networks.json"', body)
            self.assertNotIn('project-containers.json', body)

    def test_recovery_reconciles_each_exact_prefix_with_effect_absent_or_present(self):
        chain, bridge = "BR7_A1B2C3D4E5F6", "r7a1b2c3d4e5f6"
        api_ip, n8n_ip = "172.30.240.10", "172.30.240.20"
        baseline = "*filter\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -j RETURN\nCOMMIT\n"
        rules = firewall.expected_policy_rules(chain, bridge, api_ip, n8n_ip)
        self.assertEqual(firewall.inspect_recovery_policy(baseline, baseline, chain, bridge, api_ip, n8n_ip), (0, False, False))
        for count in range(6):
            partial = baseline.replace("COMMIT\n", f":{chain} - [0:0]\n" + "\n".join(rules[:count]) + "\nCOMMIT\n")
            self.assertEqual(firewall.inspect_recovery_policy(partial, baseline, chain, bridge, api_ip, n8n_ip), (count, False, True))
        complete = baseline.replace(
            "-A DOCKER-USER -j RETURN\nCOMMIT\n",
            f"-A DOCKER-USER -i {bridge} -j {chain}\n-A DOCKER-USER -j RETURN\nCOMMIT\n",
        ).replace("COMMIT\n", f":{chain} - [0:0]\n" + "\n".join(rules) + "\nCOMMIT\n")
        self.assertEqual(firewall.inspect_recovery_policy(complete, baseline, chain, bridge, api_ip, n8n_ip), (5, True, True))
        altered = complete.replace("--dport 5678", "--dport 8080")
        with self.assertRaises(ValueError):
            firewall.inspect_recovery_policy(altered, baseline, chain, bridge, api_ip, n8n_ip)
        with self.assertRaises(ValueError):
            firewall.inspect_recovery_policy(complete.replace(f"-i {bridge} -j {chain}", "-s 0.0.0.0/0 -j " + chain), baseline, chain, bridge, api_ip, n8n_ip)

    def test_recovery_route_accepts_only_the_exact_owned_bridge_route(self):
        route = json.dumps([{"dst": "172.30.240.0/24", "dev": "r7a1b2c3d4e5f6"}])
        firewall.validate_recovery_routes(route, "172.30.240.0/24", "r7a1b2c3d4e5f6")
        with self.assertRaises(ValueError):
            firewall.validate_recovery_routes(route, "172.30.240.0/24", "r7other")
        with self.assertRaises(ValueError):
            firewall.validate_recovery_routes(json.dumps([{"dst": "172.30.0.0/16", "dev": "r7a1b2c3d4e5f6"}]), "172.30.240.0/24", "r7a1b2c3d4e5f6")

    def test_recovery_route_accepts_owned_bridge_local_table_entries_only(self):
        subnet, bridge = "172.30.240.0/24", "r7a1b2c3d4e5f6"
        owned = [
            {"dst": "default", "dev": "eth0"},
            {"dst": subnet, "dev": bridge, "protocol": "kernel", "scope": "link"},
            {"type": "local", "dst": "172.30.240.1", "dev": bridge, "table": "local"},
            {"type": "broadcast", "dst": "172.30.240.255", "dev": bridge, "table": "local"},
        ]
        firewall.validate_recovery_routes(json.dumps(owned), subnet, bridge)
        for extra in (
            {"type": "local", "dst": "172.30.240.1", "dev": "eth1", "table": "local"},
            {"dst": "172.30.240.9", "dev": bridge},
            {"type": "unicast", "dst": "172.30.240.9", "dev": bridge, "table": "local"},
            {"type": "broadcast", "dst": "172.30.240.0/25", "dev": bridge, "table": "local"},
            {"dst": subnet, "dev": "eth1"},
        ):
            with self.assertRaises(ValueError):
                firewall.validate_recovery_routes(json.dumps(owned + [extra]), subnet, bridge)

    def test_project_down_enables_every_profile_used_by_up(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        line = next(row for row in script.splitlines() if row.startswith("compose_project_down()"))
        self.assertIn("--profile baseline --profile full down --remove-orphans", line)

    def test_exact_normalization_preserves_unrelated_rules_and_rejects_nonempty_unknown_chain(self):
        chain, bridge = "BR7_A1B2C3D4E5F6", "r7a1b2c3d4e5f6"
        rules = firewall.expected_policy_rules(chain, bridge, "172.30.240.10", "172.30.240.20")
        snapshot = "*filter\n:DOCKER-USER - [0:0]\n-A INPUT -s 192.0.2.44 -j DROP\n"
        snapshot += f":{chain} - [0:0]\n" + "\n".join(rules) + f"\n-A DOCKER-USER -i {bridge} -j {chain}\nCOMMIT\n"
        normalized = firewall.normalize_owned_snapshot(snapshot, chain, bridge, "172.30.240.10", "172.30.240.20")
        self.assertIn("-A INPUT -s 192.0.2.44 -j DROP", normalized)
        malformed = snapshot.replace(rules[-1], "-A " + chain + " -j DROP")
        with self.assertRaises(ValueError):
            firewall.normalize_owned_snapshot(malformed, chain, bridge, "172.30.240.10", "172.30.240.20")

    def test_project_inventory_is_scoped_and_label_checked(self):
        project, network = self.run_id, f"{self.run_id}_n8n_egress"
        containers = [{"Name": f"/{project}-baseline-n8n-1", "Config": {"Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.service": "baseline-n8n",
        }}}]
        networks = [{"Name": network, "Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.network": "n8n_egress",
        }}]
        recovery.validate_project_inventory(containers, networks, project, "baseline", network)
        recovery.validate_project_inventory([], [], project, "baseline", network)
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([{ "Name": f"/{project}-n8n-1", "Config": {"Labels": {"com.docker.compose.project": "other", "com.docker.compose.service": "n8n"}}}], [], project, "baseline", network)
        with self.assertRaises(ValueError):
            recovery.validate_project_network([{"Name": network, "Labels": {"com.docker.compose.project": project, "com.docker.compose.network": "other"}}], project, network, "r7x", "172.30.240.0/24")

    def test_full_profile_requires_exact_six_networks_and_accepts_baseline_subset(self):
        project = self.run_id
        logical_names = sorted(recovery.FULL_NETWORKS)
        full_networks = [{"Name": f"{project}_{logical}", "Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.network": logical,
        }} for logical in logical_names]
        recovery.validate_project_inventory([], full_networks, project, "full", f"{project}_n8n_egress")
        baseline_network = [full_networks[logical_names.index("n8n_egress")]]
        recovery.validate_project_inventory([], baseline_network, project, "baseline", f"{project}_n8n_egress")
        recovery.validate_project_inventory([], baseline_network, project, "baseline", f"{project}_n8n_egress", require_complete=True)
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], [], project, "baseline", f"{project}_n8n_egress", require_complete=True)
        recovery.validate_project_inventory([], full_networks[:1], project, "full", f"{project}_n8n_egress")
        recovery.validate_project_inventory([], full_networks[:2], project, "full", f"{project}_n8n_egress")
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], full_networks[:2], project, "full", f"{project}_n8n_egress", require_complete=True)
        recovery.validate_project_inventory([], full_networks, project, "full", f"{project}_n8n_egress", require_complete=True)

        wrong_name = [dict(item) for item in full_networks]
        wrong_name[0] = {**wrong_name[0], "Name": f"{project}_unrecognized"}
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], wrong_name, project, "full", f"{project}_n8n_egress")

        wrong_label = [dict(item) for item in full_networks]
        wrong_label[0] = {**wrong_label[0], "Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.network": "not-the-network",
        }}
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], wrong_label, project, "full", f"{project}_n8n_egress")

        foreign_network = [dict(item) for item in full_networks]
        foreign_network[0] = {**foreign_network[0], "Labels": {
            "com.docker.compose.project": "another-project",
            "com.docker.compose.network": foreign_network[0]["Labels"]["com.docker.compose.network"],
        }}
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], foreign_network, project, "full", f"{project}_n8n_egress")

        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], full_networks + [{"Name": f"{project}_unexpected", "Labels": {
                "com.docker.compose.project": project,
                "com.docker.compose.network": "unexpected",
            }}], project, "full", f"{project}_n8n_egress")

        foreign_endpoint = [dict(full_networks[0], Containers={"foreign-container-id": {"Name": "foreign"}})]
        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], foreign_endpoint, project, "full", f"{project}_n8n_egress")

        known_id = "owned-container-id"
        owned_container = {"Id": known_id, "Name": f"/{project}-api-1", "Config": {"Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.service": "api",
        }}}
        owned_endpoint = [dict(full_networks[0], Containers={known_id: {"Name": "api"}})]
        recovery.validate_project_inventory([owned_container], owned_endpoint, project, "full", f"{project}_n8n_egress")

        with self.assertRaises(ValueError):
            recovery.validate_project_inventory([], full_networks, project, "baseline", f"{project}_n8n_egress")

    def test_full_inventory_validates_n8n_network_identity_among_six(self):
        project = self.run_id
        networks = [{"Name": f"{project}_{logical}", "Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.network": logical,
        }} for logical in sorted(recovery.FULL_NETWORKS)]
        n8n = next(item for item in networks if item["Name"].endswith("_n8n_egress"))
        n8n["Options"] = {"com.docker.network.bridge.name": "r7a1b2c3d4e5f6"}
        n8n["IPAM"] = {"Config": [{"Subnet": "172.30.240.0/24"}]}
        n8n["EnableIPv6"] = False
        recovery.validate_project_network(networks, project, f"{project}_n8n_egress", "r7a1b2c3d4e5f6", "172.30.240.0/24")

    def test_network_cli_uses_sanitized_pipe_inventory_and_preserves_empty_guard(self):
        project = self.run_id
        network = f"{project}_n8n_egress"
        bridge = "r7a1b2c3d4e5f6"
        subnet = "172.30.240.0/24"
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = Path(temporary) / "network.snapshot"
            valid_row = f"network-id|{network}|{project}|n8n_egress|{bridge}|{subnet};|false|\n"
            snapshot.write_text(valid_row)
            command = ["recovery_state.py", "network", project, network, bridge, subnet, str(snapshot)]
            self.assertEqual(recovery.main(command), 0)
            for invalid_row, args in (
                (valid_row, [project, network, "r7wrong", subnet]),
                (valid_row, [project, network, bridge, "10.253.240.0/24"]),
                (valid_row.replace("|false|", "|true|"), [project, network, bridge, subnet]),
                ("malformed|inventory\n", [project, network, bridge, subnet]),
            ):
                snapshot.write_text(invalid_row)
                with self.subTest(row=invalid_row, args=args):
                    self.assertEqual(recovery.main(["recovery_state.py", "network", *args, str(snapshot)]), 1)
            missing = Path(temporary) / "missing.snapshot"
            self.assertEqual(recovery.main(["recovery_state.py", "network", project, network, bridge, subnet, str(missing)]), 1)
            snapshot.write_text("")
            self.assertEqual(recovery.main(command), 0)

        wrapper = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        empty_branch = wrapper.index("  else\n    : >\"$networks_json\"\n  fi", wrapper.index("capture_project_inventory()"))
        cli_check = wrapper.index('recovery_state.py" network', empty_branch)
        empty_guard = wrapper.index('if [[ "$must_be_empty" == true', cli_check)
        self.assertLess(cli_check, empty_guard)
        self.assertIn('[[ "$must_be_empty" == true && ( -s "$ids_file" || -s "$name_ids_file" || -s "$network_list" || "$exact_network_present" == true ) ]]', wrapper[empty_guard:])

    def test_recovery_profile_tracks_full_profile_mutation_intent(self):
        self.assertEqual(recovery.recovery_profile(self.run_dir, self.run_id, os.geteuid()), "baseline")
        recovery.checkpoint(self.run_dir, self.run_id, "compose_full_up", "intent", os.geteuid())
        self.assertEqual(recovery.recovery_profile(self.run_dir, self.run_id, os.geteuid()), "full")
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        self.assertIn("expected_logical_networks=(n8n_egress)", script)
        self.assertIn("expected_logical_networks=(gateway_n8n gateway_auth gateway_client n8n_egress api_egress w1_gateway)", script)
        self.assertIn('recovery_state.py" profile "$recovery_dir" "$project"', script)
        self.assertIn('down_project compose_cleanup', script)
        self.assertIn('capture_project_inventory false "$profile" true', script)
        self.assertIn('capture_project_inventory false "$profile"', script)
        self.assertIn("project_network_name_collision", script)
        self.assertIn('grep -Fxq -- "$candidate" "$network_list"', script)

    def test_recovery_daemon_absence_and_wrapper_cleanup_order_fail_closed(self):
        with self.assertRaises(ValueError):
            firewall.parse_socket_listener("", "/run/docker.sock")
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        down_index = script.index("compose_project_down || fail recovery_scoped_compose_down")
        firewall_remove_index = script.index("cleanup_owned_policy || fail recovery_owned_policy_removal")
        self.assertLess(down_index, firewall_remove_index)
        self.assertIn("trap 'handle_signal INT' INT", script)
        self.assertIn("trap 'handle_signal TERM' TERM", script)
        self.assertIn("trap 'handle_signal HUP' HUP", script)
        self.assertIn("--recover RUN_ID", script)
        self.assertIn('docker --context "$docker_context" ps -aq --filter "label=com.docker.compose.project=$project"', script)
        self.assertIn('docker --context "$docker_context" ps -aq --filter "name=$project"', script)
        self.assertIn('checkpoint_operation firewall_rule_3 intent', script)

    def test_recovery_guards_baseline_before_destructive_steps_and_receipt(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        body = script[script.index("recover_run() {"):script.index("assert_policy_present() {")]
        self.assertLess(body.index("verify_preserved_baseline\n  capture_project_inventory"), body.index("compose_project_down || fail recovery_scoped_compose_down"))
        self.assertLess(body.index("verify_preserved_baseline\n    resources_may_exist=1"), body.index("compose_project_down || fail recovery_scoped_compose_down"))
        self.assertLess(body.rindex("verify_preserved_baseline"), body.index("recovery_state.py\" complete"))

    def test_normal_cleanup_final_guard_precedes_receipt_and_diagnostics_removal(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        body = script[script.index("cleanup() {"):script.index("handle_signal() {")]
        final_guard = body.rindex("verify_preserved_baseline")
        receipt = body.index('recovery_state.py" complete')
        diagnostics = body.index('rm -rf -- "$runtime_dir"', receipt)
        self.assertLess(final_guard, receipt)
        self.assertLess(receipt, diagnostics)

    def test_failed_baseline_guard_stops_normal_cleanup_and_preserves_runtime_evidence(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        cleanup = script[script.index("cleanup() {"):script.index("handle_signal() {")]
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / "runtime"
            runtime.mkdir()
            (runtime / "evidence").write_text("preserve")
            command = f'''set -Eeuo pipefail
runtime_dir={shlex.quote(str(runtime))}
recovery_dir=/nonexistent
project=n8n-r7-host-000000000001 subnet=10.253.241.0/24
baseline_evidence_only=false preflight_only=false recovery_mode=false
resources_may_exist=1 project_created=1 policy_installed=1 recovery_completed=0
state_was_published=false staging_dir= env_file= baseline_before= baseline_v6_before=
expected_compose_version=x script_dir=/tmp
verify_preserved_baseline() {{ echo guard-failed; return 1; }}
fail() {{ echo fail-$1; exit 42; }}
down_project() {{ echo down-called; }}
cleanup_owned_policy() {{ echo firewall-remove-called; }}
print_recovery_command() {{ echo recovery-command-called; }}
python3() {{ echo receipt-called; }}
rm() {{ echo diagnostics-remove-called; }}
{cleanup}
cleanup
'''
            result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("guard-failed", result.stdout)
            self.assertNotIn("down-called", result.stdout)
            self.assertNotIn("firewall-remove-called", result.stdout)
            self.assertNotIn("receipt-called", result.stdout)
            self.assertNotIn("diagnostics-remove-called", result.stdout)
            self.assertTrue((runtime / "evidence").exists())

    def test_failed_baseline_guard_stops_recovery_before_compose_or_policy_cleanup(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        recovery_body = script[script.index("recover_run() {"):script.index("assert_policy_present() {")]
        command = f'''set -Eeuo pipefail
script_dir=/tmp recovery_dir=/tmp project=n8n-r7-host-000000000001 runtime_dir=/tmp
inventory_profile=baseline baseline_before=/dev/null user_baseline_file=/dev/null
chain=BR7_TEST bridge=r7test api_ip=10.253.241.10 n8n_ip=10.253.241.20 subnet=10.253.241.0/24
resources_may_exist=0 compose_context=default docker_context=default
verify_preserved_baseline() {{ echo guard-failed; return 1; }}
capture_project_inventory() {{ echo inventory-called; }}
compose_project_down() {{ echo down-called; }}
cleanup_owned_policy() {{ echo firewall-remove-called; }}
fail() {{ echo fail-$1; exit 42; }}
python3() {{ if [[ "$2" == profile ]]; then echo baseline; elif [[ "$2" == user-baseline ]]; then cat >/dev/null; elif [[ "$2" == inspect-policy ]]; then echo '0 false false'; else echo unexpected-python; fi; }}
iptables-save() {{ :; }}
{recovery_body}
recover_run
'''
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("guard-failed", result.stdout)
        self.assertNotIn("inventory-called", result.stdout)
        self.assertNotIn("down-called", result.stdout)
        self.assertNotIn("firewall-remove-called", result.stdout)
        self.assertNotIn("recovery_completion_receipt", result.stdout)

    def test_final_guard_drift_after_new_project_teardown_skips_receipt_and_keeps_diagnostics(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        cleanup = script[script.index("cleanup() {"):script.index("handle_signal() {")]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime"
            runtime.mkdir()
            v4 = root / "v4.before"
            v6 = root / "v6.before"
            v4.write_text("v4-snapshot\n")
            v6.write_text("v6-snapshot\n")
            (runtime / "evidence").write_text("preserve")
            command = f'''set -Eeuo pipefail
runtime_dir={shlex.quote(str(runtime))}
recovery_dir=/nonexistent
project=n8n-r7-host-000000000001 subnet=10.253.241.0/24
baseline_evidence_only=false preflight_only=false recovery_mode=false
resources_may_exist=1 project_created=1 policy_installed=0 recovery_completed=0
state_was_published=false staging_dir= env_file= baseline_before={shlex.quote(str(v4))} baseline_v6_before={shlex.quote(str(v6))}
expected_compose_version=x script_dir=/tmp guard_count=0
verify_preserved_baseline() {{ guard_count=$((guard_count + 1)); echo guard-$guard_count; (( guard_count < 2 )); }}
fail() {{ echo fail-$1; exit 42; }}
down_project() {{ echo down-called; return 0; }}
snapshot_without_owned_policy() {{ cat "$1" >"$2"; }}
firewall_snapshots_equal() {{ cmp -s "$1" "$2"; }}
iptables-save() {{ cat {shlex.quote(str(v4))}; }}
ip6tables-save() {{ cat {shlex.quote(str(v6))}; }}
python3() {{ echo receipt-called; }}
rm() {{ echo diagnostics-remove-called; }}
print_recovery_command() {{ echo recovery-command-called; }}
{cleanup}
cleanup
'''
            result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("down-called", result.stdout)
            self.assertIn("guard-2", result.stdout)
            self.assertNotIn("receipt-called", result.stdout)
            self.assertNotIn("diagnostics-remove-called", result.stdout)
            self.assertTrue((runtime / "evidence").exists())


if __name__ == "__main__":
    unittest.main()
