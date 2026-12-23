import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import baseline_guard


class BaselineGuardTests(unittest.TestCase):
    def pin(self, root, run_id, attestation):
        generations = root / baseline_guard.GENERATIONS_DIR
        generations.mkdir(mode=0o700)
        encoded = json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode()
        record = {"schema": 1, "run_id": run_id,
                  "attestation_sha256": hashlib.sha256(encoded).hexdigest()}
        record_data = (json.dumps(record, sort_keys=True) + "\n").encode()
        path = generations / f"{run_id}.json"
        path.write_bytes(record_data)
        path.chmod(0o600)
        pin = {"schema": 1, "run_id": run_id,
               "generation_sha256": hashlib.sha256(record_data).hexdigest()}
        path = root / baseline_guard.ACTIVE_PIN_NAME
        path.write_text(json.dumps(pin, sort_keys=True) + "\n")
        path.chmod(0o600)

    def test_validates_pinned_manifest_then_exact_live_resources(self):
        run_id = "n8n-r7-host-123456abcdef"
        attestation = {"containers": [{"id": "a"}, {"id": "b"}], "networks": [{"id": "c"}]}
        manifest = {"resource_attestations": {"baseline": attestation}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pin(root, run_id, attestation)
            run_dir = root / run_id
            run_dir.mkdir(mode=0o700)
            (run_dir / baseline_guard.SNAPSHOT_NAME).write_text(
                json.dumps(baseline_guard._snapshot(attestation, run_id)))
            (run_dir / baseline_guard.SNAPSHOT_NAME).chmod(0o600)
            with patch.object(baseline_guard, "_sealed_manifest", return_value=manifest), \
                 patch.object(baseline_guard.evidence_collector, "collect_validated_resources",
                              return_value={"container_ids": ["a", "b"], "network_id": "c"}) as live:
                baseline_guard.verify_baseline(run_dir, root=root, runner=lambda args: "", expected_uid=os.geteuid())
            live.assert_called_once_with(run_id, manifest, runner=live.call_args.kwargs["runner"])

    def test_live_identity_drift_fails_closed(self):
        run_id = "n8n-r7-host-123456abcdef"
        attestation = {"containers": [{"id": "a"}], "networks": [{"id": "c"}]}
        manifest = {"resource_attestations": {"baseline": attestation}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pin(root, run_id, attestation)
            run_dir = root / run_id
            run_dir.mkdir(mode=0o700)
            (run_dir / baseline_guard.SNAPSHOT_NAME).write_text(
                json.dumps(baseline_guard._snapshot(attestation, run_id)))
            (run_dir / baseline_guard.SNAPSHOT_NAME).chmod(0o600)
            with patch.object(baseline_guard, "_sealed_manifest", return_value=manifest), \
                 patch.object(baseline_guard.evidence_collector, "collect_validated_resources",
                              return_value={"container_ids": [], "network_id": "c"}):
                with self.assertRaisesRegex(baseline_guard.evidence_collector.Blocked,
                                            "preserved_baseline_identity_mismatch"):
                    baseline_guard.verify_baseline(run_dir, root=root, expected_uid=os.geteuid())

    def test_missing_active_pin_fails_closed_without_legacy_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(baseline_guard.evidence_collector.Blocked):
                baseline_guard._active_baseline_id(Path(directory), os.geteuid())

    def test_pin_record_digest_and_attestation_are_checked(self):
        run_id = "n8n-r7-host-123456abcdef"
        attestation = {"containers": [{"id": "a"}], "networks": [{"id": "c"}]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pin(root, run_id, attestation)
            generation = root / baseline_guard.GENERATIONS_DIR / f"{run_id}.json"
            generation.write_text("{}\n")
            generation.chmod(0o600)
            with self.assertRaisesRegex(baseline_guard.evidence_collector.Blocked, "baseline_pin_digest_mismatch"):
                baseline_guard._active_baseline_id(root, os.geteuid())

    def test_activation_preserves_historical_run_and_rejects_reused_generation(self):
        run_id = "n8n-r7-host-123456abcdef"
        attestation = {"containers": [{"id": "a"}, {"id": "b"}], "networks": [{"id": "c"}]}
        manifest = {"run_id": run_id, "operations": {"compose_baseline_up": {"phase": "complete"}},
                    "resource_attestations": {"baseline": attestation}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            historical = root / baseline_guard.BASELINE_RUN_ID
            historical.mkdir(mode=0o700)
            marker = historical / "historical-marker"
            marker.write_text("preserve")
            with patch.object(baseline_guard, "_sealed_manifest", return_value=manifest), \
                 patch.object(baseline_guard.evidence_collector, "collect_validated_resources",
                              return_value={"container_ids": ["a", "b"], "network_id": "c"}):
                baseline_guard.activate_baseline(run_id, root=root, expected_uid=os.geteuid())
                self.assertEqual(baseline_guard._active_baseline_id(root, os.geteuid()), run_id)
                self.assertEqual(marker.read_text(), "preserve")
                with self.assertRaises(FileExistsError):
                    baseline_guard.activate_baseline(run_id, root=root, expected_uid=os.geteuid())

    def test_missing_or_tampered_snapshot_blocks(self):
        run_id = "n8n-r7-host-123456abcdef"
        attestation = {"containers": [{"id": "a"}], "networks": [{"id": "c"}]}
        manifest = {"resource_attestations": {"baseline": attestation}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pin(root, run_id, attestation)
            run_dir = root / run_id
            run_dir.mkdir(mode=0o700)
            with patch.object(baseline_guard, "_sealed_manifest", return_value=manifest):
                with self.assertRaises((FileNotFoundError, OSError)):
                    baseline_guard.verify_baseline(run_dir, root=root, expected_uid=os.geteuid())
                path = run_dir / baseline_guard.SNAPSHOT_NAME
                path.write_text("{}")
                path.chmod(0o600)
                with self.assertRaisesRegex(baseline_guard.evidence_collector.Blocked, "baseline_snapshot_mismatch"):
                    baseline_guard.verify_baseline(run_dir, root=root, expected_uid=os.geteuid())

    def test_runner_establishment_is_exact_id_baseline_only_and_never_cleans_resources(self):
        script = (Path(__file__).parent / "run_native_host_validation.sh").read_text()
        self.assertIn('--establish-baseline RUN_ID', script)
        self.assertIn('baseline_evidence_only_run\n    python3 "$script_dir/baseline_guard.py" activate "$project" "$recovery_root"', script)
        self.assertIn('if [[ "$establish_baseline" != true ]]; then\n      verify_preserved_baseline', script)
        branch = script[script.index('if [[ "$establish_baseline" == true ]]; then', script.index('if [[ "$baseline_evidence_only" == true ]]; then')):]
        branch = branch[:branch.index('\n  fi\n  python3 "$script_dir/baseline_guard.py" seal')]
        self.assertNotIn("compose_project_down", branch)
        self.assertNotIn("docker system prune", branch)


if __name__ == "__main__":
    unittest.main()
