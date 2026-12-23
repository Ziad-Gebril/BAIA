#!/usr/bin/env bash
# Manual, scoped teardown for ONE stuck R7 run whose resources can no longer be
# attested (e.g. n8n-r7-host-af785aef3ac2: full-profile attestation never
# recorded, then its kernel bridge was destroyed when the bridge module was
# unloaded). Neither --attest-late nor --recover can prove the bridge identity,
# so they correctly refuse; this script removes only what it can prove belongs
# to the run, and records that the run's validation FAILED.
#
#   manual_teardown_stuck_run.sh RUN_ID             read-only check; changes nothing
#   manual_teardown_stuck_run.sh RUN_ID --execute   re-checks everything, then removes
#
# It never recreates bridges, never touches another project's containers or
# networks, never flushes chains, and never marks the run as completed/passed.
set -Eeuo pipefail
set +x
umask 077

usage() {
  printf 'Usage: %s RUN_ID [--execute]\n' "$0" >&2
  exit 2
}

mode=check
if [[ "$#" -eq 1 ]]; then
  run_id="$1"
elif [[ "$#" -eq 2 && "$2" == --execute ]]; then
  run_id="$1"
  mode=execute
else
  usage
fi
[[ "$run_id" =~ ^n8n-r7-host-[a-f0-9]{12}$ ]] || usage

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
recovery_root="${R7_RECOVERY_ROOT:-/var/lib/baia-n8n-r7/runs}"
run_dir="$recovery_root/$run_id"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/r7-manual-teardown.XXXXXX")"
chmod 700 "$work_dir"
mutations_done=none
finished=0

stop() {
  printf 'MANUAL_TEARDOWN_STOPPED run_id=%s mode=%s reason=%s mutations_done=%s work_dir=%s\n' \
    "$run_id" "$mode" "$1" "$mutations_done" "$work_dir" >&2
  exit 1
}

on_exit() {
  local status=$?
  trap - EXIT
  if [[ "$status" -ne 0 && "$finished" != 1 ]]; then
    printf 'MANUAL_TEARDOWN_INCOMPLETE run_id=%s mode=%s mutations_done=%s work_dir_preserved=%s\n' \
      "$run_id" "$mode" "$mutations_done" "$work_dir" >&2
  elif [[ "$status" -eq 0 ]]; then
    rm -rf -- "$work_dir"
  fi
  exit "$status"
}
trap on_exit EXIT

# ---------------------------------------------------------------------------
# Python helper: identity checks against the manifest and the compose topology.
# ---------------------------------------------------------------------------
cat >"$work_dir/helper.py" <<'PY'
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import recovery_state as recovery  # noqa: E402

FULL = recovery.PROFILE_SERVICES["full"]


def fail(reason: str) -> None:
    print(reason, file=sys.stderr)
    raise SystemExit(1)


def window(run_dir: Path, run_id: str) -> tuple[int, int]:
    manifest = recovery.load_manifest(run_dir, run_id, os.geteuid())
    ops = manifest["operations"]
    for name in ("compose_down_before_full", "compose_full_up"):
        if not isinstance(ops.get(name), dict) or ops[name].get("phase") != "complete":
            fail(f"lifecycle_step_incomplete:{name}")
    forbidden = sorted(n for n in ops if recovery.LATE_ATTESTATION_FORBIDDEN_OPERATIONS.fullmatch(n))
    if forbidden:
        fail("run_mutated_after_full_startup:" + ",".join(forbidden))
    if max(ops, key=lambda n: ops[n]["time_ns"]) != "compose_full_up":
        fail("compose_full_up_not_last_step")
    down, up = ops["compose_down_before_full"]["time_ns"], ops["compose_full_up"]["time_ns"]
    if not down < up:
        fail("lifecycle_window_invalid")
    return down, up


def verify_docker(script_dir, run_dir, run_id, containers_path, networks_path):
    run_dir = Path(run_dir)
    manifest = recovery.load_manifest(run_dir, run_id, os.geteuid())
    down, up = window(run_dir, run_id)
    containers = json.loads(Path(containers_path).read_text() or "[]")
    networks = json.loads(Path(networks_path).read_text() or "[]")
    if not isinstance(containers, list) or not isinstance(networks, list):
        fail("docker_inventory_malformed")

    # Containers: exactly the 7 full-profile services of this project.
    if len(containers) != len(FULL):
        fail(f"container_count:{len(containers)}!={len(FULL)}")
    by_service, container_ids = {}, set()
    for item in containers:
        labels = (item.get("Config") or {}).get("Labels") or {}
        service = labels.get("com.docker.compose.service")
        name = str(item.get("Name", "")).lstrip("/")
        if labels.get("com.docker.compose.project") != run_id or service not in FULL:
            fail(f"container_not_owned:{name}")
        if name != f"{run_id}-{service}-1" or service in by_service:
            fail(f"container_name_unexpected:{name}")
        created = recovery.parse_docker_created_ns(str(item.get("Created", "")))
        if not down < created <= up:
            fail(f"container_created_outside_run_window:{name}")
        attached = set(((item.get("NetworkSettings") or {}).get("Networks") or {}))
        if attached != {f"{run_id}_{logical}" for logical in FULL[service]}:
            fail(f"container_attachments_unexpected:{name}")
        by_service[service] = item
        container_ids.add(item["Id"])
    egress = lambda svc: by_service[svc]["NetworkSettings"]["Networks"][f"{run_id}_n8n_egress"].get("IPAddress")
    if egress("n8n") != manifest["n8n_ip"] or egress("api-egress") != manifest["api_ip"]:
        fail("pinned_addresses_mismatch")

    # Networks: exactly the 6 full-profile networks, only this run's endpoints.
    expected_networks = {f"{run_id}_{logical}": logical for logical in recovery.FULL_NETWORKS}
    if len(networks) != len(expected_networks):
        fail(f"network_count:{len(networks)}!={len(expected_networks)}")
    seen = set()
    for item in networks:
        name = item.get("Name")
        labels = item.get("Labels") or {}
        logical = expected_networks.get(name)
        if logical is None or name in seen:
            fail(f"network_name_unexpected:{name}")
        if labels.get("com.docker.compose.project") != run_id or labels.get("com.docker.compose.network") != logical:
            fail(f"network_not_owned:{name}")
        if item.get("Driver") != "bridge" or item.get("Internal") is not True:
            fail(f"network_kind_unexpected:{name}")
        created = recovery.parse_docker_created_ns(str(item.get("Created", "")))
        if not down < created <= up:
            fail(f"network_created_outside_run_window:{name}")
        endpoints = set((item.get("Containers") or {}))
        expected_endpoints = {c["Id"] for c in by_service.values() if name in c["NetworkSettings"]["Networks"]}
        if endpoints != expected_endpoints:
            fail(f"network_endpoints_unexpected:{name}")
        if logical == "n8n_egress":
            options = item.get("Options") or {}
            subnets = [row.get("Subnet") for row in ((item.get("IPAM") or {}).get("Config") or [])]
            if options.get("com.docker.network.bridge.name") != manifest["bridge"] or subnets != [manifest["subnet"]]:
                fail("n8n_egress_identity_mismatch")
        seen.add(name)

    print(" ".join(sorted(container_ids)))
    print(" ".join(sorted(item["Id"] for item in networks)))
    for item in sorted(containers, key=lambda c: c["Name"]):
        print(f"container {item['Id'][:12]} {item['Name'].lstrip('/')}", file=sys.stderr)
    for item in sorted(networks, key=lambda n: n["Name"]):
        print(f"network   {item['Id'][:12]} {item['Name']}", file=sys.stderr)


def record(run_dir, run_id, phase, payload_path):
    path = Path(run_dir) / "manual-cleanup.json"
    payload = json.loads(Path(payload_path).read_text())
    base = {
        "schema": 1,
        "run_id": run_id,
        "validation_outcome": "failed",
        "failed_check": "exact_resource_attestation_record",
        "cleanup_check_failed": "exact_resource_attestation_mismatch",
        "cleanup_method": "manual_scoped_teardown",
        "why_manual": ("full-profile attestation was never recorded; the run's kernel bridge was then "
                       "destroyed when the bridge module was unloaded (modprobe -r br_netfilter), so "
                       "--attest-late and --recover cannot prove bridge identity and correctly refuse"),
        "note": "This run did NOT pass validation. Cleanup was manual and is not a normal recovery completion.",
    }
    if phase == "start":
        if path.exists() or path.is_symlink():
            fail("manual_cleanup_record_already_exists")
        data = {**base, **payload, "status": "started", "started_ns": time.time_ns()}
        recovery.atomic_create(path, (json.dumps(data, sort_keys=True) + "\n").encode(), 0o600)
    else:
        current = json.loads(path.read_text())
        if current.get("status") != "started" or current.get("run_id") != run_id:
            fail("manual_cleanup_record_state_invalid")
        data = {**current, **payload, "status": "completed", "completed_ns": time.time_ns()}
        recovery.atomic_write(path, (json.dumps(data, sort_keys=True) + "\n").encode(), 0o600)


CONFIG_KEYS = ("project", "network", "bridge", "chain", "api_ip", "n8n_ip", "subnet", "engine_version",
               "compose_version", "docker_context", "docker_socket_path", "docker_socket_identity")


def config(run_dir, run_id):
    # Same ownership rule as `recovery_state.py status`: run directory, manifest,
    # env and snapshots must be owned by the effective uid with 0700/0600 modes,
    # and every digest/identity/topology check in load_manifest still applies.
    # The shell's root gate makes that uid 0 on a real host. (`recovery_state.py
    # config` hard-codes uid 0 instead, which disagreed with `status`.)
    manifest = recovery.load_manifest(Path(run_dir), run_id, os.geteuid())
    for key in CONFIG_KEYS:
        print(manifest[key])


def sha256(path):
    print(hashlib.sha256(Path(path).read_bytes()).hexdigest())


if __name__ == "__main__":
    command = sys.argv[2]
    if command == "verify-docker":
        verify_docker(*sys.argv[1:2], *sys.argv[3:])
    elif command == "config":
        try:
            config(*sys.argv[3:5])
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
            fail(f"manifest_invalid:{type(error).__name__}")
    elif command == "record":
        record(*sys.argv[3:])
    elif command == "sha256":
        sha256(sys.argv[3])
    else:
        fail("helper_command_unknown")
PY

helper() { python3 "$work_dir/helper.py" "$script_dir" "$@"; }

# ---------------------------------------------------------------------------
# Identity checks. All read-only. Any mismatch stops before anything changes.
# ---------------------------------------------------------------------------
load_run_identity() {
  [[ "$(id -u)" == 0 ]] || stop root_required
  [[ -d "$run_dir" ]] || stop run_directory_missing
  local status
  status="$(python3 "$script_dir/recovery_state.py" status "$run_dir" "$run_id" 2>/dev/null)" || stop run_status_unreadable
  [[ "$status" == "blocked:exact_resource_attestation_missing" ]] || stop "run_status_not_eligible:$status"
  local marker
  for marker in late-attestation.json completion.json manual-cleanup.json; do
    [[ ! -e "$run_dir/$marker" && ! -L "$run_dir/$marker" ]] || stop "unexpected_run_record:$marker"
  done
  local config
  config="$(helper config "$run_dir" "$run_id" 2>/dev/null)" || stop manifest_invalid
  mapfile -t values <<<"$config"
  [[ "${#values[@]}" -eq 12 && "${values[0]}" == "$run_id" ]] || stop manifest_shape
  # Network name and subnet are checked by the helper straight from the manifest.
  bridge="${values[2]}" chain="${values[3]}" api_ip="${values[4]}" n8n_ip="${values[5]}"
  docker_context="${values[9]}" docker_socket_path="${values[10]}" docker_socket_identity="${values[11]}"
  baseline_v4="$run_dir/iptables.before"
  baseline_v6="$run_dir/ip6tables.before"
  [[ "$(docker context show 2>/dev/null)" == "$docker_context" ]] || stop docker_context_differs_from_run
  [[ "$(docker context inspect "$docker_context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null)" == "unix://$docker_socket_path" ]] \
    || stop docker_endpoint_differs_from_run
  [[ "$(stat -Lc '%d:%i' "$docker_socket_path" 2>/dev/null)" == "$docker_socket_identity" ]] \
    || stop docker_socket_identity_differs_from_run
}

collect_docker_inventory() {
  local label_ids name_ids label_nets name_nets
  label_ids="$(docker --context "$docker_context" ps -aq --no-trunc --filter "label=com.docker.compose.project=$run_id")" \
    || stop container_inventory_unavailable
  name_ids="$(docker --context "$docker_context" ps -aq --no-trunc --filter "name=$run_id")" \
    || stop container_inventory_unavailable
  mapfile -t inventory_container_ids < <(printf '%s\n%s\n' "$label_ids" "$name_ids" | grep -v '^$' | LC_ALL=C sort -u)
  label_nets="$(docker --context "$docker_context" network ls -q --no-trunc --filter "label=com.docker.compose.project=$run_id")" \
    || stop network_inventory_unavailable
  name_nets="$(docker --context "$docker_context" network ls -q --no-trunc --filter "name=$run_id")" \
    || stop network_inventory_unavailable
  mapfile -t inventory_network_ids < <(printf '%s\n%s\n' "$label_nets" "$name_nets" | grep -v '^$' | LC_ALL=C sort -u)
  if [[ "${#inventory_container_ids[@]}" -gt 0 ]]; then
    docker --context "$docker_context" inspect "${inventory_container_ids[@]}" >"$work_dir/containers.json" \
      || stop container_inspect_failed
  else
    printf '[]\n' >"$work_dir/containers.json"
  fi
  if [[ "${#inventory_network_ids[@]}" -gt 0 ]]; then
    docker --context "$docker_context" network inspect "${inventory_network_ids[@]}" >"$work_dir/networks.json" \
      || stop network_inspect_failed
  else
    printf '[]\n' >"$work_dir/networks.json"
  fi
}

verify_docker_ownership() {
  collect_docker_inventory
  local verified
  verified="$(helper verify-docker "$run_dir" "$run_id" "$work_dir/containers.json" "$work_dir/networks.json" \
    2>"$work_dir/docker-identity.txt")" || stop "docker_identity:$(tail -n1 "$work_dir/docker-identity.txt")"
  mapfile -t verified_lines <<<"$verified"
  read -r -a owned_container_ids <<<"${verified_lines[0]}"
  read -r -a owned_network_ids <<<"${verified_lines[1]}"
  [[ "${#owned_container_ids[@]}" -eq 7 && "${#owned_network_ids[@]}" -eq 6 ]] || stop docker_identity_count
}

rule_spec() {
  case "$1" in
    1) spec=(-i "$bridge" -s "$n8n_ip" -d "$api_ip" -p tcp --dport 8080 -j ACCEPT) ;;
    2) spec=(-i "$bridge" -s "$api_ip" -d "$n8n_ip" -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctorigsrc "$n8n_ip" --ctorigdst "$api_ip" --ctorigdstport 8080 -j ACCEPT) ;;
    3) spec=(-i "$bridge" -s "$api_ip" -d "$n8n_ip" -p tcp --dport 5678 -j DROP) ;;
    4) spec=(-i "$bridge" -s "$api_ip" -d "$n8n_ip" -j DROP) ;;
    5) spec=(-j RETURN) ;;
    *) stop rule_number_invalid ;;
  esac
}

verify_owned_policy() {
  iptables-save >"$work_dir/firewall.v4" || stop firewall_snapshot_failed
  local state
  # Exact 5 rules, exactly one reference (the DOCKER-USER jump), and DOCKER-USER
  # otherwise identical to the pre-run baseline snapshot.
  state="$(python3 "$script_dir/host_firewall_checks.py" inspect-policy \
    "$chain" "$bridge" "$api_ip" "$n8n_ip" "$baseline_v4" <"$work_dir/firewall.v4")" || stop owned_policy_ambiguous
  [[ "$state" == "5 true true" ]] || stop "owned_policy_state:$state"
  iptables -C DOCKER-USER -i "$bridge" -j "$chain" 2>/dev/null || stop owned_jump_not_exact
  local number
  for number in 1 2 3 4 5; do
    rule_spec "$number"
    iptables -C "$chain" "${spec[@]}" 2>/dev/null || stop "owned_rule_${number}_not_exact"
  done
}

verify_everything() {
  load_run_identity
  verify_docker_ownership
  verify_owned_policy
  python3 "$script_dir/baseline_guard.py" verify "$run_dir" >/dev/null 2>&1 || stop preserved_baseline_guard_failed
}

print_plan() {
  printf 'PLAN run_id=%s\n' "$run_id"
  sed 's/^/PLAN remove /' "$work_dir/docker-identity.txt"
  printf 'PLAN iptables -D DOCKER-USER -i %s -j %s\n' "$bridge" "$chain"
  local number
  for number in 5 4 3 2 1; do
    rule_spec "$number"
    printf 'PLAN iptables -D %s %s\n' "$chain" "${spec[*]}"
  done
  printf 'PLAN iptables -X %s\n' "$chain"
  printf 'PLAN record %s/manual-cleanup.json validation_outcome=failed cleanup_method=manual_scoped_teardown\n' "$run_dir"
}

verify_everything
print_plan

if [[ "$mode" == check ]]; then
  finished=1
  printf 'CHECK manual_teardown_eligible PASS run_id=%s containers=7 networks=6 owned_rules=5 owned_jump=1 nothing_changed=true\n' "$run_id"
  exit 0
fi

# ---------------------------------------------------------------------------
# Execute. Everything above was re-run just now; act only on the verified IDs.
# ---------------------------------------------------------------------------
evidence_dir="$run_dir/manual-cleanup-evidence"
[[ ! -e "$evidence_dir" ]] || stop evidence_directory_already_exists
mkdir -m 700 -- "$evidence_dir" || stop evidence_directory_create_failed
cp -- "$work_dir/containers.json" "$work_dir/networks.json" "$work_dir/firewall.v4" \
  "$work_dir/docker-identity.txt" "$evidence_dir/" || stop evidence_copy_failed
ip6tables-save >"$evidence_dir/firewall.v6.before-teardown" || stop firewall_v6_snapshot_failed
chmod 600 "$evidence_dir"/* || stop evidence_mode_failed

python3 - "$work_dir/start.json" "${owned_container_ids[*]}" "${owned_network_ids[*]}" "$evidence_dir" <<'PY'
import json, sys
path, containers, networks, evidence = sys.argv[1:]
json.dump({"container_ids": containers.split(), "network_ids": networks.split(),
           "evidence_dir": evidence}, open(path, "w"))
PY
helper record "$run_dir" "$run_id" start "$work_dir/start.json" || stop manual_cleanup_record_start_failed

docker --context "$docker_context" rm -f "${owned_container_ids[@]}" >/dev/null || stop container_removal_failed
mutations_done=containers_removed
docker --context "$docker_context" network rm "${owned_network_ids[@]}" >/dev/null || stop network_removal_failed
mutations_done=containers_and_networks_removed

collect_docker_inventory
[[ "${#inventory_container_ids[@]}" -eq 0 && "${#inventory_network_ids[@]}" -eq 0 ]] || stop docker_resources_remain

# The owned policy must still be exactly what was verified before touching it.
verify_owned_policy
iptables -D DOCKER-USER -i "$bridge" -j "$chain" || stop jump_removal_failed
mutations_done=docker_removed_and_jump_removed
for number in 5 4 3 2 1; do
  rule_spec "$number"
  iptables -D "$chain" "${spec[@]}" || stop "rule_${number}_removal_failed"
  mutations_done="docker_removed_jump_removed_rules_${number}_to_5_removed"
done
[[ -z "$(iptables -S "$chain" | grep '^-A ' || true)" ]] || stop owned_chain_not_empty
iptables -X "$chain" || stop chain_delete_failed
mutations_done=docker_and_owned_policy_removed

python3 "$script_dir/host_firewall_checks.py" user-baseline <"$baseline_v4" >"$work_dir/docker-user.baseline" \
  || stop docker_user_baseline_unreadable
iptables -S DOCKER-USER | python3 "$script_dir/host_firewall_checks.py" restore "$work_dir/docker-user.baseline" \
  || stop docker_user_not_restored_to_baseline

# Report (not gate) whether the whole firewall matches the pre-run snapshots,
# using the same normalizer as recovery. Differences are kept as evidence.
iptables-save >"$evidence_dir/firewall.v4.after-teardown"
ip6tables-save >"$evidence_dir/firewall.v6.after-teardown"
v4_match=false
v6_match=false
python3 "$script_dir/host_firewall_checks.py" normalize-firewall-snapshot <"$baseline_v4" >"$work_dir/b4" \
  && python3 "$script_dir/host_firewall_checks.py" normalize-firewall-snapshot <"$evidence_dir/firewall.v4.after-teardown" >"$work_dir/a4" \
  && { diff -u "$work_dir/b4" "$work_dir/a4" >"$evidence_dir/firewall.v4.diff" && v4_match=true || true; }
python3 "$script_dir/host_firewall_checks.py" normalize-firewall-snapshot <"$baseline_v6" >"$work_dir/b6" \
  && python3 "$script_dir/host_firewall_checks.py" normalize-firewall-snapshot <"$evidence_dir/firewall.v6.after-teardown" >"$work_dir/a6" \
  && { diff -u "$work_dir/b6" "$work_dir/a6" >"$evidence_dir/firewall.v6.diff" && v6_match=true || true; }
chmod 600 "$evidence_dir"/*

python3 - "$work_dir/finish.json" "$v4_match" "$v6_match" <<'PY'
import json, sys
path, v4, v6 = sys.argv[1:]
json.dump({"docker_resources_removed": True, "owned_policy_removed": True,
           "docker_user_restored_to_baseline": True,
           "firewall_v4_matches_pre_run_snapshot": v4 == "true",
           "firewall_v6_matches_pre_run_snapshot": v6 == "true"}, open(path, "w"))
PY
helper record "$run_dir" "$run_id" finish "$work_dir/finish.json" || stop manual_cleanup_record_finish_failed

finished=1
printf 'CHECK manual_teardown_complete PASS run_id=%s validation_outcome=failed cleanup_method=manual firewall_v4_matches_pre_run=%s firewall_v6_matches_pre_run=%s evidence=%s\n' \
  "$run_id" "$v4_match" "$v6_match" "$evidence_dir"
