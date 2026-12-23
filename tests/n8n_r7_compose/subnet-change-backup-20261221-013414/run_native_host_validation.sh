#!/usr/bin/env bash
# One-shot, native-host-only R7 firewall validation. This file is a handoff
# artifact; it must be independently reviewed before execution on a native host.
set -Eeuo pipefail
set +x
umask 077

preflight_only=false
baseline_evidence_only=false
establish_baseline=false
recovery_mode=false
recovery_id=""
establish_id=""
if [[ "$#" -eq 1 && "$1" == "--preflight-only" ]]; then
  preflight_only=true
elif [[ "$#" -eq 1 && "$1" == "--baseline-evidence-only" ]]; then
  baseline_evidence_only=true
elif [[ "$#" -eq 2 && "$1" == "--establish-baseline" && "$2" =~ ^n8n-r7-host-[a-f0-9]{12}$ ]]; then
  establish_baseline=true
  baseline_evidence_only=true
  establish_id="$2"
elif [[ "$#" -eq 2 && "$1" == "--recover" && "$2" =~ ^n8n-r7-host-[a-f0-9]{12}$ ]]; then
  recovery_mode=true
  recovery_id="$2"
elif [[ "$#" -ne 0 ]]; then
  printf 'Usage: %s [--preflight-only | --baseline-evidence-only | --establish-baseline RUN_ID | --recover RUN_ID]\n' "$0" >&2
  exit 2
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
compose_file="$script_dir/compose.yaml"
project="${recovery_id:-${establish_id:-n8n-r7-host-$(python3 -c 'import secrets; print(secrets.token_hex(6))')}}"
project_suffix="${project#n8n-r7-host-}"
bridge="r7${project_suffix}"
chain="BR7_${project_suffix^^}"
network="${project}_n8n_egress"
inventory_profile="baseline"
recovery_root="/var/lib/baia-n8n-r7/runs"
recovery_dir="$recovery_root/$project"
staging_dir=""
env_file=""
docker_context=""
docker_socket_path=""
docker_socket_identity=""
api_ip="10.253.241.10"
n8n_ip="10.253.241.20"
subnet="10.253.241.0/24"
expected_engine_version="29.1.3"
# Must be supplied by the owner after independently checking the target native host.
expected_compose_version="${R7_VERIFIED_COMPOSE_VERSION:-}"
resources_may_exist=0
project_created=0
policy_installed=0
chain_created=0
jump_installed=0
owned_rule_count=0
baseline_before="$recovery_dir/iptables.before"
baseline_v6_before="$recovery_dir/ip6tables.before"
recovery_completed=0
baseline_evidence_complete=0
ipam_failure_evidence_unavailable=0

if [[ "$recovery_mode" == true ]]; then
  recovery_status="$(python3 "$script_dir/recovery_state.py" status "$recovery_dir" "$project")" || {
    printf 'CHECK recovery_manifest_validation FAIL\n' >&2
    exit 1
  }
  if [[ "$recovery_status" == cleaned ]]; then
    printf 'CHECK run_already_cleaned PASS\n'
    exit 0
  fi
  if [[ "$recovery_status" == blocked:* ]]; then
    printf 'RECOVERY_BLOCKED run_id=%s reason=%s action=none\n' "$project" "${recovery_status#blocked:}" >&2
    exit 1
  fi
  [[ "$recovery_status" == active ]] || { printf 'CHECK recovery_state_status FAIL\n' >&2; exit 1; }
  recovery_config="$(python3 "$script_dir/recovery_state.py" config "$recovery_dir" "$project")" || {
    printf 'CHECK recovery_manifest_validation FAIL\n' >&2
    exit 1
  }
  mapfile -t recovery_values <<<"$recovery_config"
  [[ "${#recovery_values[@]}" -eq 12 ]] || { printf 'CHECK recovery_manifest_shape FAIL\n' >&2; exit 1; }
  project="${recovery_values[0]}"
  network="${recovery_values[1]}"
  bridge="${recovery_values[2]}"
  chain="${recovery_values[3]}"
  api_ip="${recovery_values[4]}"
  n8n_ip="${recovery_values[5]}"
  subnet="${recovery_values[6]}"
  manifest_engine_version="${recovery_values[7]}"
  manifest_compose_version="${recovery_values[8]}"
  manifest_docker_context="${recovery_values[9]}"
  manifest_docker_socket_path="${recovery_values[10]}"
  manifest_docker_socket_identity="${recovery_values[11]}"
  expected_engine_version="$manifest_engine_version"
  env_file="$recovery_dir/test.env"
  baseline_before="$recovery_dir/iptables.before"
  baseline_v6_before="$recovery_dir/ip6tables.before"
fi

runtime_dir="$(mktemp -d "${TMPDIR:-/tmp}/n8n-r7-host.XXXXXX")"
chmod 700 "$runtime_dir"
if [[ "$recovery_mode" == true ]]; then
  current_baseline_v4="$runtime_dir/iptables.recovery-current"
  current_baseline_v6="$runtime_dir/ip6tables.recovery-current"
else
  current_baseline_v4="$runtime_dir/iptables.preflight"
  current_baseline_v6="$runtime_dir/ip6tables.preflight"
  env_file="$runtime_dir/test.env"
fi
baseline_compose="$runtime_dir/filter.compose"
baseline_v6_compose="$runtime_dir/filter6.compose"
docker_ipam_file="$runtime_dir/docker-ipam.json"
user_baseline_file="$runtime_dir/docker-user.before"
route_file="$runtime_dir/routes.json"
link_file="$runtime_dir/links.json"
network_names_file="$runtime_dir/network-name-check.txt"
containers_before_file="$runtime_dir/containers.before"
networks_before_file="$runtime_dir/networks.before"
socket_listeners_file="$runtime_dir/docker-socket-listeners.txt"
bridge_link_file="$runtime_dir/bridge-link.json"

compose() {
  R7_API_IP="$api_ip" R7_N8N_IP="$n8n_ip" R7_SUBNET="$subnet" docker --context "$docker_context" compose \
    --env-file "$env_file" --project-name "$project" --file "$compose_file" "$@"
}

checkpoint_operation() {
  local operation="$1" phase="$2"
  [[ -f "$recovery_dir/manifest.json" ]] || return 0
  printf '%s\n' "$phase" | python3 "$script_dir/recovery_state.py" checkpoint \
    "$recovery_dir" "$project" "$operation" || return 1
}

run_mutation() {
  local operation="$1"
  shift
  checkpoint_operation "$operation" intent || return 1
  "$@" || return $?
  checkpoint_operation "$operation" complete
}

compose_baseline_up() { compose --profile baseline up -d baseline-n8n baseline-api-egress-probe >/dev/null 2>&1; }
compose_full_up() { compose --profile full up -d >/dev/null 2>&1; }
# Services are profile-gated; down must enable every profile used by up.
compose_project_down() { compose --profile baseline --profile full down --remove-orphans >/dev/null 2>&1; }
compose_auth_stop() { compose stop gateway-auth >/dev/null 2>&1; }
compose_auth_start() { compose start gateway-auth >/dev/null 2>&1; }

verify_preserved_baseline() {
  [[ "$subnet" == "10.253.241.0/24" ]] || return 0
  python3 "$script_dir/baseline_guard.py" verify "$recovery_dir" >/dev/null 2>&1 \
    || fail preserved_baseline_identity_drift
}

verify_candidate_ipam() {
  docker --context "$docker_context" network ls -q >"$runtime_dir/ipam-network-ids.txt" 2>/dev/null \
    || fail docker_ipam_inventory_unavailable
  mapfile -t ipam_ids <"$runtime_dir/ipam-network-ids.txt"
  if [[ "${#ipam_ids[@]}" -gt 0 ]]; then
    docker --context "$docker_context" network inspect "${ipam_ids[@]}" >"$docker_ipam_file" 2>/dev/null \
      || fail docker_ipam_inventory_unavailable
  else
    printf '[]\n' >"$docker_ipam_file"
  fi
  local ipam_category evidence_digest
  ipam_category="$(python3 "$script_dir/host_firewall_checks.py" ipam-classify "$subnet" <"$docker_ipam_file")" \
    || { ipam_failure_evidence_unavailable=1; fail ipam_validator_execution; }
  case "$ipam_category" in
    clear) return 0 ;;
    overlap|invalid_inventory)
      evidence_digest="$(sha256sum <"$docker_ipam_file")" \
        || { ipam_failure_evidence_unavailable=1; fail ipam_evidence_digest; }
      evidence_digest="${evidence_digest%% *}"
      if ! python3 "$script_dir/recovery_state.py" failure-receipt "$recovery_dir" "$project" \
        candidate_ipam "$ipam_category" "$evidence_digest" >/dev/null 2>&1; then
        ipam_failure_evidence_unavailable=1
        fail ipam_failure_receipt_write
      fi
      fail "proof_subnet_docker_ipam_${ipam_category}"
      ;;
    *) ipam_failure_evidence_unavailable=1; fail ipam_validator_output_invalid ;;
  esac
}

record_resource_attestation() {
  local profile="$1"
  python3 "$script_dir/recovery_state.py" attest "$recovery_dir" "$project" "$profile" \
    "$runtime_dir/project-containers.tsv" "$runtime_dir/project-networks.json" "$bridge" "$subnet" \
    || fail exact_resource_attestation_record
}

verify_resource_attestation() {
  local profile="$1"
  python3 "$script_dir/recovery_state.py" verify-attestation "$recovery_dir" "$project" "$profile" \
    "$runtime_dir/project-containers.tsv" "$runtime_dir/project-networks.json" "$bridge" "$subnet" \
    || fail exact_resource_attestation_mismatch
}

assert_pre_run_inventory_unchanged() {
  docker --context "$docker_context" ps -a --format '{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.project"}}' \
    >"$runtime_dir/containers.recheck" 2>/dev/null || fail docker_container_inventory_recheck_unavailable
  docker --context "$docker_context" network ls -q >"$runtime_dir/network-ids.recheck" 2>/dev/null \
    || fail docker_network_inventory_recheck_unavailable
  mapfile -t current_network_ids <"$runtime_dir/network-ids.recheck"
  if [[ "${#current_network_ids[@]}" -gt 0 ]]; then
    docker --context "$docker_context" network inspect --format '{{.ID}}|{{.Name}}|{{if .Labels}}{{index .Labels "com.docker.compose.project"}}{{end}}|{{if .Labels}}{{index .Labels "com.docker.compose.network"}}{{end}}|{{if .Options}}{{index .Options "com.docker.network.bridge.name"}}{{end}}' \
      "${current_network_ids[@]}" >"$runtime_dir/networks.recheck" 2>/dev/null || fail docker_network_inventory_recheck_unavailable
  else
    : >"$runtime_dir/networks.recheck"
  fi
  LC_ALL=C sort -o "$runtime_dir/containers.recheck" "$runtime_dir/containers.recheck" || fail docker_container_inventory_recheck_sort
  LC_ALL=C sort -o "$runtime_dir/networks.recheck" "$runtime_dir/networks.recheck" || fail docker_network_inventory_recheck_sort
  cmp -s "$containers_before_file" "$runtime_dir/containers.recheck" || fail docker_container_inventory_changed_before_start
  cmp -s "$networks_before_file" "$runtime_dir/networks.recheck" || fail docker_network_inventory_changed_before_start
  ip -j link show >"$runtime_dir/links.recheck" 2>/dev/null || fail host_link_recheck_unavailable
  python3 "$script_dir/host_firewall_checks.py" collisions "$bridge" "$network" "$runtime_dir/links.recheck" "$network_names_file" \
    || fail generated_bridge_or_network_collision
}

capture_project_inventory() {
  local must_be_empty="${1:-false}" profile="${2:-$inventory_profile}"
  local require_complete="${3:-false}" ids_file="$runtime_dir/project-container-ids.txt"
  local name_ids_file="$runtime_dir/project-name-container-ids.txt"
  local containers_json="$runtime_dir/project-containers.tsv" networks_json="$runtime_dir/project-networks.json"
  local network_list="$runtime_dir/project-network-names.txt" exact_network_list="$runtime_dir/exact-network-name.txt"
  docker --context "$docker_context" ps -aq --filter "label=com.docker.compose.project=$project" >"$ids_file" \
    2>/dev/null || fail project_container_inventory_unavailable
  mapfile -t project_container_ids <"$ids_file"
  docker --context "$docker_context" ps -aq --filter "name=$project" >"$name_ids_file" 2>/dev/null \
    || fail project_name_inventory_unavailable
  mapfile -t project_name_ids <"$name_ids_file"
  for name_id in "${project_name_ids[@]}"; do
    found=false
    for labeled_id in "${project_container_ids[@]}"; do
      [[ "$name_id" == "$labeled_id" ]] && found=true
    done
    [[ "$found" == true ]] || project_container_ids+=("$name_id")
  done
  if [[ "${#project_container_ids[@]}" -gt 0 ]]; then
    printf '%s\n' "${project_container_ids[@]}" >"$ids_file"
  else
    : >"$ids_file"
  fi
  if [[ "${#project_container_ids[@]}" -gt 0 ]]; then
    docker --context "$docker_context" inspect --format '{{.Id}}|{{.Name}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{range $network, $endpoint := .NetworkSettings.Networks}}{{$network}}={{$endpoint.EndpointID}}={{$endpoint.IPAddress}};{{end}}' \
      "${project_container_ids[@]}" >"$containers_json" 2>/dev/null \
      || fail project_container_labels_unavailable
  else
    : >"$containers_json"
  fi
  docker --context "$docker_context" network ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}' \
    >"$network_list" 2>/dev/null || fail project_network_inventory_unavailable
  mapfile -t project_network_names <"$network_list"
  local logical candidate exact_network_present=false
  if [[ "$profile" == baseline ]]; then
    local -a expected_logical_networks=(n8n_egress)
  elif [[ "$profile" == full ]]; then
    local -a expected_logical_networks=(gateway_n8n gateway_auth gateway_client n8n_egress api_egress w1_gateway)
  else
    fail project_network_profile_invalid
  fi
  : >"$exact_network_list"
  for logical in "${expected_logical_networks[@]}"; do
    docker --context "$docker_context" network ls --filter "name=${project}_${logical}" --format '{{.Name}}' \
      >"$runtime_dir/exact-network-one.txt" 2>/dev/null || fail exact_network_inventory_unavailable
    while IFS= read -r candidate; do
      [[ "$candidate" == "${project}_${logical}" ]] || continue
      grep -Fxq -- "$candidate" "$network_list" || fail project_network_name_collision
      printf '%s\n' "$candidate" >>"$exact_network_list"
    done <"$runtime_dir/exact-network-one.txt"
  done
  mapfile -t exact_network_names <"$exact_network_list"
  if [[ "$require_complete" == true && "${#project_network_names[@]}" -ne "${#expected_logical_networks[@]}" ]]; then
    fail unexpected_project_network_set
  fi
  for candidate in "${project_network_names[@]}"; do
    local known=false
    for logical in "${expected_logical_networks[@]}"; do
      [[ "$candidate" == "${project}_${logical}" ]] && known=true
    done
    [[ "$known" == true ]] || fail unexpected_project_network
  done
  for candidate in "${exact_network_names[@]}"; do
    [[ "$candidate" == "$network" ]] && exact_network_present=true
  done
  if [[ "${#project_network_names[@]}" -gt 0 ]]; then
    docker --context "$docker_context" network inspect --format '{{.Id}}|{{.Name}}|{{if .Labels}}{{index .Labels "com.docker.compose.project"}}{{end}}|{{if .Labels}}{{index .Labels "com.docker.compose.network"}}{{end}}|{{if .Options}}{{index .Options "com.docker.network.bridge.name"}}{{end}}|{{range .IPAM.Config}}{{.Subnet}};{{end}}|{{.EnableIPv6}}|{{range $id, $endpoint := .Containers}}{{$id}}={{$endpoint.Name}}={{$endpoint.EndpointID}}={{$endpoint.IPv4Address}};{{end}}' \
      "${project_network_names[@]}" >"$networks_json" 2>/dev/null \
      || fail project_network_labels_unavailable
  else
    : >"$networks_json"
  fi
  python3 "$script_dir/recovery_state.py" inventory "$project" "$profile" "$network" "$require_complete" "$containers_json" "$networks_json" \
    || fail project_resource_ownership_mismatch
  python3 "$script_dir/recovery_state.py" network "$project" "$network" "$bridge" "$subnet" "$networks_json" \
    || fail project_network_identity_mismatch
  if [[ "$exact_network_present" == true ]]; then
    ip -j -d link show dev "$bridge" >"$bridge_link_file" 2>/dev/null || fail recovery_bridge_link_missing
    python3 "$script_dir/host_firewall_checks.py" bridge "$bridge" "$bridge_link_file" \
      || fail recovery_bridge_identity_mismatch
  fi
  if [[ "$must_be_empty" == true && ( -s "$ids_file" || -s "$name_ids_file" || -s "$network_list" || "$exact_network_present" == true ) ]]; then
    fail project_resources_remain_after_down
  fi
}

down_project() {
  local operation="$1" profile="${2:-$inventory_profile}"
  capture_project_inventory false "$profile"
  if [[ -s "$runtime_dir/project-container-ids.txt" || -s "$runtime_dir/project-network-names.txt" ]]; then
    verify_resource_attestation "$profile"
  else
    resources_may_exist=0
    return 0
  fi
  run_mutation "$operation" compose_project_down || return 1
  capture_project_inventory true "$profile"
  resources_may_exist=0
}

compose_profile_start() {
  local profile="$1" verified=false
  inventory_profile="$profile"
  if [[ "$profile" == full ]]; then
    assert_policy_present
    verified=true
  fi
  python3 "$script_dir/host_firewall_checks.py" gate "$profile" "$verified" || fail startup_gate_rejected
  if [[ "$profile" == baseline ]]; then
    assert_pre_run_inventory_unchanged
    ip -j route show table all >"$runtime_dir/routes.prebaseline.json" 2>/dev/null \
      || fail host_route_table_recheck_unavailable
    python3 "$script_dir/host_firewall_checks.py" routes "$subnet" \
      <"$runtime_dir/routes.prebaseline.json" || fail proof_subnet_route_overlap_or_invalid
    verify_candidate_ipam
    if [[ "$establish_baseline" != true ]]; then
      verify_preserved_baseline
    fi
    resources_may_exist=1
    project_created=1
    run_mutation compose_baseline_up compose_baseline_up || fail baseline_profile_start
  elif [[ "$profile" == full ]]; then
    run_mutation compose_full_up compose_full_up || fail full_profile_start
  else
    fail startup_profile_unknown
  fi
  capture_project_inventory false "$profile" true
}

fail() {
  printf 'CHECK %s FAIL\n' "$1" >&2
  exit 1
}

print_recovery_command() {
  local command
  if command="$(python3 "$script_dir/recovery_state.py" recovery-command "$recovery_dir" "$project" "$script_dir/run_native_host_validation.sh" 2>/dev/null)"; then
    printf 'RECOVERY_COMMAND %s\n' "$command"
  else
    printf 'RECOVERY_COMMAND sudo env R7_VERIFIED_COMPOSE_VERSION=%q %q --recover %q\n' \
      "$expected_compose_version" "$script_dir/run_native_host_validation.sh" "$project"
  fi
}

same_firewall_namespace_as_pid1() {
  [[ ! -e /.dockerenv && ! -e /run/.containerenv ]] || return 1
  python3 "$script_dir/host_firewall_checks.py" native-context
}

preflight() {
  [[ -n "$expected_compose_version" ]] || fail verified_compose_version_required
  if [[ "$recovery_mode" == true && "$expected_compose_version" != "$manifest_compose_version" ]]; then
    fail recovery_compose_version_mismatch
  fi
  [[ "$(id -u)" == 0 ]] || fail native_root_required
  same_firewall_namespace_as_pid1 || fail native_host_namespace_required
  [[ "$(uname -s)" == Linux ]] || fail linux_host_required
  for tool in docker iptables ip6tables iptables-save ip6tables-save conntrack python3 grep cmp stat id uname ip cp ss sort cut; do
    command -v "$tool" >/dev/null 2>&1 || fail "required_tool_$tool"
  done

  if ! docker_context="$(docker context show 2>/dev/null)" || [[ -z "$docker_context" ]]; then
    fail local_docker_context
  fi
  local endpoint
  endpoint="$(docker context inspect "$docker_context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null)" || fail local_docker_endpoint
  [[ "$endpoint" == unix:///* ]] || fail local_unix_socket_required
  docker_socket_path="${endpoint#unix://}"
  [[ -S "$docker_socket_path" ]] || fail local_docker_socket_required
  docker_socket_identity="$(stat -c '%d:%i' "$docker_socket_path" 2>/dev/null)" || fail local_docker_socket_identity_unavailable
  if [[ "$recovery_mode" == true && ( "$docker_context" != "$manifest_docker_context" || "$docker_socket_path" != "$manifest_docker_socket_path" || "$docker_socket_identity" != "$manifest_docker_socket_identity" ) ]]; then
    fail recovery_docker_context_identity_mismatch
  fi
  ss -xlpnH >"$socket_listeners_file" 2>/dev/null || fail docker_socket_listener_metadata_unavailable
  python3 "$script_dir/host_firewall_checks.py" socket "$docker_socket_path" "$socket_listeners_file" /proc \
    || fail docker_socket_not_direct_local_dockerd
  local socket_uid
  socket_uid="$(stat -c '%u' "$docker_socket_path" 2>/dev/null)" || fail docker_socket_owner_unavailable
  local actual_engine_version actual_compose_version
  actual_engine_version="$(docker --context "$docker_context" info --format '{{.ServerVersion}}' 2>/dev/null)" || fail docker_engine_version_unavailable
  actual_compose_version="$(docker --context "$docker_context" compose version 2>/dev/null)" || fail docker_compose_version_unavailable
  python3 "$script_dir/host_firewall_checks.py" versions \
    "$expected_engine_version" "$expected_compose_version" "$actual_engine_version" "$actual_compose_version" \
    || fail docker_engine_or_compose_version_mismatch
  docker --context "$docker_context" info --format '{{json .}}' 2>/dev/null \
    | python3 "$script_dir/host_firewall_checks.py" daemon "$socket_uid" || fail rootful_iptables_backend_required

  ip -j route show table all >"$route_file" 2>/dev/null || fail host_route_table_unavailable
  if [[ "$recovery_mode" != true ]]; then
    python3 "$script_dir/host_firewall_checks.py" routes "$subnet" <"$route_file" \
      || fail proof_subnet_route_overlap_or_invalid
  fi
  ip -j link show >"$link_file" 2>/dev/null || fail host_link_inventory_unavailable
  if [[ "$recovery_mode" != true ]]; then
    docker --context "$docker_context" ps -a --format '{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.project"}}' \
      >"$containers_before_file" 2>/dev/null || fail docker_container_inventory_unavailable
    docker --context "$docker_context" network ls -q >"$runtime_dir/network-ids.before" 2>/dev/null \
      || fail docker_network_inventory_unavailable
    mapfile -t existing_network_ids <"$runtime_dir/network-ids.before"
    if [[ "${#existing_network_ids[@]}" -gt 0 ]]; then
      docker --context "$docker_context" network inspect --format '{{.ID}}|{{.Name}}|{{if .Labels}}{{index .Labels "com.docker.compose.project"}}{{end}}|{{if .Labels}}{{index .Labels "com.docker.compose.network"}}{{end}}|{{if .Options}}{{index .Options "com.docker.network.bridge.name"}}{{end}}' \
        "${existing_network_ids[@]}" >"$networks_before_file" 2>/dev/null || fail docker_network_inventory_unavailable
    else
      : >"$networks_before_file"
    fi
    LC_ALL=C sort -o "$containers_before_file" "$containers_before_file" || fail docker_container_inventory_sort_unavailable
    LC_ALL=C sort -o "$networks_before_file" "$networks_before_file" || fail docker_network_inventory_sort_unavailable
    python3 "$script_dir/recovery_state.py" pre-run-inventory "$containers_before_file" "$networks_before_file" "$project" "$bridge" \
      || fail generated_project_or_network_name_collision
    cut -d '|' -f 2 "$networks_before_file" >"$network_names_file"
    python3 "$script_dir/host_firewall_checks.py" collisions "$bridge" "$network" "$link_file" "$network_names_file" \
      || fail generated_bridge_or_network_collision
  fi

  iptables -S DOCKER-USER >/dev/null 2>&1 || fail ipv4_docker_user_chain_required
  if [[ "$recovery_mode" == true ]]; then
    python3 "$script_dir/host_firewall_checks.py" user-baseline <"$baseline_before" >"$user_baseline_file" \
      || fail recovery_user_baseline_invalid
  else
    iptables -S DOCKER-USER >"$user_baseline_file" 2>/dev/null || fail ipv4_docker_user_chain_required
  fi
  python3 "$script_dir/host_firewall_checks.py" baseline <"$user_baseline_file" || fail docker_user_chain_order_uncertain
  ip6tables-save >"$current_baseline_v6" 2>/dev/null || fail ipv6_all_table_baseline_unavailable
  iptables-save >"$current_baseline_v4" 2>/dev/null || fail ipv4_all_table_baseline_unavailable
  if [[ "$recovery_mode" != true ]]; then
    if iptables -S "$chain" >/dev/null 2>&1 || iptables -C DOCKER-USER -i "$bridge" -j "$chain" >/dev/null 2>&1; then
      fail firewall_chain_or_jump_collision
    fi
  fi
  printf 'CHECK native_host_preflight PASS\n'
}

save_project_network() {
  local network_json
  network_json="$(docker --context "$docker_context" network inspect "$network" --format '{{json .}}' 2>/dev/null)" || fail owned_network_inspect
  python3 - "$network_json" "$bridge" "$api_ip" "$n8n_ip" "$subnet" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
bridge, api_ip, n8n_ip, subnet = sys.argv[2:]
opts = data.get("Options") or {}
configs = (data.get("IPAM") or {}).get("Config") or []
addresses = {row.get("Subnet"): row.get("Gateway") for row in configs}
containers = data.get("Containers") or {}
ips = {item.get("IPv4Address", "").split("/", 1)[0] for item in containers.values()}
assert opts.get("com.docker.network.bridge.name") == bridge
assert addresses.get(subnet)
assert api_ip in ips and n8n_ip in ips
assert not any(item.get("IPv6Address", "").split("/", 1)[0] for item in containers.values())
assert not data.get("EnableIPv6", False)
assert all(":" not in row.get("Subnet", "") for row in configs)
PY
  local actual_subnet
  actual_subnet="$(python3 - "$network_json" <<'PY'
import json, sys
print(next(row['Subnet'] for row in (json.loads(sys.argv[1]).get('IPAM') or {}).get('Config', []) if row.get('Subnet')))
PY
)" || fail owned_network_subnet
  [[ "$actual_subnet" == "$subnet" ]] || fail owned_network_subnet
  ip -j -d link show dev "$bridge" >"$bridge_link_file" 2>/dev/null || fail host_bridge_missing
  python3 "$script_dir/host_firewall_checks.py" bridge "$bridge" "$bridge_link_file" || fail docker_bridge_identity_mismatch
  printf 'CHECK owned_network_identity PASS\n'
}

snapshot_without_owned_policy() {
  local input="$1" output="$2"
  python3 "$script_dir/host_firewall_checks.py" normalize-snapshot \
    "$chain" "$bridge" "$api_ip" "$n8n_ip" "$owned_rule_count" "$jump_installed" \
    <"$input" >"$output"
}

normalize_firewall_snapshot_file() {
  local input="$1" output="$2"
  python3 "$script_dir/host_firewall_checks.py" normalize-firewall-snapshot \
    <"$input" >"$output"
}

capture_firewall_policy_baseline() {
  local current="$runtime_dir/filter.phase-current"
  iptables-save -t filter >"$current" || fail ipv4_managed_baseline
  if [[ "$policy_installed" == 1 ]]; then
    snapshot_without_owned_policy "$current" "$baseline_compose" || fail ipv4_managed_normalization
  else
    cp -- "$current" "$baseline_compose"
  fi
  ip6tables-save -t filter >"$baseline_v6_compose" || fail ipv6_managed_baseline
}

install_policy() {
  checkpoint_operation firewall_chain_create intent || fail checkpoint_firewall_chain_intent
  iptables -N "$chain" || fail create_owned_chain
  chain_created=1
  policy_installed=1
  owned_rule_count=0
  checkpoint_operation firewall_chain_create complete || fail checkpoint_firewall_chain_complete
  checkpoint_operation firewall_rule_1 intent || fail checkpoint_firewall_rule_1_intent
  iptables -A "$chain" -i "$bridge" -s "$n8n_ip" -d "$api_ip" -p tcp --dport 8080 -j ACCEPT || fail add_n8n_broker_allow
  owned_rule_count=1
  checkpoint_operation firewall_rule_1 complete || fail checkpoint_firewall_rule_1_complete
  checkpoint_operation firewall_rule_2 intent || fail checkpoint_firewall_rule_2_intent
  iptables -A "$chain" -i "$bridge" -s "$api_ip" -d "$n8n_ip" -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctorigsrc "$n8n_ip" --ctorigdst "$api_ip" --ctorigdstport 8080 -j ACCEPT || fail add_broker_reply_allow
  owned_rule_count=2
  checkpoint_operation firewall_rule_2 complete || fail checkpoint_firewall_rule_2_complete
  checkpoint_operation firewall_rule_3 intent || fail checkpoint_firewall_rule_3_intent
  iptables -A "$chain" -i "$bridge" -s "$api_ip" -d "$n8n_ip" -p tcp --dport 5678 -j DROP || fail add_n8n_ingress_drop
  owned_rule_count=3
  checkpoint_operation firewall_rule_3 complete || fail checkpoint_firewall_rule_3_complete
  checkpoint_operation firewall_rule_4 intent || fail checkpoint_firewall_rule_4_intent
  iptables -A "$chain" -i "$bridge" -s "$api_ip" -d "$n8n_ip" -j DROP || fail add_other_n8n_path_drop
  owned_rule_count=4
  checkpoint_operation firewall_rule_4 complete || fail checkpoint_firewall_rule_4_complete
  checkpoint_operation firewall_rule_5 intent || fail checkpoint_firewall_rule_5_intent
  iptables -A "$chain" -j RETURN || fail add_policy_return
  owned_rule_count=5
  checkpoint_operation firewall_rule_5 complete || fail checkpoint_firewall_rule_5_complete
  checkpoint_operation firewall_jump intent || fail checkpoint_firewall_jump_intent
  iptables -I DOCKER-USER 1 -i "$bridge" -j "$chain" || fail install_owned_jump
  jump_installed=1
  checkpoint_operation firewall_jump complete || fail checkpoint_firewall_jump_complete
  assert_policy_present
  printf 'CHECK firewall_policy_installed PASS\n'
}

verify_user_jump() {
  iptables -S DOCKER-USER | python3 "$script_dir/host_firewall_checks.py" jump \
    "$bridge" "$chain" "$user_baseline_file"
}

verify_user_baseline_restored() {
  iptables -S DOCKER-USER | python3 "$script_dir/host_firewall_checks.py" restore "$user_baseline_file"
}

verify_owned_chain_count() {
  local count="$1"
  iptables -S "$chain" | python3 "$script_dir/host_firewall_checks.py" chain \
    "$chain" "$bridge" "$api_ip" "$n8n_ip" "$count"
}

verify_policy_state() {
  [[ "$chain_created" == 1 ]] || fail owned_chain_missing
  verify_owned_chain_count "$owned_rule_count" || fail owned_chain_contents_changed
  if [[ "$jump_installed" == 1 ]]; then
    verify_user_jump || fail owned_jump_or_order_changed
  else
    verify_user_baseline_restored || fail docker_user_baseline_changed
  fi
}

rule_counter() {
  local dport="$1" target="$2" rows
  rows="$(iptables -L "$chain" -vxn --line-numbers)" || return 1
  python3 - "$rows" "$bridge" "$api_ip" "$n8n_ip" "$dport" "$target" <<'PY'
import sys
rows, bridge, api_ip, n8n_ip, dport, target = sys.argv[1:]
rule_number = "3" if dport == "5678" else "4"
matched = []
for line in rows.splitlines():
    fields = line.split()
    if not fields or fields[0] != rule_number:
        continue
    if len(fields) < 10:
        break
    source, destination = fields[8], fields[9]
    if source.endswith("/32"):
        source = source[:-3]
    if destination.endswith("/32"):
        destination = destination[:-3]
    expected_protocol = "tcp" if dport == "5678" else "all"
    if (fields[3] == target and fields[4] == expected_protocol and fields[6] == bridge
            and source == api_ip and destination == n8n_ip):
        matched.append(fields[1])
print(matched[0] if len(matched) == 1 else -1)
PY
}

assert_firewall_unchanged() {
  assert_policy_present
  local current="$runtime_dir/filter.current" normalized="$runtime_dir/filter.normalized"
  iptables-save -t filter >"$current" || fail ipv4_firewall_snapshot
  snapshot_without_owned_policy "$current" "$normalized" || fail ipv4_firewall_normalization
  cmp -s "$baseline_compose" "$normalized" || fail unrelated_ipv4_firewall_changed
  ip6tables-save -t filter >"$runtime_dir/filter6.current" || fail ipv6_firewall_snapshot
  cmp -s "$baseline_v6_compose" "$runtime_dir/filter6.current" || fail unrelated_ipv6_firewall_changed
  printf 'CHECK unrelated_firewall_baseline_preserved PASS\n'
}

run_n8n_alias_probe() {
  compose exec -T test-driver python /app/checks.py reset-n8n-for-probe >/dev/null || fail n8n_alias_capture_reset
  compose exec -T n8n python /app/checks.py n8n-w1-w2-probe >/dev/null || fail n8n_alias_probe
  compose exec -T test-driver python /app/checks.py verify-n8n-w1-w2-probe >/dev/null || fail n8n_alias_gateway_capture
}

baseline_direct_and_open_flow() {
  compose_profile_start baseline
  save_project_network
  record_resource_attestation baseline
  compose exec -T baseline-api-egress-probe python /app/firewall_probe.py health >/dev/null || fail baseline_direct_path
  compose exec -d -T baseline-api-egress-probe python /app/firewall_probe.py open-flow >/dev/null 2>&1 || fail baseline_open_flow_start
  local conntrack_ok=0 tuple_seen=0 established_seen=0 assured=0
  local conntrack_output tuple_output attempt
  for attempt in {1..20}; do
    if conntrack_output="$(conntrack -L -p tcp 2>"$runtime_dir/conntrack-query.stderr")"; then
      conntrack_ok=1
      tuple_output="$(printf '%s\\n' "$conntrack_output" | grep -F "src=$api_ip dst=$n8n_ip" | grep -F 'dport=5678' || true)"
      if [[ -n "$tuple_output" ]]; then
        tuple_seen=1
        if printf '%s\\n' "$tuple_output" | grep -Eq '(^|[[:space:]])ESTABLISHED([[:space:]]|$)'; then
          established_seen=1
        fi
        if printf '%s\\n' "$tuple_output" | grep -Fq '[ASSURED]'; then
          assured=1
          break
        fi
      fi
    else
      conntrack_ok=0
    fi
    sleep 1
  done
  [[ "$conntrack_ok" == 1 ]] || fail baseline_conntrack_query_failed
  [[ "$tuple_seen" == 1 ]] || fail baseline_conntrack_tuple_missing
  [[ "$established_seen" == 1 ]] || fail baseline_conntrack_not_established
  [[ "$assured" == 1 ]] || fail baseline_conntrack_not_assured
  printf 'CHECK baseline_direct_and_established_flow PASS\n'
  capture_firewall_policy_baseline
}

baseline_evidence_only_run() {
  compose_profile_start baseline
  save_project_network
  record_resource_attestation baseline
  baseline_evidence_complete=1
}

exercise_policy() {
  install_policy
  local open_drops=0 fresh_drops=0 attempts
  for attempts in {1..20}; do
    open_drops="$(rule_counter 5678 DROP)"
    [[ "$open_drops" =~ ^[0-9]+$ ]] && (( open_drops > 0 )) && break
    sleep 1
  done
  [[ "$open_drops" =~ ^[0-9]+$ ]] && (( open_drops > 0 )) || fail established_flow_drop_counter
  compose exec -T baseline-n8n python /app/firewall_probe.py no-execution-local >/dev/null || fail established_flow_no_execution
  local before_fresh="$open_drops"
  compose exec -T baseline-api-egress-probe python /app/firewall_probe.py fresh-flow >/dev/null || fail fresh_api_egress_flow_probe
  for attempts in {1..20}; do
    fresh_drops="$(rule_counter 5678 DROP)"
    [[ "$fresh_drops" =~ ^[0-9]+$ ]] && (( fresh_drops > before_fresh )) && break
    sleep 1
  done
  [[ "$fresh_drops" =~ ^[0-9]+$ ]] && (( fresh_drops > before_fresh )) || fail fresh_flow_drop_counter
  compose exec -T baseline-n8n python /app/firewall_probe.py no-execution-local >/dev/null || fail n8n_execution_absent
  printf 'CHECK established_and_fresh_api_egress_flows_dropped PASS established_drop_packets=%s fresh_drop_packets=%s\n' "$open_drops" "$((fresh_drops - before_fresh))"

  compose exec -T baseline-api-egress-probe python /app/firewall_probe.py other-path >/dev/null || fail other_path_probe
  local other_drops
  other_drops="$(rule_counter '*' DROP)"
  [[ "$other_drops" =~ ^[0-9]+$ ]] && (( other_drops > 0 )) || fail other_n8n_path_drop_counter

  assert_firewall_unchanged
}

start_full_profile() {
  verify_preserved_baseline
  down_project compose_down_before_full baseline || fail baseline_project_cleanup
  resources_may_exist=1
  project_created=1
  compose_profile_start full
  save_project_network
  record_resource_attestation full
  capture_firewall_policy_baseline
  compose exec -T test-driver python /app/checks.py baseline >/dev/null || fail allowed_gateway_and_broker_paths
  run_n8n_alias_probe
  compose exec -T same-bridge-control python /app/checks.py same-bridge-control >/dev/null || fail same_bridge_control_path
  run_mutation gateway_auth_stop compose_auth_stop || fail stop_auth_service
  compose exec -T test-driver python /app/checks.py auth-down >/dev/null || fail auth_outage_fails_closed
  run_mutation gateway_auth_start compose_auth_start || fail restart_auth_service
  compose exec -T test-driver python /app/checks.py recovery >/dev/null || fail auth_recovery
  compose exec -T test-driver python /app/checks.py timeout >/dev/null || fail gateway_timeout
  assert_firewall_unchanged
}

recreate_network_and_recheck() {
  verify_preserved_baseline
  down_project compose_down_before_recreate full || fail first_full_project_cleanup
  resources_may_exist=1
  project_created=1
  compose_profile_start full
  save_project_network
  record_resource_attestation full
  capture_firewall_policy_baseline
  compose exec -T test-driver python /app/checks.py baseline >/dev/null || fail recreated_allowed_gateway_broker_paths
  if compose exec -T api-egress wget -q -T 2 -O /dev/null http://n8n:5678/healthz >/dev/null 2>&1; then
    fail recreated_bridge_policy_missing
  fi
  run_n8n_alias_probe
  compose exec -T same-bridge-control python /app/checks.py same-bridge-control >/dev/null || fail recreated_same_bridge_control
  printf 'CHECK bridge_recreation_policy_persisted PASS\n'
}

cleanup_owned_policy() {
  verify_preserved_baseline
  if [[ "$jump_installed" == 1 ]]; then
    verify_owned_chain_count "$owned_rule_count" || return 1
    verify_user_jump || return 1
    verify_preserved_baseline || return 1
    checkpoint_operation firewall_jump_delete intent || return 1
    iptables -D DOCKER-USER -i "$bridge" -j "$chain" || return 1
    jump_installed=0
    checkpoint_operation firewall_jump_delete complete || return 1
    verify_user_baseline_restored || return 1
  else
    verify_user_baseline_restored || return 1
  fi
  if [[ "$chain_created" == 1 ]]; then
    local remaining="$owned_rule_count"
    while (( remaining > 0 )); do
      verify_preserved_baseline || return 1
      verify_owned_chain_count "$remaining" || return 1
      checkpoint_operation "firewall_delete_rule_$remaining" intent || return 1
      case "$remaining" in
        5) iptables -D "$chain" -j RETURN || return 1 ;;
        4) iptables -D "$chain" -i "$bridge" -s "$api_ip" -d "$n8n_ip" -j DROP || return 1 ;;
        3) iptables -D "$chain" -i "$bridge" -s "$api_ip" -d "$n8n_ip" -p tcp --dport 5678 -j DROP || return 1 ;;
        2) iptables -D "$chain" -i "$bridge" -s "$api_ip" -d "$n8n_ip" -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctorigsrc "$n8n_ip" --ctorigdst "$api_ip" --ctorigdstport 8080 -j ACCEPT || return 1 ;;
        1) iptables -D "$chain" -i "$bridge" -s "$n8n_ip" -d "$api_ip" -p tcp --dport 8080 -j ACCEPT || return 1 ;;
        *) return 1 ;;
      esac
      remaining=$((remaining - 1))
      owned_rule_count="$remaining"
      checkpoint_operation "firewall_delete_rule_$((remaining + 1))" complete || return 1
    done
    verify_owned_chain_count 0 || return 1
    verify_preserved_baseline || return 1
    checkpoint_operation firewall_chain_delete intent || return 1
    iptables -X "$chain" || return 1
    chain_created=0
    checkpoint_operation firewall_chain_delete complete || return 1
  fi
  policy_installed=0
  verify_user_baseline_restored || return 1
  return 0
}

initialize_run_state() {
  staging_dir="$(python3 "$script_dir/recovery_state.py" stage "$recovery_root" "$project")" \
    || fail recovery_staging_directory_creation
  env_file="$staging_dir/test.env"
  local workflow_key internal_key
  workflow_key="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  internal_key="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  printf 'R7_TEST_WORKFLOW_KEY=%s\nR7_TEST_INTERNAL_KEY=%s\nR7_BRIDGE_NAME=%s\n' \
    "$workflow_key" "$internal_key" "$bridge" >"$env_file"
  unset workflow_key internal_key
  chmod 600 "$env_file"
  python3 "$script_dir/recovery_state.py" init "$staging_dir" \
    "$project" "$project" "$network" "$bridge" "$chain" "$api_ip" "$n8n_ip" "$subnet" \
    "$expected_engine_version" "$expected_compose_version" "$docker_context" "$docker_socket_path" "$docker_socket_identity" \
    "$current_baseline_v4" "$current_baseline_v6" "$containers_before_file" "$networks_before_file" \
    || fail durable_run_manifest_initialization
  recovery_dir="$(python3 "$script_dir/recovery_state.py" publish "$staging_dir" "$recovery_root" "$project")" \
    || fail durable_run_manifest_publish
  staging_dir=""
  env_file="$recovery_dir/test.env"
  baseline_before="$recovery_dir/iptables.before"
  baseline_v6_before="$recovery_dir/ip6tables.before"
}

recover_run() {
  inventory_profile="$(python3 "$script_dir/recovery_state.py" profile "$recovery_dir" "$project")" \
    || fail recovery_profile_invalid
  [[ "$inventory_profile" == baseline || "$inventory_profile" == full ]] || fail recovery_profile_invalid
  python3 "$script_dir/host_firewall_checks.py" user-baseline <"$baseline_before" >"$user_baseline_file" \
    || fail recovery_user_baseline_invalid
  local current_policy policy_state chain_exists
  current_policy="$runtime_dir/recovery-policy.before"
  iptables-save >"$current_policy" || fail recovery_firewall_snapshot
  policy_state="$(python3 "$script_dir/host_firewall_checks.py" inspect-policy \
    "$chain" "$bridge" "$api_ip" "$n8n_ip" "$baseline_before" <"$current_policy")" \
    || fail recovery_owned_policy_ambiguous
  read -r owned_rule_count jump_installed chain_exists <<<"$policy_state"
  [[ "$owned_rule_count" =~ ^[0-5]$ && ( "$jump_installed" == true || "$jump_installed" == false ) \
    && ( "$chain_exists" == true || "$chain_exists" == false ) ]] || fail recovery_policy_state_invalid
  chain_created=0
  policy_installed=0
  if [[ "$chain_exists" == true ]]; then
    chain_created=1
    policy_installed=1
  fi
  if [[ "$jump_installed" == true ]]; then
    policy_installed=1
  fi

  verify_preserved_baseline
  capture_project_inventory false
  if [[ -s "$runtime_dir/project-network-names.txt" ]]; then
    python3 "$script_dir/host_firewall_checks.py" recovery-routes "$subnet" "$bridge" <"$route_file" \
      || fail recovery_route_identity_or_overlap
  else
    python3 "$script_dir/host_firewall_checks.py" routes "$subnet" <"$route_file" \
      || fail recovery_route_without_owned_network
  fi
  checkpoint_operation recovery_compose_down intent || fail recovery_checkpoint_compose_down
  if [[ -s "$runtime_dir/project-container-ids.txt" || -s "$runtime_dir/project-network-names.txt" ]]; then
    verify_resource_attestation "$inventory_profile"
    verify_preserved_baseline
    resources_may_exist=1
    compose_project_down || fail recovery_scoped_compose_down
    capture_project_inventory true
  fi
  checkpoint_operation recovery_compose_down complete || fail recovery_checkpoint_compose_down_complete

  local current_v4="$runtime_dir/recovery-after-compose.v4" normalized_v4="$runtime_dir/recovery-normalized.v4"
  local current_v6="$runtime_dir/recovery-after-compose.v6" normalized_v6="$runtime_dir/recovery-normalized.v6"
  local normalized_baseline_v4="$runtime_dir/recovery-baseline-normalized.v4"
  local normalized_baseline_v6="$runtime_dir/recovery-baseline-normalized.v6"
  iptables-save >"$current_v4" || fail recovery_ipv4_snapshot
  snapshot_without_owned_policy "$current_v4" "$normalized_v4" || fail recovery_owned_snapshot_ambiguous
  normalize_firewall_snapshot_file "$normalized_v4" "$normalized_v4.normalized" || fail recovery_ipv4_normalization
  normalize_firewall_snapshot_file "$baseline_before" "$normalized_baseline_v4" || fail recovery_ipv4_baseline_normalization
  ip6tables-save >"$current_v6" || fail recovery_ipv6_snapshot
  normalize_firewall_snapshot_file "$current_v6" "$normalized_v6" || fail recovery_ipv6_normalization
  normalize_firewall_snapshot_file "$baseline_v6_before" "$normalized_baseline_v6" || fail recovery_ipv6_baseline_normalization
  cmp -s "$normalized_baseline_v4" "$normalized_v4.normalized" || fail recovery_ipv4_baseline_drift
  cmp -s "$normalized_baseline_v6" "$normalized_v6" || fail recovery_ipv6_baseline_drift

  if [[ "$chain_created" == 1 || "$jump_installed" == 1 ]]; then
    cleanup_owned_policy || fail recovery_owned_policy_removal
  fi
  iptables-save >"$runtime_dir/recovery-after-policy.v4" || fail recovery_final_ipv4_snapshot
  ip6tables-save >"$runtime_dir/recovery-after-policy.v6" || fail recovery_final_ipv6_snapshot
  normalize_firewall_snapshot_file "$runtime_dir/recovery-after-policy.v4" "$runtime_dir/recovery-after-policy.normalized.v4" \
    || fail recovery_final_ipv4_normalization
  normalize_firewall_snapshot_file "$baseline_before" "$normalized_baseline_v4" || fail recovery_final_ipv4_baseline_normalization
  normalize_firewall_snapshot_file "$runtime_dir/recovery-after-policy.v6" "$runtime_dir/recovery-after-policy.normalized.v6" \
    || fail recovery_final_ipv6_normalization
  normalize_firewall_snapshot_file "$baseline_v6_before" "$normalized_baseline_v6" || fail recovery_final_ipv6_baseline_normalization
  cmp -s "$normalized_baseline_v4" "$runtime_dir/recovery-after-policy.normalized.v4" || fail recovery_final_ipv4_drift
  cmp -s "$normalized_baseline_v6" "$runtime_dir/recovery-after-policy.normalized.v6" || fail recovery_final_ipv6_drift
  verify_preserved_baseline
  python3 "$script_dir/recovery_state.py" complete "$recovery_dir" "$project" || fail recovery_completion_receipt
  recovery_completed=1
  resources_may_exist=0
  project_created=0
  policy_installed=0
  chain_created=0
  jump_installed=0
  printf 'CHECK run_owned_recovery_complete PASS\n'
}

assert_policy_present() {
  [[ "$chain_created" == 1 && "$jump_installed" == 1 ]] || fail startup_gate_policy_missing
  [[ "$owned_rule_count" == 5 ]] || fail startup_gate_owned_rule_count
  verify_policy_state || fail startup_gate_policy_contents
  printf 'CHECK startup_gate_policy_present PASS\n'
}

cleanup() {
  local status=$?
  local state_was_published=false
  trap - EXIT
  if [[ "$baseline_evidence_only" == true ]]; then
    if [[ "$status" -eq 0 && "$baseline_evidence_complete" == 1 ]]; then
      printf 'CHECK baseline_evidence_only_complete PASS run_id=%s state_preserved=true resources_preserved=true diagnostics_preserved=true diagnostics=%s cleanup_authorized=false\n' \
        "$project" "$runtime_dir"
    else
      local state_preserved=false
      if [[ -f "$recovery_dir/manifest.json" || ( -n "$staging_dir" && -d "$staging_dir" ) ]]; then
        state_preserved=true
      fi
      printf 'BASELINE_EVIDENCE_ONLY_INCOMPLETE run_id=%s state_preserved=%s resources_preserved=true diagnostics_preserved=true cleanup_authorized=false status=%s\n' \
        "$project" "$state_preserved" "$status" >&2
    fi
    exit "$status"
  fi
  if [[ "$preflight_only" == true ]]; then
    rm -f -- "$env_file"
    rm -rf -- "$runtime_dir"
    if [[ "$status" -eq 0 ]]; then
      printf 'CHECK native_host_preflight_only_complete PASS\n'
    else
      printf 'CLEANUP preflight_diagnostics_removed=true\n'
    fi
    exit "$status"
  fi
  if [[ "$recovery_mode" == true ]]; then
    if [[ "$recovery_completed" == 1 ]]; then
      rm -rf -- "$runtime_dir"
      exit "$status"
    fi
    printf 'RECOVERY_INCOMPLETE run_id=%s state_preserved=true diagnostics=%s\n' "$project" "$runtime_dir" >&2
    print_recovery_command >&2 || true
    exit 1
  fi
  [[ -f "$recovery_dir/manifest.json" ]] && state_was_published=true
  if [[ "${ipam_failure_evidence_unavailable:-0}" == 1 ]]; then
    if ! rm -f -- "$env_file"; then
      printf 'CLEANUP_FAILED test_env_removal=true recovery_state_preserved=true diagnostics_preserved=true\n' >&2
      exit 1
    fi
    printf 'RECOVERY_INCOMPLETE state_preserved=true diagnostics_preserved=true test_env_removed=true\n' >&2
    exit "$status"
  fi
  if [[ "$resources_may_exist" == 1 ]]; then
    verify_preserved_baseline
    if ! down_project compose_cleanup; then
      printf 'CLEANUP_FAILED project=%s policy_preserved=%s runtime_dir_preserved=true\n' "$project" "$policy_installed" >&2
      print_recovery_command >&2 || true
      exit 1
    fi
  fi
  if [[ "$project_created" == 1 ]]; then
    local current normalized current6
    current="$runtime_dir/filter.final"
    normalized="$runtime_dir/filter.final.normalized"
    current6="$runtime_dir/filter6.final"
    if [[ "$policy_installed" == 1 ]]; then
      verify_policy_state || { printf 'CLEANUP_FAILED project=%s owned_policy_changed=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
    fi
    iptables-save >"$current" || { printf 'CLEANUP_FAILED project=%s firewall_snapshot=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
    snapshot_without_owned_policy "$current" "$normalized" || { printf 'CLEANUP_FAILED project=%s firewall_compare=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
    ip6tables-save >"$current6" || { print_recovery_command >&2 || true; exit 1; }
    cmp -s "$baseline_before" "$normalized" || { printf 'CLEANUP_FAILED project=%s unrelated_ipv4_firewall_changed=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
    cmp -s "$baseline_v6_before" "$current6" || { printf 'CLEANUP_FAILED project=%s unrelated_ipv6_firewall_changed=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
  fi
  if [[ "$policy_installed" == 1 ]]; then
    verify_preserved_baseline
    cleanup_owned_policy || { printf 'CLEANUP_FAILED project=%s owned_rule_removal=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
  fi
  if [[ "$project_created" == 1 ]]; then
    iptables-save >"$runtime_dir/filter.after-cleanup" || { print_recovery_command >&2 || true; exit 1; }
    ip6tables-save >"$runtime_dir/filter6.after-cleanup" || { print_recovery_command >&2 || true; exit 1; }
    cmp -s "$baseline_before" "$runtime_dir/filter.after-cleanup" || { printf 'CLEANUP_FAILED project=%s ipv4_baseline_restore=false\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
    cmp -s "$baseline_v6_before" "$runtime_dir/filter6.after-cleanup" || { printf 'CLEANUP_FAILED project=%s ipv6_baseline_restore=false\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
  fi
  if [[ "$project_created" == 1 || "$policy_installed" == 1 ]]; then
    verify_preserved_baseline
  fi
  if [[ -f "$recovery_dir/manifest.json" ]]; then
    python3 "$script_dir/recovery_state.py" complete "$recovery_dir" "$project" \
      || { printf 'CLEANUP_FAILED project=%s durable_receipt=true\n' "$project" >&2; print_recovery_command >&2 || true; exit 1; }
  else
    rm -f -- "$env_file"
    if [[ -n "$staging_dir" && -d "$staging_dir" ]]; then
      rm -f -- "$staging_dir/test.env" "$staging_dir/iptables.before" "$staging_dir/ip6tables.before" \
        "$staging_dir/containers.before" "$staging_dir/networks.before" "$staging_dir/manifest.json"
      rmdir "$staging_dir" 2>/dev/null || true
    fi
  fi
  if [[ "$project_created" == 1 || "$policy_installed" == 1 ]]; then
    printf 'CHECK exact_project_and_firewall_cleanup PASS\n'
  elif [[ "$state_was_published" == true ]]; then
    printf 'CHECK run_state_cleanup PASS\n'
  else
    printf 'CHECK pre_mutation_cleanup PASS\n'
  fi
  rm -rf -- "$runtime_dir"
  exit "$status"
}
handle_signal() {
  local signal="$1" code=1
  trap - INT TERM HUP
  case "$signal" in
    INT) code=130 ;;
    TERM) code=143 ;;
    HUP) code=129 ;;
  esac
  printf 'CHECK catchable_signal_cleanup signal=%s\n' "$signal" >&2
  exit "$code"
}
trap cleanup EXIT
trap 'handle_signal INT' INT
trap 'handle_signal TERM' TERM
trap 'handle_signal HUP' HUP

preflight

if [[ "$preflight_only" == true ]]; then
  printf 'CHECK native_host_read_only_preflight PASS\n'
  exit 0
fi

if [[ "$baseline_evidence_only" == true ]]; then
  initialize_run_state
  if [[ "$establish_baseline" == true ]]; then
    baseline_evidence_only_run
    python3 "$script_dir/baseline_guard.py" activate "$project" "$recovery_root" \
      || fail new_baseline_generation_activation
    printf 'CHECK new_baseline_generation_pinned PASS run_id=%s historical_evidence_preserved=true resources_preserved=true cleanup_authorized=false\n' "$project"
    exit 0
  fi
  python3 "$script_dir/baseline_guard.py" seal "$recovery_dir" >/dev/null 2>&1 \
    || fail preserved_baseline_snapshot_creation
  baseline_evidence_only_run
  exit 0
fi

if [[ "$recovery_mode" == true ]]; then
  recover_run
  exit 0
fi

initialize_run_state
python3 "$script_dir/baseline_guard.py" seal "$recovery_dir" >/dev/null 2>&1 \
  || fail preserved_baseline_snapshot_creation

baseline_direct_and_open_flow
exercise_policy
start_full_profile
recreate_network_and_recheck
printf 'LIMIT host_enforcement_claim=DISPOSABLE_NATIVE_HOST_ONLY production_parity=UNPROVEN\n'
printf 'CHECK native_host_validation_complete PASS\n'
