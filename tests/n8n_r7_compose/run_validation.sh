#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
# Keep standalone harness topology pinned to the Compose defaults regardless
# of ambient variables in the invoking shell.
unset R7_API_IP R7_N8N_IP R7_SUBNET

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
compose_file="$script_dir/compose.yaml"
runtime_dir="$(mktemp -d "${TMPDIR:-/tmp}/n8n-r7-compose.XXXXXX")"
env_file="$runtime_dir/test.env"
project=""
docker_context=""
compose_resources_may_exist=0

compose() {
  docker --context "$docker_context" compose --profile full \
    --env-file "$env_file" \
    --project-name "$project" \
    --file "$compose_file" \
    "$@"
}

preflight_local_context() {
  local endpoint socket_path
  if ! docker_context="$(docker context show 2>/dev/null)" || [ -z "$docker_context" ]; then
    printf 'CHECK docker_context_local_socket FAIL context_available=false\n'
    return 1
  fi
  if ! endpoint="$(docker context inspect "$docker_context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null)"; then
    printf 'CHECK docker_context_local_socket FAIL endpoint_metadata_available=false\n'
    return 1
  fi
  case "$endpoint" in
    unix:///*) socket_path="${endpoint#unix://}" ;;
    *)
      printf 'CHECK docker_context_local_socket FAIL local_unix_socket=false\n'
      return 1
      ;;
  esac
  if [ ! -S "$socket_path" ]; then
    printf 'CHECK docker_context_local_socket FAIL local_socket_present=false\n'
    return 1
  fi
  printf 'CHECK docker_context_local_socket PASS local_socket_present=true\n'
}

cleanup() {
  status=$?
  trap - EXIT
  cleanup_succeeded=1
  if [ "$compose_resources_may_exist" -eq 1 ]; then
    if compose down --remove-orphans >/dev/null 2>&1; then
      printf 'CHECK compose_project_cleanup PASS complete=true\n'
    else
      printf 'CLEANUP_FAILED project=%s runtime_dir=%s env_file_preserved=true env_file_mode=0600\n' \
        "$project" "$runtime_dir"
      status=1
      cleanup_succeeded=0
    fi
  fi
  if [ "$cleanup_succeeded" -eq 1 ]; then
    if rm -f -- "$env_file" && rmdir -- "$runtime_dir" 2>/dev/null; then
      printf 'CHECK runtime_env_cleanup PASS complete=true\n'
    else
      printf 'CHECK runtime_env_cleanup FAIL complete=false\n'
      status=1
    fi
  fi
  exit "$status"
}
trap cleanup EXIT

project="n8n-r7-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
bridge_suffix="${project#n8n-r7-}"
export R7_BRIDGE_NAME="r7${bridge_suffix:0:12}"
if ! preflight_local_context; then
  exit 1
fi

workflow_key="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
internal_key="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
printf 'R7_TEST_WORKFLOW_KEY=%s\nR7_TEST_INTERNAL_KEY=%s\n' \
  "$workflow_key" "$internal_key" >"$env_file"
printf 'R7_BRIDGE_NAME=%s\n' "$R7_BRIDGE_NAME" >>"$env_file"
unset workflow_key internal_key
chmod 600 "$env_file"

compose_resources_may_exist=1
if ! compose up -d >/dev/null 2>&1; then
  printf 'HARNESS_START_FAIL=true\n'
  exit 1
fi

if ! compose exec -T api-egress wget -q -T 3 -O /dev/null http://n8n:5678/healthz >/dev/null 2>&1; then
  printf 'BYPASS_NOT_CONFIRMED direct_api_egress_to_n8n reachable=false\n'
  exit 1
fi
printf 'BYPASS_CONFIRMED direct_api_egress_to_n8n reachable=true\n'

compose exec -T test-driver python /app/checks.py baseline
compose exec -T test-driver python /app/checks.py reset-n8n-for-probe
compose exec -T n8n python /app/checks.py n8n-w1-w2-probe
compose exec -T test-driver python /app/checks.py verify-n8n-w1-w2-probe
compose stop gateway-auth >/dev/null 2>&1
compose exec -T test-driver python /app/checks.py auth-down
compose start gateway-auth >/dev/null 2>&1
compose exec -T test-driver python /app/checks.py recovery
compose exec -T test-driver python /app/checks.py timeout

printf 'CHECK validation_complete PASS complete=true\n'
printf 'LIMIT host_enforcement=UNPROVEN exclusive_gateway_ingress=UNPROVEN\n'
