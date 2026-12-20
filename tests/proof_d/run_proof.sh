#!/usr/bin/env bash
# Disposable proof-D runner. See tests/proof_d/README.md.
#
# Security safeguards:
#   * always uses Compose project "baia-proof-d" with explicit names
#   * never reads the repository .env; uses an ephemeral /tmp/opencode env file
#   * generates test-only keys, passwords, and an ephemeral CA/cert at runtime
#   * refuses to pull missing images automatically (pre-pull trusted images)
#   * removes only containers/networks named with the baia-proof-d- prefix
set -euo pipefail

PROJECT="baia-proof-d"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="$ROOT/tests/proof_d/compose.yaml"
REQUIRED_IMAGES=(
  "postgres:16-alpine"
  "python:3.12-slim"
  "docker.n8n.io/n8nio/n8n:2.50.8"
  "nginx:1.26.3-alpine"
)

cleanup_prefix() {
  local names
  names="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^baia-proof-d-' || true)"
  if [ -n "$names" ]; then
    while IFS= read -r name; do
      [ -z "$name" ] && continue
      case "$name" in
        baia-proof-d-*) docker rm -f "$name" >/dev/null 2>&1 || true ;;
        *) echo "Refusing to remove unexpected container name: $name" >&2 ;;
      esac
    done <<< "$names"
  fi
  local net
  for net in $(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E '^baia-proof-d-' || true); do
    case "$net" in
      baia-proof-d-*) docker network rm "$net" >/dev/null 2>&1 || true ;;
      *) echo "Refusing to remove unexpected network name: $net" >&2 ;;
    esac
  done
}

if [ "${1:-}" = "cleanup" ]; then
  cleanup_prefix
  echo "Cleaned disposable baia-proof-d containers and networks only."
  exit 0
fi

for cmd in docker python3 openssl; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Missing required command: $cmd" >&2; exit 2; }
done
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required." >&2; exit 2; }

missing=0
for image in "${REQUIRED_IMAGES[@]}"; do
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "Missing local image: $image" >&2
    missing=1
  fi
done
if [ "$missing" -ne 0 ]; then
  cat >&2 <<'MSG'
Pre-pull the trusted pinned images explicitly before running proof D:
  docker pull postgres:16-alpine
  docker pull python:3.12-slim
  docker pull docker.n8n.io/n8nio/n8n:2.50.8
  docker pull nginx:1.26.3-alpine
The runner never pulls automatically.
MSG
  exit 2
fi

existing="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^baia-proof-d-' || true)"
if [ -n "$existing" ]; then
  echo "Existing baia-proof-d-* containers found." >&2
  echo "Run '$0 cleanup' only after verifying they belong to proof D." >&2
  exit 2
fi

mkdir -p /tmp/opencode
RUNTIME_DIR="$(mktemp -d /tmp/opencode/"$PROJECT".XXXXXX)"
chmod 700 "$RUNTIME_DIR"
mkdir -p "$RUNTIME_DIR/certs" "$RUNTIME_DIR/postgres_data" "$RUNTIME_DIR/n8n_data"
chmod 755 "$RUNTIME_DIR/certs"
chmod 777 "$RUNTIME_DIR/postgres_data" "$RUNTIME_DIR/n8n_data"

ENV_FILE="$RUNTIME_DIR/proof.env"
PROOF_GATEWAY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

gen_hex() { python3 -c 'import secrets; print(secrets.token_hex(24))'; }

PROOF_WORKFLOW_KEY="proof-wf-Aa-$(gen_hex)"
PROOF_INTERNAL_KEY="proof-int-Bb-$(gen_hex)"
PROOF_HUBSPOT_KEY="proof-hs-Cc-$(gen_hex)"
PROOF_AUTH_RATE_LIMIT_KEY="proof-rl-Dd-$(gen_hex)"
PROOF_POSTGRES_ADMIN_PASSWORD="proof-pgadmin-$(gen_hex)"
PROOF_LEADFLOW_DB_PASSWORD="proof-pgleadflow-$(gen_hex)"
PROOF_N8N_DB_PASSWORD="proof-pgn8n-$(gen_hex)"
PROOF_N8N_ENCRYPTION_KEY="proof-n8nenc-$(gen_hex)"
PROOF_LEADFLOW_DB_USER="leadflow"
PROOF_N8N_DB_USER="n8n"

cat > "$ENV_FILE" <<EOF
PROOF_RUNTIME_DIR=$RUNTIME_DIR
PROOF_GATEWAY_PORT=$PROOF_GATEWAY_PORT
PROOF_WORKFLOW_KEY=$PROOF_WORKFLOW_KEY
PROOF_INTERNAL_KEY=$PROOF_INTERNAL_KEY
PROOF_HUBSPOT_KEY=$PROOF_HUBSPOT_KEY
PROOF_AUTH_RATE_LIMIT_KEY=$PROOF_AUTH_RATE_LIMIT_KEY
PROOF_POSTGRES_ADMIN_PASSWORD=$PROOF_POSTGRES_ADMIN_PASSWORD
PROOF_LEADFLOW_DB_USER=$PROOF_LEADFLOW_DB_USER
PROOF_LEADFLOW_DB_PASSWORD=$PROOF_LEADFLOW_DB_PASSWORD
PROOF_N8N_DB_USER=$PROOF_N8N_DB_USER
PROOF_N8N_DB_PASSWORD=$PROOF_N8N_DB_PASSWORD
PROOF_N8N_ENCRYPTION_KEY=$PROOF_N8N_ENCRYPTION_KEY
EOF
chmod 600 "$ENV_FILE"

# Ephemeral TLS material so the unmodified application's HTTPS HubSpot client
# reaches only the mock HubSpot network alias api.hubapi.com.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUNTIME_DIR/certs/ca.key" -out "$RUNTIME_DIR/certs/ca.crt" \
  -days 2 -subj "/CN=baia-proof-d-mock-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$RUNTIME_DIR/certs/server.key" -out "$RUNTIME_DIR/certs/server.csr" \
  -subj "/CN=api.hubapi.com" >/dev/null 2>&1
printf 'subjectAltName=DNS:api.hubapi.com\nextendedKeyUsage=serverAuth\n' > "$RUNTIME_DIR/certs/server.ext"
openssl x509 -req -in "$RUNTIME_DIR/certs/server.csr" \
  -CA "$RUNTIME_DIR/certs/ca.crt" -CAkey "$RUNTIME_DIR/certs/ca.key" \
  -CAcreateserial -out "$RUNTIME_DIR/certs/server.crt" \
  -days 2 -extfile "$RUNTIME_DIR/certs/server.ext" >/dev/null 2>&1
chmod 600 "$RUNTIME_DIR/certs/ca.key" "$RUNTIME_DIR/certs/server.key"

compose() {
  docker compose \
    --env-file "$ENV_FILE" \
    --project-name "$PROJECT" \
    --file "$COMPOSE_FILE" \
    "$@"
}

psql_n8n() {
  local sql="$1"
  compose exec -T postgres sh -c \
    'PGPASSWORD="$POSTGRES_PASSWORD" psql -U "$POSTGRES_USER" -d n8n -At -F "$1" -c "$2"' \
    sh $'\t' "$sql"
}

cleanup() {
  local rc=$?
  if [ "${KEEP_PROOF_D:-0}" = "1" ]; then
    echo "KEEP_PROOF_D=1: leaving disposable stack and runtime dir $RUNTIME_DIR (contains ephemeral secrets; delete manually after debugging)."
    exit "$rc"
  fi
  if [ -f "$ENV_FILE" ]; then
    compose down --remove-orphans >/dev/null 2>&1 || true
  fi
  cleanup_prefix
  case "$RUNTIME_DIR" in
    /tmp/opencode/baia-proof-d.*)
      # Postgres may chown its bind-mounted data directory to uid 999; remove
      # it through a throwaway helper so cleanup does not depend on host uid.
      if [ -d "$RUNTIME_DIR" ]; then
        docker run --rm --network none -v "$RUNTIME_DIR:/proof-runtime" \
          python:3.12-slim sh -c 'rm -rf /proof-runtime/postgres_data /proof-runtime/n8n_data' \
          >/dev/null 2>&1 || true
        rm -rf "$RUNTIME_DIR" || true
      fi
      ;;
    *) echo "Refusing to remove unexpected runtime directory." >&2 ;;
  esac
  exit "$rc"
}
trap cleanup EXIT

wait_healthy() {
  local service="$1" container="$2" i status
  for i in $(seq 1 90); do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container" 2>/dev/null || echo missing)"
    if [ "$status" = "healthy" ]; then
      return 0
    fi
    if [ "$status" = "exited" ] || [ "$status" = "dead" ]; then
      echo "Service $service exited before becoming healthy." >&2
      return 1
    fi
    sleep 2
  done
  echo "Timed out waiting for $service to become healthy." >&2
  return 1
}

# Credentials JSON contains ephemeral test keys under mode-700 runtime dir.
PROOF_WORKFLOW_KEY="$PROOF_WORKFLOW_KEY" PROOF_INTERNAL_KEY="$PROOF_INTERNAL_KEY" \
  python3 "$ROOT/tests/proof_d/derive_workflows.py" \
  --emit-credentials "$RUNTIME_DIR/credentials.json"

compose up -d --build --pull never

wait_healthy postgres baia-proof-d-postgres
wait_healthy capture-tap baia-proof-d-capture-tap
wait_healthy mock-hubspot baia-proof-d-mock-hubspot
wait_healthy api baia-proof-d-api
wait_healthy n8n baia-proof-d-n8n
wait_healthy gateway-auth baia-proof-d-gateway-auth
wait_healthy gateway baia-proof-d-gateway
wait_healthy api-egress baia-proof-d-api-egress

# Import proof-only header credentials into the disposable n8n database.
compose exec -T n8n sh -c 'cat > /tmp/proof_credentials.json' < "$RUNTIME_DIR/credentials.json"
cred_flags=()
if compose exec -T n8n n8n import:credentials --help 2>&1 | grep -q -- '--decrypted'; then
  cred_flags=(--decrypted)
fi
if ! compose exec -T n8n n8n import:credentials --input=/tmp/proof_credentials.json "${cred_flags[@]}" \
  > "$RUNTIME_DIR/import_credentials.log" 2>&1; then
  echo "n8n credential import failed; inspect runtime log." >&2
  exit 1
fi
compose exec -T n8n rm -f /tmp/proof_credentials.json >/dev/null 2>&1 || true

cred_map="$(psql_n8n \
  "SELECT name, id FROM credentials_entity WHERE name IN ('Proof Workflow Header Auth','Proof Internal Header Auth');" | tr -d '\r')"
CRED_MAP="$cred_map" python3 - "$RUNTIME_DIR/credential_ids.json" <<'PY'
import json, os, sys
mapping = {}
for line in os.environ.get("CRED_MAP", "").splitlines():
    parts = line.split("\t")
    if len(parts) == 2 and parts[0] and parts[1]:
        mapping[parts[0]] = parts[1]
for required in ("Proof Workflow Header Auth", "Proof Internal Header Auth"):
    if required not in mapping:
        raise SystemExit("Missing imported proof credential: " + required)
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(mapping, handle)
os.chmod(sys.argv[1], 0o600)
PY

PROOF_WORKFLOW_KEY="$PROOF_WORKFLOW_KEY" PROOF_INTERNAL_KEY="$PROOF_INTERNAL_KEY" \
  python3 "$ROOT/tests/proof_d/derive_workflows.py" \
  --out-dir "$RUNTIME_DIR" \
  --gateway-url "http://api:8000" \
  --credential-ids "$RUNTIME_DIR/credential_ids.json"

for file in workflow_001_proof.json workflow_002_proof.json; do
  compose exec -T n8n sh -c "cat > /tmp/$file" < "$RUNTIME_DIR/$file"
  if ! compose exec -T n8n n8n import:workflow --input="/tmp/$file" \
    > "$RUNTIME_DIR/import_$file.log" 2>&1; then
    echo "n8n workflow import failed for $file; inspect runtime log." >&2
    exit 1
  fi
  compose exec -T n8n rm -f "/tmp/$file" >/dev/null 2>&1 || true
done

W1_ID="$(psql_n8n \
  "SELECT id FROM workflow_entity WHERE name = 'Workflow 001 - New Lead Processing' ORDER BY id LIMIT 1;" | tr -d '\r\n')"
W2_ID="$(psql_n8n \
  "SELECT id FROM workflow_entity WHERE name = 'Workflow 002 - HubSpot CRM Synchronization' ORDER BY id LIMIT 1;" | tr -d '\r\n')"
if [ -z "$W1_ID" ] || [ -z "$W2_ID" ]; then
  echo "Could not locate imported proof workflows in n8n database." >&2
  exit 1
fi

compose exec -T n8n n8n publish:workflow --id="$W2_ID" > "$RUNTIME_DIR/publish_w2.log" 2>&1 || {
  echo "W2 publish failed; inspect runtime log." >&2; exit 1;
}
compose exec -T n8n n8n publish:workflow --id="$W1_ID" > "$RUNTIME_DIR/publish_w1.log" 2>&1 || {
  echo "W1 publish failed; inspect runtime log." >&2; exit 1;
}

# Allow publication/webhook registration propagation, then confirm active flags.
for i in $(seq 1 30); do
  active_count="$(psql_n8n \
    "SELECT count(*) FROM workflow_entity WHERE id IN ('$W1_ID','$W2_ID') AND active = true;" | tr -d '\r\n')"
  if [ "$active_count" = "2" ]; then
    break
  fi
  sleep 2
done
active_count="$(psql_n8n \
  "SELECT count(*) FROM workflow_entity WHERE id IN ('$W1_ID','$W2_ID') AND active = true;" | tr -d '\r\n')"
if [ "$active_count" != "2" ]; then
  echo "Proof workflows did not become active." >&2
  exit 1
fi
sleep 16

python3 "$ROOT/tests/proof_d/proof_checks.py" \
  --root "$ROOT" \
  --runtime-dir "$RUNTIME_DIR" \
  --gateway-port "$PROOF_GATEWAY_PORT"

echo "PROOF_D_RESULT=PASS"
