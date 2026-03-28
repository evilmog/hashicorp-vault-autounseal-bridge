#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"

VAULT_BIN="${VAULT_BIN:-}"
if [[ -z "$VAULT_BIN" ]]; then
  if [[ -x "$ROOT_DIR/vault" ]]; then
    VAULT_BIN="$ROOT_DIR/vault"
  else
    VAULT_BIN="$(command -v vault || true)"
  fi
fi
if [[ -z "$VAULT_BIN" ]]; then
  echo "vault binary not found; place ./vault here or set VAULT_BIN" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 1
fi

cleanup() {
  set +e
  [[ -f bridge.pid ]] && kill "$(cat bridge.pid)" 2>/dev/null || true
  [[ -f vault.pid ]] && kill "$(cat vault.pid)" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf bridge bridge.log vault.log bridge.pid vault.pid bridge-state.json vault.verify.hcl config.verify.json vault-data .vault-token init.json
mkdir -p vault-data

echo "Building bridge..."
go build -o ./bridge .

ADMIN_TOKEN="$(openssl rand -hex 20)"
cat > config.verify.json <<JSON
{
  "listen_addr": "127.0.0.1:18080",
  "persist_path": "./bridge-state.json",
  "admin_token": "${ADMIN_TOKEN}",
  "auto_flush": true,
  "flush_on_shutdown": true,
  "log_requests": true,
  "pretty_json": true
}
JSON

start_bridge() {
  ./bridge -config ./config.verify.json > ./bridge.log 2>&1 &
  echo $! > bridge.pid
  for _ in $(seq 1 50); do
    if curl -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "bridge failed to start" >&2
  cat bridge.log >&2 || true
  exit 1
}

start_vault() {
  "$VAULT_BIN" server -config=./vault.verify.hcl > ./vault.log 2>&1 &
  echo $! > vault.pid
  for _ in $(seq 1 100); do
    if curl -fsS http://127.0.0.1:8200/v1/sys/seal-status >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "vault failed to start" >&2
  cat vault.log >&2 || true
  exit 1
}

create_token() {
  local desc="$1"
  curl -fsS -X POST \
    -H "X-Vault-Token: ${ADMIN_TOKEN}" \
    -H 'Content-Type: application/json' \
    -d "{\"description\":\"${desc}\"}" \
    http://127.0.0.1:18080/admin/tokens
}

list_tokens() {
  curl -fsS -H "X-Vault-Token: ${ADMIN_TOKEN}" http://127.0.0.1:18080/admin/tokens
}

delete_token() {
  local id="$1"
  curl -fsS -X DELETE -H "X-Vault-Token: ${ADMIN_TOKEN}" "http://127.0.0.1:18080/admin/tokens/${id}"
}

status_json() {
  curl -fsS http://127.0.0.1:8200/v1/sys/seal-status
}

assert_false() {
  local value="$1" msg="$2"
  if [[ "$value" != "false" ]]; then
    echo "$msg" >&2
    exit 1
  fi
}

assert_true() {
  local value="$1" msg="$2"
  if [[ "$value" != "true" ]]; then
    echo "$msg" >&2
    exit 1
  fi
}

start_bridge

echo "[1] create throwaway token"
throwaway_json="$(create_token throwaway)"
THROWAWAY_ID="$(printf '%s' "$throwaway_json" | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["id"])')"
THROWAWAY_TOKEN="$(printf '%s' "$throwaway_json" | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["token"])')"

echo "[2] list token"
list_json="$(list_tokens)"
LIST_JSON="$list_json" THROWAWAY_ID="$THROWAWAY_ID" python3 -c 'import json,os; data=json.loads(os.environ["LIST_JSON"])["data"]["tokens"]; ids={item["id"] for item in data}; assert os.environ["THROWAWAY_ID"] in ids, "throwaway token missing from list"'

echo "[3] delete token"
delete_token "$THROWAWAY_ID" >/dev/null

echo "[4] verify deleted token gets rejected"
set +e
curl -fsS -X PUT \
  -H "X-Vault-Token: ${THROWAWAY_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"plaintext":"aGVsbG8="}' \
  http://127.0.0.1:18080/v1/transit/encrypt/dev-key >/dev/null 2>&1
status=$?
set -e
if [[ "$status" -eq 0 ]]; then
  echo "deleted token still works" >&2
  exit 1
fi

echo "[5] create fresh Vault token"
vault_token_json="$(create_token vault-node-1)"
VAULT_TOKEN_ID="$(printf '%s' "$vault_token_json" | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["id"])')"
VAULT_TOKEN="$(printf '%s' "$vault_token_json" | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["token"])')"

cat > ./vault.verify.hcl <<HCL
listener "tcp" {
  address     = "127.0.0.1:8200"
  tls_disable = 1
}

storage "raft" {
  path    = "./vault-data"
  node_id = "node1"
}

seal "transit" {
  address         = "http://127.0.0.1:18080"
  token           = "${VAULT_TOKEN}"
  disable_renewal = "true"
  key_name        = "dev-key"
  mount_path      = "transit/"
}

disable_mlock = true
api_addr      = "http://127.0.0.1:8200"
cluster_addr  = "http://127.0.0.1:8201"
ui            = true
HCL

echo "[6] start real Vault"
start_vault

echo "[7] init"
init_resp="$(curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"recovery_shares":1,"recovery_threshold":1}' http://127.0.0.1:8200/v1/sys/init)"
printf '%s' "$init_resp" > ./init.json

sleep 1
status1="$(status_json)"
SEALED="$(printf '%s' "$status1" | python3 -c 'import sys,json; print(str(json.load(sys.stdin)["sealed"]).lower())')"
INITED="$(printf '%s' "$status1" | python3 -c 'import sys,json; print(str(json.load(sys.stdin)["initialized"]).lower())')"
assert_false "$SEALED" "vault should be unsealed after init"
assert_true "$INITED" "vault should be initialized after init"

echo "[8] restart Vault"
kill "$(cat vault.pid)"
rm -f vault.pid
start_vault
status2="$(status_json)"
SEALED2="$(printf '%s' "$status2" | python3 -c 'import sys,json; print(str(json.load(sys.stdin)["sealed"]).lower())')"
assert_false "$SEALED2" "vault should auto-unseal after restart"

echo "[9] restart bridge"
kill "$(cat bridge.pid)"
rm -f bridge.pid
start_bridge

echo "[10] restart Vault again"
kill "$(cat vault.pid)"
rm -f vault.pid
start_vault
status3="$(status_json)"
SEALED3="$(printf '%s' "$status3" | python3 -c 'import sys,json; print(str(json.load(sys.stdin)["sealed"]).lower())')"
assert_false "$SEALED3" "vault should auto-unseal after bridge restart"

echo "[11] verify fresh token still listed"
list_after="$(list_tokens)"
LIST_AFTER="$list_after" VAULT_TOKEN_ID="$VAULT_TOKEN_ID" python3 -c 'import json,os; data=json.loads(os.environ["LIST_AFTER"])["data"]["tokens"]; ids={item["id"] for item in data}; assert os.environ["VAULT_TOKEN_ID"] in ids, "vault token missing from list after restarts"'

echo "PASS"
