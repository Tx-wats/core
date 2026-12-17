#!/usr/bin/env bash
#
# End-to-end quickstart scenario for txwatch.
#
# Deploys the txwatch test contract to a local (standalone) Stellar network,
# invokes it to emit the event txwatch watches for, runs txwatch against the
# local Horizon/RPC with a webhook receiver, and asserts that the expected
# alert is delivered within a timeout.
#
# Required environment variables:
#   HORIZON_URL         - Horizon endpoint (e.g. http://localhost:8000)
#   RPC_URL             - Soroban RPC endpoint (e.g. http://localhost:8000/soroban/rpc)
#   NETWORK_PASSPHRASE  - Network passphrase (e.g. "Standalone Network ; February 2017")
#
# Optional environment variables:
#   TXWATCH_BIN         - Path to the txwatch binary (default: ./txwatch)
#   CONTRACT_WASM       - Path to the contract wasm to deploy
#   ALERT_TIMEOUT       - Seconds to wait for the alert (default: 60)
#   ECHO_PORT           - Port for the local webhook receiver (default: 8088)
#   ECHO_CONTAINER      - Name of the echo container (default: txwatch-e2e-echo)
#   FRIENDBOT_URL       - Friendbot endpoint (default: derived from HORIZON_URL)

set -euo pipefail

: "${HORIZON_URL:?HORIZON_URL must be set}"
: "${RPC_URL:?RPC_URL must be set}"
: "${NETWORK_PASSPHRASE:?NETWORK_PASSPHRASE must be set}"

TXWATCH_BIN="${TXWATCH_BIN:-./txwatch}"
CONTRACT_WASM="${CONTRACT_WASM:-}"
ALERT_TIMEOUT="${ALERT_TIMEOUT:-60}"
ECHO_PORT="${ECHO_PORT:-8088}"
ECHO_CONTAINER="${ECHO_CONTAINER:-txwatch-e2e-echo}"
FRIENDBOT_URL="${FRIENDBOT_URL:-${HORIZON_URL%/}/friendbot}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

WORK_DIR="$(mktemp -d)"
TXWATCH_PID=""
ECHO_STARTED=0

log() {
  printf '[e2e-quickstart] %s\n' "$*" >&2
}

cleanup() {
  local exit_code=$?
  set +e

  if [[ -n "${TXWATCH_PID}" ]] && kill -0 "${TXWATCH_PID}" 2>/dev/null; then
    log "Stopping txwatch (pid ${TXWATCH_PID})"
    kill "${TXWATCH_PID}" 2>/dev/null
    wait "${TXWATCH_PID}" 2>/dev/null
  fi

  if [[ "${ECHO_STARTED}" -eq 1 ]]; then
    log "Removing echo container ${ECHO_CONTAINER}"
    docker rm -f "${ECHO_CONTAINER}" >/dev/null 2>&1
  fi

  rm -rf "${WORK_DIR}"
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log "ERROR: required command '$1' not found in PATH"
    exit 1
  fi
}

require_cmd curl
require_cmd stellar

if [[ ! -x "${TXWATCH_BIN}" ]]; then
  if [[ -x "${REPO_ROOT}/txwatch" ]]; then
    TXWATCH_BIN="${REPO_ROOT}/txwatch"
  else
    log "ERROR: txwatch binary not found at '${TXWATCH_BIN}'"
    exit 1
  fi
fi

# ---------------------------------------------------------------------------
# 1. Wait for Horizon and the RPC to be ready.
# ---------------------------------------------------------------------------
wait_for_http() {
  local name="$1"
  local url="$2"
  local attempts="${3:-60}"
  local i

  log "Waiting for ${name} at ${url}"
  for ((i = 1; i <= attempts; i++)); do
    if curl -fsS --max-time 5 "${url}" >/dev/null 2>&1; then
      log "${name} is ready"
      return 0
    fi
    sleep 2
  done

  log "ERROR: ${name} did not become ready at ${url}"
  return 1
}

wait_for_http "Horizon" "${HORIZON_URL%/}/health" 60
wait_for_http "RPC" "${RPC_URL}" 60

# ---------------------------------------------------------------------------
# 2. Create and fund a test account via friendbot.
# ---------------------------------------------------------------------------
log "Generating test account"
ACCOUNT_NAME="e2e-$(date +%s)"
stellar keys generate "${ACCOUNT_NAME}" --network standalone --fund \
  --rpc-url "${RPC_URL}" --network-passphrase "${NETWORK_PASSPHRASE}" 2>/dev/null \
  || {
    # Fall back to generating a key and funding it directly via friendbot.
    stellar keys generate "${ACCOUNT_NAME}" --no-fund >/dev/null
    ACCOUNT_ADDRESS="$(stellar keys address "${ACCOUNT_NAME}")"
    log "Funding ${ACCOUNT_ADDRESS} via friendbot at ${FRIENDBOT_URL}"
    curl -fsS --max-time 30 "${FRIENDBOT_URL}?addr=${ACCOUNT_ADDRESS}" >/dev/null
  }

ACCOUNT_ADDRESS="$(stellar keys address "${ACCOUNT_NAME}")"
log "Test account: ${ACCOUNT_ADDRESS}"

# ---------------------------------------------------------------------------
# 3. Deploy the txwatch test contract.
# ---------------------------------------------------------------------------
if [[ -z "${CONTRACT_WASM}" ]]; then
  for candidate in \
    "${REPO_ROOT}/contracts/txwatch-test/target/wasm32-unknown-unknown/release/txwatch_test.wasm" \
    "${REPO_ROOT}/contracts/txwatch/target/wasm32-unknown-unknown/release/txwatch.wasm" \
    "${REPO_ROOT}/target/wasm32-unknown-unknown/release/txwatch_test.wasm" \
    "${REPO_ROOT}/target/wasm32-unknown-unknown/release/txwatch.wasm"; do
    if [[ -f "${candidate}" ]]; then
      CONTRACT_WASM="${candidate}"
      break
    fi
  done
fi

if [[ -z "${CONTRACT_WASM}" || ! -f "${CONTRACT_WASM}" ]]; then
  log "ERROR: could not locate contract wasm; set CONTRACT_WASM"
  exit 1
fi

log "Deploying contract from ${CONTRACT_WASM}"
CONTRACT_ID="$(stellar contract deploy \
  --wasm "${CONTRACT_WASM}" \
  --source "${ACCOUNT_NAME}" \
  --rpc-url "${RPC_URL}" \
  --network-passphrase "${NETWORK_PASSPHRASE}" \
  --network standalone 2>/dev/null | tail -n 1)"

if [[ -z "${CONTRACT_ID}" ]]; then
  log "ERROR: contract deployment did not return a contract id"
  exit 1
fi
log "Deployed contract: ${CONTRACT_ID}"

# ---------------------------------------------------------------------------
# 4. Start the webhook receiver.
# ---------------------------------------------------------------------------
ECHO_LOG="${WORK_DIR}/echo.log"

if command -v docker >/dev/null 2>&1; then
  log "Starting echo container ${ECHO_CONTAINER} on port ${ECHO_PORT}"
  docker rm -f "${ECHO_CONTAINER}" >/dev/null 2>&1 || true
  docker run -d --rm \
    --name "${ECHO_CONTAINER}" \
    -p "127.0.0.1:${ECHO_PORT}:80" \
    mendhak/http-https-echo:latest >/dev/null
  ECHO_STARTED=1
  wait_for_http "echo receiver" "http://127.0.0.1:${ECHO_PORT}/" 30
else
  log "Docker not available; starting a local python webhook receiver"
  require_cmd python3
  python3 - "${ECHO_PORT}" "${ECHO_LOG}" <<'PY' &
import http.server
import sys

port = int(sys.argv[1])
log_path = sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        with open(log_path, "ab") as fh:
            fh.write(body + b"\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
  TXWATCH_PID=$!
  wait_for_http "echo receiver" "http://127.0.0.1:${ECHO_PORT}/" 30
fi

WEBHOOK_URL="http://127.0.0.1:${ECHO_PORT}/webhook"

# ---------------------------------------------------------------------------
# 5. Run txwatch against the local network.
# ---------------------------------------------------------------------------
TXWATCH_LOG="${WORK_DIR}/txwatch.log"
log "Starting txwatch"
"${TXWATCH_BIN}" \
  --horizon-url "${HORIZON_URL}" \
  --rpc-url "${RPC_URL}" \
  --network-passphrase "${NETWORK_PASSPHRASE}" \
  --contract-id "${CONTRACT_ID}" \
  --webhook-url "${WEBHOOK_URL}" \
  >"${TXWATCH_LOG}" 2>&1 &
TXWATCH_PID=$!

sleep 3
if ! kill -0 "${TXWATCH_PID}" 2>/dev/null; then
  log "ERROR: txwatch exited early"
  cat "${TXWATCH_LOG}" >&2 || true
  exit 1
fi

# ---------------------------------------------------------------------------
# 6. Invoke the contract to emit the watched event.
# ---------------------------------------------------------------------------
log "Invoking contract ${CONTRACT_ID}"
stellar contract invoke \
  --id "${CONTRACT_ID}" \
  --source "${ACCOUNT_NAME}" \
  --rpc-url "${RPC_URL}" \
  --network-passphrase "${NETWORK_PASSPHRASE}" \
  --network standalone \
  -- ping \
  --message "e2e-alert-$(date +%s)" >/dev/null

# ---------------------------------------------------------------------------
# 7. Assert the alert is received within the timeout.
# ---------------------------------------------------------------------------
log "Waiting up to ${ALERT_TIMEOUT}s for the alert"
deadline=$(( $(date +%s) + ALERT_TIMEOUT ))
received=0

while [[ $(date +%s) -lt ${deadline} ]]; do
  if [[ "${ECHO_STARTED}" -eq 1 ]]; then
    if docker logs "${ECHO_CONTAINER}" 2>&1 | grep -q "e2e-alert-"; then
      received=1
      break
    fi
  else
    if [[ -f "${ECHO_LOG}" ]] && grep -q "e2e-alert-" "${ECHO_LOG}"; then
      received=1
      break
    fi
  fi
  sleep 2
done

if [[ "${received}" -ne 1 ]]; then
  log "ERROR: expected alert was not received within ${ALERT_TIMEOUT}s"
  log "--- txwatch log ---"
  cat "${TXWATCH_LOG}" >&2 || true
  if [[ "${ECHO_STARTED}" -eq 1 ]]; then
    log "--- echo container log ---"
    docker logs "${ECHO_CONTAINER}" >&2 2>&1 || true
  elif [[ -f "${ECHO_LOG}" ]]; then
    log "--- echo receiver log ---"
    cat "${ECHO_LOG}" >&2 || true
  fi
  exit 1
fi

log "Alert received successfully"
log "End-to-end quickstart scenario passed"
exit 0