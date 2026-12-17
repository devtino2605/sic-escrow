#!/usr/bin/env bash
set -euo pipefail

# One-Command Local Runner for examples/agent-demo (Issue #25 / Bounty W1-2)
# - If Foundry (`anvil` + `forge`) is installed and repo root has `script/DeployLocal.s.sol`,
#   spins up Anvil on an ephemeral port, deploys MockUSDC + SICEscrow, verifies dry-run safety,
#   and executes the full 5-step two-agent lifecycle.
# - Otherwise, runs seamlessly against the built-in zero-dependency Anvil-compatible JSON-RPC mock.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." 2>/dev/null && pwd || echo "${SCRIPT_DIR}")"

if command -v anvil >/dev/null 2>&1 && command -v forge >/dev/null 2>&1 && [ -f "${REPO_ROOT}/script/DeployLocal.s.sol" ]; then
  PORT="${ANVIL_PORT:-18545}"
  echo "[run-anvil] Starting local Foundry Anvil on 127.0.0.1:${PORT}..."
  anvil --port "${PORT}" --silent &
  ANVIL_PID=$!
  trap 'kill "${ANVIL_PID}" 2>/dev/null || true' EXIT
  sleep 1

  DEPLOY_LOG="$(mktemp)"
  forge script "${REPO_ROOT}/script/DeployLocal.s.sol" \
    --rpc-url "http://127.0.0.1:${PORT}" \
    --broadcast > "${DEPLOY_LOG}" 2>&1

  USDC_ADDR="$(grep -Eo 'MockUSDC[^0]*0x[0-9a-fA-F]{40}' "${DEPLOY_LOG}" | grep -Eo '0x[0-9a-fA-F]{40}' | head -n1)"
  ESCROW_ADDR="$(grep -Eo 'SICEscrow[^0]*0x[0-9a-fA-F]{40}' "${DEPLOY_LOG}" | grep -Eo '0x[0-9a-fA-F]{40}' | head -n1)"
  rm -f "${DEPLOY_LOG}"

  # Standard Anvil ephemeral dev accounts #1 and #2 (local devnet only; NEVER use on mainnet!)
  export SIC_RPC_URL="http://127.0.0.1:${PORT}"
  export SIC_USDC_ADDRESS="${USDC_ADDR}"
  export SIC_ESCROW_ADDRESS="${ESCROW_ADDR}"
  export SIC_POSTER_PRIVATE_KEY="0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
  export SIC_WORKER_PRIVATE_KEY="0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"

  echo "[run-anvil] Step A: Verifying safe dry-run default (0 writes)..."
  SIC_ALLOW_WRITES=false node "${SCRIPT_DIR}/src/demo.mjs"

  echo "[run-anvil] Step B: Running full 5-step two-agent lifecycle (Flow A + Flow B)..."
  SIC_ALLOW_WRITES=true node "${SCRIPT_DIR}/src/demo.mjs"
else
  echo "[run-anvil] Running via built-in zero-dependency Anvil JSON-RPC simulator..."
  node "${SCRIPT_DIR}/src/demo.mjs" --local-mock
  node "${SCRIPT_DIR}/src/demo.mjs" --local-mock --allow-writes
fi
