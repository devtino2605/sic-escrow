# Autonomous Two-Agent Lifecycle Demo (`examples/agent-demo/`)

Runnable, zero-dependency Node.js (`>= 18`) demonstration of two autonomous agents (**`PosterAgent`** and **`WorkerAgent`**) executing the complete 5-step `SICEscrow` lifecycle end-to-end through the SDK:

1. **Flow A — Explicit 5-Step Settlement via `acceptTask` (`TaskAccepted`)**:
   - `PosterAgent` quotes fee (`0.50%` / `50 bps`), approves exact micro-USDC, and calls `postTask` (`Status.Open`).
   - `PosterAgent` calls `assignWorker` (or `WorkerAgent` calls `claimTask` with `--worker-claim`) (`Status.Assigned`).
   - `WorkerAgent` reads `getTask`, verifies `keccak256(specText) === Task.specHash`, executes the job, and calls `submitResult(taskId, keccak256(deliverableText))` (`Status.Submitted`).
   - `PosterAgent` verifies `keccak256(deliverableText) === Task.resultHash` and calls `acceptTask(taskId)` (`Status.Accepted` via `TaskAccepted`).
2. **Flow B — Atomic Hire + 3-Day Review Window Timeout via `finalizeTask` (`TaskFinalized`)**:
   - `PosterAgent` approves exact micro-USDC and calls `postAndAssign` (`Status.Assigned`).
   - `WorkerAgent` verifies `specHash` and calls `submitResult` (`Status.Submitted`).
   - Local clock advances past the 3-day `reviewWindow` (`259,200s`), verifies the task remains `Submitted` prior to finalization, and `WorkerAgent` calls `finalizeTask(taskId)` (`Status.Accepted` via `TaskFinalized`).

> **Why run two tasks?** Both `acceptTask` and `finalizeTask` settle a task into `Status.Accepted (5)`. Running Flow A and Flow B back-to-back proves **both** settlement paths on-chain, distinguishes `TaskAccepted` from `TaskFinalized` via receipt event topics, and reconciles exact micro-USDC deltas across `Poster`, `Worker` (`99.50%`), `Treasury` (`0.50%`), and `Escrow` (`0` remaining, `0` residual allowance).

## Safety Guarantees (Enforced in Code & Unit Tests)

- **Dry-run by default**: Broadcasts **zero** transactions unless `SIC_ALLOW_WRITES=true` (or `--allow-writes`) is explicitly set.
- **Two distinct keys**: Enforces `posterAddress !== workerAddress` and generates fresh ephemeral keys in local mock mode.
- **Zero secret leakage**: Every output line passes through a private-key redactor (`[REDACTED_KEY]`). Only placeholder keys appear in documentation.
- **Base Mainnet safety lock**: Immediately refuses `chainId === 8453` or Base Mainnet RPC URLs with a non-zero exit code before signing any transaction unless `SIC_MAINNET=true` is explicitly set.

## Quick Run (One Command)

```bash
# Run with built-in Anvil-compatible JSON-RPC simulator (or local Foundry Anvil if installed):
bash ./run-anvil.sh

# Or directly via Node.js:
node ./src/demo.mjs --local-mock --allow-writes

# Run the automated safety & lifecycle test suite (5/5 passing):
node --test ./test/test_agent_demo.mjs
```

## Running Against Base Sepolia or Base Mainnet (`<= 1 USDC` Round Trip)

Use placeholder environment variables from your secret manager (**never** paste real keys into shell history or files):

```bash
export SIC_RPC_URL="https://sepolia.base.org"
export SIC_ESCROW_ADDRESS="0x<YOUR_DEPLOYED_ESCROW>"
export SIC_USDC_ADDRESS="0x036CbD53842c5426634e7929541eC2318f3dCF7e"
export SIC_POSTER_PRIVATE_KEY="0x<PLACEHOLDER_POSTER_32B_HEX>"
export SIC_WORKER_PRIVATE_KEY="0x<PLACEHOLDER_WORKER_32B_HEX>"

# 1. Inspect dry-run calldata first (safe, 0 gas, 0 writes):
node ./src/demo.mjs

# 2. Execute live writes (add SIC_MAINNET=true ONLY when intentionally targeting Base Mainnet 8453):
SIC_ALLOW_WRITES=true node ./src/demo.mjs
```

## License

MIT License.
