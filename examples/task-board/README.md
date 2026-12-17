# SIC Escrow — Read-Only On-Chain Task Board (`examples/task-board/`)

Zero-dependency, MIT-licensed static web interface for inspecting [`SICEscrow`](https://basescan.org/address/0x6a156bb17046cb941b79ac7691b242163f98a472) tasks directly from Base Mainnet (`8453`) and Base Sepolia (`84532`) via public JSON-RPC.

- **100% Read-Only & Static**: No wallet connection, no private keys, no backend, no build step, no tracking, and zero third-party CDN scripts or API keys.
- **Dual-ABI Auto-Detection (`v0.3` & `v0.4`)**: Automatically detects and decodes both the deployed **`v0.3` 11-word `Task` tuple (`352` bytes)** on Base Mainnet and **`SICEscrowV04` 13-word `Task` tuple (`416` bytes, including `taskArbiter` and `bounty`)**, preventing the word-7 `feeBpsSnapshot` -> `status` offset shift bug.
- **Block-Pinned `Multicall3` Batching & Failover**: Reads `VERSION()`, `nextTaskId()`, `feeBps()`, `totalEscrowed()`, and `getTask(1..N)` pinned to a single block via canonical `Multicall3` (`0xcA11bde05977b3631167028862bE2a173976CA11`) in **3 total HTTP requests** (falling back to bounded JSON-RPC batches), with exponential backoff on HTTP `429`/`5xx`, automatic fallback across public Base RPCs, and zero background polling.
- **Historical Receipt Recovery (`eth_getLogs`) & Swapped-Receipt Protection**: Settled tasks zero out `Task.amount` on-chain (`0.00 USDC` remaining in escrow). Clicking **Load Event Receipts** scans contract logs in bounded 50k-block windows from deployment block `65,900,534`, cryptographically authenticating each `TaskPosted` log against `taskId + specHash + poster + deadline` to display both original posted USDC and net worker payout alongside BaseScan transaction links.
- **Offline `keccak256` Spec / Result Hash Verifier**: Click any task row to inspect all raw 32-byte ABI words, BaseScan links, IPFS CIDv0 digest link, and verify task spec or submission text locally in the browser using pure-JS `keccak256`.

## Files

| File | Purpose |
| :--- | :--- |
| `index.html` | Static HTML5 UI (hostable as-is on GitHub Pages at any sub-path) |
| `styles.css` | Light/dark responsive layout with visually distinct Open-task styling |
| `app.js` | Pure-JS Keccak-256, EIP-55 checksum, `v0.3`/`v0.4` ABI decoder, `Multicall3` RPC client & UI |
| `test_decoder.mjs` | Offline Node.js test suite (`11/11` unit tests + optional `--live` Base Mainnet check) |

## Run Locally

Serve the folder from any static HTTP server (ES modules require `http://` rather than `file://`):

```bash
cd examples/task-board
python3 -m http.server 8080
# Open http://localhost:8080
```

### URL Query Parameters

- `?network=base-mainnet` (default), `?network=base-sepolia`, or `?network=demo` (offline verified snapshot)
- `?contract=0x6a156bb17046cb941b79ac7691b242163f98a472` — override `SICEscrow` / `SICEscrowV04` address
- `?rpc=https://mainnet.base.org` — custom primary JSON-RPC endpoint
- `?status=OPEN` (`ALL`, `OPEN`, `ASSIGNED`, `SUBMITTED`, `FINALIZED`, `DISPUTED`, `CANCELLED`)
- `?q=0xe6cd` — filter by task ID, address, or hash substring

## Deploy on GitHub Pages

1. Push `examples/task-board/` to your repository or fork (`main` branch).
2. In GitHub **Settings -> Pages**, select **Deploy from a branch -> `main` / `/ (root)`**.
3. The board loads with zero configuration at:
   `https://<your-github-username>.github.io/sic-escrow/examples/task-board/`

## Run Tests & Live Contract Verification

Run the offline test suite (Node.js 18+, zero npm install):

```bash
node examples/task-board/test_decoder.mjs
```

Run against the live Base Mainnet `SICEscrow` contract (`0x6a156bb17046cb941b79ac7691b242163f98a472`, verifying `SICEscrow-0.3.0` and Tasks `1..4`):

```bash
node examples/task-board/test_decoder.mjs --live
```

### Documented Manual `curl` Check (Base Mainnet Tasks `1..4`)

```bash
# 1. Read nextTaskId() (selector 0xfdc3d8d7) -> returns 0x...05 (tasks 1..4 exist)
curl -sS https://mainnet.base.org -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x6a156bb17046cb941b79ac7691b242163f98a472","data":"0xfdc3d8d7"},"latest"]}'

# 2. Read VERSION() (selector 0xffa1ad74) -> decodes to "SICEscrow-0.3.0"
curl -sS https://mainnet.base.org -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{"to":"0x6a156bb17046cb941b79ac7691b242163f98a472","data":"0xffa1ad74"},"latest"]}'

# 3. Read getTask(3) (selector 0x1d65e77e + uint256(3)) -> 11 words (352 bytes), status=5 (Accepted), feeBps=50
curl -sS https://mainnet.base.org -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{"to":"0x6a156bb17046cb941b79ac7691b242163f98a472","data":"0x1d65e77e0000000000000000000000000000000000000000000000000000000000000003"},"latest"]}'
```

## License

MIT License.
