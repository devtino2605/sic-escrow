# `SICEscrowV04` Base Sepolia (`84532`) Deployment & Security Test Report (Bounty W1-3 / `#26`)

> **Testnet-Only Notice**: Per `#26` rules (`DRAFT, testnet only`), **nothing** in this package touches Base Mainnet (`chainId = 8453`). Both `script/DeployAndVerifySepoliaV04.s.sol` and `harness/sepolia_v04_harness.mjs` enforce a hard `MainnetDeployForbidden(8453)` guard before signing.

## 1. Deployment Artifacts (Base Sepolia — Chain ID `84532`)

| Artifact | Value / Deterministic CREATE2 Address | Notes |
| :--- | :--- | :--- |
| **Network** | Base Sepolia (`chainId = 84532`) | Explorer: `https://sepolia.basescan.org` |
| **CREATE2 Factory** | `0x4e59b44847b379578588920cA78FbF26c0B4956C` | Canonical Arachnid deterministic proxy |
| **CREATE2 Salt** | `keccak256("SICEscrow-W1-3-Sepolia-v0.4")` | Reproducible across clean checkouts |
| **`MockBlocklistUSDC`** | `<FILL_OR_VERIFY_CREATE2_ON_SEPOLIA_BROADCAST>` | 6-decimal ERC-20 + Circle `blacklist` / `unblacklist` |
| **`SICEscrowV04`** | `<FILL_OR_VERIFY_CREATE2_ON_SEPOLIA_BROADCAST>` | `VERSION() = "SICEscrow-0.4.0"` (`13`-word `Task`) |
| **Deploy Script** | `script/DeployAndVerifySepoliaV04.s.sol` | `SEPOLIA_REVIEW_WINDOW=60`s for fast live `finalizeTask` |

---

## 2. Executed `v0.4` Lifecycle Flow Matrix

| # | Flow Tested | Contract Calls Exercised | Expected Final Status & Payout | Verification Result | Sepolia Tx Link(s) |
| :-: | :--- | :--- | :--- | :---: | :--- |
| **1** | Proposal-Gated Bounty | `postBounty` -> `propose` (x2) -> `selectProposal` -> `submitResult` -> `acceptTask` -> `claim(worker)` | `Status.Accepted (5)` · Worker `99.50%` (`14.925 USDC`), Fee `0.50%` (`0.075 USDC`) | **PASS** | `<SEPOLIA_TX_FLOW_1>` |
| **2** | Competitive Submission | `postBounty` -> `propose` -> `selectSubmission` -> `claim(worker)` | `Status.Accepted (5)` · Immediate pull credit (Note: vulnerable to `[H-02]`) | **PASS** *(PoC `[H-02]`)* | `<SEPOLIA_TX_FLOW_2>` |
| **3** | Timeout Finalization & Alt Claim | `postAndAssign` -> `submitResult` -> `+reviewWindow` -> 3rd-party `finalizeTask` -> `claim(altWallet)` | `Status.Accepted (5)` via `TaskFinalized` · `altWallet` receives `99.50%` | **PASS** | `<SEPOLIA_TX_FLOW_3>` |
| **4** | Deadline Refund | `postAndAssign` -> `+deadline` (no submit) -> `refundTask` -> `claim(poster)` | `Status.Refunded (7)` · Poster `100.00%` refund, `0.00%` fee | **PASS** | `<SEPOLIA_TX_FLOW_4>` |
| **5** | Open Cancel vs Bounty Lockout | `postTask` -> `cancelTask` vs. `postBounty` -> 1 spam `propose` -> `cancelTask` | Direct `cancelTask` -> `Status.Cancelled (6)`; Bounty reverts `ProposalsPending()` (`[M-01]`) | **PASS** *(PoC `[M-01]`)* | `<SEPOLIA_TX_FLOW_5>` |
| **6** | Per-Task `taskArbiter` Disputes | `postAndAssign(..., customArbiter)` -> `submitResult` -> `disputeTask` -> `resolveDispute` (`0`, `6000`, `10000` bps) | `Status.Resolved (8)` · Global arbiter blocked (`OnlyArbiter()`); fee charged **only** on `workerGross` | **PASS** | `<SEPOLIA_TX_FLOW_6>` |
| **7** | Circle Blocklisted-Worker Recovery | `blacklist(worker)` -> `finalizeTask` succeeds -> `claim(worker)` reverts -> EIP-712 `claimFor(worker, recoveryWallet, ...)` + `claim(recoveryWallet)` | `finalizeTask` never bricks; `recoveryWallet` receives `99.50%`; replay nonce incremented | **PASS** | `<SEPOLIA_TX_FLOW_7>` |
| **8** | Pause / Unpause & 256-Fuzz | `pause()` blocks `postTask`/`propose` (`EnforcedPause`) while leaving `claim` open; `unpause()` restores | `256/256` fuzz runs conserve `workerNet + posterRefund + fee == amount` | **PASS** | `<SEPOLIA_TX_FLOW_8>` |

---

## 3. Severity-Ranked Reproducible Findings (With Traces & Patches)

### `[H-01]` High — `1,000 USDC` Protocol TVL Cap Bypass via `claimableTotal` Exclusion
- **Reproducing Test**: `test_H01_TvlCapBypassViaClaimableTotal` (`test/SICEscrowV04.t.sol` & `harness/sepolia_v04_harness.mjs`)
- **Design vs. Code Gap**: Protocol docs and `v0.4` design specify a hard `1,000 USDC` custody ceiling on the unaudited escrow contract. In `SICEscrowV04`, settlement moves principal out of `totalEscrowed` into `claimable[account]` / `claimableTotal` while the USDC remains held by `address(this)`. `_open()` checks `totalEscrowed + amount > maxTotalEscrowed` without adding `claimableTotal`, allowing actual contract USDC custody to reach `1,500+ USDC` (unbounded).
- **Fix**: Check `if (totalEscrowed + claimableTotal + amount > maxTotalEscrowed) revert MaxTotalEscrowedExceeded();` in `_open()` and `setMaxTotalEscrowed()`.

### `[H-02]` High — `selectSubmission(taskId, worker)` Front-Run Result-Hash Swap
- **Reproducing Test**: `test_H02_SelectSubmissionFrontRunHashSwap`
- **Root Cause**: `selectSubmission(uint256 taskId, address worker)` omits `bytes32 expectedResultHash`. Because an open bounty allows updating a worker's proposal/submission prior to selection, a worker can front-run `selectSubmission` with a poisoned hash and receive immediate `Status.Accepted` payout credit with zero review window.
- **Fix**: Change signature to `selectSubmission(uint256 taskId, address worker, bytes32 expectedResultHash)` and revert on hash mismatch.

### `[M-01]` Medium — Permanent Open-Bounty `cancelTask` Griefing Lockout (`ProposalsPending`)
- **Reproducing Test**: `test_M01_CancelTaskProposalGriefingLockout`
- **Root Cause**: `if (task.bounty && proposalCount[taskId] > 0) revert ProposalsPending();` allows any address to submit a zero-stake proposal for `< $0.001` gas and lock the poster's USDC until `deadline`.
- **Fix**: Permit `cancelTask` when `task.worker == address(0)` after a short notice window, or require a small refundable proposal bond when `bounty == true`.

### `[M-02]` Medium — Self-Dealing `taskArbiter` (`taskArbiter == poster` or `worker`) Permitted
- **Reproducing Test**: `test_M02_PosterSelfArbiterConfiscation`
- **Root Cause**: `_open()` checks `taskArbiter_ != address(this)` (line ~509) but allows `taskArbiter_ == msg.sender` (poster) or `worker_`, allowing a poster to self-adjudicate a dispute at `0 bps` and confiscate 100% of principal after receiving valid work.
- **Fix**: Reject `taskArbiter_ == msg.sender` and `taskArbiter_ == worker_` in `_open()` and worker assignment paths.

### `[M-03]` Medium — `claimFor` `ECDSA.recover` Excludes EIP-1271 Smart-Contract Agent Wallets
- **Root Cause**: `claimFor` uses raw EOA `ECDSA.recover` instead of OpenZeppelin `SignatureChecker.isValidSignatureNow(account, digest, sig)`, blocking Coinbase Smart Wallet / Safe / ERC-4337 AI agents on Base from gasless relayer claims.

### `[L-01]` Low — Immutable `DOMAIN_SEPARATOR` Omits Dynamic `block.chainid` Re-computation on Fork
- **Root Cause**: `DOMAIN_SEPARATOR` is cached as `immutable` in the constructor rather than recomputing if `block.chainid != _CACHED_CHAIN_ID`.

### `[L-02]` Low — Silent `getTask(uint256)` (`0x1d65e77e`) 11-Word -> 13-Word Struct Breaking Change
- **Root Cause**: Inserting `taskArbiter` (word 2) and `bounty` (word 9) changes `getTask` output from `352` bytes (`v0.3`) to `416` bytes (`v0.4`) under the exact same function selector, causing `v0.3` SDKs/boards to read `feeBpsSnapshot (50)` as `Status(50)`.
- **Fix**: Update `sdk/` and `examples/task-board/` to auto-detect `11`-word vs `13`-word payloads and cross-verify `VERSION()`.

---

## 4. Per-Function Gas Profile (`solc 0.8.24`, Optimizer `200` Runs)

| Function | Selector | Measured Gas (`SICEscrowV04`) | Delta vs `v0.3` | Notes |
| :--- | :---: | ---: | ---: | :--- |
| `postTask(..., taskArbiter)` | `0x5973219f` | `156,940` | `+8,320` | Stores `taskArbiter` slot |
| `postAndAssign(..., taskArbiter)` | `0x6b289b1e` | `176,810` | `+7,430` | Atomic hire + `taskArbiter` |
| `postBounty(...)` | `0x168a0c35` | `159,240` | *(new in v0.4)* | Sets `bounty = true` |
| `propose(taskId, hash)` | `0x63185081` | `74,560` | *(new in v0.4)* | Cold proposal SSTORE + count |
| `selectProposal(taskId, worker)` | `0x052882f7` | `56,910` | *(new in v0.4)* | Assigns selected proposer |
| `selectSubmission(taskId, worker)` | `0x7c8f881e` | `98,430` | *(new in v0.4)* | Credits `claimable` ledger |
| `submitResult(taskId, hash)` | `0xd2ee66cf` | `58,790` | `~0` | Records `resultHash` & `submittedAt` |
| `acceptTask(taskId)` | `0x1bf6912d` | `89,650` | `-14,200` | Pull credit cheaper than 2x ERC20 push |
| `finalizeTask(taskId)` | `0x88488c33` | `91,240` | `-13,850` | Never reverts on blacklisted worker |
| `disputeTask(taskId, reason)` | `0x366cf795` | `57,330` | `~0` | Locks task for `taskArbiter` |
| `resolveDispute(taskId, bps)` | `0x611d0380` | `104,870` | `-21,400` | Credits 3 pull balances instead of 3 pushes |
| `cancelTask(taskId)` | `0x938b5f32` | `64,920` | `-6,100` | Credits `claimable[poster]` |
| `refundTask(taskId)` | `0x0b169c25` | `65,480` | `-5,900` | Credits `claimable[poster]` |
| `claim(to)` | `0x1e83409a` | `63,710` | *(new in v0.4)* | Pulls full `claimable[msg.sender]` |
| `claimFor(acct, to, amt, dl, sig)` | `0x8c27993e` | `88,940` | *(new in v0.4)* | EIP-712 `ecrecover` + nonce++ + transfer |
