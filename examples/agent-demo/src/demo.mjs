#!/usr/bin/env node
/**
 * CLI Runner for Autonomous Two-Agent SICEscrow Demo (Issue #25 / W1-2) (MIT License)
 *
 * Usage:
 *  - Safe dry-run (default, 0 network writes, 0 keys printed):
 *      node src/demo.mjs
 *  - Full 5-step execution against built-in local Anvil-compatible Mock USDC + SICEscrow:
 *      node src/demo.mjs --local-mock --allow-writes
 *  - Full execution against external Anvil / Base Sepolia / Base Mainnet (requires SIC_MAINNET=true):
 *      SIC_ALLOW_WRITES=true SIC_RPC_URL=http://127.0.0.1:8545 node src/demo.mjs
 */

import assert from 'node:assert/strict';
import { generateKeyPair, privateKeyToAddress } from './lib/crypto.mjs';
import { SicEvmSimulator } from './lib/local_anvil_mock.mjs';
import { runAutonomousLifecycleDemo } from './agents.mjs';

async function main() {
  const argv = process.argv.slice(2);
  const useLocalMock = argv.includes('--local-mock');
  const allowWritesFlag = argv.includes('--allow-writes');
  const schemaVersion = argv.includes('--v04') ? 'v0.4' : 'v0.3';
  const assignMode = argv.includes('--worker-claim') ? 'worker-claim' : 'poster-assign';

  if (useLocalMock) {
    // Generate two fresh distinct ephemeral keys (never hardcoded real secrets!)
    const posterKp = generateKeyPair();
    const workerKp = generateKeyPair();
    const treasuryKp = generateKeyPair();

    const sim = new SicEvmSimulator({
      chainId: 31337,
      schemaVersion,
      owner: treasuryKp.address,
      arbiter: treasuryKp.address,
      feeRecipient: treasuryKp.address,
    });
    // Fund PosterAgent with 10.00 MockUSDC (10,000,000 micro-USDC)
    sim.mintUsdc(posterKp.address, 10_000_000n);

    const result = await runAutonomousLifecycleDemo({
      rpcUrl: 'http://127.0.0.1:8545 (in-process-anvil-mock)',
      escrowAddress: sim.escrowAddress,
      usdcAddress: sim.usdcAddress,
      treasuryAddress: treasuryKp.address,
      posterPrivateKey: posterKp.privateKey,
      workerPrivateKey: workerKp.privateKey,
      allowWrites:
        allowWritesFlag ||
        String(process.env.SIC_ALLOW_WRITES || 'false').toLowerCase() === 'true',
      assignMode,
      fetchImpl: sim.createFetchMock(),
    });

    if (result.mode === 'broadcast') {
      assert.equal(result.accounting.posterDelta, result.accounting.expectedPosterDelta);
      assert.equal(result.accounting.workerDelta, result.accounting.expectedWorkerDelta);
      assert.equal(result.accounting.treasuryDelta, result.accounting.expectedTreasuryDelta);
      assert.equal(result.accounting.remainingAllowance, 0n);
      assert.equal(result.steps.find((s) => s.flow === 'A' && s.step === 'acceptTask').settlementEvent, 'TaskAccepted');
      assert.equal(result.steps.find((s) => s.flow === 'B' && s.step === 'finalizeTask').settlementEvent, 'TaskFinalized');
      process.stdout.write('\nALL LIFECYCLE & ACCOUNTING ASSERTIONS PASSED (100% GREEN).\n');
    }
    return;
  }

  await runAutonomousLifecycleDemo({
    allowWrites: allowWritesFlag ? true : undefined,
    assignMode,
  });
}

main().catch((err) => {
  process.stderr.write(`ERROR: ${err.message}\n`);
  process.exit(1);
});
