import test from 'node:test';
import assert from 'node:assert/strict';

import { generateKeyPair } from '../src/lib/crypto.mjs';
import { SicEvmSimulator } from '../src/lib/local_anvil_mock.mjs';
import { runAutonomousLifecycleDemo } from '../src/agents.mjs';

test('1. Safe by default: dry-run mode broadcasts ZERO transactions and never leaks private keys', async () => {
  const poster = generateKeyPair();
  const worker = generateKeyPair();
  const sim = new SicEvmSimulator({ chainId: 31337, schemaVersion: 'v0.3' });

  const res = await runAutonomousLifecycleDemo({
    rpcUrl: 'http://127.0.0.1:8545',
    escrowAddress: sim.escrowAddress,
    usdcAddress: sim.usdcAddress,
    posterPrivateKey: poster.privateKey,
    workerPrivateKey: worker.privateKey,
    allowWrites: false,
    silent: true,
    fetchImpl: sim.createFetchMock(),
  });

  assert.equal(res.mode, 'dry-run');
  assert.equal(res.broadcastCount, 0);
  assert.equal(sim.nextTaskId, 1, 'No task should be created on-chain during dry-run');

  const fullTranscript = res.logs.join('\n');
  assert.equal(fullTranscript.includes(poster.privateKey.slice(2)), false, 'Poster key leaked');
  assert.equal(fullTranscript.includes(worker.privateKey.slice(2)), false, 'Worker key leaked');
});

test('2. Safety Lock: Refuses Base Mainnet URL and chainId 8453 unless SIC_MAINNET=true', async () => {
  const poster = generateKeyPair();
  const worker = generateKeyPair();

  // Case A: Mainnet URL refused immediately even in dry-run
  await assert.rejects(
    () =>
      runAutonomousLifecycleDemo({
        rpcUrl: 'https://mainnet.base.org',
        posterPrivateKey: poster.privateKey,
        workerPrivateKey: worker.privateKey,
        allowWrites: false,
        allowMainnet: false,
        silent: true,
      }),
    /SAFETY LOCK: Refusing to target Base Mainnet RPC without SIC_MAINNET=true/
  );

  // Case B: Custom URL returning chainId 8453 refused before signing any write
  const mainnetSim = new SicEvmSimulator({ chainId: 8453, schemaVersion: 'v0.3' });
  await assert.rejects(
    () =>
      runAutonomousLifecycleDemo({
        rpcUrl: 'http://127.0.0.1:9999',
        escrowAddress: mainnetSim.escrowAddress,
        usdcAddress: mainnetSim.usdcAddress,
        posterPrivateKey: poster.privateKey,
        workerPrivateKey: worker.privateKey,
        allowWrites: true,
        allowMainnet: false,
        silent: true,
        fetchImpl: mainnetSim.createFetchMock(),
      }),
    /SAFETY LOCK: Connected RPC returned Base Mainnet \(chainId 8453\)/
  );
  assert.equal(mainnetSim.nextTaskId, 1, 'Zero mainnet writes occurred');
});

test('3. Rejects identical PosterAgent and WorkerAgent private keys', async () => {
  const sameKey = generateKeyPair();
  const sim = new SicEvmSimulator({ chainId: 31337, schemaVersion: 'v0.3' });
  await assert.rejects(
    () =>
      runAutonomousLifecycleDemo({
        rpcUrl: 'http://127.0.0.1:8545',
        escrowAddress: sim.escrowAddress,
        usdcAddress: sim.usdcAddress,
        posterPrivateKey: sameKey.privateKey,
        workerPrivateKey: sameKey.privateKey,
        allowWrites: true,
        silent: true,
        fetchImpl: sim.createFetchMock(),
      }),
    /MUST use two distinct private keys/
  );
});

test('4. Full 5-Step Lifecycle (v0.3): Flow A (post -> assign -> submit -> accept) & Flow B (postAndAssign -> submit -> +3d -> finalize)', async () => {
  const poster = generateKeyPair();
  const worker = generateKeyPair();
  const treasury = generateKeyPair();

  const sim = new SicEvmSimulator({
    chainId: 31337,
    schemaVersion: 'v0.3',
    owner: treasury.address,
    arbiter: treasury.address,
    feeRecipient: treasury.address,
  });
  sim.mintUsdc(poster.address, 5_000_000n); // 5.00 USDC

  const res = await runAutonomousLifecycleDemo({
    rpcUrl: 'http://127.0.0.1:8545',
    escrowAddress: sim.escrowAddress,
    usdcAddress: sim.usdcAddress,
    treasuryAddress: treasury.address,
    posterPrivateKey: poster.privateKey,
    workerPrivateKey: worker.privateKey,
    allowWrites: true,
    amountUsdc: '0.20', // 200,000 micro-USDC per task -> 400,000 total
    assignMode: 'poster-assign',
    silent: true,
    fetchImpl: sim.createFetchMock(),
  });

  assert.equal(res.mode, 'broadcast');
  // 2 tasks * 200,000 = 400,000 locked; worker gets 2 * 199,000 = 398,000; treasury gets 2 * 1,000 = 2,000
  assert.equal(res.accounting.posterDelta, -400_000n);
  assert.equal(res.accounting.workerDelta, 398_000n);
  assert.equal(res.accounting.treasuryDelta, 2_000n);
  assert.equal(res.accounting.remainingAllowance, 0n);

  const flowASettle = res.steps.find((s) => s.flow === 'A' && s.step === 'acceptTask');
  const flowBSettle = res.steps.find((s) => s.flow === 'B' && s.step === 'finalizeTask');
  assert.equal(flowASettle.status, 5);
  assert.equal(flowASettle.settlementEvent, 'TaskAccepted');
  assert.equal(flowBSettle.status, 5);
  assert.equal(flowBSettle.settlementEvent, 'TaskFinalized');
});

test('5. Full 5-Step Lifecycle with Worker Self-Claim & SICEscrowV04 Pull-Claim Support', async () => {
  const poster = generateKeyPair();
  const worker = generateKeyPair();
  const treasury = generateKeyPair();

  const sim = new SicEvmSimulator({
    chainId: 84532, // Base Sepolia
    schemaVersion: 'v0.4',
    owner: treasury.address,
    arbiter: treasury.address,
    feeRecipient: treasury.address,
  });
  sim.mintUsdc(poster.address, 5_000_000n);

  const res = await runAutonomousLifecycleDemo({
    rpcUrl: 'http://127.0.0.1:8545',
    escrowAddress: sim.escrowAddress,
    usdcAddress: sim.usdcAddress,
    treasuryAddress: treasury.address,
    posterPrivateKey: poster.privateKey,
    workerPrivateKey: worker.privateKey,
    allowWrites: true,
    advanceLocalClock: true,
    amountUsdc: '1.00',
    assignMode: 'worker-claim',
    silent: true,
    fetchImpl: sim.createFetchMock(),
  });

  assert.equal(res.accounting.posterDelta, -2_000_000n);
  assert.equal(res.accounting.workerDelta, 1_990_000n); // 2 * 0.995 USDC pulled via v0.4 claim()!
  assert.equal(res.accounting.remainingAllowance, 0n);
});
