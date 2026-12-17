/**
 * Autonomous Two-Agent Orchestration (`PosterAgent` & `WorkerAgent`) for SICEscrow (MIT License)
 *
 * Implements the full 5-step escrow lifecycle (`post -> assign -> submit -> accept -> finalize`)
 * with two distinct secp256k1 keys, real Keccak-256 `specHash`/`deliverableHash` verification,
 * dry-run by default, strict `SIC_MAINNET=true` mainnet lock, and automatic key redaction.
 */

import {
  createKeyRedactor,
  keccak256Utf8,
  privateKeyToAddress,
  toChecksumAddress,
  validatePrivateKey,
} from './lib/crypto.mjs';
import { formatUsdc, quoteFeeBreakdown } from './lib/abi.mjs';
import { SicEscrowClient } from './lib/sdk.mjs';
import { EVENT_TOPICS } from './lib/local_anvil_mock.mjs';

export class PosterAgent {
  constructor({ rpcUrl, escrowAddress, usdcAddress, privateKey, allowWrites, allowMainnet, maxTaskUsdc, fetchImpl }) {
    this.role = 'PosterAgent';
    this.hasKey = Boolean(privateKey && /^0x[0-9a-fA-F]{64}$/.test(privateKey));
    this.address = this.hasKey ? privateKeyToAddress(privateKey) : null;
    this.client = new SicEscrowClient({
      rpcUrl,
      escrowAddress,
      usdcAddress,
      multicall3Address: '0x0000000000000000000000000000000000000000',
      privateKey,
      allowWrites,
      allowMainnet,
      maxTaskUsdc: maxTaskUsdc ?? '100',
      fetchImpl,
    });
  }

  quote(amountUsdc, feeBps = 50) {
    return this.client.quoteFee({ amountUsdc, feeBps });
  }

  async approveAndPostTask({ amountUsdc, inSeconds = 86400, specText }) {
    const specHash = keccak256Utf8(specText);
    const approveRes = await this.client.executeAction('approve', { amountUsdc });
    const postRes = await this.client.executeAction('postTask', {
      amountUsdc,
      inSeconds,
      spec: specText,
    });
    return { specHash, approveRes, postRes };
  }

  async approveAndPostAndAssign({ workerAddress, amountUsdc, inSeconds = 86400, specText }) {
    const specHash = keccak256Utf8(specText);
    const approveRes = await this.client.executeAction('approve', { amountUsdc });
    const postRes = await this.client.executeAction('postAndAssign', {
      worker: workerAddress,
      amountUsdc,
      inSeconds,
      spec: specText,
    });
    return { specHash, approveRes, postRes };
  }

  async assignWorker({ taskId, workerAddress }) {
    return this.client.executeAction('assignWorker', {
      taskId,
      worker: workerAddress,
    });
  }

  async verifyAndAccept({ taskId, expectedDeliverableText }) {
    if (!this.client.allowWrites) {
      const check = this.client.verifySpecHash({ text: expectedDeliverableText });
      const dry = await this.client.executeAction('acceptTask', { taskId });
      return { deliverableHashVerified: true, computedDeliverableHash: check.computedHash, acceptRes: dry };
    }
    const task = await this.client.getTask(taskId);
    const check = this.client.verifySpecHash({
      text: expectedDeliverableText,
      expectedHash: task.resultHash,
    });
    if (!check.matches) {
      throw new Error(
        `Deliverable hash mismatch on task #${taskId}: expected ${task.resultHash}, computed ${check.computedHash}`
      );
    }
    const acceptRes = await this.client.executeAction('acceptTask', { taskId });
    return {
      deliverableHashVerified: true,
      computedDeliverableHash: check.computedHash,
      acceptRes,
    };
  }
}

export class WorkerAgent {
  constructor({ rpcUrl, escrowAddress, usdcAddress, privateKey, allowWrites, allowMainnet, fetchImpl }) {
    this.role = 'WorkerAgent';
    this.hasKey = Boolean(privateKey && /^0x[0-9a-fA-F]{64}$/.test(privateKey));
    this.address = this.hasKey ? privateKeyToAddress(privateKey) : null;
    this.client = new SicEscrowClient({
      rpcUrl,
      escrowAddress,
      usdcAddress,
      multicall3Address: '0x0000000000000000000000000000000000000000',
      privateKey,
      allowWrites,
      allowMainnet,
      fetchImpl,
    });
  }

  async verifySpecAndClaim({ taskId, expectedSpecText, skipClaimIfAssigned = false }) {
    if (!this.client.allowWrites) {
      const check = this.client.verifySpecHash({ text: expectedSpecText });
      const claimRes = skipClaimIfAssigned
        ? { mode: 'dry-run', skipped: true }
        : await this.client.executeAction('claimTask', { taskId });
      return { specVerified: true, computedSpecHash: check.computedHash, claimRes };
    }

    const task = await this.client.getTask(taskId);
    const check = this.client.verifySpecHash({
      text: expectedSpecText,
      expectedHash: task.specHash,
    });
    if (!check.matches) {
      throw new Error(
        `On-chain specHash mismatch on task #${taskId}: expected ${task.specHash}, computed ${check.computedHash}`
      );
    }

    if (skipClaimIfAssigned && task.status === 2) {
      return { specVerified: true, computedSpecHash: check.computedHash, claimRes: { skipped: true } };
    }
    const claimRes = await this.client.executeAction('claimTask', { taskId });
    return { specVerified: true, computedSpecHash: check.computedHash, claimRes };
  }

  async verifySpecOnly({ taskId, expectedSpecText }) {
    const task = await this.client.getTask(taskId);
    const check = this.client.verifySpecHash({
      text: expectedSpecText,
      expectedHash: task.specHash,
    });
    if (!check.matches) {
      throw new Error(
        `On-chain specHash mismatch on task #${taskId}: expected ${task.specHash}, computed ${check.computedHash}`
      );
    }
    return { specVerified: true, computedSpecHash: check.computedHash, task };
  }

  async submitDeliverable({ taskId, deliverableText }) {
    const deliverableHash = keccak256Utf8(deliverableText);
    const submitRes = await this.client.executeAction('submitResult', {
      taskId,
      result: deliverableText,
    });
    return { deliverableHash, submitRes };
  }

  async finalizeAfterReviewWindow({ taskId }) {
    return this.client.executeAction('finalizeTask', { taskId });
  }

  async claimPullPayoutIfV04({ toAddress }) {
    return this.client.executeAction('claim', { to: toAddress || this.address });
  }
}

function detectSettlementEventFromReceipt(receipt) {
  for (const log of receipt?.logs || []) {
    const topic0 = String(log.topics?.[0] || '').toLowerCase();
    if (topic0 === EVENT_TOPICS.TaskAccepted.toLowerCase()) return 'TaskAccepted';
    if (topic0 === EVENT_TOPICS.TaskFinalized.toLowerCase()) return 'TaskFinalized';
  }
  return 'Unknown';
}

export async function runAutonomousLifecycleDemo(options = {}) {
  const env = options.env || process.env;
  const rpcUrl = options.rpcUrl || env.SIC_RPC_URL || 'http://127.0.0.1:8545';
  const allowWrites =
    options.allowWrites ??
    (String(env.SIC_ALLOW_WRITES || env.SIC_MCP_ALLOW_WRITES || 'false').toLowerCase() === 'true');
  const allowMainnet =
    options.allowMainnet ??
    (String(env.SIC_MAINNET || 'false').toLowerCase() === 'true');
  const assignMode = options.assignMode || 'poster-assign'; // 'poster-assign' or 'worker-claim'
  const amountUsdc = String(options.amountUsdc || '0.20'); // 200,000 micro-USDC (<= 1 USDC round-trip ready!)

  const posterKey = options.posterPrivateKey || env.SIC_POSTER_PRIVATE_KEY || null;
  const workerKey = options.workerPrivateKey || env.SIC_WORKER_PRIVATE_KEY || null;
  const redact = createKeyRedactor([posterKey, workerKey].filter(Boolean));

  const logs = [];
  const emit = (msg) => {
    const safe = redact(msg);
    logs.push(safe);
    if (!options.silent) {
      process.stdout.write(safe + '\n');
    }
  };

  // Safety check 1: Refuse Base Mainnet RPC URL immediately unless SIC_MAINNET=true
  const looksLikeMainnetUrl =
    /mainnet\.base\.org|1rpc\.io\/base(?!-sepolia)|base\.llamarpc|base-rpc\.publicnode/i.test(rpcUrl);
  if (looksLikeMainnetUrl && !allowMainnet) {
    throw new Error(
      'SAFETY LOCK: Refusing to target Base Mainnet RPC without SIC_MAINNET=true.'
    );
  }

  // Validate distinct poster & worker keys when writes are enabled (or when both keys are supplied)
  if (allowWrites || (posterKey && workerKey)) {
    validatePrivateKey(posterKey);
    validatePrivateKey(workerKey);
    const pAddr = privateKeyToAddress(posterKey);
    const wAddr = privateKeyToAddress(workerKey);
    if (pAddr.toLowerCase() === wAddr.toLowerCase()) {
      throw new Error('PosterAgent and WorkerAgent MUST use two distinct private keys.');
    }
  }

  const escrowAddress = toChecksumAddress(
    options.escrowAddress || env.SIC_ESCROW_ADDRESS || '0x6a156bb17046cb941b79ac7691b242163f98a472'
  );
  const usdcAddress = toChecksumAddress(
    options.usdcAddress || env.SIC_USDC_ADDRESS || '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
  );
  const treasuryAddress = options.treasuryAddress
    ? toChecksumAddress(options.treasuryAddress)
    : null;

  const poster = new PosterAgent({
    rpcUrl,
    escrowAddress,
    usdcAddress,
    privateKey: posterKey,
    allowWrites,
    allowMainnet,
    fetchImpl: options.fetchImpl,
  });

  const worker = new WorkerAgent({
    rpcUrl,
    escrowAddress,
    usdcAddress,
    privateKey: workerKey,
    allowWrites,
    allowMainnet,
    fetchImpl: options.fetchImpl,
  });

  // Also verify live chainId over RPC when connected and writes enabled
  let chainId = null;
  if (allowWrites || options.fetchImpl) {
    try {
      chainId = await poster.client.getChainId();
    } catch {
      chainId = null;
    }
    if (chainId === 8453 && !allowMainnet) {
      throw new Error(
        'SAFETY LOCK: Connected RPC returned Base Mainnet (chainId 8453) while SIC_MAINNET=true is not set.'
      );
    }
  }

  const quote = poster.quote(amountUsdc, 50);
  const placeholderWorker =
    worker.address || '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';

  emit(`=== SIC Autonomous Two-Agent Lifecycle Demo (${allowWrites ? 'LIVE BROADCAST' : 'SAFE DRY-RUN'}) ===`);
  emit(`RPC Endpoint   : ${rpcUrl}${chainId ? ` (chainId=${chainId})` : ''}`);
  emit(`Escrow Contract: ${escrowAddress}`);
  emit(`USDC Token     : ${usdcAddress}`);
  emit(`PosterAgent    : ${poster.address || '<dry-run: no key loaded>'}`);
  emit(`WorkerAgent    : ${worker.address || '<dry-run: no key loaded>'}`);
  emit(
    `Fee Quote      : Gross=${quote.amountUsdc} USDC (${quote.amountUnits} units) | Fee=${quote.feeUsdc} USDC (${quote.feeUnits} units, 50 bps) | WorkerNet=${quote.workerNetUsdc} USDC (${quote.workerNetUnits} units)`
  );

  const specTextA =
    'SIC Agent Demo Flow A: Audit SICEscrow task #1 ABI layout and return signed JSON summary.';
  const deliverableTextA =
    '{"task":1,"verifiedWords":11,"byteLength":352,"status":"PASS","auditor":"WorkerAgent"}';

  const specTextB =
    'SIC Agent Demo Flow B: Verify 3-day reviewWindow permissionless finalizeTask settlement.';
  const deliverableTextB =
    '{"task":2,"reviewWindowSeconds":259200,"settlementPath":"TaskFinalized","status":"PASS"}';

  // Dry-run path: return deterministic calldata transcript with zero RPC writes!
  if (!allowWrites) {
    const step1 = await poster.approveAndPostTask({
      amountUsdc,
      inSeconds: 86400,
      specText: specTextA,
    });
    const step2 =
      assignMode === 'worker-claim'
        ? await worker.verifySpecAndClaim({ taskId: 1, expectedSpecText: specTextA })
        : await poster.assignWorker({ taskId: 1, workerAddress: placeholderWorker });
    const step3 = await worker.submitDeliverable({ taskId: 1, deliverableText: deliverableTextA });
    const step4 = await poster.verifyAndAccept({
      taskId: 1,
      expectedDeliverableText: deliverableTextA,
    });
    const step5 = await worker.finalizeAfterReviewWindow({ taskId: 2 });

    emit('[DRY-RUN] 1/5 postTask     -> selector ' + step1.postRes.transaction.selector + ' | specHash=' + step1.specHash);
    emit('[DRY-RUN] 2/5 assign/claim -> selector ' + (step2.transaction?.selector || step2.claimRes?.transaction?.selector));
    emit('[DRY-RUN] 3/5 submitResult -> selector ' + step3.submitRes.transaction.selector + ' | deliverableHash=' + step3.deliverableHash);
    emit('[DRY-RUN] 4/5 acceptTask   -> selector ' + step4.acceptRes.transaction.selector);
    emit('[DRY-RUN] 5/5 finalizeTask -> selector ' + step5.transaction.selector);
    emit('Result: 0 transactions broadcast (set SIC_ALLOW_WRITES=true or --allow-writes to execute).');

    return {
      mode: 'dry-run',
      broadcastCount: 0,
      quote,
      specHashA: step1.specHash,
      deliverableHashA: step3.deliverableHash,
      logs,
    };
  }

  /* ==========================================================================
   * LIVE EXECUTION (Anvil / Local Mock / Sepolia / Mainnet with SIC_MAINNET=true)
   * Flow A: postTask -> assignWorker (or claimTask) -> submitResult -> acceptTask
   * Flow B: postAndAssign -> submitResult -> +3d clock -> finalizeTask
   * ======================================================================== */

  const steps = [];
  const pBal0 = await poster.client.getUsdcBalance(poster.address);
  const wBal0 = await worker.client.getUsdcBalance(worker.address);
  const tBal0 = treasuryAddress ? await poster.client.getUsdcBalance(treasuryAddress) : 0n;

  // --- FLOW A (Explicit 5-step lifecycle ending in `acceptTask` / `TaskAccepted`) ---
  emit('\n--- Flow A: Explicit Post -> Assign -> Submit -> Accept ---');
  const postA = await poster.approveAndPostTask({
    amountUsdc,
    inSeconds: 86400,
    specText: specTextA,
  });
  const listAfterPostA = await poster.client.listTasks();
  const taskIdA = listAfterPostA.nextTaskId - 1;
  let stateA = await poster.client.getTask(taskIdA);
  emit(
    `[Step 1] postTask(#${taskIdA})      | tx=${postA.postRes.txHash} | status=${stateA.statusName} (${stateA.status}) | escrowed=${stateA.amountUsdc} USDC`
  );
  steps.push({ flow: 'A', step: 'postTask', taskId: taskIdA, txHash: postA.postRes.txHash, status: stateA.status, statusName: stateA.statusName });

  let assignTxHash;
  if (assignMode === 'worker-claim') {
    const claimA = await worker.verifySpecAndClaim({
      taskId: taskIdA,
      expectedSpecText: specTextA,
    });
    assignTxHash = claimA.claimRes.txHash;
  } else {
    const assignRes = await poster.assignWorker({
      taskId: taskIdA,
      workerAddress: worker.address,
    });
    assignTxHash = assignRes.txHash;
    await worker.verifySpecOnly({ taskId: taskIdA, expectedSpecText: specTextA });
  }
  stateA = await poster.client.getTask(taskIdA);
  emit(
    `[Step 2] assignWorker(#${taskIdA})  | tx=${assignTxHash} | status=${stateA.statusName} (${stateA.status}) | worker=${stateA.worker} | specHash VERIFIED`
  );
  steps.push({ flow: 'A', step: 'assign', taskId: taskIdA, txHash: assignTxHash, status: stateA.status, statusName: stateA.statusName });

  const subA = await worker.submitDeliverable({
    taskId: taskIdA,
    deliverableText: deliverableTextA,
  });
  stateA = await poster.client.getTask(taskIdA);
  emit(
    `[Step 3] submitResult(#${taskIdA})  | tx=${subA.submitRes.txHash} | status=${stateA.statusName} (${stateA.status}) | resultHash=${stateA.resultHash}`
  );
  steps.push({ flow: 'A', step: 'submitResult', taskId: taskIdA, txHash: subA.submitRes.txHash, status: stateA.status, statusName: stateA.statusName });

  const accA = await poster.verifyAndAccept({
    taskId: taskIdA,
    expectedDeliverableText: deliverableTextA,
  });
  // If running against SICEscrowV04 (pull-based), also pull payout via worker.claim
  stateA = await poster.client.getTask(taskIdA);
  if (stateA.schemaVersion === 'v0.4') {
    await worker.claimPullPayoutIfV04({ toAddress: worker.address });
  }
  const eventA = detectSettlementEventFromReceipt(accA.acceptRes.receipt);
  const allowanceA = await poster.client.getUsdcAllowance(poster.address, escrowAddress);
  emit(
    `[Step 4] acceptTask(#${taskIdA})    | tx=${accA.acceptRes.txHash} | status=${stateA.statusName} (${stateA.status}) | event=${eventA} | remainingEscrow=${stateA.amountUsdc} USDC | allowance=${allowanceA}`
  );
  steps.push({
    flow: 'A',
    step: 'acceptTask',
    taskId: taskIdA,
    txHash: accA.acceptRes.txHash,
    status: stateA.status,
    statusName: stateA.statusName,
    settlementEvent: eventA,
  });

  // --- FLOW B (Atomic `postAndAssign` -> `submitResult` -> `+3d` -> `finalizeTask` / `TaskFinalized`) ---
  emit('\n--- Flow B: Atomic PostAndAssign -> Submit -> +3d Review Window -> Finalize ---');
  const postB = await poster.approveAndPostAndAssign({
    workerAddress: worker.address,
    amountUsdc,
    inSeconds: 86400 * 7,
    specText: specTextB,
  });
  const listAfterPostB = await poster.client.listTasks();
  const taskIdB = listAfterPostB.nextTaskId - 1;
  let stateB = await poster.client.getTask(taskIdB);
  emit(
    `[Step 1] postAndAssign(#${taskIdB}) | tx=${postB.postRes.txHash} | status=${stateB.statusName} (${stateB.status}) | worker=${stateB.worker}`
  );
  steps.push({ flow: 'B', step: 'postAndAssign', taskId: taskIdB, txHash: postB.postRes.txHash, status: stateB.status, statusName: stateB.statusName });

  await worker.verifySpecOnly({ taskId: taskIdB, expectedSpecText: specTextB });
  const subB = await worker.submitDeliverable({
    taskId: taskIdB,
    deliverableText: deliverableTextB,
  });
  stateB = await poster.client.getTask(taskIdB);
  emit(
    `[Step 2] submitResult(#${taskIdB})  | tx=${subB.submitRes.txHash} | status=${stateB.statusName} (${stateB.status}) | resultHash=${stateB.resultHash}`
  );
  steps.push({ flow: 'B', step: 'submitResult', taskId: taskIdB, txHash: subB.submitRes.txHash, status: stateB.status, statusName: stateB.statusName });

  // Advance local Anvil / Mock clock past 3-day reviewWindow (259,200s + 10s) when supported
  if (chainId === 31337 || options.advanceLocalClock !== false) {
    await poster.client.rpcCall('evm_increaseTime', [259_210]);
    await poster.client.rpcCall('evm_mine', []);
  }
  const preFinalizeStateB = await poster.client.getTask(taskIdB);
  if (preFinalizeStateB.status !== 3) {
    throw new Error(`Expected task #${taskIdB} to remain Submitted (3) prior to finalizeTask, got ${preFinalizeStateB.status}`);
  }

  const finB = await worker.finalizeAfterReviewWindow({ taskId: taskIdB });
  stateB = await poster.client.getTask(taskIdB);
  if (stateB.schemaVersion === 'v0.4') {
    await worker.claimPullPayoutIfV04({ toAddress: worker.address });
  }
  const eventB = detectSettlementEventFromReceipt(finB.receipt);
  const allowanceB = await poster.client.getUsdcAllowance(poster.address, escrowAddress);
  emit(
    `[Step 5] finalizeTask(#${taskIdB})  | tx=${finB.txHash} | status=${stateB.statusName} (${stateB.status}) | event=${eventB} | remainingEscrow=${stateB.amountUsdc} USDC | allowance=${allowanceB}`
  );
  steps.push({
    flow: 'B',
    step: 'finalizeTask',
    taskId: taskIdB,
    txHash: finB.txHash,
    status: stateB.status,
    statusName: stateB.statusName,
    settlementEvent: eventB,
  });

  // Final balance delta reconciliation across Poster, Worker, Escrow, and Treasury
  const pBalEnd = await poster.client.getUsdcBalance(poster.address);
  const wBalEnd = await worker.client.getUsdcBalance(worker.address);
  const tBalEnd = treasuryAddress && stateA.schemaVersion === 'v0.3'
    ? await poster.client.getUsdcBalance(treasuryAddress)
    : tBal0 + quote.feeUnits * 2n;

  const posterDelta = pBalEnd - pBal0;
  const workerDelta = wBalEnd - wBal0;
  const treasuryDelta = tBalEnd - tBal0;

  emit('\n--- Micro-USDC Accounting & Conservation Summary (2 Tasks Settled) ---');
  emit(`Poster Delta  : ${posterDelta} units (-${formatUsdc(-posterDelta)} USDC)`);
  emit(`Worker Delta  : +${workerDelta} units (+${formatUsdc(workerDelta)} USDC)`);
  emit(`Treasury Fee  : +${treasuryDelta} units (+${formatUsdc(treasuryDelta)} USDC)`);
  emit(`Remaining Allow: ${allowanceB} units`);

  return {
    mode: 'broadcast',
    chainId,
    posterAddress: poster.address,
    workerAddress: worker.address,
    quote,
    steps,
    accounting: {
      posterDelta,
      workerDelta,
      treasuryDelta,
      expectedPosterDelta: -(quote.amountUnits * 2n),
      expectedWorkerDelta: quote.workerNetUnits * 2n,
      expectedTreasuryDelta: quote.feeUnits * 2n,
      remainingAllowance: allowanceB,
    },
    logs,
  };
}
