/**
 * Offline Unit & Static Security/DOM Integrity Test Suite for SIC Escrow Read-Only Task Board
 * Run offline (Node 18+, zero package.json or npm dependencies required):
 *   node test_decoder.mjs
 * Optional live Base Mainnet check (when online):
 *   node test_decoder.mjs --live
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Load ./app.js as native ESM regardless of whether parent repo has `"type": "module"` in package.json
const appJsSource = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const appModuleUrl =
  'data:text/javascript;base64,' + Buffer.from(appJsSource, 'utf8').toString('base64');

const {
  NETWORKS,
  SELECTORS,
  ZERO_ADDRESS,
  ZERO_BYTES32,
  AbiDecodeError,
  keccak256Utf8,
  computeSelector,
  toChecksumAddress,
  bytes32ToIpfsCidV0,
  encodeUint256,
  encodeAddressWord,
  encodeGetTaskCall,
  encodeTaskV03Tuple,
  encodeTaskV04Tuple,
  detectAndDecodeTask,
  encodeMulticall3Aggregate3,
  decodeMulticall3Aggregate3,
  decodeAbiString,
  decodeUint256,
  formatUsdc,
  computeFeeBreakdown,
  formatUtcTimestamp,
  formatRelativeTime,
  matchLogsToTasks,
  filterAndSortTasks,
  getOfflineFixtureSnapshot,
  SicRpcClient,
} = await import(appModuleUrl);

function encodeAbiString(str) {
  const bytes = new TextEncoder().encode(str);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const padded = hex.padEnd(Math.ceil(Math.max(1, bytes.length) / 32) * 64, '0');
  return '0x' + encodeUint256(32) + encodeUint256(bytes.length) + padded;
}

function encodeMulticall3Response(results) {
  const count = results.length;
  const blobs = results.map((r) => {
    const clean = (r.returnData || '0x').replace(/^0x/, '');
    const byteLen = clean.length / 2;
    const padded = clean.padEnd(Math.ceil(byteLen / 32) * 64, '0');
    return (
      encodeUint256(r.success ? 1 : 0) +
      encodeUint256(64) +
      encodeUint256(byteLen) +
      padded
    );
  });
  let offset = count * 32;
  const heads = [];
  for (const b of blobs) {
    heads.push(encodeUint256(offset));
    offset += b.length / 2;
  }
  return '0x' + encodeUint256(32) + encodeUint256(count) + heads.join('') + blobs.join('');
}

const tests = [];
function registerTest(name, fn) {
  tests.push({ name, fn });
}

/* 1. Keccak-256 & Selectors */
registerTest('Pure-JS Keccak-256 matches Ethereum selectors and live Task #3 specHash', () => {
  assert.equal(
    keccak256Utf8(''),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
  );
  assert.equal(computeSelector('transfer(address,uint256)'), '0xa9059cbb');
  assert.equal(computeSelector('VERSION()'), SELECTORS.VERSION);
  assert.equal(computeSelector('nextTaskId()'), SELECTORS.nextTaskId);
  assert.equal(computeSelector('getTask(uint256)'), SELECTORS.getTask);
  assert.equal(computeSelector('feeBps()'), SELECTORS.feeBps);
  assert.equal(computeSelector('totalEscrowed()'), SELECTORS.totalEscrowed);
  assert.equal(computeSelector('aggregate3((address,bool,bytes)[])'), SELECTORS.aggregate3);

  const liveTask3Text =
    'SIC bounty 2 of 3 (SDK and MCP server): report a real bug, security issue or meaningful improvement in sdk/ (client, CLI or MCP server), with a failing test or a pull request. Written up publicly. Typos do not qualify. Terms: BOUNTY.md.';
  assert.equal(
    keccak256Utf8(liveTask3Text),
    '0xe6cd07275aa1513bea004d3a971a0652227acfefe6e8bdbd258cdc80699fdb9b'
  );
});

/* 2. EIP-55 Checksum & IPFS CIDv0 */
registerTest('EIP-55 address checksumming and IPFS CIDv0 Base58btc derivation', () => {
  assert.equal(
    toChecksumAddress('0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'),
    '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
  );
  assert.equal(
    toChecksumAddress('0x6a156bb17046cb941b79ac7691b242163f98a472'),
    '0x6A156bB17046cb941B79AC7691b242163F98a472'
  );
  const cid = bytes32ToIpfsCidV0(
    '0xe6cd07275aa1513bea004d3a971a0652227acfefe6e8bdbd258cdc80699fdb9b'
  );
  assert.ok(cid.startsWith('Qm') && cid.length === 46, `Unexpected CIDv0: ${cid}`);
  assert.equal(bytes32ToIpfsCidV0(ZERO_BYTES32), null);
});

/* 3. v0.3 (11-word / 352-byte) ABI Auto-Detection & Decode */
registerTest('Auto-detects and decodes SICEscrow v0.3 (11 words / 352 bytes) across statuses', () => {
  const input = {
    poster: '0xbfca846b0000000000000000000000000000faaa',
    worker: '0x5137c33a731194ed2447ab46869ee8077fef6246',
    amount: 15000000n, // 15.00 USDC
    deadline: 1797694408,
    postedAt: 1796518408,
    submittedAt: 1796864008,
    feeBpsSnapshot: 50,
    status: 3, // Submitted
    specHash: '0xe6cd07275aa1513bea004d3a971a0652227acfefe6e8bdbd258cdc80699fdb9b',
    resultHash: '0x14502d3ab34ae28d000000000000000000000000000000000000000000000001',
    disputeReasonHash: ZERO_BYTES32,
  };
  const hex = encodeTaskV03Tuple(input);
  assert.equal((hex.length - 2) / 2, 352);

  const decoded = detectAndDecodeTask(3, hex, 'SICEscrow-0.3.0');
  assert.equal(decoded.schemaVersion, 'v0.3');
  assert.equal(decoded.wordCount, 11);
  assert.equal(decoded.byteLength, 352);
  assert.equal(decoded.poster, toChecksumAddress(input.poster));
  assert.equal(decoded.worker, toChecksumAddress(input.worker));
  assert.equal(decoded.taskArbiter, null);
  assert.equal(decoded.amount, 15000000n);
  assert.equal(decoded.deadline, 1797694408);
  assert.equal(decoded.postedAt, 1796518408);
  assert.equal(decoded.submittedAt, 1796864008);
  assert.equal(decoded.feeBpsSnapshot, 50);
  assert.equal(decoded.status, 3);
  assert.equal(decoded.statusName, 'Submitted');
  assert.equal(decoded.bounty, false);
  assert.equal(decoded.specHash, input.specHash);
  assert.equal(decoded.resultHash, input.resultHash);
});

/* 4. v0.4 (13-word / 416-byte) ABI Auto-Detection & Shift-Bug Prevention */
registerTest('Auto-detects and decodes SICEscrowV04 v0.4 (13 words / 416 bytes) without word-7 status shift', () => {
  const input = {
    poster: '0xbfca846b0000000000000000000000000000faaa',
    worker: ZERO_ADDRESS,
    taskArbiter: '0x999999999999999999999999999999999999a909',
    amount: 15000000n,
    deadline: 1798128000,
    postedAt: 1797480000,
    submittedAt: 0,
    feeBpsSnapshot: 50, // At word 7 in v0.4! Naive v0.3 decoders misread 50 as status!
    status: 1,          // At word 8 in v0.4 (Open)
    bounty: true,       // At word 9 in v0.4
    specHash: keccak256Utf8('Bounty W1-1 (15 USDC): Read-only SIC task board'),
    resultHash: ZERO_BYTES32,
    disputeReasonHash: ZERO_BYTES32,
  };
  const hex = encodeTaskV04Tuple(input);
  assert.equal((hex.length - 2) / 2, 416);

  const decoded = detectAndDecodeTask(24, hex, 'SICEscrow-0.4.0');
  assert.equal(decoded.schemaVersion, 'v0.4');
  assert.equal(decoded.wordCount, 13);
  assert.equal(decoded.byteLength, 416);
  assert.equal(decoded.taskArbiter, toChecksumAddress(input.taskArbiter));
  assert.equal(decoded.feeBpsSnapshot, 50);
  assert.equal(decoded.status, 1);
  assert.equal(decoded.statusName, 'Open');
  assert.equal(decoded.bounty, true);
  assert.equal(decoded.specHash, input.specHash);

  // Also test dynamic tuple head wrapper (0x20 + 13 words = 14 words)
  const wrappedHex = '0x' + encodeUint256(32) + hex.slice(2);
  const unwrapped = detectAndDecodeTask(24, wrappedHex);
  assert.equal(unwrapped.schemaVersion, 'v0.4');
  assert.equal(unwrapped.statusName, 'Open');
});

/* 5. Malformed Payloads & Version Conflict Rejection */
registerTest('Rejects truncated, dirty-address, invalid-bool, and version-conflicting ABI payloads', () => {
  assert.throws(
    () => detectAndDecodeTask(1, '0x' + '00'.repeat(320)),
    AbiDecodeError
  );

  const v03Hex = encodeTaskV03Tuple({ status: 1 });
  assert.throws(
    () => detectAndDecodeTask(1, v03Hex, 'SICEscrow-0.4.0'),
    AbiDecodeError
  );

  const badBoolWords = encodeTaskV04Tuple({ status: 1, bounty: true }).slice(2);
  const corruptedBool =
    '0x' +
    badBoolWords.slice(0, 9 * 64) +
    encodeUint256(2) +
    badBoolWords.slice(10 * 64);
  assert.throws(() => detectAndDecodeTask(1, corruptedBool), AbiDecodeError);

  const dirtyAddr = '0x' + 'ff'.padEnd(64, '0') + v03Hex.slice(66);
  assert.throws(() => detectAndDecodeTask(1, dirtyAddr), AbiDecodeError);
});

/* 6. Multicall3 aggregate3 Round-Trip */
registerTest('Multicall3 aggregate3 encodes calls and decodes heterogeneous returnData', () => {
  const target = NETWORKS['base-mainnet'].defaultContract;
  const calldata = encodeMulticall3Aggregate3([
    { target, allowFailure: true, callData: SELECTORS.VERSION },
    { target, allowFailure: false, callData: SELECTORS.nextTaskId },
    { target, allowFailure: true, callData: encodeGetTaskCall(1) },
  ]);
  assert.ok(calldata.startsWith(SELECTORS.aggregate3));

  const sampleTaskHex = encodeTaskV03Tuple({
    poster: '0xbfca846b0000000000000000000000000000faaa',
    worker: '0x111111111111111111111111111111111111a101',
    amount: 0n,
    deadline: 1796374080,
    feeBpsSnapshot: 50,
    status: 5,
  });

  const mcReply = encodeMulticall3Response([
    { success: true, returnData: encodeAbiString('SICEscrow-0.3.0') },
    { success: true, returnData: '0x' + encodeUint256(5) },
    { success: true, returnData: sampleTaskHex },
  ]);

  const decoded = decodeMulticall3Aggregate3(mcReply);
  assert.equal(decoded.length, 3);
  assert.equal(decodeAbiString(decoded[0].returnData), 'SICEscrow-0.3.0');
  assert.equal(decodeUint256(decoded[1].returnData), 5n);
  const t1 = detectAndDecodeTask(1, decoded[2].returnData, 'SICEscrow-0.3.0');
  assert.equal(t1.statusName, 'Accepted');
});

/* 7. 6-Decimal USDC Formatting & 50 bps Fee Math */
registerTest('6-decimal BigInt USDC formatting and 0.50% (50 bps) fee breakdown', () => {
  assert.equal(formatUsdc(0n), '0.00');
  assert.equal(formatUsdc(1n), '0.000001');
  assert.equal(formatUsdc(15000000n), '15.00');
  assert.equal(formatUsdc(14925000n), '14.925');
  assert.equal(formatUsdc(1000000000n, { withSymbol: true }), '1,000.00 USDC');

  const w1 = computeFeeBreakdown(15000000n, 50);
  assert.equal(formatUsdc(w1.workerNet), '14.925');
  assert.equal(formatUsdc(w1.fee), '0.075');

  const t2 = computeFeeBreakdown(5000000n, 50);
  assert.equal(formatUsdc(t2.workerNet), '4.975');
  assert.equal(formatUsdc(t2.fee), '0.025');
});

/* 8. UTC & Relative Deadline Formatting */
registerTest('Formats UTC timestamps and relative countdown/elapsed strings cleanly', () => {
  assert.equal(formatUtcTimestamp(1797694408), '2026-12-19 15:33:28 UTC');
  assert.equal(formatUtcTimestamp(0), '—');
  assert.equal(formatRelativeTime(1797694408, 1797600000), 'in 1d 2h');
  assert.equal(formatRelativeTime(1797600000, 1797694408), '1d 2h ago');
  assert.equal(formatRelativeTime(1005, 1000), 'due now');
});

/* 9. Swapped-Receipt Protection in matchLogsToTasks */
registerTest('Authenticates TaskPosted receipts via specHash and rejects swapped receipts', () => {
  const poster = '0xBFCa846b0000000000000000000000000000FaAa';
  const task2 = detectAndDecodeTask(
    2,
    encodeTaskV03Tuple({
      poster,
      worker: '0x5Aa32dBd5A7fBcA2e5258C27e52234FB63A2Dca9',
      amount: 0n,
      deadline: 1797694408,
      feeBpsSnapshot: 50,
      status: 5,
      specHash: '0x' + '22'.repeat(32),
    })
  );
  const task3 = detectAndDecodeTask(
    3,
    encodeTaskV03Tuple({
      poster,
      worker: '0x333333333333333333333333333333333333C303',
      amount: 0n,
      deadline: 1797694408,
      feeBpsSnapshot: 50,
      status: 5,
      specHash: '0x' + '33'.repeat(32),
    })
  );

  const topicPosted = keccak256Utf8('TaskPosted(uint256,address,uint256,uint64,bytes32)');
  const topicFinalized = keccak256Utf8('TaskFinalized(uint256,address,uint256,uint256)');

  // Swapped log: claims taskId=2 in topics[1] but carries task3's specHash! Must be rejected!
  const spoofedLogForTask2 = {
    topics: [topicPosted, '0x' + encodeUint256(2), '0x' + encodeAddressWord(poster)],
    data: '0x' + encodeUint256(5000000n) + encodeUint256(1797694408) + '33'.repeat(32),
    transactionHash: '0x' + 'aa'.repeat(32),
    blockNumber: '0x3ed9000',
  };

  const authenticLogTask3 = {
    topics: [topicPosted, '0x' + encodeUint256(3), '0x' + encodeAddressWord(poster)],
    data: '0x' + encodeUint256(5000000n) + encodeUint256(1797694408) + '33'.repeat(32),
    transactionHash: '0xf2904ece68f769d0bb53a7cb348664e84fb78356a2c44dd87f655c85bada3122',
    blockNumber: '0x3ed9001',
  };
  const settlementLogTask3 = {
    topics: [topicFinalized, '0x' + encodeUint256(3), '0x' + encodeAddressWord(task3.worker)],
    data: '0x' + encodeUint256(4975000n) + encodeUint256(25000n),
    transactionHash: '0x510eeff2215c29b3348b0fdc6a0cee28f619f719aab2ccac05e7746c644282bb',
    blockNumber: '0x3ee0000',
  };

  const enriched = matchLogsToTasks(
    [task2, task3],
    [spoofedLogForTask2, authenticLogTask3, settlementLogTask3]
  );
  assert.equal(enriched[0].receipt.postedAmount, undefined);
  assert.equal(enriched[1].receipt.postedAmount, 5000000n);
  assert.equal(enriched[1].receipt.workerPayout, 4975000n);
  assert.equal(enriched[1].statusInfo.displayLabel, 'Finalized (Accepted)');
});

/* 10. RPC HTTP 429 Rate-Limit Failover & Shuffled Batch Handling */
registerTest('SicRpcClient fails over cleanly on HTTP 429 and re-indexes shuffled batch responses', async () => {
  let primaryCalls = 0;
  let backupCalls = 0;

  const mockFetch = async (url, opts) => {
    const body = JSON.parse(opts.body);
    if (url.includes('rate-limited')) {
      primaryCalls++;
      return {
        ok: false,
        status: 429,
        headers: { get: () => '0.01' },
      };
    }
    backupCalls++;

    if (Array.isArray(body)) {
      const replies = body.map((req) => {
        if (req.method === 'eth_chainId') return { jsonrpc: '2.0', id: req.id, result: '0x2105' };
        if (req.method === 'eth_blockNumber') return { jsonrpc: '2.0', id: req.id, result: '0x426815e' };
        return { jsonrpc: '2.0', id: req.id, result: '0x' };
      });
      replies.reverse();
      return { ok: true, status: 200, json: async () => replies };
    }

    if (body.method === 'eth_call') {
      if (body.id === 10) {
        const headerMc = encodeMulticall3Response([
          { success: true, returnData: encodeAbiString('SICEscrow-0.3.0') },
          { success: true, returnData: '0x' + encodeUint256(3) },
          { success: true, returnData: '0x' + encodeUint256(50) },
          { success: true, returnData: '0x' + encodeUint256(15000000n) },
        ]);
        return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id: body.id, result: headerMc }) };
      }
      const tasksMc = encodeMulticall3Response([
        {
          success: true,
          returnData: encodeTaskV03Tuple({
            poster: '0xBFCa846b0000000000000000000000000000FaAa',
            worker: ZERO_ADDRESS,
            amount: 15000000n,
            deadline: 1798128000,
            feeBpsSnapshot: 50,
            status: 1,
            specHash: '0x' + '11'.repeat(32),
          }),
        },
        {
          success: true,
          returnData: encodeTaskV03Tuple({
            poster: '0xBFCa846b0000000000000000000000000000FaAa',
            worker: '0x5Aa32dBd5A7fBcA2e5258C27e52234FB63A2Dca9',
            amount: 0n,
            deadline: 1797694408,
            feeBpsSnapshot: 50,
            status: 5,
            specHash: '0x' + '22'.repeat(32),
          }),
        },
      ]);
      return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id: body.id, result: tasksMc }) };
    }

    throw new Error(`Unexpected RPC method: ${body.method}`);
  };

  const client = new SicRpcClient({
    endpoints: ['https://rate-limited.example', 'https://backup-base.example'],
    fetchImpl: mockFetch,
    maxRetriesPerEndpoint: 1,
    baseBackoffMs: 10,
  });

  const state = await client.loadBoardState({
    contractAddress: NETWORKS['base-mainnet'].defaultContract,
    expectedChainId: 8453,
    multicall3Address: NETWORKS['base-mainnet'].multicall3,
  });

  assert.equal(primaryCalls, 2);
  assert.equal(backupCalls, 3);
  assert.equal(state.rpcUsed, 'https://backup-base.example');
  assert.equal(state.version, 'SICEscrow-0.3.0');
  assert.equal(state.tasks.length, 2);
  assert.equal(state.tasks[0].statusName, 'Open');
  assert.equal(state.tasks[1].statusName, 'Accepted');
});

/* 11. Offline Snapshot & Filter/Sort Matrix */
registerTest('Offline fixture snapshot decodes cleanly and supports status/search filtering', () => {
  const snap = getOfflineFixtureSnapshot();
  assert.equal(snap.tasks.length, 9);
  assert.equal(filterAndSortTasks(snap.tasks, { statusFilter: 'OPEN' }).length, 1);
  assert.equal(filterAndSortTasks(snap.tasks, { statusFilter: 'ASSIGNED' }).length, 1);
  assert.equal(filterAndSortTasks(snap.tasks, { statusFilter: 'SUBMITTED' }).length, 1);
  assert.equal(filterAndSortTasks(snap.tasks, { statusFilter: 'DISPUTED' }).length, 1);
  assert.equal(filterAndSortTasks(snap.tasks, { statusFilter: 'FINALIZED' }).length, 4);
  assert.equal(filterAndSortTasks(snap.tasks, { statusFilter: 'CANCELLED' }).length, 1);
  assert.equal(
    filterAndSortTasks(snap.tasks, { query: '0xe6cd07275aa1513b' })[0].id,
    3
  );
});

/* 12. Static HTML/JS Security, Zero-Tracking & DOM Binding Audit */
registerTest('Static HTML/CSS/JS has zero external CDN scripts, zero innerHTML sinks, and 100% matching DOM IDs', () => {
  const html = readFileSync(new URL('./index.html', import.meta.url), 'utf8');
  const css = readFileSync(new URL('./styles.css', import.meta.url), 'utf8');

  assert.ok(!appJsSource.includes('.innerHTML'), 'app.js must not use unsafe innerHTML sinks');
  assert.ok(!/<script[^>]+src=["']https?:/i.test(html), 'index.html must not load third-party scripts');
  assert.ok(!/<link[^>]+href=["']https?:/i.test(html), 'index.html must not load external stylesheets/fonts');
  assert.ok(!/@import\s+url\(["']?https?:/i.test(css), 'styles.css must not import external fonts');

  // Verify every getElementById('...') in app.js exists in index.html
  const idMatches = [...appJsSource.matchAll(/getElementById\(['"]([^'"]+)['"]\)/g)];
  assert.ok(idMatches.length >= 20, 'Expected DOM ID bindings in app.js');
  for (const [, id] of idMatches) {
    assert.ok(
      html.includes(`id="${id}"`),
      `DOM element id="${id}" referenced in app.js is missing from index.html`
    );
  }
});

/* Optional Live Base Mainnet Check (only executed when `--live` is explicitly passed) */
if (process.argv.includes('--live')) {
  registerTest('Live Base Mainnet check against 0x6a156bb17046cb941b79ac7691b242163f98a472', async () => {
    const net = NETWORKS['base-mainnet'];
    const client = new SicRpcClient({
      endpoints: [net.defaultRpc, ...net.fallbackRpcs],
    });
    const state = await client.loadBoardState({
      contractAddress: net.defaultContract,
      expectedChainId: net.chainId,
      multicall3Address: net.multicall3,
    });
    assert.ok(state.version.startsWith('SICEscrow-0.3'), `Unexpected VERSION: ${state.version}`);
    assert.ok(state.nextTaskId >= 5, `Expected nextTaskId >= 5, got ${state.nextTaskId}`);
    assert.ok(state.tasks.length >= 4, `Expected >= 4 tasks, got ${state.tasks.length}`);
    console.log(
      `  [LIVE] Verified ${state.version} at block #${state.blockNumber} (${state.tasks.length} tasks decoded in ${state.rpcRequestsCount} RPC calls)`
    );
  });
}

async function run() {
  let passed = 0;
  let failed = 0;
  console.log(`Running ${tests.length} SIC Task Board tests...\n`);

  for (const t of tests) {
    try {
      await t.fn();
      passed++;
      console.log(`  PASS  ${t.name}`);
    } catch (err) {
      failed++;
      console.error(`  FAIL  ${t.name}`);
      console.error(`        ${err.stack || err.message}`);
    }
  }

  console.log(`\nSummary: ${passed}/${tests.length} passed (${failed} failed) — ${failed === 0 ? '100% PASS' : 'FAILED'}`);
  if (failed > 0) process.exit(1);
}

run();
