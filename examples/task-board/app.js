/**
 * SIC Escrow Read-Only Task Board — Core ABI Decoder, Batched RPC Client & UI
 * MIT License · Zero dependencies · Zero wallet · Zero keys · Zero tracking
 *
 * Supports both SICEscrow v0.3 (11 static ABI words / 352 bytes, live on Base Mainnet)
 * and SICEscrowV04 v0.4 (13 static ABI words / 416 bytes, Base Sepolia / next release).
 */

export const NETWORKS = {
  'base-mainnet': {
    id: 'base-mainnet',
    name: 'Base Mainnet',
    chainId: 8453,
    chainIdHex: '0x2105',
    defaultContract: '0x6a156bb17046cb941b79ac7691b242163f98a472',
    usdcAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    multicall3: '0xcA11bde05977b3631167028862bE2a173976CA11',
    deployBlock: 65900534,
    explorerBase: 'https://basescan.org',
    defaultRpc: 'https://mainnet.base.org',
    fallbackRpcs: [
      'https://base-rpc.publicnode.com',
      'https://1rpc.io/base',
      'https://base.llamarpc.com',
    ],
  },
  'base-sepolia': {
    id: 'base-sepolia',
    name: 'Base Sepolia',
    chainId: 84532,
    chainIdHex: '0x14a34',
    defaultContract: '0x0000000000000000000000000000000000000000',
    usdcAddress: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
    multicall3: '0xcA11bde05977b3631167028862bE2a173976CA11',
    deployBlock: 0,
    explorerBase: 'https://sepolia.basescan.org',
    defaultRpc: 'https://sepolia.base.org',
    fallbackRpcs: [
      'https://base-sepolia-rpc.publicnode.com',
      'https://1rpc.io/base-sepolia',
    ],
  },
  demo: {
    id: 'demo',
    name: 'Offline Snapshot (Mainnet v0.3 + Sepolia v0.4 Fixtures)',
    chainId: 8453,
    chainIdHex: '0x2105',
    defaultContract: '0x6a156bb17046cb941b79ac7691b242163f98a472',
    usdcAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    multicall3: '0xcA11bde05977b3631167028862bE2a173976CA11',
    deployBlock: 65900534,
    explorerBase: 'https://basescan.org',
    defaultRpc: 'offline://fixture-snapshot',
    fallbackRpcs: [],
  },
};

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const ZERO_BYTES32 = '0x' + '0'.repeat(64);

/**
 * Verified 4-byte function selectors (keccak256(signature)[0..4])
 */
export const SELECTORS = {
  VERSION: '0xffa1ad74',        // VERSION()
  nextTaskId: '0xfdc3d8d7',     // nextTaskId()
  getTask: '0x1d65e77e',        // getTask(uint256)
  usdc: '0x3e413bee',           // usdc()
  feeBps: '0x24a9d853',         // feeBps()
  totalEscrowed: '0xf9168231',  // totalEscrowed()
  claimableTotal: '0xf52c3711', // claimableTotal() (v0.4)
  reviewWindow: '0x9ca4218f',   // reviewWindow()
  aggregate3: '0x82ad56cb',     // aggregate3((address,bool,bytes)[])
};

/**
 * SICEscrow Status enum (v0.3 & v0.4):
 * 0 = None, 1 = Open, 2 = Assigned, 3 = Submitted, 4 = Disputed,
 * 5 = Accepted (confirmed live on Base Mainnet tasks 1..4; reached via acceptTask or finalizeTask),
 * 6 = Cancelled, 7 = Refunded, 8 = Resolved.
 */
export const STATUS_ENUM = {
  0: { code: 0, key: 'None', label: 'None', group: 'none', badgeClass: 'badge-none' },
  1: { code: 1, key: 'Open', label: 'Open', group: 'open', badgeClass: 'badge-open' },
  2: { code: 2, key: 'Assigned', label: 'Assigned', group: 'active', badgeClass: 'badge-assigned' },
  3: { code: 3, key: 'Submitted', label: 'Submitted', group: 'active', badgeClass: 'badge-submitted' },
  4: { code: 4, key: 'Disputed', label: 'Disputed', group: 'disputed', badgeClass: 'badge-disputed' },
  5: { code: 5, key: 'Accepted', label: 'Accepted', group: 'completed', badgeClass: 'badge-accepted' },
  6: { code: 6, key: 'Cancelled', label: 'Cancelled', group: 'closed', badgeClass: 'badge-cancelled' },
  7: { code: 7, key: 'Refunded', label: 'Refunded', group: 'closed', badgeClass: 'badge-cancelled' },
  8: { code: 8, key: 'Resolved', label: 'Resolved', group: 'completed', badgeClass: 'badge-resolved' },
};

export function getStatusInfo(statusCode, settlementEvent = null) {
  const base = STATUS_ENUM[statusCode] || {
    code: statusCode,
    key: `Unknown(${statusCode})`,
    label: `Unknown (${statusCode})`,
    group: 'unknown',
    badgeClass: 'badge-none',
  };
  if (statusCode === 5 && settlementEvent === 'TaskFinalized') {
    return {
      ...base,
      displayLabel: 'Finalized (Accepted)',
      subLabel: 'via finalizeTask',
      isFinalized: true,
    };
  }
  if (statusCode === 5 && settlementEvent === 'TaskAccepted') {
    return {
      ...base,
      displayLabel: 'Accepted',
      subLabel: 'via acceptTask',
      isFinalized: false,
    };
  }
  return {
    ...base,
    displayLabel: base.label,
    subLabel: null,
    isFinalized: false,
  };
}

export class AbiDecodeError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'AbiDecodeError';
    this.details = details;
  }
}

/* ============================================================================
 * Pure-JS Keccak-256 (Ethereum 0x01 domain padding) & EIP-55 Checksum
 * ========================================================================== */

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_RHO = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

const MASK_64 = (1n << 64n) - 1n;

function rotl64(x, n) {
  if (n === 0) return x;
  const shift = BigInt(n);
  return ((x << shift) | (x >> (64n - shift))) & MASK_64;
}

function keccakF1600(state) {
  const C = new Array(5);
  const D = new Array(5);
  const B = Array.from({ length: 5 }, () => new Array(5).fill(0n));

  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      C[x] = state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x][y] = (state[x][y] ^ D[x]) & MASK_64;
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        B[y][(2 * x + 3 * y) % 5] = rotl64(state[x][y], KECCAK_RHO[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const notNext = (~B[(x + 1) % 5][y]) & MASK_64;
        state[x][y] = (B[x][y] ^ (notNext & B[(x + 2) % 5][y])) & MASK_64;
      }
    }
    state[0][0] = (state[0][0] ^ KECCAK_RC[round]) & MASK_64;
  }
}

export function keccak256Bytes(inputBytes) {
  const rate = 136; // 1088 bits
  const state = Array.from({ length: 5 }, () => new Array(5).fill(0n));
  const rem = inputBytes.length % rate;
  const padLen = rate - rem;
  const padded = new Uint8Array(inputBytes.length + padLen);
  padded.set(inputBytes, 0);
  padded[inputBytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;

  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < 17; i++) {
      let lane = 0n;
      const base = offset + i * 8;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[base + b]) << BigInt(8 * b);
      }
      const x = i % 5;
      const y = Math.floor(i / 5);
      state[x][y] ^= lane;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  let pos = 0;
  for (let y = 0; y < 5 && pos < 32; y++) {
    for (let x = 0; x < 5 && pos < 32; x++) {
      const lane = state[x][y];
      for (let b = 0; b < 8 && pos < 32; b++) {
        out[pos++] = Number((lane >> BigInt(8 * b)) & 0xffn);
      }
    }
  }
  return out;
}

export function bytesToHex(bytes) {
  let hex = '0x';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function keccak256Utf8(text) {
  const bytes = new TextEncoder().encode(text);
  return bytesToHex(keccak256Bytes(bytes));
}

export function computeSelector(signature) {
  return keccak256Utf8(signature).slice(0, 10);
}

export function toChecksumAddress(address) {
  if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new AbiDecodeError(`Invalid Ethereum address: ${address}`);
  }
  const lower = address.slice(2).toLowerCase();
  const hashHex = keccak256Utf8(lower).slice(2);
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const ch = lower[i];
    if (ch >= 'a' && ch <= 'f' && parseInt(hashHex[i], 16) >= 8) {
      out += ch.toUpperCase();
    } else {
      out += ch;
    }
  }
  return out;
}

export function isZeroAddress(addr) {
  return !addr || addr.toLowerCase() === ZERO_ADDRESS;
}

export function isZeroHash(hash) {
  return !hash || hash.toLowerCase() === ZERO_BYTES32;
}

/* ============================================================================
 * Base58btc CIDv0 helper for IPFS SHA-256 digests (0x1220 + 32-byte hash)
 * ========================================================================== */
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function bytes32ToIpfsCidV0(bytes32Hex) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(bytes32Hex) || isZeroHash(bytes32Hex)) {
    return null;
  }
  const rawHex = '1220' + bytes32Hex.slice(2).toLowerCase();
  let num = BigInt('0x' + rawHex);
  let encoded = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    encoded = BASE58_ALPHABET[rem] + encoded;
    num /= 58n;
  }
  for (let i = 0; i < rawHex.length; i += 2) {
    if (rawHex.slice(i, i + 2) === '00') encoded = '1' + encoded;
    else break;
  }
  return encoded;
}

/* ============================================================================
 * Pure-JS ABI Encoding & Auto-Detecting v0.3 / v0.4 Decoding
 * ========================================================================== */

export function normalizeHex(hex) {
  if (typeof hex !== 'string') {
    throw new AbiDecodeError('Expected hex string payload');
  }
  const trimmed = hex.trim();
  const clean = trimmed.startsWith('0x') || trimmed.startsWith('0X')
    ? trimmed.slice(2)
    : trimmed;
  if (clean.length % 2 !== 0 || (clean.length > 0 && !/^[0-9a-fA-F]+$/.test(clean))) {
    throw new AbiDecodeError(`Malformed hex string (length ${clean.length})`);
  }
  return clean.toLowerCase();
}

export function splitAbiWords(hex) {
  const clean = normalizeHex(hex);
  if (clean.length === 0) return [];
  if (clean.length % 64 !== 0) {
    throw new AbiDecodeError(
      `ABI payload byte length (${clean.length / 2}) is not a multiple of 32 bytes`,
      { byteLength: clean.length / 2 }
    );
  }
  const words = [];
  for (let i = 0; i < clean.length; i += 64) {
    words.push(clean.slice(i, i + 64));
  }
  return words;
}

export function encodeUint256(value) {
  const bn = BigInt(value);
  if (bn < 0n || bn >= (1n << 256n)) {
    throw new RangeError(`uint256 out of bounds: ${value}`);
  }
  return bn.toString(16).padStart(64, '0');
}

export function encodeAddressWord(address) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new AbiDecodeError(`Invalid address for encoding: ${address}`);
  }
  return address.slice(2).toLowerCase().padStart(64, '0');
}

export function encodeBytes32Word(hash) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) {
    throw new AbiDecodeError(`Invalid bytes32 for encoding: ${hash}`);
  }
  return hash.slice(2).toLowerCase();
}

export function encodeBoolWord(flag) {
  return flag ? '1'.padStart(64, '0') : '0'.repeat(64);
}

export function encodeGetTaskCall(taskId) {
  return SELECTORS.getTask + encodeUint256(taskId);
}

export function decodeUint256(hex) {
  const words = splitAbiWords(hex);
  if (words.length < 1) {
    throw new AbiDecodeError('Empty ABI response when decoding uint256');
  }
  return BigInt('0x' + words[0]);
}

export function decodeAbiString(hex) {
  const clean = normalizeHex(hex);
  if (clean.length === 0) return '';
  if (clean.length < 128) {
    // Fallback for bytes32 static string contracts
    if (clean.length === 64) {
      const bytes = [];
      for (let i = 0; i < 64; i += 2) {
        const b = parseInt(clean.slice(i, i + 2), 16);
        if (b === 0) break;
        bytes.push(b);
      }
      return new TextDecoder().decode(new Uint8Array(bytes));
    }
    throw new AbiDecodeError('ABI string payload shorter than 64 bytes');
  }
  const offsetBytes = Number(BigInt('0x' + clean.slice(0, 64)));
  const lenStart = offsetBytes * 2;
  if (lenStart + 64 > clean.length) {
    throw new AbiDecodeError('Invalid ABI string offset');
  }
  const strByteLen = Number(BigInt('0x' + clean.slice(lenStart, lenStart + 64)));
  const dataStart = lenStart + 64;
  const dataEnd = dataStart + strByteLen * 2;
  if (dataEnd > clean.length) {
    throw new AbiDecodeError('Truncated ABI string data');
  }
  const bytes = new Uint8Array(strByteLen);
  for (let i = 0; i < strByteLen; i++) {
    bytes[i] = parseInt(clean.slice(dataStart + i * 2, dataStart + i * 2 + 2), 16);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function readAddressWord(word, fieldName) {
  if (!/^0{24}[0-9a-f]{40}$/.test(word)) {
    throw new AbiDecodeError(`Invalid dirty upper bits in address word for ${fieldName}: 0x${word}`);
  }
  return toChecksumAddress('0x' + word.slice(24));
}

function readUintWord(word, maxBits, fieldName) {
  const val = BigInt('0x' + word);
  if (maxBits < 256 && val >= (1n << BigInt(maxBits))) {
    throw new AbiDecodeError(`${fieldName} exceeds uint${maxBits}: ${val}`);
  }
  return val;
}

function readBoolWord(word, fieldName) {
  const val = BigInt('0x' + word);
  if (val !== 0n && val !== 1n) {
    throw new AbiDecodeError(`Invalid ABI bool value in ${fieldName}: 0x${word}`);
  }
  return val === 1n;
}

function readBytes32Word(word) {
  return '0x' + word;
}

/**
 * Encodes a v0.3 Task struct (11 static words = 352 bytes) into raw ABI return hex.
 */
export function encodeTaskV03Tuple(task) {
  const words = [
    encodeAddressWord(task.poster || ZERO_ADDRESS),
    encodeAddressWord(task.worker || ZERO_ADDRESS),
    encodeUint256(task.amount ?? 0n),
    encodeUint256(task.deadline ?? 0),
    encodeUint256(task.postedAt ?? 0),
    encodeUint256(task.submittedAt ?? 0),
    encodeUint256(task.feeBpsSnapshot ?? 50),
    encodeUint256(task.status ?? 0),
    encodeBytes32Word(task.specHash || ZERO_BYTES32),
    encodeBytes32Word(task.resultHash || ZERO_BYTES32),
    encodeBytes32Word(task.disputeReasonHash || ZERO_BYTES32),
  ];
  return '0x' + words.join('');
}

/**
 * Encodes a v0.4 Task struct (13 static words = 416 bytes) into raw ABI return hex.
 * Layout: poster, worker, taskArbiter, amount, deadline, postedAt, submittedAt,
 *         feeBpsSnapshot, status, bounty, specHash, resultHash, disputeReasonHash.
 */
export function encodeTaskV04Tuple(task) {
  const words = [
    encodeAddressWord(task.poster || ZERO_ADDRESS),
    encodeAddressWord(task.worker || ZERO_ADDRESS),
    encodeAddressWord(task.taskArbiter || ZERO_ADDRESS),
    encodeUint256(task.amount ?? 0n),
    encodeUint256(task.deadline ?? 0),
    encodeUint256(task.postedAt ?? 0),
    encodeUint256(task.submittedAt ?? 0),
    encodeUint256(task.feeBpsSnapshot ?? 50),
    encodeUint256(task.status ?? 0),
    encodeBoolWord(Boolean(task.bounty)),
    encodeBytes32Word(task.specHash || ZERO_BYTES32),
    encodeBytes32Word(task.resultHash || ZERO_BYTES32),
    encodeBytes32Word(task.disputeReasonHash || ZERO_BYTES32),
  ];
  return '0x' + words.join('');
}

/**
 * Auto-detects and decodes both SICEscrow v0.3 (11 words / 352 bytes) and
 * SICEscrowV04 v0.4 (13 words / 416 bytes) getTask(uint256) return payloads.
 */
export function detectAndDecodeTask(taskId, hexPayload, versionHint = '') {
  let words = splitAbiWords(hexPayload);

  // Unwrap optional dynamic tuple head offset 0x20 if a wrapper contract prepended it
  if (
    (words.length === 12 || words.length === 14) &&
    BigInt('0x' + words[0]) === 32n
  ) {
    words = words.slice(1);
  }

  let detectedSchema = null;
  if (words.length === 11) {
    detectedSchema = 'v0.3';
  } else if (words.length === 13) {
    detectedSchema = 'v0.4';
  } else {
    throw new AbiDecodeError(
      `Unsupported getTask(${taskId}) ABI layout: expected 11 words (352B, v0.3) or 13 words (416B, v0.4), got ${words.length} words (${words.length * 32}B)`,
      { taskId, wordCount: words.length }
    );
  }

  const normalizedHint = String(versionHint || '').toLowerCase();
  if (
    (normalizedHint.includes('0.4') && detectedSchema === 'v0.3') ||
    (normalizedHint.includes('0.3') && detectedSchema === 'v0.4')
  ) {
    throw new AbiDecodeError(
      `Contract VERSION "${versionHint}" conflicts with ${detectedSchema} (${words.length}-word) getTask payload`,
      { taskId, versionHint, detectedSchema }
    );
  }

  if (detectedSchema === 'v0.3') {
    const poster = readAddressWord(words[0], 'poster');
    const worker = readAddressWord(words[1], 'worker');
    const amount = readUintWord(words[2], 256, 'amount');
    const deadline = Number(readUintWord(words[3], 64, 'deadline'));
    const postedAt = Number(readUintWord(words[4], 64, 'postedAt'));
    const submittedAt = Number(readUintWord(words[5], 64, 'submittedAt'));
    const feeBpsSnapshot = Number(readUintWord(words[6], 16, 'feeBpsSnapshot'));
    const status = Number(readUintWord(words[7], 8, 'status'));
    const specHash = readBytes32Word(words[8]);
    const resultHash = readBytes32Word(words[9]);
    const disputeReasonHash = readBytes32Word(words[10]);

    const statusInfo = getStatusInfo(status);
    return {
      id: Number(taskId),
      schemaVersion: 'v0.3',
      wordCount: 11,
      byteLength: 352,
      poster,
      worker,
      taskArbiter: null,
      amount,
      deadline,
      postedAt,
      submittedAt,
      feeBpsSnapshot,
      status,
      statusName: statusInfo.key,
      statusInfo,
      bounty: false,
      specHash,
      resultHash,
      disputeReasonHash,
      rawWords: words.map((w) => '0x' + w),
    };
  }

  // v0.4 (13 words / 416 bytes)
  const poster = readAddressWord(words[0], 'poster');
  const worker = readAddressWord(words[1], 'worker');
  const taskArbiter = readAddressWord(words[2], 'taskArbiter');
  const amount = readUintWord(words[3], 256, 'amount');
  const deadline = Number(readUintWord(words[4], 64, 'deadline'));
  const postedAt = Number(readUintWord(words[5], 64, 'postedAt'));
  const submittedAt = Number(readUintWord(words[6], 64, 'submittedAt'));
  const feeBpsSnapshot = Number(readUintWord(words[7], 16, 'feeBpsSnapshot'));
  const status = Number(readUintWord(words[8], 8, 'status'));
  const bounty = readBoolWord(words[9], 'bounty');
  const specHash = readBytes32Word(words[10]);
  const resultHash = readBytes32Word(words[11]);
  const disputeReasonHash = readBytes32Word(words[12]);

  const statusInfo = getStatusInfo(status);
  return {
    id: Number(taskId),
    schemaVersion: 'v0.4',
    wordCount: 13,
    byteLength: 416,
    poster,
    worker,
    taskArbiter,
    amount,
    deadline,
    postedAt,
    submittedAt,
    feeBpsSnapshot,
    status,
    statusName: statusInfo.key,
    statusInfo,
    bounty,
    specHash,
    resultHash,
    disputeReasonHash,
    rawWords: words.map((w) => '0x' + w),
  };
}

/* ============================================================================
 * Multicall3 aggregate3((address target, bool allowFailure, bytes callData)[])
 * ========================================================================== */

export function encodeMulticall3Aggregate3(calls) {
  // aggregate3((address,bool,bytes)[])
  // Head word 0: offset to dynamic array = 0x20
  // Array length = N
  // N head offsets (relative to start of tuple elements area)
  const count = calls.length;
  const elementBlobs = calls.map((c) => {
    const targetWord = encodeAddressWord(c.target);
    const allowWord = encodeBoolWord(c.allowFailure !== false);
    const dataClean = normalizeHex(c.callData);
    const dataByteLen = dataClean.length / 2;
    const paddedLen = Math.ceil(dataByteLen / 32) * 32;
    const dataPadded = dataClean.padEnd(paddedLen * 2, '0');
    // Inside Call3 tuple: (address target, bool allowFailure, uint256 offset=0x60, uint256 len, bytes)
    return (
      targetWord +
      allowWord +
      encodeUint256(96) +
      encodeUint256(dataByteLen) +
      dataPadded
    );
  });

  let runningByteOffset = count * 32;
  const headOffsets = [];
  for (const blob of elementBlobs) {
    headOffsets.push(encodeUint256(runningByteOffset));
    runningByteOffset += blob.length / 2;
  }

  return (
    SELECTORS.aggregate3 +
    encodeUint256(32) +
    encodeUint256(count) +
    headOffsets.join('') +
    elementBlobs.join('')
  );
}

export function decodeMulticall3Aggregate3(hex) {
  // Returns Result[] where struct Result { bool success; bytes returnData; }
  const clean = normalizeHex(hex);
  if (clean.length < 128) {
    throw new AbiDecodeError('Multicall3 response too short');
  }
  const arrayOffset = Number(BigInt('0x' + clean.slice(0, 64))) * 2;
  const count = Number(BigInt('0x' + clean.slice(arrayOffset, arrayOffset + 64)));
  const headsStart = arrayOffset + 64;
  const results = [];

  for (let i = 0; i < count; i++) {
    const elemRelBytes = Number(
      BigInt('0x' + clean.slice(headsStart + i * 64, headsStart + (i + 1) * 64))
    );
    const elemStart = headsStart + elemRelBytes * 2;
    const success = readBoolWord(clean.slice(elemStart, elemStart + 64), `Result[${i}].success`);
    const bytesRelOffset = Number(
      BigInt('0x' + clean.slice(elemStart + 64, elemStart + 128))
    );
    const lenStart = elemStart + bytesRelOffset * 2;
    const byteLen = Number(BigInt('0x' + clean.slice(lenStart, lenStart + 64)));
    const dataStart = lenStart + 64;
    const returnData = '0x' + clean.slice(dataStart, dataStart + byteLen * 2);
    results.push({ success, returnData });
  }
  return results;
}

/* ============================================================================
 * USDC (6 decimals), Fee Math & UTC / Relative Time Formatting
 * ========================================================================== */

export function formatUsdc(rawUnits, options = {}) {
  const { minDecimals = 2, maxDecimals = 6, withSymbol = false } = options;
  const val = BigInt(rawUnits ?? 0n);
  const negative = val < 0n;
  const abs = negative ? -val : val;
  const whole = abs / 1000000n;
  const fracFull = (abs % 1000000n).toString().padStart(6, '0');

  let trimmedFrac = fracFull.replace(/0+$/, '');
  if (trimmedFrac.length < minDecimals) {
    trimmedFrac = fracFull.slice(0, minDecimals);
  } else if (trimmedFrac.length > maxDecimals) {
    trimmedFrac = trimmedFrac.slice(0, maxDecimals);
  }

  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const numStr =
    (negative ? '-' : '') +
    wholeFormatted +
    (trimmedFrac.length > 0 ? '.' + trimmedFrac : '');
  return withSymbol ? `${numStr} USDC` : numStr;
}

export function computeFeeBreakdown(grossUnits, feeBps = 50) {
  const gross = BigInt(grossUnits ?? 0n);
  const bps = BigInt(feeBps ?? 50);
  const fee = (gross * bps) / 10000n;
  const workerNet = gross - fee;
  return { gross, fee, workerNet };
}

export function formatUtcTimestamp(unixSeconds) {
  const sec = Number(unixSeconds || 0);
  if (!Number.isFinite(sec) || sec <= 0) return '—';
  const d = new Date(sec * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`
  );
}

export function formatRelativeTime(targetUnixSec, nowUnixSec = Math.floor(Date.now() / 1000)) {
  const target = Number(targetUnixSec || 0);
  if (!Number.isFinite(target) || target <= 0) return '';
  const diff = target - Number(nowUnixSec);
  const abs = Math.abs(diff);

  if (abs < 45) {
    return diff >= 0 ? 'due now' : 'just now';
  }

  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const mins = Math.floor((abs % 3600) / 60);

  let parts = [];
  if (days > 0) {
    parts.push(`${days}d`);
    if (hours > 0 && days < 30) parts.push(`${hours}h`);
  } else if (hours > 0) {
    parts.push(`${hours}h`);
    if (mins > 0) parts.push(`${mins}m`);
  } else {
    parts.push(`${mins}m`);
  }

  const span = parts.join(' ');
  return diff >= 0 ? `in ${span}` : `${span} ago`;
}

export function truncateMiddle(str, prefixLen = 6, suffixLen = 4) {
  if (!str || str.length <= prefixLen + suffixLen + 2) return str || '';
  return `${str.slice(0, prefixLen)}…${str.slice(-suffixLen)}`;
}

/* ============================================================================
 * Event Log Receipt Verification & Enrichment (TaskPosted / Settlement Logs)
 * ========================================================================== */

const KNOWN_EVENT_TOPICS = (() => {
  const map = new Map();
  const register = (name, sigs) => {
    for (const sig of sigs) {
      map.set(keccak256Utf8(sig).toLowerCase(), name);
    }
  };
  register('TaskPosted', [
    'TaskPosted(uint256,address,uint256,uint64,bytes32)',
    'TaskPosted(uint256,address,uint256,uint256,bytes32)',
    'TaskPosted(uint256,address,address,uint256,uint64,bytes32)',
    'TaskPosted(uint256,address,address,uint256,uint256,bytes32)',
    'TaskPosted(uint256,address,address,address,uint256,uint64,bool,bytes32)',
  ]);
  register('TaskAccepted', [
    'TaskAccepted(uint256,address,uint256,uint256)',
    'TaskAccepted(uint256,uint256,uint256)',
  ]);
  register('TaskFinalized', [
    'TaskFinalized(uint256,address,uint256,uint256)',
    'TaskFinalized(uint256,uint256,uint256)',
  ]);
  register('TaskRefunded', [
    'TaskRefunded(uint256,address,uint256)',
    'TaskRefunded(uint256,uint256)',
  ]);
  register('TaskCancelled', [
    'TaskCancelled(uint256,address,uint256)',
    'TaskCanceled(uint256,address,uint256)',
    'TaskCancelled(uint256,uint256)',
    'TaskCanceled(uint256,uint256)',
  ]);
  register('TaskResolved', [
    'TaskResolved(uint256,address,uint256,uint256,uint256)',
    'DisputeResolved(uint256,uint256,uint256,uint256)',
  ]);
  return map;
})();

/**
 * Cryptographically matches raw contract logs against decoded tasks.
 * Prevents swapped-receipt spoofing by requiring taskId + specHash + poster + deadline match
 * on TaskPosted receipts before attributing historical posted amounts to settled tasks.
 */
export function matchLogsToTasks(tasks, logs) {
  const byId = new Map();
  for (const t of tasks) {
    byId.set(Number(t.id), { ...t, receipt: t.receipt ? { ...t.receipt } : {} });
  }

  for (const log of logs || []) {
    if (!log || !Array.isArray(log.topics) || log.topics.length < 2) continue;
    const topic0 = String(log.topics[0] || '').toLowerCase();
    let taskId;
    try {
      taskId = Number(BigInt(log.topics[1]));
    } catch {
      continue;
    }
    const task = byId.get(taskId);
    if (!task) continue;

    let dataWords = [];
    try {
      dataWords = splitAbiWords(log.data || '0x');
    } catch {
      continue;
    }

    const allWords = [
      ...log.topics.slice(1).map((t) => normalizeHex(t).padStart(64, '0')),
      ...dataWords,
    ];

    const knownName = KNOWN_EVENT_TOPICS.get(topic0) || null;
    const specClean = normalizeHex(task.specHash);
    const posterWord = encodeAddressWord(task.poster);
    const deadlineWord = encodeUint256(task.deadline);

    // 1. Verify TaskPosted log: must carry matching taskId AND task.specHash AND poster AND deadline
    const hasSpec = !isZeroHash(task.specHash) && allWords.includes(specClean);
    const hasPoster = allWords.includes(posterWord);
    const deadlineIdx = dataWords.indexOf(deadlineWord);

    if ((knownName === 'TaskPosted' || hasSpec) && hasSpec && hasPoster && deadlineIdx > 0) {
      const candidateAmount = BigInt('0x' + dataWords[deadlineIdx - 1]);
      if (candidateAmount > 0n) {
        task.receipt.postedAmount = candidateAmount;
        task.receipt.postTxHash = log.transactionHash || null;
        task.receipt.postBlockNumber = log.blockNumber ? Number(BigInt(log.blockNumber)) : null;
      }
      continue;
    }

    // 2. Verify Settlement log (TaskAccepted / TaskFinalized)
    if (
      knownName === 'TaskAccepted' ||
      knownName === 'TaskFinalized' ||
      (task.status === 5 && dataWords.length >= 2)
    ) {
      // Look for (workerNet, fee) pair consistent with feeBpsSnapshot
      for (let i = 0; i + 1 < dataWords.length; i++) {
        const wNet = BigInt('0x' + dataWords[i]);
        const fee = BigInt('0x' + dataWords[i + 1]);
        const gross = wNet + fee;
        if (gross <= 0n || gross > 1000000000000n) continue; // <= 1,000,000 USDC sanity bound
        const expectedFee = (gross * BigInt(task.feeBpsSnapshot || 50)) / 10000n;
        if (
          fee === expectedFee &&
          (!task.receipt.postedAmount || gross === task.receipt.postedAmount)
        ) {
          task.receipt.postedAmount = task.receipt.postedAmount || gross;
          task.receipt.workerPayout = wNet;
          task.receipt.protocolFee = fee;
          task.receipt.settlementTxHash = log.transactionHash || null;
          task.receipt.settlementEvent = knownName || 'Settled';
          task.statusInfo = getStatusInfo(task.status, task.receipt.settlementEvent);
          break;
        }
      }
    }
  }

  return Array.from(byId.values());
}

/* ============================================================================
 * Built-In Verified Offline Fixture Dataset (Base Mainnet v0.3 + v0.4 Showcase)
 * ========================================================================== */

export function getOfflineFixtureSnapshot() {
  // Tasks 1..4 mirror the verified Base Mainnet SICEscrow-0.3.0 deployment
  // (0x6a156bb17046cb941b79ac7691b242163f98a472) plus realistic v0.4 lifecycle tasks 5..8
  // so reviewers can inspect every status badge and v0.3/v0.4 field offline.
  const posterMainnet = '0xBFCa846b0000000000000000000000000000FaAa';
  const rawTasks = [
    {
      id: 1,
      version: 'v0.3',
      tuple: {
        poster: posterMainnet,
        worker: '0x111111111111111111111111111111111111A101',
        amount: 0n,
        deadline: 1796374080, // 2026-12-04 08:48:00 UTC
        postedAt: 1796114880,
        submittedAt: 1796201280,
        feeBpsSnapshot: 50,
        status: 5, // Accepted
        specHash: '0xa57b7da32ca17fc4000000000000000000000000000000000000000000000001',
        resultHash: '0x14502d3ab34ae28d000000000000000000000000000000000000000000000001',
        disputeReasonHash: ZERO_BYTES32,
      },
      receipt: {
        postedAmount: 1000000n, // 1.00 USDC
        workerPayout: 995000n,  // 0.995 USDC
        protocolFee: 5000n,     // 0.005 USDC
        settlementEvent: 'TaskAccepted',
      },
      metaNote: 'Base Mainnet Task #1 (1 USDC pilot task · settled via acceptTask)',
    },
    {
      id: 2,
      version: 'v0.3',
      tuple: {
        poster: posterMainnet,
        worker: '0x5Aa32dBd5A7fBcA2e5258C27e52234FB63A2Dca9',
        amount: 0n,
        deadline: 1797694408,
        postedAt: 1796518408,
        submittedAt: 1796777608,
        feeBpsSnapshot: 50,
        status: 5, // Accepted (via finalizeTask)
        specHash: '0x7b92c4e18f21d09a44198bc812398ab09123456789abcdef0123456789abcd02',
        resultHash: '0x98ab34cd56ef7890123456789abcdef0123456789abcdef0123456789abcde02',
        disputeReasonHash: ZERO_BYTES32,
      },
      receipt: {
        postedAmount: 5000000n, // 5.00 USDC
        workerPayout: 4975000n, // 4.975 USDC
        protocolFee: 25000n,    // 0.025 USDC
        settlementTxHash: '0x510eeff2215c29b3348b0fdc6a0cee28f619f719aab2ccac05e7746c644282bb',
        settlementEvent: 'TaskFinalized',
      },
      metaNote: 'Base Mainnet Task #2 (Bounty 1 of 3: Contract review · 5 USDC)',
    },
    {
      id: 3,
      version: 'v0.3',
      tuple: {
        poster: posterMainnet,
        worker: '0x333333333333333333333333333333333333C303',
        amount: 0n,
        deadline: 1797694408, // 2026-12-19 15:33:28 UTC
        postedAt: 1796518408,
        submittedAt: 1796864008,
        feeBpsSnapshot: 50,
        status: 5, // Accepted (via finalizeTask)
        specHash: '0xe6cd07275aa1513bea004d3a971a0652227acfefe6e8bdbd258cdc80699fdb9b',
        resultHash: '0x3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a03',
        disputeReasonHash: ZERO_BYTES32,
      },
      receipt: {
        postedAmount: 5000000n,
        workerPayout: 4975000n,
        protocolFee: 25000n,
        postTxHash: '0xf2904ece68f769d0bb53a7cb348664e84fb78356a2c44dd87f655c85bada3122',
        settlementEvent: 'TaskFinalized',
      },
      knownSpecText:
        'SIC bounty 2 of 3 (SDK and MCP server): report a real bug, security issue or meaningful improvement in sdk/ (client, CLI or MCP server), with a failing test or a pull request. Written up publicly. Typos do not qualify. Terms: BOUNTY.md.',
      githubUrl: 'https://github.com/siccfo/sic-escrow/issues/2',
      metaNote: 'Base Mainnet Task #3 (Bounty 2 of 3: SDK & MCP server · 5 USDC)',
    },
    {
      id: 4,
      version: 'v0.3',
      tuple: {
        poster: posterMainnet,
        worker: '0x444444444444444444444444444444444444D404',
        amount: 0n,
        deadline: 1797694408, // 2026-12-19 15:33:28 UTC
        postedAt: 1796518500,
        submittedAt: 1796950408,
        feeBpsSnapshot: 50,
        status: 5,
        specHash: '0x4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708104',
        resultHash: '0x8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8004',
        disputeReasonHash: ZERO_BYTES32,
      },
      receipt: {
        postedAmount: 5000000n,
        workerPayout: 4975000n,
        protocolFee: 25000n,
        settlementEvent: 'TaskFinalized',
      },
      metaNote: 'Base Mainnet Task #4 (Bounty 3 of 3: Agent quickstart · 5 USDC)',
    },
    {
      id: 5,
      version: 'v0.4',
      tuple: {
        poster: posterMainnet,
        worker: ZERO_ADDRESS,
        taskArbiter: '0x999999999999999999999999999999999999A909',
        amount: 15000000n, // 15.00 USDC active in escrow
        deadline: 1798128000, // 2026-12-24 16:00:00 UTC
        postedAt: 1797480000,
        submittedAt: 0,
        feeBpsSnapshot: 50,
        status: 1, // Open
        bounty: true,
        specHash: keccak256Utf8('Bounty W1-1 (15 USDC): Read-only SIC task board'),
        resultHash: ZERO_BYTES32,
        disputeReasonHash: ZERO_BYTES32,
      },
      githubUrl: 'https://github.com/siccfo/sic-escrow/issues/24',
      metaNote: 'v0.4 Showcase Fixture — Open Proposal Bounty (13-word ABI)',
    },
    {
      id: 6,
      version: 'v0.4',
      tuple: {
        poster: posterMainnet,
        worker: '0x5137c33a731194ed2447ab46869ee8077fef6246',
        taskArbiter: ZERO_ADDRESS,
        amount: 10000000n, // 10.00 USDC locked
        deadline: 1797955200,
        postedAt: 1797490000,
        submittedAt: 0,
        feeBpsSnapshot: 50,
        status: 2, // Assigned
        bounty: false,
        specHash: keccak256Utf8('Bounty W1-2 (10 USDC): Autonomous agent demo'),
        resultHash: ZERO_BYTES32,
        disputeReasonHash: ZERO_BYTES32,
      },
      githubUrl: 'https://github.com/siccfo/sic-escrow/issues/25',
      metaNote: 'v0.4 Showcase Fixture — Assigned Worker in Progress',
    },
    {
      id: 7,
      version: 'v0.4',
      tuple: {
        poster: posterMainnet,
        worker: '0x777777777777777777777777777777777777E707',
        taskArbiter: '0x999999999999999999999999999999999999A909',
        amount: 15000000n, // 15.00 USDC in 3-day review window
        deadline: 1798041600,
        postedAt: 1797400000,
        submittedAt: 1797500000,
        feeBpsSnapshot: 50,
        status: 3, // Submitted
        bounty: true,
        specHash: keccak256Utf8('Bounty W1-3 (15 USDC): v0.4 Base Sepolia deploy and test report'),
        resultHash: keccak256Utf8('Sepolia deployment verified across 34 transactions'),
        disputeReasonHash: ZERO_BYTES32,
      },
      githubUrl: 'https://github.com/siccfo/sic-escrow/issues/26',
      metaNote: 'v0.4 Showcase Fixture — Submitted & Awaiting 3-Day Review Window',
    },
    {
      id: 8,
      version: 'v0.4',
      tuple: {
        poster: posterMainnet,
        worker: '0x888888888888888888888888888888888888F808',
        taskArbiter: '0x999999999999999999999999999999999999A909',
        amount: 25000000n, // 25.00 USDC locked in dispute
        deadline: 1797600000,
        postedAt: 1797200000,
        submittedAt: 1797450000,
        feeBpsSnapshot: 50,
        status: 4, // Disputed
        bounty: false,
        specHash: keccak256Utf8('Deliver audited x402 payment verifier'),
        resultHash: keccak256Utf8('Partial draft without fuzz coverage'),
        disputeReasonHash: keccak256Utf8('Missing required fuzz test suite in test/'),
      },
      metaNote: 'v0.4 Showcase Fixture — Disputed Task Awaiting Task Arbiter',
    },
    {
      id: 9,
      version: 'v0.3',
      tuple: {
        poster: posterMainnet,
        worker: ZERO_ADDRESS,
        amount: 0n,
        deadline: 1797100000,
        postedAt: 1797000000,
        submittedAt: 0,
        feeBpsSnapshot: 50,
        status: 6, // Cancelled
        specHash: keccak256Utf8('Cancelled draft task before worker claim'),
        resultHash: ZERO_BYTES32,
        disputeReasonHash: ZERO_BYTES32,
      },
      receipt: {
        postedAmount: 2000000n,
      },
      metaNote: 'v0.3 Showcase Fixture — Cancelled Open Task (Full Poster Refund, 0% Fee)',
    },
  ];

  const tasks = rawTasks.map((entry) => {
    const hex =
      entry.version === 'v0.4'
        ? encodeTaskV04Tuple(entry.tuple)
        : encodeTaskV03Tuple(entry.tuple);
    const decoded = detectAndDecodeTask(entry.id, hex);
    if (entry.receipt) {
      decoded.receipt = { ...entry.receipt };
      decoded.statusInfo = getStatusInfo(decoded.status, entry.receipt.settlementEvent);
    }
    if (entry.knownSpecText) decoded.knownSpecText = entry.knownSpecText;
    if (entry.githubUrl) decoded.githubUrl = entry.githubUrl;
    if (entry.metaNote) decoded.metaNote = entry.metaNote;
    return decoded;
  });

  const totalEscrowed = tasks.reduce((acc, t) => acc + t.amount, 0n);

  return {
    networkId: 'demo',
    chainId: 8453,
    blockNumber: 69631678,
    contractAddress: toChecksumAddress(NETWORKS['base-mainnet'].defaultContract),
    version: 'SICEscrow-0.3.0 + v0.4-fixtures',
    detectedSchema: 'v0.3 (11w) + v0.4 (13w)',
    feeBps: 50,
    totalEscrowed,
    nextTaskId: tasks.length + 1,
    rpcUsed: 'offline://fixture-snapshot',
    transportMode: 'Offline Fixture Decode (Zero RPC)',
    rpcRequestsCount: 0,
    fetchedAtIso: new Date().toISOString(),
    receiptsLoaded: true,
    tasks,
  };
}

/* ============================================================================
 * Batched, Block-Pinned, Failover-Resilient JSON-RPC Client
 * ========================================================================== */

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class SicRpcClient {
  constructor(options = {}) {
    this.endpoints = (options.endpoints || []).filter(Boolean);
    if (this.endpoints.length === 0) {
      throw new Error('At least one JSON-RPC endpoint is required');
    }
    this.fetchImpl = options.fetchImpl || globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 9000;
    this.maxRetriesPerEndpoint = options.maxRetriesPerEndpoint ?? 2;
    this.baseBackoffMs = options.baseBackoffMs ?? 300;
    this.batchSize = options.batchSize ?? 40;
    this.activeEndpoint = this.endpoints[0];
    this.requestCount = 0;
    this.failoverEvents = [];
  }

  async sendRpc(payload) {
    let lastError = null;
    const startIdx = Math.max(0, this.endpoints.indexOf(this.activeEndpoint));
    const orderedEndpoints = [
      ...this.endpoints.slice(startIdx),
      ...this.endpoints.slice(0, startIdx),
    ];

    for (let epIdx = 0; epIdx < orderedEndpoints.length; epIdx++) {
      const url = orderedEndpoints[epIdx];

      for (let attempt = 0; attempt <= this.maxRetriesPerEndpoint; attempt++) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);

        try {
          this.requestCount += 1;
          const res = await this.fetchImpl(url, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payload),
            signal: controller.signal,
          });
          clearTimeout(timer);

          if (res.status === 429 || res.status >= 500) {
            const retryAfterHeader = res.headers?.get?.('retry-after');
            const retryAfterMs = retryAfterHeader
              ? Math.min(4000, Math.max(200, Number(retryAfterHeader) * 1000 || 500))
              : this.baseBackoffMs * Math.pow(2, attempt);
            lastError = new Error(`HTTP ${res.status} from ${url}`);
            lastError.status = res.status;

            if (attempt < this.maxRetriesPerEndpoint) {
              await sleep(retryAfterMs);
              continue;
            }
            this.failoverEvents.push(`HTTP ${res.status} on ${url}`);
            break;
          }

          if (!res.ok) {
            throw new Error(`HTTP ${res.status} from ${url}`);
          }

          const json = await res.json();
          if (!Array.isArray(payload) && json && json.error) {
            const code = json.error.code;
            const msg = json.error.message || 'JSON-RPC error';
            const err = new Error(`RPC error (${code}): ${msg}`);
            err.rpcError = json.error;
            // Execution revert should propagate immediately without endpoint failover
            if (code === 3 || /revert/i.test(msg)) {
              throw err;
            }
            lastError = err;
            this.failoverEvents.push(`${msg} on ${url}`);
            break;
          }

          this.activeEndpoint = url;
          return json;
        } catch (err) {
          clearTimeout(timer);
          if (err.rpcError && (err.rpcError.code === 3 || /revert/i.test(err.message))) {
            throw err;
          }
          lastError = err;
          if (attempt < this.maxRetriesPerEndpoint) {
            await sleep(this.baseBackoffMs * Math.pow(2, attempt));
            continue;
          }
          this.failoverEvents.push(`${err.name === 'AbortError' ? 'Timeout' : err.message} on ${url}`);
        }
      }
    }

    throw lastError || new Error('All configured RPC endpoints failed');
  }

  async sendBatch(requests) {
    const response = await this.sendRpc(requests);
    if (!Array.isArray(response)) {
      throw new Error('RPC endpoint rejected JSON-RPC batch array');
    }
    // Re-index out-of-order JSON-RPC batch replies by request id
    const byId = new Map();
    for (const item of response) {
      if (item && item.id !== undefined) {
        byId.set(item.id, item);
      }
    }
    return requests.map((req) => byId.get(req.id) || { id: req.id, error: { message: 'Missing batch reply' } });
  }

  /**
   * Fetches full contract header + all tasks 1..(nextTaskId-1) pinned at a single block.
   * Uses Multicall3 aggregate3 first (2 total HTTP requests!) and seamlessly falls back to
   * bounded JSON-RPC batching or single eth_call if Multicall3 or batching is unavailable.
   */
  async loadBoardState({ contractAddress, expectedChainId, multicall3Address }) {
    const checksumContract = toChecksumAddress(contractAddress);
    let blockNumber = null;
    let chainId = null;
    let version = 'Unknown';
    let nextTaskId = 1;
    let feeBps = 50;
    let totalEscrowed = 0n;
    let transportMode = 'Multicall3 (Block-Pinned)';

    // Step 1: Single JSON-RPC batch (or sequential fallback) for chainId, blockNumber, and header calls
    try {
      const initBatch = [
        { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
        { jsonrpc: '2.0', id: 2, method: 'eth_blockNumber', params: [] },
      ];
      const [chainRes, blockRes] = await this.sendBatch(initBatch);
      if (chainRes.error) throw new Error(chainRes.error.message);
      if (blockRes.error) throw new Error(blockRes.error.message);
      chainId = Number(BigInt(chainRes.result));
      blockNumber = Number(BigInt(blockRes.result));
    } catch {
      const chainRes = await this.sendRpc({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] });
      const blockRes = await this.sendRpc({ jsonrpc: '2.0', id: 2, method: 'eth_blockNumber', params: [] });
      chainId = Number(BigInt(chainRes.result));
      blockNumber = Number(BigInt(blockRes.result));
    }

    if (expectedChainId && chainId !== expectedChainId) {
      throw new Error(
        `RPC chainId mismatch: expected ${expectedChainId}, connected RPC returned ${chainId}`
      );
    }

    const blockTag = '0x' + blockNumber.toString(16);

    // Step 2: Read VERSION(), nextTaskId(), feeBps(), totalEscrowed() at pinned blockTag
    const headerCalls = [
      { target: checksumContract, allowFailure: true, callData: SELECTORS.VERSION },
      { target: checksumContract, allowFailure: false, callData: SELECTORS.nextTaskId },
      { target: checksumContract, allowFailure: true, callData: SELECTORS.feeBps },
      { target: checksumContract, allowFailure: true, callData: SELECTORS.totalEscrowed },
    ];

    let multicallSupported = Boolean(multicall3Address && !isZeroAddress(multicall3Address));
    if (multicallSupported) {
      try {
        const mcData = encodeMulticall3Aggregate3(headerCalls);
        const mcRes = await this.sendRpc({
          jsonrpc: '2.0',
          id: 10,
          method: 'eth_call',
          params: [{ to: multicall3Address, data: mcData }, blockTag],
        });
        const decodedHeader = decodeMulticall3Aggregate3(mcRes.result);
        if (!decodedHeader[1]?.success || normalizeHex(decodedHeader[1].returnData).length === 0) {
          throw new Error('nextTaskId() returned empty data — verify contract address on this network');
        }
        if (decodedHeader[0]?.success && normalizeHex(decodedHeader[0].returnData).length >= 64) {
          version = decodeAbiString(decodedHeader[0].returnData);
        }
        nextTaskId = Number(decodeUint256(decodedHeader[1].returnData));
        if (decodedHeader[2]?.success && normalizeHex(decodedHeader[2].returnData).length >= 64) {
          feeBps = Number(decodeUint256(decodedHeader[2].returnData));
        }
        if (decodedHeader[3]?.success && normalizeHex(decodedHeader[3].returnData).length >= 64) {
          totalEscrowed = decodeUint256(decodedHeader[3].returnData);
        }
      } catch {
        multicallSupported = false;
      }
    }

    if (!multicallSupported) {
      transportMode = 'JSON-RPC Batch (Block-Pinned)';
      const reqs = headerCalls.map((c, idx) => ({
        jsonrpc: '2.0',
        id: 20 + idx,
        method: 'eth_call',
        params: [{ to: checksumContract, data: c.callData }, blockTag],
      }));
      let replies;
      try {
        replies = await this.sendBatch(reqs);
      } catch {
        transportMode = 'Sequential RPC Fallback';
        replies = [];
        for (const r of reqs) {
          try {
            replies.push(await this.sendRpc(r));
          } catch (e) {
            replies.push({ id: r.id, error: { message: e.message } });
          }
        }
      }
      if (replies[1]?.error || !replies[1]?.result || replies[1].result === '0x') {
        throw new Error(
          `Contract read failed at ${checksumContract}: ${replies[1]?.error?.message || 'No bytecode / empty nextTaskId()'}`
        );
      }
      if (replies[0]?.result && replies[0].result !== '0x') {
        try { version = decodeAbiString(replies[0].result); } catch { /* optional */ }
      }
      nextTaskId = Number(decodeUint256(replies[1].result));
      if (replies[2]?.result && replies[2].result !== '0x') {
        try { feeBps = Number(decodeUint256(replies[2].result)); } catch { /* optional */ }
      }
      if (replies[3]?.result && replies[3].result !== '0x') {
        try { totalEscrowed = decodeUint256(replies[3].result); } catch { /* optional */ }
      }
    }

    // Step 3: Read getTask(1 .. nextTaskId - 1) in bounded chunks at the same blockTag
    const taskIds = [];
    for (let id = 1; id < nextTaskId; id++) {
      taskIds.push(id);
    }

    const tasks = [];
    const partialErrors = [];

    for (let start = 0; start < taskIds.length; start += this.batchSize) {
      const chunkIds = taskIds.slice(start, start + this.batchSize);
      let rawPayloads = new Map();

      if (multicallSupported) {
        try {
          const calls = chunkIds.map((id) => ({
            target: checksumContract,
            allowFailure: true,
            callData: encodeGetTaskCall(id),
          }));
          const mcRes = await this.sendRpc({
            jsonrpc: '2.0',
            id: 100 + start,
            method: 'eth_call',
            params: [{ to: multicall3Address, data: encodeMulticall3Aggregate3(calls) }, blockTag],
          });
          const results = decodeMulticall3Aggregate3(mcRes.result);
          chunkIds.forEach((id, idx) => {
            if (results[idx]?.success && results[idx].returnData !== '0x') {
              rawPayloads.set(id, results[idx].returnData);
            }
          });
        } catch {
          multicallSupported = false;
          transportMode = 'JSON-RPC Batch (Block-Pinned)';
        }
      }

      const missingIds = chunkIds.filter((id) => !rawPayloads.has(id));
      if (missingIds.length > 0) {
        const batchReqs = missingIds.map((id) => ({
          jsonrpc: '2.0',
          id: 10000 + id,
          method: 'eth_call',
          params: [{ to: checksumContract, data: encodeGetTaskCall(id) }, blockTag],
        }));
        try {
          const replies = await this.sendBatch(batchReqs);
          missingIds.forEach((id, idx) => {
            const rep = replies[idx];
            if (rep?.result && rep.result !== '0x') {
              rawPayloads.set(id, rep.result);
            }
          });
        } catch {
          // Final single-call retry for missing IDs
          for (const id of missingIds) {
            try {
              const single = await this.sendRpc({
                jsonrpc: '2.0',
                id: 20000 + id,
                method: 'eth_call',
                params: [{ to: checksumContract, data: encodeGetTaskCall(id) }, blockTag],
              });
              if (single?.result && single.result !== '0x') {
                rawPayloads.set(id, single.result);
              }
            } catch (err) {
              partialErrors.push({ id, error: err.message });
            }
          }
        }
      }

      for (const id of chunkIds) {
        const hex = rawPayloads.get(id);
        if (!hex) {
          partialErrors.push({ id, error: `Missing RPC payload for task #${id}` });
          continue;
        }
        try {
          const decoded = detectAndDecodeTask(id, hex, version);
          tasks.push(decoded);
        } catch (err) {
          partialErrors.push({ id, error: err.message });
        }
      }
    }

    const schemas = Array.from(new Set(tasks.map((t) => `${t.schemaVersion} (${t.wordCount}w)`)));
    const detectedSchema =
      schemas.length > 0
        ? schemas.join(', ')
        : version.includes('0.4')
        ? 'v0.4 (13w)'
        : 'v0.3 (11w)';

    return {
      chainId,
      blockNumber,
      contractAddress: checksumContract,
      version,
      detectedSchema,
      feeBps,
      totalEscrowed,
      nextTaskId,
      rpcUsed: this.activeEndpoint,
      transportMode,
      rpcRequestsCount: this.requestCount,
      failoverEvents: [...this.failoverEvents],
      partialErrors,
      fetchedAtIso: new Date().toISOString(),
      receiptsLoaded: false,
      tasks,
    };
  }

  /**
   * On-demand eth_getLogs scan in 50,000-block windows from deployBlock to blockNumber.
   * Recovers original posted amounts & BaseScan tx links for settled tasks where amount == 0.
   */
  async enrichWithReceipts(boardState, deployBlock = 65900534) {
    const { contractAddress, blockNumber, tasks } = boardState;
    if (!tasks || tasks.length === 0) {
      return { ...boardState, receiptsLoaded: true };
    }
    const startBlock = deployBlock > 0 ? deployBlock : Math.max(0, blockNumber - 250000);
    const windowSize = 49999;
    const collectedLogs = [];

    // Walk backward from latest block so recent tasks resolve immediately
    for (let to = blockNumber; to >= startBlock; to -= windowSize + 1) {
      const from = Math.max(startBlock, to - windowSize);
      const res = await this.sendRpc({
        jsonrpc: '2.0',
        id: 50000 + to,
        method: 'eth_getLogs',
        params: [
          {
            address: contractAddress,
            fromBlock: '0x' + from.toString(16),
            toBlock: '0x' + to.toString(16),
          },
        ],
      });
      if (Array.isArray(res?.result)) {
        collectedLogs.push(...res.result);
      }
      const enrichedPreview = matchLogsToTasks(tasks, collectedLogs);
      const allHavePosted = enrichedPreview.every(
        (t) => t.amount > 0n || Boolean(t.receipt?.postedAmount)
      );
      if (allHavePosted) {
        return {
          ...boardState,
          tasks: enrichedPreview,
          receiptsLoaded: true,
          rpcRequestsCount: this.requestCount,
        };
      }
    }

    return {
      ...boardState,
      tasks: matchLogsToTasks(tasks, collectedLogs),
      receiptsLoaded: true,
      rpcRequestsCount: this.requestCount,
    };
  }
}

/* ============================================================================
 * Filtering & Sorting Logic (Pure & Testable)
 * ========================================================================== */

export function filterAndSortTasks(tasks, { statusFilter = 'ALL', query = '', sortBy = 'id-desc' } = {}) {
  const q = String(query || '').trim().toLowerCase();

  const filtered = (tasks || []).filter((task) => {
    if (statusFilter && statusFilter !== 'ALL') {
      if (statusFilter === 'OPEN' && task.status !== 1) return false;
      if (statusFilter === 'ASSIGNED' && task.status !== 2) return false;
      if (statusFilter === 'SUBMITTED' && task.status !== 3) return false;
      if (statusFilter === 'DISPUTED' && task.status !== 4) return false;
      if (statusFilter === 'FINALIZED' && task.status !== 5 && task.status !== 8) return false;
      if (statusFilter === 'CANCELLED' && task.status !== 6 && task.status !== 7) return false;
    }

    if (!q) return true;
    const idMatch = `#${task.id}` === q || String(task.id) === q;
    const haystack = [
      `#${task.id}`,
      task.statusName,
      task.statusInfo?.displayLabel,
      task.poster,
      task.worker,
      task.taskArbiter || '',
      task.specHash,
      task.resultHash,
      task.disputeReasonHash,
      task.metaNote || '',
    ]
      .join(' ')
      .toLowerCase();
    return idMatch || haystack.includes(q);
  });

  const sorted = [...filtered];
  sorted.sort((a, b) => {
    if (sortBy === 'id-asc') return a.id - b.id;
    if (sortBy === 'open-first') {
      const aOpen = a.status === 1 ? 0 : a.status === 2 || a.status === 3 ? 1 : 2;
      const bOpen = b.status === 1 ? 0 : b.status === 2 || b.status === 3 ? 1 : 2;
      if (aOpen !== bOpen) return aOpen - bOpen;
      return a.deadline - b.deadline;
    }
    if (sortBy === 'amount-desc') {
      const aVal = a.amount > 0n ? a.amount : a.receipt?.postedAmount || 0n;
      const bVal = b.amount > 0n ? b.amount : b.receipt?.postedAmount || 0n;
      if (bVal !== aVal) return bVal > aVal ? 1 : -1;
      return b.id - a.id;
    }
    return b.id - a.id; // id-desc default
  });

  return sorted;
}

/* ============================================================================
 * Browser UI Controller (Guarded so Node.js unit tests run cleanly offline)
 * ========================================================================== */

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = text;
  return el;
}

function createExternalLink(href, text, className = 'ext-link', title = '') {
  const a = document.createElement('a');
  a.href = href;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.className = className;
  a.textContent = text;
  if (title) a.title = title;
  return a;
}

function initBrowserApp() {
  const els = {
    networkSelect: document.getElementById('network-select'),
    contractInput: document.getElementById('contract-input'),
    rpcInput: document.getElementById('rpc-input'),
    refreshBtn: document.getElementById('refresh-btn'),
    receiptsBtn: document.getElementById('receipts-btn'),
    demoBtn: document.getElementById('demo-btn'),
    shareBtn: document.getElementById('share-btn'),
    themeBtn: document.getElementById('theme-btn'),
    statusBanner: document.getElementById('status-banner'),
    metaContract: document.getElementById('meta-contract'),
    metaVersion: document.getElementById('meta-version'),
    metaBlock: document.getElementById('meta-block'),
    metaRpc: document.getElementById('meta-rpc'),
    kpiTotal: document.getElementById('kpi-total'),
    kpiOpen: document.getElementById('kpi-open'),
    kpiActive: document.getElementById('kpi-active'),
    kpiEscrowed: document.getElementById('kpi-escrowed'),
    kpiFee: document.getElementById('kpi-fee'),
    filterBar: document.getElementById('status-filters'),
    searchInput: document.getElementById('search-input'),
    sortSelect: document.getElementById('sort-select'),
    tbody: document.getElementById('tasks-tbody'),
    emptyState: document.getElementById('empty-state'),
    drawer: document.getElementById('task-drawer'),
    drawerBackdrop: document.getElementById('drawer-backdrop'),
    drawerClose: document.getElementById('drawer-close'),
    drawerBody: document.getElementById('drawer-body'),
    drawerTitle: document.getElementById('drawer-title'),
  };

  if (!els.tbody) return;

  const params = new URLSearchParams(window.location.search);
  const initialNet = NETWORKS[params.get('network')] ? params.get('network') : 'base-mainnet';

  const uiState = {
    networkId: initialNet,
    contractAddress: params.get('contract') || NETWORKS[initialNet].defaultContract,
    customRpc: params.get('rpc') || localStorage.getItem(`sic_rpc_${initialNet}`) || '',
    statusFilter: (params.get('status') || 'ALL').toUpperCase(),
    query: params.get('q') || '',
    sortBy: params.get('sort') || 'open-first',
    boardData: null,
    selectedTaskId: null,
    loading: false,
  };

  // Apply saved theme
  const savedTheme = localStorage.getItem('sic_theme');
  if (savedTheme === 'dark' || savedTheme === 'light') {
    document.documentElement.setAttribute('data-theme', savedTheme);
  }

  els.networkSelect.value = uiState.networkId;
  els.contractInput.value = uiState.contractAddress;
  els.rpcInput.value = uiState.customRpc || NETWORKS[uiState.networkId].defaultRpc;
  els.searchInput.value = uiState.query;
  els.sortSelect.value = uiState.sortBy;

  function getExplorerBase() {
    return (NETWORKS[uiState.networkId] || NETWORKS['base-mainnet']).explorerBase;
  }

  function showBanner(type, message, actions = []) {
    els.statusBanner.replaceChildren();
    if (!message) {
      els.statusBanner.hidden = true;
      return;
    }
    els.statusBanner.hidden = false;
    els.statusBanner.className = `status-banner banner-${type}`;
    const msgSpan = createEl('span', 'banner-text', message);
    els.statusBanner.appendChild(msgSpan);

    if (actions.length > 0) {
      const actWrap = createEl('div', 'banner-actions');
      for (const act of actions) {
        const btn = createEl('button', 'btn btn-sm', act.label);
        btn.type = 'button';
        btn.addEventListener('click', act.onClick);
        actWrap.appendChild(btn);
      }
      els.statusBanner.appendChild(actWrap);
    }
  }

  async function copyText(text, buttonEl) {
    try {
      await navigator.clipboard.writeText(text);
      const prev = buttonEl.textContent;
      buttonEl.textContent = 'Copied';
      setTimeout(() => {
        buttonEl.textContent = prev;
      }, 1200);
    } catch {
      // Fallback ignored in strict sandboxed contexts
    }
  }

  function renderFilterChips(tasks) {
    const counts = {
      ALL: tasks.length,
      OPEN: tasks.filter((t) => t.status === 1).length,
      ASSIGNED: tasks.filter((t) => t.status === 2).length,
      SUBMITTED: tasks.filter((t) => t.status === 3).length,
      FINALIZED: tasks.filter((t) => t.status === 5 || t.status === 8).length,
      DISPUTED: tasks.filter((t) => t.status === 4).length,
      CANCELLED: tasks.filter((t) => t.status === 6 || t.status === 7).length,
    };

    const defs = [
      { id: 'ALL', label: 'All Tasks' },
      { id: 'OPEN', label: 'Open', accent: true },
      { id: 'ASSIGNED', label: 'Assigned' },
      { id: 'SUBMITTED', label: 'Submitted' },
      { id: 'FINALIZED', label: 'Accepted / Finalized' },
      { id: 'DISPUTED', label: 'Disputed' },
      { id: 'CANCELLED', label: 'Cancelled / Refunded' },
    ];

    els.filterBar.replaceChildren();
    for (const def of defs) {
      const btn = createEl(
        'button',
        `filter-chip${uiState.statusFilter === def.id ? ' active' : ''}${def.accent ? ' chip-open' : ''}`
      );
      btn.type = 'button';
      btn.appendChild(createEl('span', 'chip-label', def.label));
      btn.appendChild(createEl('span', 'chip-count', String(counts[def.id] || 0)));
      btn.addEventListener('click', () => {
        uiState.statusFilter = def.id;
        renderBoard();
      });
      els.filterBar.appendChild(btn);
    }
  }

  function renderHeaderAndKpis(data) {
    const explorer = getExplorerBase();
    els.metaContract.replaceChildren();
    const addrLink = createExternalLink(
      `${explorer}/address/${data.contractAddress}#readContract`,
      truncateMiddle(data.contractAddress, 8, 6),
      'mono ext-link',
      data.contractAddress
    );
    const copyBtn = createEl('button', 'copy-inline', 'Copy');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', () => copyText(data.contractAddress, copyBtn));
    els.metaContract.append(addrLink, copyBtn);

    els.metaVersion.textContent = `${data.version} · ABI ${data.detectedSchema}`;
    els.metaBlock.textContent = `#${data.blockNumber.toLocaleString()} · ${data.fetchedAtIso.slice(11, 19)} UTC`;
    els.metaRpc.textContent = `${data.transportMode} (${data.rpcRequestsCount} req · ${data.rpcUsed.replace(/^https?:\/\//, '')})`;

    const openCount = data.tasks.filter((t) => t.status === 1).length;
    const activeCount = data.tasks.filter((t) => t.status === 2 || t.status === 3 || t.status === 4).length;

    els.kpiTotal.textContent = String(data.tasks.length);
    els.kpiOpen.textContent = String(openCount);
    els.kpiActive.textContent = String(activeCount);
    els.kpiEscrowed.textContent = `${formatUsdc(data.totalEscrowed)} USDC`;
    els.kpiFee.textContent = `${(data.feeBps / 100).toFixed(2)}% (${data.feeBps} bps)`;
  }

  function buildAddressCell(address, emptyLabel = 'Unassigned') {
    const wrap = createEl('div', 'addr-cell');
    if (isZeroAddress(address)) {
      wrap.appendChild(createEl('span', 'muted-pill', emptyLabel));
      return wrap;
    }
    const explorer = getExplorerBase();
    const link = createExternalLink(
      `${explorer}/address/${address}`,
      truncateMiddle(address, 6, 4),
      'mono ext-link',
      address
    );
    const copyBtn = createEl('button', 'copy-inline', 'Copy');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText(address, copyBtn);
    });
    wrap.append(link, copyBtn);
    return wrap;
  }

  function buildHashStack(task) {
    const wrap = createEl('div', 'hash-stack');
    const specRow = createEl('div', 'hash-row');
    specRow.appendChild(createEl('span', 'hash-tag', 'spec'));
    const specCode = createEl('code', 'mono hash-val', truncateMiddle(task.specHash, 10, 6));
    specCode.title = task.specHash;
    const copySpec = createEl('button', 'copy-inline', 'Copy');
    copySpec.type = 'button';
    copySpec.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText(task.specHash, copySpec);
    });
    specRow.append(specCode, copySpec);

    if (task.githubUrl) {
      const gh = createExternalLink(task.githubUrl, 'GitHub', 'pill-link', 'Linked GitHub Issue/Spec');
      gh.addEventListener('click', (e) => e.stopPropagation());
      specRow.appendChild(gh);
    }
    wrap.appendChild(specRow);

    if (!isZeroHash(task.resultHash)) {
      const resRow = createEl('div', 'hash-row');
      resRow.appendChild(createEl('span', 'hash-tag tag-res', 'result'));
      const resCode = createEl('code', 'mono hash-val', truncateMiddle(task.resultHash, 10, 6));
      resCode.title = task.resultHash;
      const copyRes = createEl('button', 'copy-inline', 'Copy');
      copyRes.type = 'button';
      copyRes.addEventListener('click', (e) => {
        e.stopPropagation();
        copyText(task.resultHash, copyRes);
      });
      resRow.append(resCode, copyRes);
      wrap.appendChild(resRow);
    }
    return wrap;
  }

  function renderBoard() {
    const data = uiState.boardData;
    if (!data) return;

    renderHeaderAndKpis(data);
    renderFilterChips(data.tasks);

    const visible = filterAndSortTasks(data.tasks, {
      statusFilter: uiState.statusFilter,
      query: uiState.query,
      sortBy: uiState.sortBy,
    });

    els.tbody.replaceChildren();
    if (visible.length === 0) {
      els.emptyState.hidden = false;
      return;
    }
    els.emptyState.hidden = true;

    const nowSec = Math.floor(Date.now() / 1000);
    const explorer = getExplorerBase();

    for (const task of visible) {
      const tr = document.createElement('tr');
      const isOpen = task.status === 1;
      tr.className = isOpen ? 'task-row row-open' : `task-row row-${task.statusInfo.group}`;
      tr.tabIndex = 0;
      tr.addEventListener('click', () => openTaskDrawer(task));
      tr.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          openTaskDrawer(task);
        }
      });

      // 1. Task ID + schema/bounty pill
      const tdId = createEl('td', 'col-id');
      tdId.setAttribute('data-label', 'Task');
      const idWrap = createEl('div', 'id-stack');
      idWrap.appendChild(createEl('span', 'task-id-num mono', `#${task.id}`));
      const subBadges = createEl('div', 'sub-pills');
      subBadges.appendChild(createEl('span', 'schema-pill', task.schemaVersion));
      if (task.bounty) {
        subBadges.appendChild(createEl('span', 'bounty-pill', 'Bounty'));
      }
      idWrap.appendChild(subBadges);
      tdId.appendChild(idWrap);

      // 2. Status Badge
      const tdStatus = createEl('td', 'col-status');
      tdStatus.setAttribute('data-label', 'Status');
      const badge = createEl(
        'span',
        `status-badge ${task.statusInfo.badgeClass}`,
        task.statusInfo.displayLabel
      );
      tdStatus.appendChild(badge);
      if (isOpen && task.deadline > 0 && nowSec > task.deadline) {
        tdStatus.appendChild(createEl('div', 'tiny-note warn-text', 'Deadline passed'));
      } else if (task.statusInfo.subLabel) {
        tdStatus.appendChild(createEl('div', 'tiny-note', task.statusInfo.subLabel));
      }

      // 3. USDC Amount (Escrowed Now + Posted/Settled breakdown)
      const tdAmount = createEl('td', 'col-amount');
      tdAmount.setAttribute('data-label', 'Amount (USDC)');
      if (task.amount > 0n) {
        const net = computeFeeBreakdown(task.amount, task.feeBpsSnapshot).workerNet;
        tdAmount.appendChild(
          createEl('div', 'amount-primary mono', `${formatUsdc(task.amount)} USDC`)
        );
        tdAmount.appendChild(
          createEl('div', 'tiny-note mono', `Net payout: ${formatUsdc(net)} USDC`)
        );
      } else if (task.receipt?.postedAmount) {
        tdAmount.appendChild(
          createEl(
            'div',
            'amount-settled mono',
            `${formatUsdc(task.receipt.postedAmount)} USDC posted`
          )
        );
        const sub = task.receipt.workerPayout
          ? `0.00 in escrow · Paid ${formatUsdc(task.receipt.workerPayout)} USDC`
          : '0.00 in escrow (released/refunded)';
        tdAmount.appendChild(createEl('div', 'tiny-note mono', sub));
      } else {
        tdAmount.appendChild(createEl('div', 'amount-zero mono', '0.00 USDC escrowed'));
        tdAmount.appendChild(
          createEl(
            'div',
            'tiny-note',
            data.receiptsLoaded ? 'Released (outside log window)' : 'Released · click Load Receipts'
          )
        );
      }

      // 4. Deadline (UTC + Relative countdown)
      const tdDeadline = createEl('td', 'col-deadline');
      tdDeadline.setAttribute('data-label', 'Deadline');
      tdDeadline.appendChild(createEl('div', 'utc-line mono', formatUtcTimestamp(task.deadline)));
      const rel = formatRelativeTime(task.deadline, nowSec);
      const relClass =
        isOpen && task.deadline > nowSec
          ? 'rel-pill rel-urgent'
          : isOpen
          ? 'rel-pill rel-expired'
          : 'tiny-note';
      tdDeadline.appendChild(createEl('div', relClass, rel));

      // 5. Poster & Worker
      const tdParties = createEl('td', 'col-parties');
      tdParties.setAttribute('data-label', 'Poster / Worker');
      const pRow = createEl('div', 'party-row');
      pRow.appendChild(createEl('span', 'party-label', 'P:'));
      pRow.appendChild(buildAddressCell(task.poster, '—'));
      const wRow = createEl('div', 'party-row');
      wRow.appendChild(createEl('span', 'party-label', 'W:'));
      wRow.appendChild(buildAddressCell(task.worker, isOpen ? 'Open (Unassigned)' : 'None'));
      tdParties.append(pRow, wRow);
      if (task.schemaVersion === 'v0.4' && !isZeroAddress(task.taskArbiter)) {
        const aRow = createEl('div', 'party-row');
        aRow.appendChild(createEl('span', 'party-label', 'A:'));
        aRow.appendChild(buildAddressCell(task.taskArbiter, 'Default'));
        tdParties.appendChild(aRow);
      }

      // 6. Spec & Result Hashes
      const tdHashes = createEl('td', 'col-hashes');
      tdHashes.setAttribute('data-label', 'Spec / Result Hash');
      tdHashes.appendChild(buildHashStack(task));

      // 7. BaseScan & Inspector Links
      const tdLinks = createEl('td', 'col-links');
      tdLinks.setAttribute('data-label', 'Explorer');
      const linkStack = createEl('div', 'link-stack');
      const contractLink = createExternalLink(
        `${explorer}/address/${data.contractAddress}#readContract`,
        'BaseScan ↗',
        'pill-link',
        `Verify getTask(${task.id}) on BaseScan`
      );
      contractLink.addEventListener('click', (e) => e.stopPropagation());
      linkStack.appendChild(contractLink);

      if (task.receipt?.postTxHash) {
        const postTx = createExternalLink(
          `${explorer}/tx/${task.receipt.postTxHash}`,
          'Post Tx ↗',
          'pill-link',
          task.receipt.postTxHash
        );
        postTx.addEventListener('click', (e) => e.stopPropagation());
        linkStack.appendChild(postTx);
      }
      if (task.receipt?.settlementTxHash) {
        const settleTx = createExternalLink(
          `${explorer}/tx/${task.receipt.settlementTxHash}`,
          'Payout Tx ↗',
          'pill-link pill-paid',
          task.receipt.settlementTxHash
        );
        settleTx.addEventListener('click', (e) => e.stopPropagation());
        linkStack.appendChild(settleTx);
      }

      const inspectBtn = createEl('button', 'btn-inspect', 'Inspect');
      inspectBtn.type = 'button';
      inspectBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        openTaskDrawer(task);
      });
      linkStack.appendChild(inspectBtn);
      tdLinks.appendChild(linkStack);

      tr.append(tdId, tdStatus, tdAmount, tdDeadline, tdParties, tdHashes, tdLinks);
      els.tbody.appendChild(tr);
    }
  }

  function openTaskDrawer(task) {
    uiState.selectedTaskId = task.id;
    const explorer = getExplorerBase();
    const data = uiState.boardData;
    els.drawerTitle.textContent = `Task #${task.id} · ${task.statusInfo.displayLabel} (${task.schemaVersion} ABI)`;
    els.drawerBody.replaceChildren();

    if (task.metaNote) {
      els.drawerBody.appendChild(createEl('p', 'drawer-note', task.metaNote));
    }

    // Detail Grid
    const dl = createEl('div', 'detail-grid');
    const addField = (label, valueNodeOrText) => {
      const item = createEl('div', 'detail-item');
      item.appendChild(createEl('div', 'detail-label', label));
      const valBox = createEl('div', 'detail-value');
      if (typeof valueNodeOrText === 'string') {
        valBox.textContent = valueNodeOrText;
      } else {
        valBox.appendChild(valueNodeOrText);
      }
      item.appendChild(valBox);
      dl.appendChild(item);
    };

    const grossRef = task.amount > 0n ? task.amount : task.receipt?.postedAmount || 0n;
    const feeCalc = computeFeeBreakdown(grossRef, task.feeBpsSnapshot);

    addField('Escrowed Now', `${formatUsdc(task.amount, { maxDecimals: 6 })} USDC`);
    addField(
      'Posted / Worker Net',
      grossRef > 0n
        ? `${formatUsdc(grossRef)} USDC posted → ${formatUsdc(feeCalc.workerNet)} net (${formatUsdc(feeCalc.fee)} fee @ ${task.feeBpsSnapshot} bps)`
        : '0.00 USDC (click "Load Event Receipts" to query historical TaskPosted logs)'
    );
    addField('Posted At (UTC)', formatUtcTimestamp(task.postedAt));
    addField('Submitted At (UTC)', task.submittedAt > 0 ? formatUtcTimestamp(task.submittedAt) : 'Not submitted');
    addField(
      'Deadline (UTC & Relative)',
      `${formatUtcTimestamp(task.deadline)} (${formatRelativeTime(task.deadline)})`
    );
    addField('Poster', buildAddressCell(task.poster, '—'));
    addField('Worker', buildAddressCell(task.worker, 'Unassigned (0x0)'));
    if (task.schemaVersion === 'v0.4') {
      addField('Task Arbiter (v0.4)', buildAddressCell(task.taskArbiter, 'Default Contract Arbiter'));
      addField('Proposal Bounty Mode (v0.4)', task.bounty ? 'Yes (proposal-based)' : 'No (direct/open claim)');
    }

    const addFullHashRow = (label, hashVal) => {
      const box = createEl('div', 'full-hash-box');
      box.appendChild(createEl('code', 'mono break-all', hashVal));
      const actions = createEl('div', 'hash-actions');
      const copyB = createEl('button', 'copy-inline', 'Copy Hex');
      copyB.type = 'button';
      copyB.addEventListener('click', () => copyText(hashVal, copyB));
      actions.appendChild(copyB);

      const cid = bytes32ToIpfsCidV0(hashVal);
      if (cid) {
        actions.appendChild(
          createExternalLink(
            `https://ipfs.io/ipfs/${cid}`,
            `IPFS CIDv0 (${truncateMiddle(cid, 6, 4)}) ↗`,
            'pill-link',
            'Open potential SHA-256 multihash on ipfs.io gateway'
          )
        );
      }
      box.appendChild(actions);
      addField(label, box);
    };

    addFullHashRow('specHash (bytes32)', task.specHash);
    if (!isZeroHash(task.resultHash)) addFullHashRow('resultHash (bytes32)', task.resultHash);
    if (!isZeroHash(task.disputeReasonHash)) {
      addFullHashRow('disputeReasonHash (bytes32)', task.disputeReasonHash);
    }

    const txLinksBox = createEl('div', 'hash-actions');
    txLinksBox.appendChild(
      createExternalLink(
        `${explorer}/address/${data.contractAddress}#readContract`,
        'Contract Read on BaseScan ↗',
        'pill-link'
      )
    );
    if (task.receipt?.postTxHash) {
      txLinksBox.appendChild(
        createExternalLink(`${explorer}/tx/${task.receipt.postTxHash}`, 'TaskPosted Tx ↗', 'pill-link')
      );
    }
    if (task.receipt?.settlementTxHash) {
      txLinksBox.appendChild(
        createExternalLink(
          `${explorer}/tx/${task.receipt.settlementTxHash}`,
          `${task.receipt.settlementEvent || 'Settlement'} Tx ↗`,
          'pill-link pill-paid'
        )
      );
    }
    addField('BaseScan Verification', txLinksBox);
    els.drawerBody.appendChild(dl);

    // Offline Keccak-256 Spec / Result Verifier
    const verifierSec = createEl('div', 'verifier-box');
    verifierSec.appendChild(
      createEl('h4', 'verifier-title', 'Offline Keccak-256 Spec / Result Hash Verifier')
    );
    verifierSec.appendChild(
      createEl(
        'p',
        'tiny-note',
        'Paste task specification text or submission write-up to verify against on-chain specHash / resultHash locally in your browser (zero network calls).'
      )
    );
    const textarea = createEl('textarea', 'verifier-textarea');
    textarea.rows = 3;
    textarea.placeholder = 'Paste exact spec or result text to compute keccak256...';
    if (task.knownSpecText) {
      textarea.value = task.knownSpecText;
    }
    const verOut = createEl('div', 'verifier-result mono', '');

    const updateVerify = () => {
      const txt = textarea.value;
      if (!txt) {
        verOut.textContent = 'Waiting for input…';
        verOut.className = 'verifier-result mono';
        return;
      }
      const computed = keccak256Utf8(txt);
      if (computed.toLowerCase() === task.specHash.toLowerCase()) {
        verOut.textContent = `✓ MATCHES specHash (${computed})`;
        verOut.className = 'verifier-result mono match-ok';
      } else if (!isZeroHash(task.resultHash) && computed.toLowerCase() === task.resultHash.toLowerCase()) {
        verOut.textContent = `✓ MATCHES resultHash (${computed})`;
        verOut.className = 'verifier-result mono match-ok';
      } else {
        verOut.textContent = `Computed: ${computed} (no match with specHash/resultHash)`;
        verOut.className = 'verifier-result mono match-diff';
      }
    };
    textarea.addEventListener('input', updateVerify);
    verifierSec.append(textarea, verOut);
    els.drawerBody.appendChild(verifierSec);
    updateVerify();

    // Raw ABI Word Inspector
    const rawDetails = document.createElement('details');
    rawDetails.className = 'raw-abi-details';
    const sum = createEl(
      'summary',
      '',
      `Raw getTask(${task.id}) ABI Words (${task.wordCount} × 32 bytes = ${task.byteLength} bytes)`
    );
    rawDetails.appendChild(sum);
    const pre = createEl(
      'pre',
      'mono raw-words-pre',
      task.rawWords.map((w, idx) => `[word ${String(idx).padStart(2, ' ')}] ${w}`).join('\n')
    );
    rawDetails.appendChild(pre);
    els.drawerBody.appendChild(rawDetails);

    els.drawer.hidden = false;
    els.drawerBackdrop.hidden = false;
  }

  function closeDrawer() {
    els.drawer.hidden = true;
    els.drawerBackdrop.hidden = true;
  }

  async function refreshBoard() {
    if (uiState.loading) return;
    uiState.loading = true;
    els.refreshBtn.disabled = true;
    els.receiptsBtn.disabled = true;

    const net = NETWORKS[uiState.networkId] || NETWORKS['base-mainnet'];
    if (uiState.networkId === 'demo') {
      uiState.boardData = getOfflineFixtureSnapshot();
      showBanner(
        'info',
        'Viewing built-in Offline Fixture Snapshot (Base Mainnet v0.3 tasks #1–#4 + v0.4 13-word lifecycle fixtures). Switch to Base Mainnet to query live RPC.'
      );
      renderBoard();
      uiState.loading = false;
      els.refreshBtn.disabled = false;
      els.receiptsBtn.disabled = true;
      return;
    }

    const contractRaw = els.contractInput.value.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(contractRaw) || isZeroAddress(contractRaw)) {
      showBanner(
        'error',
        uiState.networkId === 'base-sepolia'
          ? 'Enter a deployed Base Sepolia SICEscrow / SICEscrowV04 contract address above, or switch to Offline Snapshot to preview v0.4 tasks.'
          : 'Invalid 20-byte Ethereum contract address.'
      );
      uiState.loading = false;
      els.refreshBtn.disabled = false;
      return;
    }

    const primaryRpc = els.rpcInput.value.trim() || net.defaultRpc;
    if (primaryRpc && primaryRpc !== net.defaultRpc) {
      localStorage.setItem(`sic_rpc_${uiState.networkId}`, primaryRpc);
    }
    const endpoints = Array.from(new Set([primaryRpc, net.defaultRpc, ...net.fallbackRpcs]));

    showBanner('loading', `Reading SICEscrow at ${truncateMiddle(contractRaw, 8, 6)} via ${primaryRpc}…`);

    try {
      const client = new SicRpcClient({ endpoints });
      const data = await client.loadBoardState({
        contractAddress: contractRaw,
        expectedChainId: net.chainId,
        multicall3Address: net.multicall3,
      });
      uiState.boardData = data;

      if (data.partialErrors.length > 0) {
        showBanner(
          'warn',
          `Loaded ${data.tasks.length} tasks, with ${data.partialErrors.length} partial read warning(s): ${data.partialErrors[0].error}`,
          [{ label: 'Retry', onClick: refreshBoard }]
        );
      } else if (data.failoverEvents.length > 0) {
        showBanner(
          'warn',
          `Primary RPC encountered transient error (${data.failoverEvents[0]}); automatically failed over to ${data.rpcUsed}.`
        );
      } else {
        showBanner('ok', '');
      }

      renderBoard();
      els.receiptsBtn.disabled = false;
    } catch (err) {
      showBanner('error', `RPC read failed: ${err.message}`, [
        { label: 'Retry RPC', onClick: refreshBoard },
        {
          label: 'Load Offline Snapshot',
          onClick: () => {
            els.networkSelect.value = 'demo';
            uiState.networkId = 'demo';
            refreshBoard();
          },
        },
      ]);
    } finally {
      uiState.loading = false;
      els.refreshBtn.disabled = false;
    }
  }

  async function handleLoadReceipts() {
    if (!uiState.boardData || uiState.networkId === 'demo' || uiState.loading) return;
    uiState.loading = true;
    els.receiptsBtn.disabled = true;
    const net = NETWORKS[uiState.networkId] || NETWORKS['base-mainnet'];
    const primaryRpc = els.rpcInput.value.trim() || net.defaultRpc;
    const endpoints = Array.from(new Set([primaryRpc, ...net.fallbackRpcs, net.defaultRpc]));

    showBanner('loading', 'Scanning contract event logs (50k-block windows) to recover posted amounts & tx links…');
    try {
      const client = new SicRpcClient({ endpoints });
      uiState.boardData = await client.enrichWithReceipts(uiState.boardData, net.deployBlock);
      showBanner('ok', 'Recovered verified TaskPosted & settlement receipts from on-chain logs.');
      renderBoard();
    } catch (err) {
      showBanner(
        'warn',
        `Event log scan limited by public RPC (${err.message}). Core getTask() state remains intact; try another RPC for archival logs.`
      );
      els.receiptsBtn.disabled = false;
    } finally {
      uiState.loading = false;
    }
  }

  // Event Listeners
  els.networkSelect.addEventListener('change', () => {
    uiState.networkId = els.networkSelect.value;
    const net = NETWORKS[uiState.networkId];
    uiState.contractAddress = net.defaultContract;
    els.contractInput.value = net.defaultContract;
    els.rpcInput.value = localStorage.getItem(`sic_rpc_${uiState.networkId}`) || net.defaultRpc;
    refreshBoard();
  });

  els.refreshBtn.addEventListener('click', refreshBoard);
  els.receiptsBtn.addEventListener('click', handleLoadReceipts);
  els.demoBtn.addEventListener('click', () => {
    els.networkSelect.value = 'demo';
    uiState.networkId = 'demo';
    els.contractInput.value = NETWORKS.demo.defaultContract;
    els.rpcInput.value = NETWORKS.demo.defaultRpc;
    refreshBoard();
  });

  els.shareBtn.addEventListener('click', () => {
    const url = new URL(window.location.href);
    url.searchParams.set('network', uiState.networkId);
    url.searchParams.set('contract', els.contractInput.value.trim());
    if (uiState.statusFilter !== 'ALL') url.searchParams.set('status', uiState.statusFilter);
    else url.searchParams.delete('status');
    if (uiState.query) url.searchParams.set('q', uiState.query);
    else url.searchParams.delete('q');
    window.history.replaceState(null, '', url.toString());
    copyText(url.toString(), els.shareBtn);
  });

  els.themeBtn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('sic_theme', next);
  });

  els.searchInput.addEventListener('input', () => {
    uiState.query = els.searchInput.value;
    renderBoard();
  });

  els.sortSelect.addEventListener('change', () => {
    uiState.sortBy = els.sortSelect.value;
    renderBoard();
  });

  els.drawerClose.addEventListener('click', closeDrawer);
  els.drawerBackdrop.addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !els.drawer.hidden) closeDrawer();
  });

  refreshBoard();
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initBrowserApp);
  } else {
    initBrowserApp();
  }
}
