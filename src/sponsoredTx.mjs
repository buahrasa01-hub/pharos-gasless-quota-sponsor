// Sponsored transaction (type 0x53) codec for Pharos.
//
// Wire format (EIP-2718 envelope, exactly 14 RLP fields):
//   0x53 || rlp([
//     chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit,
//     to, value, data, access_list, payer, payer_data, y_parity, r, s
//   ])
// The sender is NOT a field; it is recovered from (y_parity, r, s) over
//   sender_digest = keccak256(0x53 || rlp([chain_id, nonce,
//     max_priority_fee_per_gas, max_fee_per_gas, gas_limit,
//     to, value, data, access_list, payer, payer_data]))
// An empty-code (EOA) payer authorises with payer_data = r || s || y_parity
// (65 bytes) over
//   payer_digest = keccak256(0x53 || 0x00 || rlp([chain_id, sender, nonce,
//     max_priority_fee_per_gas, max_fee_per_gas, gas_limit]))
// Note the payer digest does NOT bind to/value/data/access_list, while the
// sender digest binds everything including payer and payer_data. A contract
// payer instead receives payer_data verbatim as PaymentContext.payerData in
// a willPay(ctx) call (selector 0x1e0cf379) made with the sender as caller.
//
// Signing helpers accept an ethers Wallet / SigningKey-like object supplied
// by the caller. This module never reads, stores, or logs key material.
import { ethers } from "./ethers.mjs";

export const TX_TYPE = 0x53;
export const PAYER_AUTHORIZATION_MAGIC = 0x00;
export const ATLANTIC_CHAIN_ID = 688689n;
export const ATLANTIC_RPC = "https://atlantic.dplabs-internal.com";
export const SPONSOR_REGISTRY = "0x6971878d08a820dcd2ac83a879752788ade4f6c5";

export const WILL_PAY_SELECTOR = "0x1e0cf379";
export const SUPPORTS_INTERFACE_SELECTOR = "0x01ffc9a7";
export const ERC165_INTERFACE_ID = "0x01ffc9a7";
export const ERC165_INVALID_ID = "0xffffffff";
export const SPONSOR_INTERFACE_ID = "0x1e0cf379";
export const REGISTRY_LOCK_SELECTOR = "0xf83d08ba"; // lock()
export const REGISTRY_LOCK_FOR_SELECTOR = "0xe6b512d4"; // lockFor(address)

const UINT64_MAX = (1n << 64n) - 1n;
const UINT256_MAX = (1n << 256n) - 1n;
// secp256k1 group order; valid signatures need 0 < r,s < n and s <= n/2.
const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export class SponsoredTxError extends Error {
  constructor(message) {
    super(message);
    this.name = "SponsoredTxError";
  }
}

function fail(message) {
  throw new SponsoredTxError(message);
}

// ---------------------------------------------------------------------------
// Scalar / bytes normalisation
// ---------------------------------------------------------------------------

export function toBigInt(value, field) {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      fail(`${field}: unsafe or negative number ${value}`);
    }
    return BigInt(value);
  }
  if (typeof value === "string" && value.length > 0) {
    try {
      return BigInt(value);
    } catch {
      fail(`${field}: not an integer: ${value}`);
    }
  }
  fail(`${field}: expected bigint/number/string, got ${typeof value}`);
}

function uint64Field(value, field) {
  const v = toBigInt(value, field);
  if (v < 0n || v > UINT64_MAX) fail(`${field}: out of uint64 range: ${v}`);
  return v;
}

function uint256Field(value, field) {
  const v = toBigInt(value, field);
  if (v < 0n || v > UINT256_MAX) fail(`${field}: out of uint256 range: ${v}`);
  return v;
}

/** Minimal big-endian hex for an RLP scalar; 0 encodes as empty ("0x"). */
function scalarHex(value) {
  if (value === 0n) return "0x";
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = "0" + hex;
  return "0x" + hex;
}

export function normalizeBytes(value, field) {
  if (value === undefined || value === null) return "0x";
  if (value instanceof Uint8Array) return ethers.hexlify(value).toLowerCase();
  if (typeof value === "string") {
    if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(value)) {
      fail(`${field}: expected even-length 0x hex bytes, got ${value}`);
    }
    return value.toLowerCase();
  }
  fail(`${field}: expected hex string or Uint8Array`);
}

export function normalizeAddress(value, field, { allowEmpty = false } = {}) {
  if (allowEmpty && (value === "" || value === "0x" || value == null)) {
    return "0x";
  }
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value)) {
    fail(`${field}: expected 20-byte address, got ${value}`);
  }
  return value.toLowerCase();
}

function normalizeAccessList(value) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) fail("accessList: expected array");
  return value.map((entry, i) => {
    // Accept [address, [keys]] or {address, storageKeys}.
    const address = Array.isArray(entry) ? entry[0] : entry?.address;
    const keys = Array.isArray(entry) ? entry[1] : entry?.storageKeys;
    if (!Array.isArray(keys)) fail(`accessList[${i}]: storageKeys must be an array`);
    return [
      normalizeAddress(address, `accessList[${i}].address`),
      keys.map((key, j) => {
        const k = normalizeBytes(key, `accessList[${i}].storageKeys[${j}]`);
        if (ethers.getBytes(k).length !== 32) {
          fail(`accessList[${i}].storageKeys[${j}]: expected 32 bytes`);
        }
        return k;
      }),
    ];
  });
}

/**
 * Normalise + validate the unsigned fields of a sponsored transaction.
 * Throws SponsoredTxError on any boundary violation.
 */
export function normalizeTx(input) {
  if (input === null || typeof input !== "object") fail("tx: expected object");
  const tx = {
    chainId: uint64Field(input.chainId, "chainId"),
    nonce: uint64Field(input.nonce, "nonce"),
    maxPriorityFeePerGas: uint64Field(
      input.maxPriorityFeePerGas,
      "maxPriorityFeePerGas",
    ),
    maxFeePerGas: uint64Field(input.maxFeePerGas, "maxFeePerGas"),
    gasLimit: uint64Field(input.gasLimit, "gasLimit"),
    to: normalizeAddress(input.to ?? "0x", "to", { allowEmpty: true }),
    value: uint256Field(input.value ?? 0n, "value"),
    data: normalizeBytes(input.data ?? "0x", "data"),
    accessList: normalizeAccessList(input.accessList),
    payer: normalizeAddress(input.payer, "payer"),
    payerData: normalizeBytes(input.payerData ?? "0x", "payerData"),
  };
  if (tx.payer === "0x0000000000000000000000000000000000000000") {
    fail("payer: must not be the zero address");
  }
  validateTxFields(tx);
  return tx;
}

/** Fee/gas inequalities from the specification's validity rules. */
export function validateTxFields(tx) {
  if (tx.maxFeePerGas < tx.maxPriorityFeePerGas) {
    fail(
      `maxFeePerGas (${tx.maxFeePerGas}) < maxPriorityFeePerGas (${tx.maxPriorityFeePerGas})`,
    );
  }
  if (tx.gasLimit === 0n) fail("gasLimit: must be > 0");
  return tx;
}

function unsignedFields(tx) {
  return [
    scalarHex(tx.chainId),
    scalarHex(tx.nonce),
    scalarHex(tx.maxPriorityFeePerGas),
    scalarHex(tx.maxFeePerGas),
    scalarHex(tx.gasLimit),
    tx.to,
    scalarHex(tx.value),
    tx.data,
    tx.accessList,
    tx.payer,
    tx.payerData,
  ];
}

// ---------------------------------------------------------------------------
// Digests
// ---------------------------------------------------------------------------

export function senderDigest(input) {
  const tx = normalizeTx(input);
  const preimage = ethers.concat(["0x53", ethers.encodeRlp(unsignedFields(tx))]);
  return ethers.keccak256(preimage).toLowerCase();
}

export function payerDigest(input) {
  const chainId = uint64Field(input.chainId, "chainId");
  const sender = normalizeAddress(input.sender, "sender");
  const nonce = uint64Field(input.nonce, "nonce");
  const maxPriorityFeePerGas = uint64Field(
    input.maxPriorityFeePerGas,
    "maxPriorityFeePerGas",
  );
  const maxFeePerGas = uint64Field(input.maxFeePerGas, "maxFeePerGas");
  const gasLimit = uint64Field(input.gasLimit, "gasLimit");
  const preimage = ethers.concat([
    "0x5300", // TX_TYPE || PAYER_AUTHORIZATION_MAGIC
    ethers.encodeRlp([
      scalarHex(chainId),
      sender,
      scalarHex(nonce),
      scalarHex(maxPriorityFeePerGas),
      scalarHex(maxFeePerGas),
      scalarHex(gasLimit),
    ]),
  ]);
  return ethers.keccak256(preimage).toLowerCase();
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

function checkSignatureParts(r, s, yParity, what) {
  if (yParity !== 0 && yParity !== 1) fail(`${what}: yParity must be 0 or 1`);
  if (r <= 0n || r >= SECP256K1_N) fail(`${what}: r out of range`);
  if (s <= 0n || s >= SECP256K1_N) fail(`${what}: s out of range`);
  if (s > SECP256K1_N / 2n) fail(`${what}: s must be in the lower half (EIP-2)`);
  return { r, s, yParity };
}

function signatureParts(sig, what) {
  if (sig === null || typeof sig !== "object") fail(`${what}: expected signature object`);
  const r = toBigInt(sig.r, `${what}.r`);
  const s = toBigInt(sig.s, `${what}.s`);
  let yParity = sig.yParity;
  if (yParity === undefined && sig.v !== undefined) {
    const v = Number(sig.v);
    yParity = v >= 27 ? v - 27 : v;
  }
  return checkSignatureParts(r, s, Number(yParity), what);
}

/** Parse an EOA payer's 65-byte payer_data: r || s || y_parity. */
export function parsePayerData(payerData) {
  const bytes = ethers.getBytes(normalizeBytes(payerData, "payerData"));
  if (bytes.length !== 65) {
    fail(`payerData: EOA payer signature must be exactly 65 bytes, got ${bytes.length}`);
  }
  const r = BigInt(ethers.hexlify(bytes.slice(0, 32)));
  const s = BigInt(ethers.hexlify(bytes.slice(32, 64)));
  return checkSignatureParts(r, s, bytes[64], "payerData");
}

export function formatPayerData(sig) {
  const { r, s, yParity } = signatureParts(sig, "payer signature");
  return ethers
    .concat([
      ethers.toBeHex(r, 32),
      ethers.toBeHex(s, 32),
      yParity === 1 ? "0x01" : "0x00",
    ])
    .toLowerCase();
}

function signDigest(signer, digest, what) {
  // Accept an ethers Wallet, a SigningKey, or any {signingKey:{sign}} /
  // {sign} shaped object. The caller owns the key; nothing is persisted.
  const key = signer?.signingKey ?? signer;
  if (!key || typeof key.sign !== "function") {
    fail(`${what}: signer must be an ethers Wallet or SigningKey`);
  }
  const sig = key.sign(digest);
  return signatureParts(
    { r: sig.r, s: sig.s, yParity: sig.yParity ?? sig.v },
    what,
  );
}

/**
 * Produce the 65-byte payer_data for an empty-code payer. `sender` must be
 * known up front because the payer digest binds it; the sender then signs
 * over the resulting payer_data.
 */
export function signPayerData(input, sender, payerSigner) {
  const tx = normalizeTx({ ...input, payerData: "0x" });
  const digest = payerDigest({ ...tx, sender });
  return formatPayerData(signDigest(payerSigner, digest, "payer signature"));
}

export function recoverSender(input, signature) {
  const tx = normalizeTx(input);
  const { r, s, yParity } = signatureParts(signature, "sender signature");
  const address = ethers.recoverAddress(senderDigest(tx), {
    r: ethers.toBeHex(r, 32),
    s: ethers.toBeHex(s, 32),
    yParity,
  });
  return address.toLowerCase();
}

export function recoverPayer(input, sender) {
  const tx = normalizeTx(input);
  const { r, s, yParity } = parsePayerData(tx.payerData);
  const address = ethers.recoverAddress(payerDigest({ ...tx, sender }), {
    r: ethers.toBeHex(r, 32),
    s: ethers.toBeHex(s, 32),
    yParity,
  });
  return address.toLowerCase();
}

/** True iff payer_data is a valid EOA payer signature by tx.payer. */
export function verifyPayerData(input, sender) {
  const tx = normalizeTx(input);
  return recoverPayer(tx, sender) === tx.payer;
}

// ---------------------------------------------------------------------------
// Encode / decode the signed envelope
// ---------------------------------------------------------------------------

export function encodeSignedTx(input, signature) {
  const tx = normalizeTx(input);
  const { r, s, yParity } = signatureParts(signature, "sender signature");
  const fields = [
    ...unsignedFields(tx),
    scalarHex(BigInt(yParity)),
    scalarHex(r),
    scalarHex(s),
  ];
  return ethers.concat(["0x53", ethers.encodeRlp(fields)]).toLowerCase();
}

/** Sign as sender and return { raw, hash, sender, signature }. */
export function signSenderTx(input, senderSigner) {
  const tx = normalizeTx(input);
  const signature = signDigest(senderSigner, senderDigest(tx), "sender signature");
  const raw = encodeSignedTx(tx, signature);
  return {
    raw,
    hash: txHash(raw),
    sender: recoverSender(tx, signature),
    signature,
  };
}

export function txHash(raw) {
  const bytes = ethers.getBytes(normalizeBytes(raw, "raw"));
  if (bytes.length === 0 || bytes[0] !== TX_TYPE) {
    fail("raw: expected 0x53 sponsored-transaction envelope");
  }
  return ethers.keccak256(bytes).toLowerCase();
}

function decodeScalar(hex, field, maxBytes) {
  const bytes = ethers.getBytes(hex);
  if (bytes.length > maxBytes) {
    fail(`${field}: ${bytes.length} bytes exceeds ${maxBytes}-byte bound`);
  }
  if (bytes.length > 0 && bytes[0] === 0) {
    fail(`${field}: non-canonical RLP scalar (leading zero byte)`);
  }
  return bytes.length === 0 ? 0n : BigInt(hex);
}

/**
 * Decode a signed 0x53 envelope. Structural checks are strict: exactly 14
 * fields, uint64 bounds, canonical scalars, non-zero 20-byte payer,
 * y_parity in {0,1}, low-s signature. Fee inequality is checked too.
 */
export function decodeSignedTx(raw) {
  const bytes = ethers.getBytes(normalizeBytes(raw, "raw"));
  if (bytes.length < 2 || bytes[0] !== TX_TYPE) {
    fail("raw: expected 0x53 sponsored-transaction envelope");
  }
  let fields;
  try {
    fields = ethers.decodeRlp(ethers.hexlify(bytes.slice(1)));
  } catch (err) {
    fail(`raw: RLP decode failed: ${err.message}`);
  }
  if (!Array.isArray(fields) || fields.length !== 14) {
    fail(
      `raw: expected exactly 14 fields, got ${Array.isArray(fields) ? fields.length : "non-list"}`,
    );
  }
  const [
    chainIdHex, nonceHex, priorityHex, maxFeeHex, gasLimitHex,
    toHex, valueHex, dataHex, accessListRaw, payerHex, payerDataHex,
    yParityHex, rHex, sHex,
  ] = fields;
  for (const [name, v] of Object.entries({
    chainId: chainIdHex, nonce: nonceHex, to: toHex, value: valueHex,
    data: dataHex, payer: payerHex, payerData: payerDataHex,
    yParity: yParityHex, r: rHex, s: sHex,
  })) {
    if (typeof v !== "string") fail(`raw: field ${name} must be a byte string`);
  }
  if (!Array.isArray(accessListRaw)) fail("raw: accessList must be a list");

  const toBytes = ethers.getBytes(toHex);
  if (toBytes.length !== 0 && toBytes.length !== 20) {
    fail(`to: expected empty or 20 bytes, got ${toBytes.length}`);
  }
  const payerBytes = ethers.getBytes(payerHex);
  if (payerBytes.length !== 20) {
    fail(`payer: expected exactly 20 bytes, got ${payerBytes.length}`);
  }

  const tx = normalizeTx({
    chainId: decodeScalar(chainIdHex, "chainId", 8),
    nonce: decodeScalar(nonceHex, "nonce", 8),
    maxPriorityFeePerGas: decodeScalar(priorityHex, "maxPriorityFeePerGas", 8),
    maxFeePerGas: decodeScalar(maxFeeHex, "maxFeePerGas", 8),
    gasLimit: decodeScalar(gasLimitHex, "gasLimit", 8),
    to: toHex,
    value: decodeScalar(valueHex, "value", 32),
    data: dataHex,
    accessList: accessListRaw.map((entry, i) => {
      if (!Array.isArray(entry) || entry.length !== 2 || !Array.isArray(entry[1])) {
        fail(`accessList[${i}]: expected [address, [storageKeys]]`);
      }
      return [entry[0], entry[1]];
    }),
    payer: payerHex,
    payerData: payerDataHex,
  });

  const yParity = decodeScalar(yParityHex, "yParity", 1);
  const signature = checkSignatureParts(
    decodeScalar(rHex, "r", 32),
    decodeScalar(sHex, "s", 32),
    Number(yParity),
    "sender signature",
  );
  const sender = recoverSender(tx, signature);
  return { ...tx, signature, sender, hash: txHash(raw) };
}

// ---------------------------------------------------------------------------
// Contract-payer context (willPay)
// ---------------------------------------------------------------------------

export const WILL_PAY_ABI = [
  "function willPay((uint256 chainId, address sender, uint64 nonce, uint64 gasLimit, uint256 maxFeePerGas, uint256 maxPriorityFeePerGas, (address to, uint256 value, bytes data)[] calls, bytes payerData) ctx) returns (bool)",
  "function previewWillPay((uint256 chainId, address sender, uint64 nonce, uint64 gasLimit, uint256 maxFeePerGas, uint256 maxPriorityFeePerGas, (address to, uint256 value, bytes data)[] calls, bytes payerData) ctx) view returns (bool ok, uint8 reason, uint256 reserve)",
  "function supportsInterface(bytes4 interfaceId) view returns (bool)",
];

const willPayInterface = new ethers.Interface(WILL_PAY_ABI);

/** PaymentContext exactly as the chain derives it from the transaction. */
export function buildPaymentContext(input, sender) {
  const tx = normalizeTx(input);
  return {
    chainId: tx.chainId,
    sender: normalizeAddress(sender, "sender"),
    nonce: tx.nonce,
    gasLimit: tx.gasLimit,
    maxFeePerGas: tx.maxFeePerGas,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    calls: [
      {
        // Contract creation is represented by the zero address here.
        to: tx.to === "0x" ? ethers.ZeroAddress : tx.to,
        value: tx.value,
        data: tx.data,
      },
    ],
    payerData: tx.payerData,
  };
}

export function encodeWillPayCalldata(input, sender) {
  const data = willPayInterface.encodeFunctionData("willPay", [
    buildPaymentContext(input, sender),
  ]);
  if (!data.startsWith(WILL_PAY_SELECTOR)) {
    fail(`internal: willPay selector drifted: ${data.slice(0, 10)}`);
  }
  return data.toLowerCase();
}

export function encodePreviewWillPayCalldata(input, sender) {
  return willPayInterface
    .encodeFunctionData("previewWillPay", [buildPaymentContext(input, sender)])
    .toLowerCase();
}

export function decodePreviewResult(returnData) {
  const [ok, reason, reserve] = willPayInterface.decodeFunctionResult(
    "previewWillPay",
    returnData,
  );
  return { ok: Boolean(ok), reason: Number(reason), reserve: BigInt(reserve) };
}

// ---------------------------------------------------------------------------
// ERC-165 probes (registry deposit-time checks)
// ---------------------------------------------------------------------------

export function supportsInterfaceCalldata(interfaceId) {
  const id = normalizeBytes(interfaceId, "interfaceId");
  if (ethers.getBytes(id).length !== 4) fail("interfaceId: expected 4 bytes");
  return willPayInterface
    .encodeFunctionData("supportsInterface", [id])
    .toLowerCase();
}

/**
 * A probe answer is only valid as exactly 32 bytes encoding 0 or 1.
 * Returns true/false, or null for malformed/non-canonical returndata.
 */
export function parseCanonicalBool(returnData) {
  let bytes;
  try {
    bytes = ethers.getBytes(normalizeBytes(returnData, "returnData"));
  } catch {
    return null;
  }
  if (bytes.length !== 32) return null;
  for (let i = 0; i < 31; i++) if (bytes[i] !== 0) return null;
  if (bytes[31] === 0) return false;
  if (bytes[31] === 1) return true;
  return null;
}

// ---------------------------------------------------------------------------
// Intrinsic gas estimate (boundary check only)
// ---------------------------------------------------------------------------

function calldataGas(hex) {
  let gas = 0n;
  for (const byte of ethers.getBytes(hex)) gas += byte === 0 ? 4n : 16n;
  return gas;
}

/**
 * Lower-bound intrinsic gas: 21,000 base + calldata rates for `data` AND
 * `payerData` (the spec charges payer_data at calldata rates) + access-list
 * charges + creation charges (32,000 + EIP-3860 initcode words) when `to`
 * is empty. The willPay authorisation call also consumes transaction gas,
 * so a real gasLimit needs headroom above this floor.
 */
export function estimateIntrinsicGas(input) {
  const tx = normalizeTx(input);
  let gas = 21000n + calldataGas(tx.data) + calldataGas(tx.payerData);
  for (const [, keys] of tx.accessList) {
    gas += 2400n + 1900n * BigInt(keys.length);
  }
  if (tx.to === "0x") {
    const initcodeBytes = BigInt(ethers.getBytes(tx.data).length);
    gas += 32000n + 2n * ((initcodeBytes + 31n) / 32n);
  }
  return gas;
}
