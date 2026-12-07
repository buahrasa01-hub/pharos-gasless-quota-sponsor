#!/usr/bin/env node
// Preflight Guard CLI for Pharos sponsored transactions (type 0x53).
//
// Read-only: this tool never signs, never sends a transaction, and needs no
// key. It checks, before anyone broadcasts:
//   1. local boundary rules (uint64 bounds, fee inequality, payer shape,
//      intrinsic-gas floor, worst-case reserve = gasLimit * maxFeePerGas);
//   2. chain identity (eth_chainId vs the expected Atlantic 688689);
//   3. SponsorRegistry presence + paused probe;
//   4. sender nonce / balance (sender must still cover `value`);
//   5. sponsor ERC-165 probes (0x01ffc9a7 true, 0xffffffff false,
//      0x1e0cf379 true) with canonical-bool validation;
//   6. willPay simulation via eth_call from the sender, plus the
//      QuotaSponsor previewWillPay reason code when available.
//
// Honest limits: the registry vault getters (lock balance / max_gasprice /
// pending withdrawal) are not part of the published proposal, so the
// funding water-level cannot be verified from here and is reported as
// UNKNOWN instead of guessed. Likewise `paused()` is probed best-effort
// (override with --registry-paused-selector); a reverting probe is UNKNOWN,
// not "not paused".
//
// Exit code: 0 = no FAIL, 1 = at least one FAIL (or a WARN under --strict),
// 2 = usage / transport error.
import { pathToFileURL } from "node:url";
import {
  ATLANTIC_CHAIN_ID,
  ATLANTIC_RPC,
  SPONSOR_REGISTRY,
  SponsoredTxError,
  decodePreviewResult,
  decodeSignedTx,
  encodePreviewWillPayCalldata,
  encodeWillPayCalldata,
  estimateIntrinsicGas,
  normalizeTx,
  parseCanonicalBool,
  supportsInterfaceCalldata,
  ERC165_INTERFACE_ID,
  ERC165_INVALID_ID,
  SPONSOR_INTERFACE_ID,
} from "./sponsoredTx.mjs";

export const REASON_NAMES = {
  0: "OK",
  1: "PAUSED",
  2: "EXPIRED",
  3: "WRONG_CHAIN",
  4: "CALLER_MISMATCH",
  5: "CALL_COUNT",
  6: "SENDER_BLOCKED",
  7: "NONCE_REPLAY",
  8: "GAS_LIMIT",
  9: "FEE_CAP",
  10: "VALUE_CAP",
  11: "TARGET_NOT_ALLOWED",
  12: "SELECTOR_NOT_ALLOWED",
  13: "TX_QUOTA",
  14: "BUDGET_QUOTA",
  15: "CREATION_NOT_ALLOWED",
};

const PASS = "PASS";
const FAIL = "FAIL";
const WARN = "WARN";
const UNKNOWN = "UNKNOWN";

function check(name, status, detail) {
  return { name, status, detail };
}

// ---------------------------------------------------------------------------
// Pure boundary checks (unit-tested, no network)
// ---------------------------------------------------------------------------

export function boundaryChecks(input, { sender } = {}) {
  const checks = [];
  let tx;
  try {
    tx = normalizeTx(input);
    checks.push(check("tx-shape", PASS, "14-field payload fields within bounds"));
  } catch (err) {
    checks.push(check("tx-shape", FAIL, err.message));
    return { tx: null, checks };
  }

  if (sender !== undefined) {
    const ok = /^0x[0-9a-fA-F]{40}$/.test(sender) && !/^0x0{40}$/i.test(sender);
    checks.push(
      check("sender-address", ok ? PASS : FAIL, ok ? sender.toLowerCase() : `invalid sender ${sender}`),
    );
  }

  checks.push(
    check(
      "fee-inequality",
      tx.maxFeePerGas >= tx.maxPriorityFeePerGas ? PASS : FAIL,
      `maxFeePerGas=${tx.maxFeePerGas} maxPriorityFeePerGas=${tx.maxPriorityFeePerGas}`,
    ),
  );

  const intrinsic = estimateIntrinsicGas(tx);
  checks.push(
    check(
      "intrinsic-gas-floor",
      tx.gasLimit >= intrinsic ? PASS : FAIL,
      `gasLimit=${tx.gasLimit} intrinsicFloor=${intrinsic} (willPay call needs extra headroom)`,
    ),
  );
  if (tx.gasLimit >= intrinsic && tx.gasLimit < intrinsic + 50000n) {
    checks.push(
      check(
        "willpay-headroom",
        WARN,
        `only ${tx.gasLimit - intrinsic} gas above intrinsic floor; authorisation call consumes tx gas`,
      ),
    );
  }

  const reserve = tx.gasLimit * tx.maxFeePerGas;
  checks.push(
    check("worst-case-reserve", PASS, `gasLimit*maxFeePerGas=${reserve} wei`),
  );

  if (tx.to === "0x") {
    checks.push(
      check("contract-creation", WARN, "to is empty: creation; sponsor must allow creation explicitly"),
    );
  }
  return { tx, checks, reserve, intrinsic };
}

// ---------------------------------------------------------------------------
// JSON-RPC (fetch, read-only methods only)
// ---------------------------------------------------------------------------

export function makeRpc(url, { timeoutMs = 15000, fetchImpl = fetch } = {}) {
  let id = 0;
  return async function rpc(method, params = []) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from RPC`);
      const body = await res.json();
      if (body.error) {
        const err = new Error(body.error.message ?? "RPC error");
        err.rpcError = body.error;
        throw err;
      }
      return body.result;
    } finally {
      clearTimeout(timer);
    }
  };
}

async function ethCall(rpc, call) {
  return rpc("eth_call", [call, "latest"]);
}

// ---------------------------------------------------------------------------
// On-chain preflight
// ---------------------------------------------------------------------------

export async function runPreflight(options) {
  const {
    rpcUrl = ATLANTIC_RPC,
    expectedChainId = ATLANTIC_CHAIN_ID,
    registry = SPONSOR_REGISTRY,
    registryPausedSelector = "0x5c975abb", // paused()
    sender,
    tx: txInput,
    rpc: rpcOverride,
    timeoutMs,
  } = options;
  if (!sender) throw new SponsoredTxError("sender is required");
  const rpc = rpcOverride ?? makeRpc(rpcUrl, { timeoutMs });

  const { tx, checks } = boundaryChecks(txInput, { sender });
  if (!tx) return { checks, ok: false };
  const sponsor = tx.payer;

  // 1. Chain identity.
  try {
    const chainId = BigInt(await rpc("eth_chainId", []));
    checks.push(
      check(
        "chain-id",
        chainId === BigInt(expectedChainId) ? PASS : FAIL,
        `rpc chainId=${chainId} expected=${expectedChainId}`,
      ),
    );
    if (tx.chainId !== chainId) {
      checks.push(check("tx-chain-id", FAIL, `tx chainId=${tx.chainId} rpc chainId=${chainId}`));
    }
  } catch (err) {
    checks.push(check("chain-id", FAIL, `eth_chainId failed: ${err.message}`));
    return { checks, ok: false };
  }

  // 2. Registry presence + paused probe.
  try {
    const code = await rpc("eth_getCode", [registry, "latest"]);
    const hasCode = typeof code === "string" && code !== "0x" && code.length > 2;
    checks.push(
      check("registry-code", hasCode ? PASS : FAIL, hasCode ? `${registry} has code` : `${registry} has no code`),
    );
  } catch (err) {
    checks.push(check("registry-code", FAIL, err.message));
  }
  try {
    const out = await ethCall(rpc, { to: registry, data: registryPausedSelector });
    const paused = parseCanonicalBool(out);
    if (paused === null) {
      checks.push(check("registry-paused", UNKNOWN, `non-canonical paused() returndata: ${out}`));
    } else {
      checks.push(
        check("registry-paused", paused ? FAIL : PASS, paused ? "registry reports paused" : "registry not paused"),
      );
    }
  } catch (err) {
    checks.push(
      check("registry-paused", UNKNOWN, `paused() probe reverted/unavailable (${err.message}); not proof of unpaused`),
    );
  }
  checks.push(
    check(
      "registry-vault-funding",
      UNKNOWN,
      "lock balance / max_gasprice / pending-withdrawal getters are not in the published proposal; water-level unverified",
    ),
  );

  // 3. Sender nonce + balance (sender still funds `value`).
  try {
    const nonce = BigInt(await rpc("eth_getTransactionCount", [sender, "latest"]));
    checks.push(
      check(
        "sender-nonce",
        nonce === tx.nonce ? PASS : FAIL,
        `account nonce=${nonce} tx nonce=${tx.nonce}`,
      ),
    );
  } catch (err) {
    checks.push(check("sender-nonce", FAIL, err.message));
  }
  try {
    const balance = BigInt(await rpc("eth_getBalance", [sender, "latest"]));
    checks.push(
      check(
        "sender-value-balance",
        balance >= tx.value ? PASS : FAIL,
        `balance=${balance} wei value=${tx.value} wei (gas is payer-funded, value is not)`,
      ),
    );
  } catch (err) {
    checks.push(check("sender-value-balance", FAIL, err.message));
  }

  // 4. Sponsor code + ERC-165 probes (same trio the registry runs on lock).
  let sponsorHasCode = false;
  try {
    const code = await rpc("eth_getCode", [sponsor, "latest"]);
    sponsorHasCode = typeof code === "string" && code !== "0x" && code.length > 2;
    checks.push(
      check(
        "sponsor-code",
        sponsorHasCode ? PASS : WARN,
        sponsorHasCode
          ? `${sponsor} is a contract payer`
          : `${sponsor} has no code: EOA payer path, payerData must be a 65-byte signature`,
      ),
    );
  } catch (err) {
    checks.push(check("sponsor-code", FAIL, err.message));
  }

  if (sponsorHasCode) {
    const probes = [
      [ERC165_INTERFACE_ID, true],
      [ERC165_INVALID_ID, false],
      [SPONSOR_INTERFACE_ID, true],
    ];
    for (const [interfaceId, expected] of probes) {
      try {
        const out = await ethCall(rpc, {
          to: sponsor,
          data: supportsInterfaceCalldata(interfaceId),
          gas: "0x7530", // 30,000 — the registry's per-probe gas limit
        });
        const answer = parseCanonicalBool(out);
        checks.push(
          check(
            `erc165-${interfaceId}`,
            answer === expected ? PASS : FAIL,
            answer === null
              ? `malformed/non-canonical returndata: ${out}`
              : `supportsInterface(${interfaceId})=${answer} expected=${expected}`,
          ),
        );
      } catch (err) {
        checks.push(check(`erc165-${interfaceId}`, FAIL, `probe reverted: ${err.message}`));
      }
    }

    // 5. willPay simulation from the sender (eth_call: no state persists,
    //    so quota/nonce are not consumed by simulating).
    try {
      const out = await ethCall(rpc, {
        from: sender,
        to: sponsor,
        data: encodeWillPayCalldata(tx, sender),
        gas: "0x" + tx.gasLimit.toString(16),
      });
      const willing = parseCanonicalBool(out);
      checks.push(
        check(
          "willpay-simulation",
          willing === true ? PASS : FAIL,
          willing === null
            ? `non-canonical willPay returndata: ${out}`
            : `willPay returned ${willing}`,
        ),
      );
    } catch (err) {
      checks.push(check("willpay-simulation", FAIL, `willPay eth_call reverted: ${err.message}`));
    }

    // QuotaSponsor-specific reason code, when the sponsor exposes it.
    try {
      const out = await ethCall(rpc, {
        from: sender,
        to: sponsor,
        data: encodePreviewWillPayCalldata(tx, sender),
      });
      const preview = decodePreviewResult(out);
      checks.push(
        check(
          "willpay-preview",
          preview.ok ? PASS : FAIL,
          `ok=${preview.ok} reason=${preview.reason} (${REASON_NAMES[preview.reason] ?? "?"}) reserve=${preview.reserve} wei`,
        ),
      );
    } catch {
      checks.push(
        check("willpay-preview", UNKNOWN, "sponsor does not expose previewWillPay (not a QuotaSponsor, or call reverted)"),
      );
    }
  }

  const ok = !checks.some((c) => c.status === FAIL);
  return { checks, ok, tx };
}

export function formatReport(checks) {
  const lines = checks.map((c) => `[${c.status}] ${c.name}: ${c.detail}`);
  const fails = checks.filter((c) => c.status === FAIL).length;
  const warns = checks.filter((c) => c.status === WARN || c.status === UNKNOWN).length;
  lines.push(
    fails === 0
      ? `PREFLIGHT OK (${checks.length} checks, ${warns} warn/unknown)`
      : `PREFLIGHT FAILED (${fails} failing check(s), ${warns} warn/unknown)`,
  );
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

export function parseArgs(argv) {
  const args = { json: false, strict: false };
  const valueFlags = new Set([
    "rpc", "chain-id", "registry", "registry-paused-selector", "sender",
    "sponsor", "to", "value", "data", "gas-limit", "max-fee-per-gas",
    "max-priority-fee-per-gas", "nonce", "payer-data", "raw-tx", "timeout-ms",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") args.help = true;
    else if (arg === "--json") args.json = true;
    else if (arg === "--strict") args.strict = true;
    else if (arg.startsWith("--") && valueFlags.has(arg.slice(2))) {
      const value = argv[++i];
      if (value === undefined) throw new SponsoredTxError(`${arg} needs a value`);
      args[arg.slice(2)] = value;
    } else {
      throw new SponsoredTxError(`unknown argument: ${arg}`);
    }
  }
  return args;
}

const HELP = `Usage: node src/preflight.mjs --sender 0x... --sponsor 0x... [options]

Read-only preflight for a Pharos sponsored transaction (type 0x53).
Never signs or sends anything.

Required:
  --sender <address>        transaction sender (funds value, calls willPay)
  --sponsor <address>       payer (QuotaSponsor contract or EOA payer)
                            (or pass --raw-tx and both are derived)

Transaction fields:
  --to <address>            destination (omit/empty = contract creation)
  --value <wei>             default 0
  --data <hex>              default 0x
  --gas-limit <n>           default 200000
  --max-fee-per-gas <wei>   default 1000000000
  --max-priority-fee-per-gas <wei>  default 0
  --nonce <n>               default: fetched from RPC
  --payer-data <hex>        default 0x (contract payer) 
  --raw-tx <0x53...>        decode a signed envelope instead of fields

Network:
  --rpc <url>               default ${ATLANTIC_RPC}
  --chain-id <n>            default ${ATLANTIC_CHAIN_ID}
  --registry <address>      default ${SPONSOR_REGISTRY}
  --registry-paused-selector <hex>  default 0x5c975abb (paused())
  --timeout-ms <n>          default 15000
  --json                    machine-readable report
  --strict                  WARN/UNKNOWN also fail the exit code
`;

export async function main(argv = process.argv.slice(2)) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    console.error(err.message);
    console.error(HELP);
    return 2;
  }
  if (args.help) {
    console.log(HELP);
    return 0;
  }

  try {
    const rpcUrl = args.rpc ?? ATLANTIC_RPC;
    const expectedChainId = BigInt(args["chain-id"] ?? ATLANTIC_CHAIN_ID);
    let sender = args.sender;
    let txInput;

    if (args["raw-tx"]) {
      const decoded = decodeSignedTx(args["raw-tx"]);
      sender = sender ?? decoded.sender;
      txInput = decoded;
      console.error(`decoded raw tx hash=${decoded.hash} sender=${decoded.sender}`);
    } else {
      if (!sender) throw new SponsoredTxError("--sender is required (or --raw-tx)");
      if (!args.sponsor) throw new SponsoredTxError("--sponsor is required (or --raw-tx)");
      let nonce = args.nonce;
      if (nonce === undefined) {
        const rpc = makeRpc(rpcUrl, { timeoutMs: Number(args["timeout-ms"] ?? 15000) });
        nonce = BigInt(await rpc("eth_getTransactionCount", [sender, "latest"]));
      }
      txInput = {
        chainId: expectedChainId,
        nonce,
        maxPriorityFeePerGas: args["max-priority-fee-per-gas"] ?? "0",
        maxFeePerGas: args["max-fee-per-gas"] ?? "1000000000",
        gasLimit: args["gas-limit"] ?? "200000",
        to: args.to ?? "0x",
        value: args.value ?? "0",
        data: args.data ?? "0x",
        accessList: [],
        payer: args.sponsor,
        payerData: args["payer-data"] ?? "0x",
      };
    }

    const { checks, ok } = await runPreflight({
      rpcUrl,
      expectedChainId,
      registry: args.registry ?? SPONSOR_REGISTRY,
      registryPausedSelector: args["registry-paused-selector"],
      sender,
      tx: txInput,
      timeoutMs: Number(args["timeout-ms"] ?? 15000),
    });

    if (args.json) {
      console.log(JSON.stringify({ ok, checks }, null, 2));
    } else {
      console.log(formatReport(checks));
    }
    if (!ok) return 1;
    if (args.strict && checks.some((c) => c.status === WARN || c.status === UNKNOWN)) return 1;
    return 0;
  } catch (err) {
    console.error(`preflight error: ${err.message}`);
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main();
}
