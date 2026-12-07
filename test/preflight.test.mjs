import { test } from "node:test";
import assert from "node:assert/strict";
import {
  boundaryChecks,
  formatReport,
  parseArgs,
  runPreflight,
} from "../src/preflight.mjs";
import { encodeWillPayCalldata } from "../src/sponsoredTx.mjs";

const SENDER = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
const SPONSOR = "0x1563915e194d8cfba1943570603f7606a3115508";
const REGISTRY = "0x6971878d08a820dcd2ac83a879752788ade4f6c5";
const TARGET = "0x000000000000000000000000000000000000dEaD".toLowerCase();

const TX = {
  chainId: 688689n,
  nonce: 3n,
  maxPriorityFeePerGas: 0n,
  maxFeePerGas: 1000000000n,
  gasLimit: 200000n,
  to: TARGET,
  value: 0n,
  data: "0xa9059cbb",
  accessList: [],
  payer: SPONSOR,
  payerData: "0x",
};

const boolWord = (v) => "0x" + (v ? "1" : "0").padStart(64, "0");

test("boundaryChecks: healthy tx passes, reserve computed", () => {
  const { checks, reserve } = boundaryChecks(TX, { sender: SENDER });
  assert.equal(reserve, 200000n * 1000000000n);
  assert.ok(!checks.some((c) => c.status === "FAIL"), formatReport(checks));
});

test("boundaryChecks: inverted fees and tiny gas limit fail locally", () => {
  const inverted = boundaryChecks(
    { ...TX, maxFeePerGas: 1n, maxPriorityFeePerGas: 2n },
    { sender: SENDER },
  );
  assert.ok(inverted.checks.some((c) => c.status === "FAIL"));
  const tinyGas = boundaryChecks({ ...TX, gasLimit: 21000n }, { sender: SENDER });
  assert.ok(
    tinyGas.checks.some((c) => c.name === "intrinsic-gas-floor" && c.status === "FAIL"),
  );
});

test("parseArgs: flags, json/strict, unknown flag rejected", () => {
  const args = parseArgs(["--sender", SENDER, "--sponsor", SPONSOR, "--json", "--strict"]);
  assert.equal(args.sender, SENDER);
  assert.equal(args.json, true);
  assert.equal(args.strict, true);
  assert.throws(() => parseArgs(["--bogus"]), /unknown argument/);
  assert.throws(() => parseArgs(["--sender"]), /needs a value/);
});

// Fake JSON-RPC transport: no network, deterministic chain state.
function fakeRpc({ paused = false, willing = true, nonce = 3n, balance = 10n ** 18n, chainId = 688689n } = {}) {
  return async (method, params = []) => {
    switch (method) {
      case "eth_chainId":
        return "0x" + chainId.toString(16);
      case "eth_getCode":
        return "0x60006000";
      case "eth_getTransactionCount":
        return "0x" + nonce.toString(16);
      case "eth_getBalance":
        return "0x" + balance.toString(16);
      case "eth_call": {
        const { to, data } = params[0];
        if (to === REGISTRY) return boolWord(paused);
        if (data.startsWith("0x01ffc9a7")) {
          // supportsInterface(id): bytes4 is left-aligned in its word.
          const id = data.slice(10, 18);
          return boolWord(id === "01ffc9a7" || id === "1e0cf379");
        }
        if (data.startsWith("0x1e0cf379")) return boolWord(willing);
        // previewWillPay: (bool ok, uint8 reason, uint256 reserve)
        const reserve = (200000n * 1000000000n).toString(16).padStart(64, "0");
        return "0x" + boolWord(willing).slice(2) + boolWord(0).slice(2) + reserve;
      }
      default:
        throw new Error(`unexpected method ${method}`);
    }
  };
}

test("runPreflight: all green against a healthy fake chain", async () => {
  const { checks, ok } = await runPreflight({
    sender: SENDER,
    tx: TX,
    rpc: fakeRpc(),
  });
  assert.equal(ok, true, formatReport(checks));
  for (const name of [
    "chain-id",
    "registry-code",
    "registry-paused",
    "sender-nonce",
    "sender-value-balance",
    "sponsor-code",
    "erc165-0x01ffc9a7",
    "erc165-0xffffffff",
    "erc165-0x1e0cf379",
    "willpay-simulation",
    "willpay-preview",
  ]) {
    const found = checks.find((c) => c.name === name);
    assert.ok(found, `missing check ${name}`);
    assert.equal(found.status, "PASS", `${name}: ${found.detail}`);
  }
  // Vault funding stays honestly UNKNOWN (no published getters).
  assert.equal(
    checks.find((c) => c.name === "registry-vault-funding").status,
    "UNKNOWN",
  );
});

test("runPreflight: paused registry, stale nonce, unwilling sponsor fail", async () => {
  const paused = await runPreflight({ sender: SENDER, tx: TX, rpc: fakeRpc({ paused: true }) });
  assert.equal(paused.ok, false);
  assert.equal(paused.checks.find((c) => c.name === "registry-paused").status, "FAIL");

  const stale = await runPreflight({ sender: SENDER, tx: TX, rpc: fakeRpc({ nonce: 4n }) });
  assert.equal(stale.ok, false);
  assert.equal(stale.checks.find((c) => c.name === "sender-nonce").status, "FAIL");

  const unwilling = await runPreflight({
    sender: SENDER,
    tx: TX,
    rpc: fakeRpc({ willing: false }),
  });
  assert.equal(unwilling.ok, false);
  assert.equal(
    unwilling.checks.find((c) => c.name === "willpay-simulation").status,
    "FAIL",
  );

  const wrongChain = await runPreflight({
    sender: SENDER,
    tx: TX,
    rpc: fakeRpc({ chainId: 1n }),
  });
  assert.equal(wrongChain.ok, false);
  assert.equal(wrongChain.checks.find((c) => c.name === "chain-id").status, "FAIL");
});

test("runPreflight: sender balance must cover value (gas is sponsored)", async () => {
  const { checks, ok } = await runPreflight({
    sender: SENDER,
    tx: { ...TX, value: 10n ** 19n },
    rpc: fakeRpc({ balance: 10n ** 18n }),
  });
  assert.equal(ok, false);
  assert.equal(
    checks.find((c) => c.name === "sender-value-balance").status,
    "FAIL",
  );
});

test("willPay simulation calldata is built from the same tx", () => {
  const data = encodeWillPayCalldata(TX, SENDER);
  assert.ok(data.startsWith("0x1e0cf379"));
});
