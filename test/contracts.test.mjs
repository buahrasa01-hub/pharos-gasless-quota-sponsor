import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "../src/ethers.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function readSource(name) {
  return readFileSync(join(root, "contracts", name), "utf8");
}

test("QuotaSponsor source carries the required policy surface", () => {
  const src = readSource("QuotaSponsor.sol");
  for (const needle of [
    "function willPay(PaymentContext calldata ctx)",
    "function supportsInterface(bytes4 interfaceId)",
    "function previewWillPay",
    "function lockToRegistry()",
    "function lockForThis()",
    "nonceUsed",
    "targetAllowed",
    "selectorAllowed",
    "policyExpiry",
    "maxValuePerTx",
    "maxGasLimit",
    "maxFeePerGasCap",
    "event SponsorshipApproved",
    "event SponsorshipRejected",
    "0x1e0cf379",
    "0x01ffc9a7",
    "0xffffffff",
  ]) {
    assert.ok(src.includes(needle), `QuotaSponsor.sol missing: ${needle}`);
  }
  // Reserve accounting must be the worst case, not an estimate.
  assert.ok(src.includes("uint256(ctx.gasLimit) * ctx.maxFeePerGas"));
});

test("IdentityProbe source carries honest + broken probe modes", () => {
  const src = readSource("IdentityProbe.sol");
  for (const needle of [
    "Honest",
    "Erc165False",
    "InvalidTrue",
    "SponsorFalse",
    "MalformedShort",
    "NonCanonicalBool",
    "function willPay(PaymentContext calldata ctx)",
  ]) {
    assert.ok(src.includes(needle), `IdentityProbe.sol missing: ${needle}`);
  }
});

test("selectors match the specification constants", () => {
  assert.equal(
    ethers
      .id(
        "willPay((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))",
      )
      .slice(0, 10),
    "0x1e0cf379",
  );
  assert.equal(ethers.id("lock()").slice(0, 10), "0xf83d08ba");
  assert.equal(ethers.id("lockFor(address)").slice(0, 10), "0xe6b512d4");
  assert.equal(ethers.id("supportsInterface(bytes4)").slice(0, 10), "0x01ffc9a7");
});

test("compiled artifacts (when present) expose willPay + supportsInterface", (t) => {
  const path = join(root, "artifacts", "QuotaSponsor.json");
  if (!existsSync(path)) {
    t.skip("artifacts/QuotaSponsor.json not built yet (npm run compile)");
    return;
  }
  const artifact = JSON.parse(readFileSync(path, "utf8"));
  const names = artifact.abi.filter((e) => e.type === "function").map((e) => e.name);
  for (const name of ["willPay", "supportsInterface", "previewWillPay", "lockToRegistry", "lockForThis", "quotaOf"]) {
    assert.ok(names.includes(name), `ABI missing ${name}`);
  }
  assert.ok(artifact.bytecode.length > 2, "empty creation bytecode");
  assert.ok(artifact.deployedBytecode.length > 2, "empty deployed bytecode");

  const probePath = join(root, "artifacts", "IdentityProbe.json");
  assert.ok(existsSync(probePath), "artifacts/IdentityProbe.json missing");
  const probe = JSON.parse(readFileSync(probePath, "utf8"));
  assert.ok(probe.deployedBytecode.length > 2, "empty probe bytecode");
});
