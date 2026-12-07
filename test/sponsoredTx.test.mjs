import { test } from "node:test";
import assert from "node:assert/strict";
import {
  SponsoredTxError,
  buildPaymentContext,
  decodeSignedTx,
  encodeSignedTx,
  encodeWillPayCalldata,
  estimateIntrinsicGas,
  formatPayerData,
  normalizeTx,
  parseCanonicalBool,
  parsePayerData,
  payerDigest,
  recoverPayer,
  recoverSender,
  senderDigest,
  signPayerData,
  signSenderTx,
  supportsInterfaceCalldata,
  txHash,
  verifyPayerData,
  WILL_PAY_SELECTOR,
} from "../src/sponsoredTx.mjs";

// Official specification test vector (encoding + EOA signature recovery).
const VECTOR = {
  chainId: 1337n,
  nonce: 0n,
  maxPriorityFeePerGas: 1n,
  maxFeePerGas: 10n,
  gasLimit: 50000n,
  to: "0x",
  value: 0n,
  data: "0x6000",
  accessList: [],
  payer: "0x1563915e194d8cfba1943570603f7606a3115508",
  payerData:
    "0x8db884349cab407ff72e20e2210dce9c197fb20972669e5229c63b6797a9786813be0756a50d40116344bea784813e3edc06c12297b69c28bb517609c3da324f00",
};
const VECTOR_SENDER = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
const VECTOR_PAYER_DIGEST =
  "0xa869aff4d1e5e7842591555af8f4d4ae957f4f16ce67846dae43ce4917401143";
const VECTOR_SENDER_DIGEST =
  "0xbcdd6a47eb61aebd0bf0c10495715e0b79117e7574f9c29232a13c1dd469e761";
const VECTOR_RAW =
  "0x53f8aa82053980010a82c3508080826000c0941563915e194d8cfba1943570603f7606a3115508b8418db884349cab407ff72e20e2210dce9c197fb20972669e5229c63b6797a9786813be0756a50d40116344bea784813e3edc06c12297b69c28bb517609c3da324f0001a095792930f25103b264d0214d94b1474761e60ac682fcf4fb872025f7fc0464d0a04ada0eb20f64b5be56c19f9c34fcf026079129a9393da5d5171ab398a1d441eb";
const VECTOR_HASH =
  "0xc66e09ea428485b2dbf61a7c74b39acaf302aa8670b3dd7d4f212c06709607fe";

test("spec vector: digests match", () => {
  assert.equal(payerDigest({ ...VECTOR, sender: VECTOR_SENDER }), VECTOR_PAYER_DIGEST);
  assert.equal(senderDigest(VECTOR), VECTOR_SENDER_DIGEST);
});

test("spec vector: decode, recover sender+payer, re-encode, hash", () => {
  const decoded = decodeSignedTx(VECTOR_RAW);
  assert.equal(decoded.chainId, 1337n);
  assert.equal(decoded.nonce, 0n);
  assert.equal(decoded.maxPriorityFeePerGas, 1n);
  assert.equal(decoded.maxFeePerGas, 10n);
  assert.equal(decoded.gasLimit, 50000n);
  assert.equal(decoded.to, "0x");
  assert.equal(decoded.value, 0n);
  assert.equal(decoded.data, "0x6000");
  assert.deepEqual(decoded.accessList, []);
  assert.equal(decoded.payer, VECTOR.payer);
  assert.equal(decoded.payerData, VECTOR.payerData);
  assert.equal(decoded.sender, VECTOR_SENDER);
  assert.equal(decoded.hash, VECTOR_HASH);
  assert.equal(txHash(VECTOR_RAW), VECTOR_HASH);
  assert.equal(recoverSender(decoded, decoded.signature), VECTOR_SENDER);
  assert.equal(recoverPayer(decoded, VECTOR_SENDER), VECTOR.payer);
  assert.equal(verifyPayerData(decoded, VECTOR_SENDER), true);
  // Round-trip: decode -> re-encode is byte-identical.
  assert.equal(encodeSignedTx(decoded, decoded.signature), VECTOR_RAW);
});

test("payer digest binds fee fields but not to/value/data; sender digest binds all", () => {
  const base = payerDigest({ ...VECTOR, sender: VECTOR_SENDER });
  const changedCall = { ...VECTOR, to: VECTOR.payer, value: 5n, data: "0x1234" };
  assert.equal(payerDigest({ ...changedCall, sender: VECTOR_SENDER }), base);
  assert.notEqual(senderDigest(changedCall), senderDigest(VECTOR));
  for (const patch of [
    { chainId: 1338n },
    { nonce: 1n },
    { maxPriorityFeePerGas: 2n },
    { maxFeePerGas: 11n },
    { gasLimit: 50001n },
  ]) {
    assert.notEqual(
      payerDigest({ ...VECTOR, ...patch, sender: VECTOR_SENDER }),
      base,
      JSON.stringify(patch, (_, v) => (typeof v === "bigint" ? String(v) : v)),
    );
  }
  // Domain separation: the two digests differ for the same tx.
  assert.notEqual(senderDigest(VECTOR), base);
});

test("boundary: uint64 fields reject overflow, payer rejects zero/short", () => {
  const over = (1n << 64n).toString();
  for (const field of ["chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gasLimit"]) {
    assert.throws(
      () => normalizeTx({ ...VECTOR, [field]: over }),
      SponsoredTxError,
      field,
    );
  }
  assert.throws(
    () => normalizeTx({ ...VECTOR, payer: "0x0000000000000000000000000000000000000000" }),
    /zero address/,
  );
  assert.throws(() => normalizeTx({ ...VECTOR, payer: "0x1234" }), /20-byte/);
  assert.throws(() => normalizeTx({ ...VECTOR, to: "0x1234" }), /20-byte/);
  assert.throws(
    () => normalizeTx({ ...VECTOR, value: (1n << 256n).toString() }),
    /uint256/,
  );
});

test("boundary: fee inequality and zero gas limit rejected", () => {
  assert.throws(
    () => normalizeTx({ ...VECTOR, maxFeePerGas: 1n, maxPriorityFeePerGas: 2n }),
    /maxFeePerGas/,
  );
  assert.throws(() => normalizeTx({ ...VECTOR, gasLimit: 0n }), /gasLimit/);
});

test("decode rejects wrong type byte, wrong field count, truncated RLP", () => {
  assert.throws(() => decodeSignedTx("0x02" + VECTOR_RAW.slice(4)), /0x53/);
  assert.throws(() => decodeSignedTx(VECTOR_RAW.slice(0, -10)), SponsoredTxError);
  assert.throws(() => decodeSignedTx("0x53c0"), /14 fields/); // empty list
});

test("payerData parse/format round-trip and length guard", () => {
  const parsed = parsePayerData(VECTOR.payerData);
  assert.equal(parsed.yParity, 0);
  assert.equal(formatPayerData(parsed), VECTOR.payerData);
  assert.throws(() => parsePayerData("0x1234"), /65 bytes/);
  assert.throws(() => parsePayerData(VECTOR.payerData + "00"), /65 bytes/);
});

test("signing helpers format signatures from a signer object (no key used)", () => {
  // Fake signer returning the vector's payer signature parts: this exercises
  // digest plumbing + 65-byte formatting without any private key.
  const payerParts = parsePayerData(VECTOR.payerData);
  const seenDigests = [];
  const fakePayerSigner = {
    signingKey: {
      sign(digest) {
        seenDigests.push(digest);
        return {
          r: "0x" + payerParts.r.toString(16).padStart(64, "0"),
          s: "0x" + payerParts.s.toString(16).padStart(64, "0"),
          yParity: payerParts.yParity,
        };
      },
    },
  };
  const payerData = signPayerData(VECTOR, VECTOR_SENDER, fakePayerSigner);
  assert.equal(seenDigests[0], VECTOR_PAYER_DIGEST);
  assert.equal(payerData, VECTOR.payerData);

  const decoded = decodeSignedTx(VECTOR_RAW);
  const fakeSenderSigner = {
    signingKey: {
      sign(digest) {
        assert.equal(digest, VECTOR_SENDER_DIGEST);
        return {
          r: "0x" + decoded.signature.r.toString(16).padStart(64, "0"),
          s: "0x" + decoded.signature.s.toString(16).padStart(64, "0"),
          yParity: decoded.signature.yParity,
        };
      },
    },
  };
  const signed = signSenderTx(VECTOR, fakeSenderSigner);
  assert.equal(signed.raw, VECTOR_RAW);
  assert.equal(signed.hash, VECTOR_HASH);
  assert.equal(signed.sender, VECTOR_SENDER);
});

test("willPay calldata: selector, context derivation, creation zero-address", () => {
  const calldata = encodeWillPayCalldata(VECTOR, VECTOR_SENDER);
  assert.ok(calldata.startsWith(WILL_PAY_SELECTOR));
  const ctx = buildPaymentContext(VECTOR, VECTOR_SENDER);
  assert.equal(ctx.calls.length, 1);
  assert.equal(ctx.calls[0].to, "0x0000000000000000000000000000000000000000");
  assert.equal(ctx.payerData, VECTOR.payerData);
  assert.equal(ctx.maxFeePerGas, 10n);
  assert.equal(ctx.maxPriorityFeePerGas, 1n);
});

test("ERC-165 probe calldata and canonical bool parsing", () => {
  assert.ok(supportsInterfaceCalldata("0x01ffc9a7").startsWith("0x01ffc9a7"));
  const word = (n) => "0x" + n.toString(16).padStart(64, "0");
  assert.equal(parseCanonicalBool(word(1)), true);
  assert.equal(parseCanonicalBool(word(0)), false);
  assert.equal(parseCanonicalBool(word(2)), null); // non-canonical
  assert.equal(parseCanonicalBool("0x01"), null); // short
  assert.equal(parseCanonicalBool("0x"), null);
  assert.equal(parseCanonicalBool(word(1) + "00"), null); // long
});

test("intrinsic gas floor counts data + payerData + creation", () => {
  // 21000 + data 0x6000 (16+4) + payerData 65 bytes + 32000 creation
  // + EIP-3860 2*1 word. payerData byte costs computed independently here.
  const payerBytes = Buffer.from(VECTOR.payerData.slice(2), "hex");
  const payerGas = [...payerBytes].reduce((sum, b) => sum + (b === 0 ? 4 : 16), 0);
  assert.equal(
    estimateIntrinsicGas(VECTOR),
    21000n + 20n + BigInt(payerGas) + 32000n + 2n,
  );
  const plain = estimateIntrinsicGas({
    ...VECTOR,
    to: VECTOR.payer,
    data: "0x",
    payerData: "0x",
  });
  assert.equal(plain, 21000n);
});

test("access list round-trips through encode/decode", () => {
  const decoded = decodeSignedTx(VECTOR_RAW);
  const withAccess = {
    ...VECTOR,
    accessList: [
      [VECTOR.payer, ["0x" + "00".repeat(31) + "01"]],
    ],
  };
  const raw = encodeSignedTx(withAccess, decoded.signature);
  const roundTripped = decodeSignedTx(raw);
  assert.deepEqual(roundTripped.accessList, [
    [VECTOR.payer, ["0x" + "00".repeat(31) + "01"]],
  ]);
});
