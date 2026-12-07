# Pharos Gasless — QuotaSponsor + Preflight Guard

Track: **Custom `willPay` Policy Contract + Preflight Guard CLI** for
"Build Gasless on Pharos" (Atlantic testnet, chain ID **688689**,
RPC `https://atlantic.dplabs-internal.com`).

A sponsored transaction (type `0x53`) lets a *payer* fund gas from its
SponsorRegistry vault while the *sender* still supplies `value` and remains
the caller of the transaction body. When the payer is a contract, the chain
asks it first: `willPay(PaymentContext)` (selector `0x1e0cf379`), called
with the sender as `msg.sender`. This repo is that contract, plus the tooling
to build, inspect, and preflight such transactions without ever touching a
key in the guard path.

Spec: <https://github.com/PharosNetwork/pharos-proposal/blob/main/proposals/sponsored_transaction.md>

## What's here

| Path | What |
| --- | --- |
| `contracts/QuotaSponsor.sol` | Production policy contract (the payer) |
| `contracts/IdentityProbe.sol` | ERC-165 / `willPay` test double with switchable broken-probe modes — **not** a production sponsor |
| `src/sponsoredTx.mjs` | Type-`0x53` codec: RLP encode/decode (14 fields), sender + payer digests, signature recovery, `willPay` calldata, ERC-165 probe helpers, intrinsic-gas floor |
| `src/preflight.mjs` | Read-only Preflight Guard CLI (never signs, never sends) |
| `scripts/compile.mjs` | solc-js build → `artifacts/*.json` (ABI + bytecode) |
| `test/*.test.mjs` | `node:test` suite, incl. the official spec test vector |
| `SUBMISSION_PROOF.md` | Fill-in proof template for deployment/submission evidence |

## QuotaSponsor policy

Every check runs before any state is consumed; a denial returns `false`
(never reverts) and `previewWillPay(ctx)` exposes the exact reason code
off-chain. Approvals consume quota + nonce atomically with the decision.

- **Owner + pause** — two-step ownership transfer; owner pause switch.
- **Per-sender quota** — max sponsored tx count **and** max budget, where
  each approval reserves the worst case `gasLimit * maxFeePerGas`. The
  contract never learns actual `gas_used`, so ceiling-reserve accounting is
  the only sound option; it is conservative by design and the owner can
  `resetSenderUsage`. Global defaults plus optional per-sender overrides
  and a per-sender block flag.
- **Target + selector allowlist** — default deny. A target may allow any
  selector (trusted contracts only). Empty/short calldata maps to selector
  `0x00000000`, which must be allowlisted explicitly for plain transfers.
  Contract creation (`to == address(0)`) needs the separate
  `allowCreation` flag; initcode is not treated as a selector call.
- **Caps** — per-tx `value` cap, `gasLimit` cap, `maxFeePerGas` cap,
  `maxPriorityFeePerGas` cap (and priority ≤ max fee).
- **Expiry** — `policyExpiry` timestamp (`0` = no expiry); after it,
  everything is denied.
- **Replay guard** — `(sender, nonce)` once approved can never be sponsored
  again, even after a quota reset.
- **Caller binding** — `willPay` requires `msg.sender == ctx.sender`, as the
  spec prescribes, so a third party cannot burn someone else's quota/nonce
  by calling the contract directly.
- **Chain binding** — `ctx.chainId` must equal the constructor-bound chain
  (688689 for Atlantic).
- **ERC-165** — `supportsInterface` answers exactly the registry's probes:
  `0x01ffc9a7 → true`, `0xffffffff → false`, `0x1e0cf379 → true`, everything
  else `false`.
- **Registry lock helpers** — `lockToRegistry()` / `lockForThis()` forward
  `msg.value` into the SponsorRegistry vault
  (`0x6971878d08a820dcd2ac83a879752788ade4f6c5` on Atlantic;
  `lock()` = `0xf83d08ba`, `lockFor(address)` = `0xe6b512d4`), and
  `lockBalance(amount)` locks ETH already held by the contract. The registry
  runs its ERC-165 probes against this contract on deposit/top-up.
  `withdrawUnLocked` only moves not-yet-locked ETH; locked vault funds obey
  the registry's own withdrawal rules.
- **Events** — approvals (with reserve + running usage), rejections (reason
  code; note a failed on-chain authorisation discards the frame's logs, so
  rejections are observable via direct calls/tracing/preview), policy and
  allowlist changes, funding/locking/withdrawal, pause, ownership.

Reason codes: `0 OK · 1 PAUSED · 2 EXPIRED · 3 WRONG_CHAIN ·
4 CALLER_MISMATCH · 5 CALL_COUNT · 6 SENDER_BLOCKED · 7 NONCE_REPLAY ·
8 GAS_LIMIT · 9 FEE_CAP · 10 VALUE_CAP · 11 TARGET_NOT_ALLOWED ·
12 SELECTOR_NOT_ALLOWED · 13 TX_QUOTA · 14 BUDGET_QUOTA ·
15 CREATION_NOT_ALLOWED`.

### Constructor

```solidity
new QuotaSponsor(
    owner, registry, expectedChainId,   // 688689 for Atlantic (0 = block.chainid)
    maxTxPerSender, maxBudgetPerSender, // per-sender quota defaults
    maxValuePerTx, maxGasLimit,
    maxFeePerGasCap, maxPriorityFeePerGasCap,
    policyExpiry, allowCreation
)
```

Then: `setTargetAllowed(target, true, anySelector)`,
`setSelectorAllowed(target, selector, true)`, and fund the vault with
`lockToRegistry{value: …}()`.

## Sponsored-transaction codec (`src/sponsoredTx.mjs`)

- 14-field RLP envelope `0x53 ‖ rlp([chain_id, nonce,
  max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data,
  access_list, payer, payer_data, y_parity, r, s])`; the sender is recovered
  from the signature, never stored.
- `senderDigest` binds every unsigned field including `payer`/`payer_data`;
  `payerDigest` (domain byte `0x00` after `0x53`) binds only
  `chain_id, sender, nonce`, fee fields and `gas_limit` — an EOA payer does
  **not** commit to `to`/`value`/`data`, which is exactly why a contract
  payer with an allowlist (this repo) is the safer default.
- Strict decode: exactly 14 fields, uint64 bounds, canonical scalars,
  non-zero 20-byte payer, `y_parity ∈ {0,1}`, low-`s` signatures.
- Signing helpers take an ethers Wallet/SigningKey object from the caller;
  this repo contains no keys and reads none.
- The official spec vector is a unit test: decode → recover sender/payer →
  re-encode byte-identical, tx hash
  `0xc66e09ea428485b2dbf61a7c74b39acaf302aa8670b3dd7d4f212c06709607fe`.

## Preflight Guard CLI

Read-only. Checks local boundaries (uint64 bounds, fee inequality,
intrinsic-gas floor incl. `payer_data` calldata gas, worst-case reserve),
chain identity, registry presence + `paused()` probe, sender nonce/balance
(sender must still cover `value`), sponsor ERC-165 probe trio with
canonical-bool validation at the registry's 30,000-gas probe limit,
`willPay` simulation via `eth_call` from the sender (simulation consumes no
quota/nonce), and the QuotaSponsor `previewWillPay` reason code when exposed.

```bash
npm run preflight -- \
  --sender 0xYourSender \
  --sponsor 0xYourQuotaSponsor \
  --to 0xTarget --data 0xa9059cbb... \
  --gas-limit 200000 --max-fee-per-gas 1000000000

# or inspect a signed envelope:
npm run preflight -- --raw-tx 0x53...

npm run preflight -- --help   # all flags; --json and --strict supported
```

Exit codes: `0` no FAIL · `1` a check FAILED (or WARN/UNKNOWN under
`--strict`) · `2` usage/transport error.

**Honest limits.** The registry vault getters (lock balance, `max_gasprice`,
pending withdrawal) are not in the published proposal, so the funding
water-level (`lock_balance ≥ min(M·G·P, 2^256−1)`, no pending withdrawal,
fee ≤ `max_gasprice`) cannot be verified from the CLI and is reported as
`UNKNOWN`, never guessed. The `paused()` probe is best-effort
(`--registry-paused-selector` to override); a reverting probe is `UNKNOWN`,
not proof of unpaused. A top-up in block N only funds sponsorship from
block N+1 — preflight against `latest` cannot see that timing edge either.

## Develop

```bash
npm install        # solc devDependency (ethers resolves from a local
                   # ethers dependency if present, else the workspace
                   # ethers-env checkout — see src/ethers.mjs)
npm run compile    # contracts -> artifacts/*.json
npm test           # node:test suite
```

No `.env`, no keys, nothing to commit that can spend funds. Deployment is
intentionally not scripted here: deploy `artifacts/QuotaSponsor.json`
bytecode with your own signer, then fill in `SUBMISSION_PROOF.md`.
