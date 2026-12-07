# Submission Proof — Pharos Gasless (QuotaSponsor + Preflight Guard)

Fill every `<…>` from live evidence (explorer links / RPC output). Do not
paste private keys, seed phrases, or `.env` contents anywhere in this file.

## Identity

- Project: QuotaSponsor (custom `willPay` policy) + Preflight Guard CLI
- Track: Custom willPay Policy Contract + Preflight Guard CLI
- Chain: Pharos Atlantic, chain ID `688689`
- RPC: `https://atlantic.dplabs-internal.com`
- SponsorRegistry: `0x6971878d08a820dcd2ac83a879752788ade4f6c5`
- Repo: `<repo URL>`
- Commit: `<commit hash>`

## Deployment

- QuotaSponsor address: `<0x…>`
- Deploy tx hash: `<0x…>` · block `<n>` · explorer `<link>`
- Constructor args: owner `<0x…>`, registry `0x6971…f6c5`,
  expectedChainId `688689`, maxTxPerSender `<n>`,
  maxBudgetPerSender `<wei>`, maxValuePerTx `<wei>`, maxGasLimit `<n>`,
  maxFeePerGasCap `<wei>`, maxPriorityFeePerGasCap `<wei>`,
  policyExpiry `<unix|0>`, allowCreation `<bool>`
- Bytecode source: `artifacts/QuotaSponsor.json` (solc `<version>`,
  optimizer 200 runs) — deployed bytecode matches artifact: `<yes/no + how checked>`
- IdentityProbe address (optional): `<0x… or n/a>`

## Policy configuration evidence

- Allowlisted target(s) + selector(s): `<target, selector, tx hash>`
- Per-sender quota override(s), if any: `<sender, maxTx, maxBudget, tx hash>`

## Registry funding

- `lock()` / `lockFor(address)` tx hash: `<0x…>` · amount `<wei>`
- ERC-165 probes passed at deposit (registry would have reverted otherwise):
  `supportsInterface(0x01ffc9a7)=true`, `(0xffffffff)=false`,
  `(0x1e0cf379)=true` — evidence: `<eth_call output / explorer link>`

## Sponsored transaction evidence

- Sponsored tx (type `0x53`) hash: `<0x…>` · block `<n>` · explorer `<link>`
- Sender: `<0x…>` · payer (QuotaSponsor): `<0x…>`
- Call: to `<0x…>`, selector `<0x…>`, value `<wei>`, gasLimit `<n>`,
  maxFeePerGas `<wei>`, maxPriorityFeePerGas `<wei>`, nonce `<n>`
- Receipt status: `<1/0>` · gasUsed `<n>`
- Sender balance before/after (value only, no gas): `<wei> → <wei>`
- `SponsorshipApproved` log: reserve `<wei>`, usedTx `<n>`, usedBudget `<wei>`
- Negative case (policy denial): `<what was denied, previewWillPay reason code, evidence>`

## Preflight Guard output

```text
<paste full `npm run preflight -- …` output for the sponsored tx above>
```

## Tests

```text
<paste `npm test` summary: tests / pass / fail / skipped>
```

Spec vector check: tx hash
`0xc66e09ea428485b2dbf61a7c74b39acaf302aa8670b3dd7d4f212c06709607fe`
reproduced by `test/sponsoredTx.test.mjs`: `<pass>`

## Known limitations (state honestly)

- Registry vault water-level (lock balance / `max_gasprice` / pending
  withdrawal) not verifiable from published getters; preflight reports it
  as UNKNOWN.
- Quota budget reserves worst case `gasLimit * maxFeePerGas`; actual
  `gas_used` is not refunded to the quota.
- `<anything else unverified>`
