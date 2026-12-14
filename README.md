# Welsent contracts

The on-chain code of Welsent wallets and invoice escrows on EVM chains, TRON, Solana and TON, and the off-chain code
that builds what their signers sign.

A company's Welsent wallet is controlled by the company's Passkeys: the owner's Passkey is the root key, signer
Passkeys (and server signer keys) sign payout mandates, recovery Passkeys can replace a lost root key after a delay.
Welsent's executor only submits what signers signed; it cannot move funds or change a wallet by itself. Invoice
payments go to a per-payment receiver of the escrow and are released to the company (and the fee to the treasury)
or refunded to the payer.

| Network | Wallet | Escrow | Docs |
|---|---|---|---|
| EVM (Base, Arbitrum, BNB Chain, Polygon) | Kernel v3.1 smart account with `WelsentMandateValidator`, `WelsentRootValidator`, `WelsentRecoveryModule` | `WelsentAcquiringEscrow` | [docs/evm-tron.md](docs/evm-tron.md) |
| TRON | `WelsentWallet` (proxy per wallet, factory) | `WelsentAcquiringEscrow` | [docs/evm-tron.md](docs/evm-tron.md) |
| Solana | `welsent_wallet` program | `welsent_escrow` program | [docs/solana.md](docs/solana.md) |
| TON | `welsent_wallet.tolk` | `welsent_escrow.tolk` + receiver | [docs/ton.md](docs/ton.md) |

What is ours and what we rely on: [docs/SCOPE.md](docs/SCOPE.md). What the contracts protect, from whom, and the invariants an attack has to break: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Known issues and their status:
[audit/INTERNAL_REVIEW.md](audit/INTERNAL_REVIEW.md).

## Layout

| Path | What |
|---|---|
| `src/` | Solidity contracts (EVM and TRON) |
| `solana/programs/` | Solana programs (Anchor) |
| `ton/` | TON contracts (Tolk); `ton/legacy/` earlier wallet versions, `ton/jetton/` a test token |
| `signing/` | `@welsent/signing`: the off-chain encodings — mandates, recovery, root operations, TRON calls, Solana instructions, TON messages, server signer assertions |
| `artifacts/` | `@welsent/contracts`: the TON code of every version, the mainnet addresses (`deployments/mainnet.json`); `scripts/pack.mjs` adds the ABIs, the Solana programs and their ids |
| `test/`, `solana/test/`, `ton/test/` | Tests: Foundry (with fork tests), LiteSVM, `@ton/sandbox` |
| `script/`, `deploy/` | Deployment: `forge script` for EVM; TRON, TON and Solana scripts |
| `storage-layouts/` | The deployed storage layout of upgradeable contracts, checked by `scripts/check-storage-layout.mjs` |

## Build and test

```bash
git clone --recurse-submodules <this repository>   # lib/forge-std, lib/solady
pnpm install
pnpm --filter @welsent/signing build

# EVM and TRON (Foundry 1.8.3, solc 0.8.28); fork tests run against Base Sepolia at a fixed block (FORK_BLOCK)
BASE_SEPOLIA_RPC_URL=<a Base Sepolia RPC URL> forge test -j 2
node scripts/check-storage-layout.mjs

# Solana programs (the official Anchor image), then the Solana and TON tests
solana/build.sh
pnpm test
```

The forked EVM lacks Base's RIP-7212 P-256 precompile; the tests emulate it at `0x100` with the reference verifier
deployed on the same chain. `pnpm test` runs the TON contracts in the `@ton/sandbox` emulator (compiled by
`@ton/tolk-js`) and the Solana programs in LiteSVM against `solana/target/deploy/*.so` (skipped locally when not
built). Every transaction in these tests is built by `@welsent/signing`, so an encoding that disagrees with a
contract fails a test; every refusal is checked for its exact error.

## Mainnet code from these sources

Every mainnet contract (tag `mainnet-v1`, deployed 2026-11-28) is listed in `artifacts/deployments/mainnet.json`.
The EVM contracts are verified on Basescan, Arbiscan, BscScan, Polygonscan and Sourcify. Tronscan cannot verify the
TRON ones: it compiles only with the TRON fork of solc, and they were built by upstream solc (the next ones are built by
the fork, see below). The TON verifier now offers Tolk 1.4.2, the version used here; the contracts are not verified there
yet. The deployed code is upstream solc 0.8.28 (`foundry.toml`) and Tolk 1.4.2 (`@ton/tolk-js`). Anyone can check it:

```bash
forge build
npx tsx scripts/reproduce-mainnet.ts   # read-only: TronGrid and toncenter, nothing signed
```

TRON — each contract's runtime code against `out/`, byte for byte with the metadata (which commits to every source
file's hash), immutables masked. TON — each contract's code hash against the compiled one. A TON wallet is checked
against `artifacts/ton/welsent_wallet-v14.json` once one is deployed.

## TRON build

TRON contracts to deploy are built by TRON's own solc (github.com/tronprotocol/solidity, release `tv_0.8.28`), the only
one Tronscan verifies:

```bash
TRON_SOLC=<path to TRON's solc> node deploy/tron/build.mjs   # needs forge, for flattening
```

It writes `out-tron/<Source>.sol` — one file per source, the one to upload to Tronscan — and the ABI and code the deploy
scripts send. Tronscan's form: `tron_v0.8.28+commit.9c4253d2`, optimization on, 200 runs, VM version `cancun`, ViaIR no,
license MIT. The fork emits opcodes an EVM does not know, so Foundry's tests run on the upstream build only; this one can
be run on a TRON node only.

## CI

`.github/workflows/ci.yml` on pull requests and by hand: Foundry tests (fork tests need the repository secret
`BASE_SEPOLIA_RPC_URL`) and the storage layout check; `@welsent/signing`, the Solana programs built in the Anchor
image and the Solana and TON tests; Slither, clippy and coverage as reports.

## License

MIT, see `LICENSE`. The Welsent name and logo are not licensed, see `NOTICE`.
