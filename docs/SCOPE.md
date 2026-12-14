# Scope

What this repository contains, what of it is ours, and what it relies on.

## Ours — in scope

On chain:

| Network | Contract | Source | Role |
|---|---|---|---|
| EVM | `WelsentMandateValidator`, `WelsentMandatePayer` | `src/WelsentMandateValidator.sol`, `src/WelsentMandatePayer.sol` | ERC-7579 validator of the company's smart account: the executor pays only exact items of mandates its signers signed; new recipients only through the signing window; the fee leg only to the treasury, capped |
| EVM | `WelsentRootValidator` | `src/WelsentRootValidator.sol` | The account's root validator: the owner's Passkey, a module whitelist, the owner's timelock on root operations |
| EVM | `WelsentRecoveryModule` | `src/WelsentRecoveryModule.sol` | ERC-7579 executor: recovery of the root key by recovery Passkeys after a delay |
| EVM | `WelsentSigningWindow` | `src/WelsentSigningWindow.sol` | Library: the WebAuthn origin right after the challenge |
| EVM, TRON | `WelsentAcquiringEscrow`, `WelsentAcquiringReceiver` | `src/WelsentAcquiringEscrow.sol` | Invoice escrow: a receiver per payment, release to the company and the treasury, refunds |
| EVM, TRON | `WelsentEscrow`, `WelsentEscrowReceiver`, `WelsentEscrowProxy`, `WelsentQuorumAdmins` | `src/WelsentEscrow.sol`, `src/WelsentQuorumAdmins.sol` | The next escrow, not deployed yet: receivers for many payments, a platform's share, a freeze, a release by anyone after a notice; upgradeable after 8 days |
| EVM | `WelsentAccessKeyBackup` | `src/WelsentAccessKeyBackup.sol` | Encrypted access keys a Passkey can find on chain |
| EVM | `WelsentPaymaster`, `WelsentPaymasterProxy` | `src/WelsentPaymaster.sol` | Verifying paymaster: sponsors operations a signer key approved |
| EVM, TRON | `WelsentRegistry`, `WelsentAllowances`, `WelsentExecutors`, `WelsentAdmins` | `src/Welsent{Registry,Allowances,Executors,Admins}.sol` | Version registry, fee allowances per token, the executors registry, the admin Passkeys shared by escrow and executors |
| TRON | `WelsentWallet`, `WelsentWalletProxy`, `WelsentWalletFactory` | `src/WelsentWallet.sol` | The whole wallet on TRON (no ERC-4337 there): mandates, root operations, recovery |
| Solana | `welsent_wallet` | `solana/programs/welsent_wallet` | The wallet program |
| Solana | `welsent_escrow` | `solana/programs/welsent_escrow` | The invoice escrow program |
| TON | `welsent_wallet.tolk` | `ton/` | The wallet |
| TON | `welsent_escrow.tolk`, `welsent_escrow_receiver.tolk`, `escrow-types.tolk` | `ton/` | The invoice escrow and its per-payment receiver |
| TON | `merchant_escrow.tolk`, `merchant_escrow_receiver.tolk`, `merchant_receiver_start.tolk`, `merchant-escrow-types.tolk`, `quorum-admins.tolk`, `signing-window.tolk` | `ton/` | The next escrow, not deployed yet: the rules of `WelsentEscrow` on TON |
| TON | `welsent_registry.tolk`, `welsent_executors.tolk`, `admins.tolk` | `ton/` | Version registry, executors registry, admin Passkeys |

Off chain:

| What | Source | Role |
|---|---|---|
| Client-side signing | `signing/` (`@welsent/signing`) | What a Passkey or a server signer signs and the messages the executor sends, for every network. The question for an auditor: does what the signer is shown and signs match what the contract verifies? The contract tests build every transaction with it, so a mismatch fails a test |
| Deploy scripts | `script/` (EVM, `forge script`), `deploy/{tron,ton,solana}/` | How the contracts are deployed and initialised |

## Not ours — trusted, out of scope (how ours use them is in scope)

- **EVM:** Kernel v3.1 by ZeroDev — the smart account and its factory `0xaac5D4240AF87249B3f71BC8E4A2cae074A3E419`
  (our modules are its plugins); ERC-4337 EntryPoint v0.7 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`; Pimlico's
  verifying paymaster `0x777777777777AeC03fd955926DbF81597e66834C`; P-256 verification — the chain's RIP-7212
  precompile `0x…0100`, else the verifier `0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a`; the canonical CREATE2 deployer;
  Multicall3 `0xcA11bde05977b3631167028862bE2a173976CA11` (balance reads only).
- **Solana:** the System, SPL Token, Token-2022 and Associated Token Account programs; the secp256r1 precompile
  (SIMD-0075); the instructions sysvar.
- **TON:** TEP-74 jetton wallets and minters of the tokens; TVM's `P256_CHKSIGNS`.
- **Every network:** the token contracts (USDT, USDC, …).

## Not ours — compiled into ours (in scope as used)

Solady (`WebAuthn`, `ECDSA`, `SignatureCheckerLib`, `MerkleProofLib`, `LibClone`, `SafeTransferLib`, `Ownable`,
`UUPSUpgradeable`; `lib/solady`), forge-std (tests and scripts only), Anchor (`anchor-lang`, `anchor-spl`) and the
Solana crates for keccak, sha256 and the instructions sysvar, Tolk's standard library.

## Out of scope

- `ton/legacy/` — earlier versions of the TON wallet, kept so the tests can check a wallet moving to the current code.
- `ton/jetton/` — the reference Tolk jetton (`ton-blockchain/tolk-bench`, MIT, unchanged), a test token only.
- `test/`, `solana/test/`, `ton/test/` — tests.
