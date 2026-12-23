# EVM and TRON contracts

Reference for the Solidity contracts in `src/`, for auditors and integrators. It describes the code as it is in this
repository; where a statement and the code disagree, the code is right. What is in and out of scope, and which
third-party contracts these rely on, is in [`SCOPE.md`](./SCOPE.md).

| Source | Contracts | Networks |
|---|---|---|
| `src/WelsentMandateValidator.sol` | `WelsentMandateValidator` (ERC-7579 validator) | EVM |
| `src/WelsentMandatePayer.sol` | `WelsentMandatePayer` (deployed by the validator's constructor) | EVM |
| `src/WelsentRootValidator.sol` | `WelsentRootValidator` (ERC-7579 validator, the account's root) | EVM |
| `src/WelsentRecoveryModule.sol` | `WelsentRecoveryModule` (ERC-7579 executor) | EVM |
| `src/WelsentSigningWindow.sol` | `WelsentSigningWindow` (library) | EVM, TRON |
| `src/WelsentWallet.sol` | `WelsentWallet`, `WelsentWalletProxy`, `WelsentWalletFactory` | TRON |
| `src/WelsentRegistry.sol` | `WelsentRegistry` (approved versions) | EVM, TRON |
| `src/WelsentAllowances.sol` | `WelsentAllowances` (fee-cap allowance per token) | EVM, TRON |
| `src/WelsentAdmins.sol`, `src/WelsentExecutors.sol` | `WelsentAdmins` (abstract), `WelsentExecutors` | EVM, TRON |
| `src/WelsentPaymaster.sol` | `WelsentPaymaster`, `WelsentPaymasterProxy` | EVM |
| `src/WelsentAcquiringEscrow.sol` | `WelsentAcquiringEscrow`, `WelsentAcquiringReceiver` | EVM, TRON |
| `src/WelsentEscrow.sol` | `WelsentEscrow`, `WelsentEscrowReceiver`, `WelsentEscrowProxy` (not deployed yet) | EVM, TRON |
| `src/WelsentQuorumAdmins.sol` | `WelsentQuorumAdmins` (abstract, for `WelsentEscrow`) | EVM, TRON |
| `src/WelsentAccessKeyBackup.sol` | `WelsentAccessKeyBackup` | EVM |

Compiler: solc 0.8.28, `evm_version = cancun`, optimizer 200 runs (`foundry.toml`). The deployed TRON
contracts came from the same Foundry build (`out/`); the next ones are built by TRON's solc 0.8.28 with the same settings
(`deploy/tron/build.mjs` → `out-tron/`).

## 1. Overview

### 1.1 The EVM wallet

A customer's wallet on an EVM network is a ZeroDev **Kernel v3.1** smart account (ERC-4337, EntryPoint v0.7) with three
Welsent modules:

- `WelsentRootValidator` — Kernel's root validator. Holds the owner's P-256 Passkey (the **root key**) and restricts what
  a root signature can do: a fixed call whitelist, a timelock (the owner's delay) on everything that is not a
  cancellation, an emergency exit address, moves to newer approved versions.
- `WelsentMandateValidator` — a second validator, granted Kernel's `execute` selector. It lets the **executor** (a
  Welsent hot key) submit operations that pay exact items of **mandates** signed by registered signer Passkeys. The
  only call such an operation can make is a DELEGATECALL of `WelsentMandatePayer.payItems`.
- `WelsentRecoveryModule` — an executor module. Recovery Passkeys can replace the root key after a fixed delay; they
  never move funds. Starting a recovery freezes payouts and voids the root key's plans.

The account address is Kernel's (factory + init data): it commits to the root validator, the owner's first key, the
mandate module's install data (executors registry, executor, treasury, first signer) and the index.

Kinds of operations:

| Operation | Validated by | Signed by | Effect |
|---|---|---|---|
| Payout set | `WelsentMandateValidator` | executor (ECDSA) + one signer Passkey over a Merkle root of items | `payItems` pays each item it can; at once |
| Immediate root operation | `WelsentRootValidator` | root Passkey | only cancellations, `schedule`, a delay raise, an exit address proposal |
| Scheduled root operation | `WelsentRootValidator` | root Passkey signs `schedule(keccak256(callData))` | the exact callData runs once, from the owner's delay on, for 7 days, without a further signature |
| Exit | `WelsentRootValidator` | root Passkey | transfers to the account's exit address only; at once, also during a recovery |
| Move to a newer version | `WelsentRootValidator` | root Passkey | the exact `upgradeCallData` batch; at once, only to a version `WelsentRegistry` approved |
| Recovery | `WelsentRecoveryModule` (called directly) | recovery Passkeys (1 of 1, 2 of 3 or 2 of 2) | new root key after `DELAY` |

### 1.2 The TRON wallet

TRON has no ERC-4337. `WelsentWallet` is one contract that does what Kernel and the three modules do, with the same
signature formats, so one Passkey signature can cover EVM and TRON operations (Merkle trees with leaves from several
networks). Each wallet is a `WelsentWalletProxy` (ERC-1967) created by `WelsentWalletFactory` with CREATE2; the address
commits to the factory, an index, the executor, a backup-executor slot (in the salt only), the treasury and the first
Passkey — not to the code.

### 1.3 Shared contracts

- `WelsentRegistry` — the versions a wallet may move to with the owner's signature alone (EVM: `WelsentRootValidator`
  versions; TRON: `WelsentWallet` implementations). Proposals wait a public delay.
- `WelsentAllowances` — the per-token allowance added to the fee cap; changes wait a public delay; the wallets bound
  what they take from it.
- `WelsentExecutors` — names the executor of every wallet of one Welsent environment on a network; changed by one admin
  Passkey (`WelsentAdmins`).
- `WelsentPaymaster` — Welsent's own ERC-4337 verifying paymaster, accepted beside Pimlico's.
- `WelsentAcquiringEscrow` — invoice payments: a CREATE2 receiver per payment, release to the company and the
  treasury, refunds.
- `WelsentEscrow` — the next escrow (not deployed yet): a receiver for many payments, shares for a platform, a freeze, a
  release by anyone after a notice, refunds to an address the merchant signed (§12a).
- `WelsentAccessKeyBackup` — encrypted blobs addressed by a key derived from a Passkey.

Off-chain encodings of everything signed here live in `signing/` (`@welsent/signing`). The executor is Welsent's
off-chain service holding the executor key.

## 2. Roles

| Role | Key | Can | Cannot |
|---|---|---|---|
| Owner (root key) | The customer's Passkey (P-256 WebAuthn) | Immediately: remove a signer, cancel its plan, schedule, raise its delay, propose an exit address (in the signing window), exit to the exit address, move to an approved newer version. After its delay: any whitelisted call (transfers, signers, treasury, recovery keys, root key, module install/uninstall; TRON: any call, including `upgradeTo` of any wallet implementation) | Run Kernel administration (`upgradeTo`, `changeRootValidator` outside the move, other modules, hooks, delegatecall); sign ERC-1271 messages; cancel a recovery; act (except exit, signer removal and plan cancellation) while a recovery is pending |
| Mandate signer | A Passkey registered by the owner | Sign mandates; items to known recipients; items to new recipients when signed in the signing window; forget a recipient | Exceed the signed item; send a fee anywhere but the treasury or above the cap |
| Known-only signer | A P-256 key added with `addKnownOnlySigner` (a company server key) | As a signer, but only items to recipients already known; forget a recipient | Pay or add a recipient that is not known, whatever its clientDataJSON says |
| Recovery keys | 1 of 1 or 2 of 3 recovery Passkeys, or 2 of 2 server keys | Start a recovery (approvals at the threshold); cancel a pending recovery (at the threshold; under 2 of 2 either one alone) | Move funds; shorten `DELAY`; replace a pending request |
| Root key + recovery keys together | Both | `resolve`: new root key and/or new recovery keys at once, pending recovery cancelled, plans voided | — |
| Executor | Welsent hot key (ECDSA) | Submit payout sets the signers signed (EVM: sign `executorDigest`; TRON: be `msg.sender` of `executeMandates`) | Move anything without a signed item; choose a paymaster other than the two; alter the treasury or the call |
| Executors admins | 1..8 admin Passkeys of a `WelsentExecutors` | Name the executor for every wallet of the environment, at once; propose/cancel the admin list | Sign anything for a wallet |
| Executors / escrow owner | Welsent cold key | Propose or cancel the admin list (applies after 24 h); hand over ownership after 24 h; escrow: disable the operator | Name an executor or operator; refund |
| Treasury | Welsent's address per network | Receives fee legs (EVM: sent; TRON: reserved, collected by anyone) | — |
| Registry owner | Welsent cold key | Propose a version (approved after `DELAY`), cancel/revoke at once, hand over ownership after `DELAY` | Move any wallet (the owner signs the move) |
| Allowances owner | Welsent cold key | Propose a token's allowance (in effect after `DELAY`), cancel | Raise a wallet's cap above its code's bound |
| Paymaster owner | Welsent cold key | Set the signer, withdraw deposit and stake, upgrade the paymaster code | — |
| Paymaster signer | Welsent hot key | Decide which operations the paymaster deposit sponsors | Touch an account |
| Escrow operator | Welsent hot key | Release (to `terms.company` / `terms.treasury` only), refund a bound payment to its payer, disable itself | Refund an unbound payment; change terms |
| Escrow admins | 1..8 admin Passkeys | Refund any payment (unbound: to any address; bound: only to its payer), name or remove the operator, propose/cancel the admin list | Release elsewhere than the terms say |
| Anyone | — | Submit due plans, recoveries, `syncExecutor`, `applySafeAddress`, `applyAdmins`, `applyProposal`, TRON `collectFees`, `adoptExecutors`, `createWallet` | — |

What Welsent's keys alone (executor, admins, cold keys, paymaster) can do to a customer wallet: pay items its signers
signed, change who submits them, approve a version the owner may then move to, set allowances within the code's
bounds. None of them can move a wallet's funds or change its keys without the owner's or recovery keys' signatures.

## 3. Shared conventions

**WebAuthn.** Every Passkey check is Solady `WebAuthn.verify(challenge, requireUV = true, …)`: `type` is
`"webauthn.get"`, the base64url challenge at `challengeIndex`, the authenticator flags UP and UV set, the P-256
signature over `sha256(authenticatorData ‖ sha256(clientDataJSON))` with `s ≤ n/2`. P-256 goes through Solady `P256`:
the RIP-7212 precompile at `0x…0100`, else the verifier contract `0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a`. No
contract checks the `rpIdHash` or the origin, except the signing-window check below. A key is identified by
`keccak256(abi.encode(x, y))` (signer id, recovery key id; admins use `keccak256(abi.encodePacked(x, y))` — the same
bytes).

**Signing window.** `WelsentSigningWindow.originHash(clientDataJSON, challengeIndex)` returns `keccak256(origin)` when,
right after the 43-character challenge and its closing quote, the JSON reads `,"origin":"<origin>"` and the origin's
closing quote is followed by `}` or `,"crossOrigin":false`; otherwise `bytes32(0)` (malformed, or a cross-origin
frame). A contract accepts the origin if its hash is one of its 1–4 immutable `signingOrigin0..3`. The mainnet profile
has one origin, `https://sign.welsent.com`.

**Merkle trees.** Sorted pairs (`a < b ? keccak(a‖b) : keccak(b‖a)`), as OpenZeppelin / merkletreejs `sortPairs`.

**Typehashes** below are hashed with plain `abi.encode` — not EIP-712 (no domain separator, no `0x1901`).

**Signed digests**

| Signer | What is signed | Binds |
|---|---|---|
| Mandate signer | WebAuthn challenge `keccak256(abi.encode(keccak256("Welsent.Mandate.v1"), root))` | Merkle root of item leaves |
| (item leaf) | `keccak256(abi.encode(ITEM_TYPEHASH, chainId, module, account, token, recipient, amount, feeRecipient, feeAmount, validUntil, itemId))`, `ITEM_TYPEHASH = keccak256("MandateItem(uint256 chainId,address module,address account,address token,address recipient,uint256 amount,address feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)")` | chain, module (TRON: the wallet), account (TRON: the wallet), the item; `feeRecipient` is the treasury when `feeAmount ≠ 0`, else zero |
| Executor (EVM) | EIP-191 of `keccak256(abi.encode(keccak256("MandateExecution(uint256 chainId,address module,address account,uint256 nonce,bytes32 callDataHash)"), chainId, module, account, nonce, keccak256(callData)))` | chain, module, account, nonce, callData; no gas fields, no paymaster |
| Root key (EVM) | the `userOpHash`, or EIP-191 of a Merkle root whose leaves are `userOpHash`es | everything in the operation |
| Root key (EVM, gas-free) | `keccak256(abi.encode(keccak256("EvmRootOperation(uint256 chainId,address validator,address account,uint256 nonce,bytes32 callDataHash,uint48 validUntil)"), …))`, or EIP-191 of a Merkle root of such leaves | no gas fields, no paymaster; only valid with Welsent's gas approval (below) |
| Executor's gas approval (EVM root, v13) | EIP-191 of `keccak256(abi.encode(keccak256("WelsentSponsoredRootOperation(address validator,bytes32 userOpHash)"), validator, userOpHash))` | the whole operation: gas fields, paymaster data, nonce, chain (through the `userOpHash`) |
| Root key (TRON) | `keccak256(abi.encode(keccak256("RootOperation(uint256 chainId,address account,uint256 nonce,uint48 validUntil,bytes32 callsHash)"), chainId, wallet, nonce, validUntil, keccak256(abi.encode(calls))))`, or EIP-191 of a Merkle root | chain, wallet, nonce, expiry, calls |
| Recovery keys (start) | `keccak256(abi.encode(keccak256("Welsent.Recovery.v1"), module, account, requestId, newX, newY, authenticatorIdHash, validUntil))` | module and account, **no chain id** |
| Recovery keys (cancel) | `keccak256(abi.encode(keccak256("Welsent.RecoveryCancel.v1"), module, account, requestId, validUntil))` | the pending request |
| Root key and recovery keys (resolve) | `keccak256(abi.encode(keccak256("Welsent.RecoveryResolve.v1"), module, account, requestId, newX, newY, authenticatorIdHash, threshold, keysHash, validUntil))` | the decision |
| Admin Passkey | `keccak256(abi.encode(ADMIN_DOMAIN, chainId, contract, adminNonce, validUntil, action))`; `ADMIN_DOMAIN` = `keccak256("WelsentExecutorsAdmin.v1")` or `keccak256("WelsentAcquiringEscrowAdmin.v1")` | chain, contract, the contract's single nonce, deadline, action |
| Paymaster signer | EIP-191 of `sponsorHash` (§10) | the whole operation but the paymaster signature, chain, paymaster, window |
| Backup key | EIP-191 of `keccak256(abi.encode(keccak256("Welsent.AccessKeyBackup.v1"), chainId, contract, owner, nonce, keccak256(blob)))` | chain, contract, owner, nonce, blob |

The domains keep each signature from being usable as another kind. One mandate root may mix EVM and TRON leaves; one
root signature may cover EVM operations and TRON root operations as leaves of one Merkle root.

## 4. `WelsentMandateValidator` and `WelsentMandatePayer`

### Purpose

The executor key submits UserOperations for the account; such an operation can only pay exact items of a mandate a
registered signer signed, sponsored by one of two paymasters, with the account's treasury as the only fee destination.

### Immutables (constructor)

`paymaster` (Pimlico's, non-zero), `welsentPaymaster` (zero — none), `signingOrigin0..3` (1–4 non-empty origins),
`executorRegistry0..3` (1–4 non-zero `WelsentExecutors`), `payer` — a `WelsentMandatePayer` deployed by the constructor
with `allowances` (a `WelsentAllowances`) and up to 24 `chainId << 96 | max` native maxima.

### Per-account state

All mappings have the account as the innermost key (ERC-7562 associated storage).

| Variable | Meaning |
|---|---|
| `executorOf` | the account's copy of its executor (zero — not installed) |
| `executorsOf` | the account's executors registry (one of the four immutables) |
| `treasuryOf` | the only fee destination |
| `epochOf`, `signerEpoch`, `signerList` | signers of the current epoch; uninstall bumps the epoch |
| `knownOnly[signerId]` | the signer pays known recipients only |
| `recipientState` | `0` unknown (ask `predecessorOf`), `1` known, `2` forgotten |
| `usedBits` | one bit per item: index = low 64 bits of `itemId`, 256 per word |
| `predecessorOf` | the module version the account moved from |
| `frozenOf` | payouts stopped (a recovery is pending) |
| `backupExecutorOf`, `primaryRevokedOf` | never written; kept so the getters exist |

### Install and administration

`onInstall(data)` (reverts if already installed):

- `abi.encode(executors, executor, treasury, x, y)` (160 bytes): a new account or a recovery's re-install. `executors`
  must be one of the fixed registries; `executor` and `treasury` non-zero; `(x, y)` the first signer. The executor is
  taken from the data, not read from the registry (an account is created during validation).
- `abi.encode(MIGRATE, predecessor[, executors])` (64 or 96 bytes), `MIGRATE = keccak256("Welsent.Migrate.v1")`: a move
  from an earlier version still installed. Requires `predecessor.executorOf(account) ≠ 0`; the registry is the given
  one or the fixed registry whose `executor()` equals the predecessor's executor (none — `ZeroExecutors`); the executor
  is read from that registry; the treasury and signers (with their known-only flags, from `signersOf`) are copied;
  `predecessorOf` is set so the predecessor's known recipients stay known.

`onUninstall` clears the executor, registry, freeze and signer list and bumps the epoch (every signer is gone). It
leaves `usedBits`, `recipientState` and `treasuryOf`.

Account-only (called by the account, i.e. a root operation): `setTreasury`, `addSigner(x, y)` (clears the known-only
flag), `addKnownOnlySigner(x, y)`, `removeSigner(signerId)`, `setFrozen(bool)` (called through the account by the
recovery module). Anyone: `syncExecutor(account)` copies `executorsOf[account].executor()` into `executorOf`.

### Validation (`validateUserOp`)

Refuses unless `msg.sender == userOp.sender`. All checks run regardless of earlier failures (no early return), so gas
estimation with a placeholder signature takes the same path. Any failure returns `SIG_VALIDATION_FAILED`; success
returns the earliest item `validUntil` (bits 160–207), `validAfter` 0. State written during a failed validation reverts
with the operation.

Operation checks:

1. `paymasterAndData[0:20]` is `paymaster` or `welsentPaymaster` (`isPaymaster`).
2. `userOp.signature[0:65]` recovers (EIP-191 of `executorDigest`) to `executorOf[account]` (non-zero).
3. `frozenOf[account]` is false.
4. `callData` is, byte for byte, `expectedCallData(treasuryOf[account], items)` = Kernel
   `execute(bytes32(0xff << 248) /* DELEGATECALL, default exec type */, payer ‖ abi.encodeCall(payItems, (treasury, items)))`,
   with `items = count (1 byte, ≥ 1) ‖ count × 110-byte items`.

Packed item: `token 20 | recipient 20 | amount 16 | feeAmount 16 | validUntil 6 | itemId 32` (`packedItem`). The
signature after the executor's 65 bytes: `signerX 32 | signerY 32 | r 32 | s 32 | challengeIndex 2 | typeIndex 2 |
authenticatorData length 2 + bytes | clientDataJSON length 2 + bytes`, then per item `proof length 1 | 32 × proof`;
it must end exactly after the last proof.

Mandate checks:

- `(signerX, signerY)` is a signer of the current epoch.
- Every item's leaf proves the same root (the first item's); the Passkey signed `mandateChallenge(root)`.
- Per item: `validUntil ≠ 0`, `recipient ≠ 0`, its bit not set (also within the operation) — the bit is then set and
  `MandateItemUsed` emitted.
- Payout or add (`token ≠ FORGET_TOKEN`): `feeAmount == 0` or `feeAmount ≤ amount / 20 + bound`, where `bound` is the
  chain's native maximum for the native coin and `10 × 10^18` for any token (validation may not read the allowances or
  the token's decimals; the payer applies the exact cap). If the recipient is not known: the signer must not be
  known-only, and the clientDataJSON's origin must be a signing origin (read once per operation, only when needed);
  the recipient becomes known (`RecipientKnown`). If it is known and `amount == 0`: invalid (adding a known recipient).
- Forget (`token == FORGET_TOKEN = address(1)`): `amount == 0` and `feeAmount == 0`; any signer, no window; if the
  recipient is known it becomes forgotten (`RecipientForgotten`).

`isKnownRecipient(recipient, account)`: state `1` → true, `2` → false, `0` → the predecessor's `isKnownRecipient`
(a chain through earlier versions). A forgotten recipient is never revived from a predecessor; `knownRecipient` reads
only this module's state.

`isValidSignatureWithSender` always returns `0xffffffff`.

### Execution (`WelsentMandatePayer.payItems`)

Runs only by DELEGATECALL (`address(this) != self`), as the account, stateless. Per item, in order:

| Case | Result |
|---|---|
| `token == FORGET_TOKEN`, or `amount == 0 && feeAmount == 0` | nothing |
| `feeAmount > amount / 20 + allowanceOf(token)` | skipped, `MandateItemSkipped(itemId, 5)` |
| balance unreadable | skipped, reason `9` |
| balance `< amount + feeAmount` | skipped, reason `8` |
| `amount ≠ 0` and the payout transfer fails or the balance does not drop by exactly `amount` | skipped, reason `9` |
| (how a transfer is sent) | the native coin by a call of at most `NATIVE_SEND_GAS` (100 000) gas copying no return data; a token's `transfer`, `balanceOf` and `decimals` (and the allowances registry's `allowanceOf`, R3-19) with at most `TOKEN_SEND_GAS` (300 000) and one word of answer read — none, or exactly 1, is success; so a recipient or token burning gas, returning a megabyte or a non-bool word fails only its own item (audit/INTERNAL_REVIEW.md R3-14) |
| fee transfer to `treasury` fails | `MandateFeeNotSent(itemId)` (the payout went) |

`allowanceOf(token) = min(WelsentAllowances.allowanceOf(token), max)`, `max` = `nativeMax()` for `address(0)`, else
`10 × 10^decimals` (decimals unreadable or above 36 → 0). Events are emitted by the account. Token transfers accept
no return value or a word equal to 1, with a gas cap; native transfers use `call` with `NATIVE_SEND_GAS` (R3-14).

### Invariants and trade-offs

- An item is consumed in validation: a failure before execution (bundler, paymaster, gas) leaves it usable; an
  operation that executed consumes every item, paid or skipped. A skipped item needs a new signature.
- A recipient becomes known in validation, even if execution then skips its item.
- Two items whose `itemId` share the low 64 bits cannot both be paid (uniqueness is the signer's responsibility).
- A move to a new module starts with fresh `usedBits`; leaves bind the module address, so items signed for the earlier
  module are not valid on the new one.
- The executor copy is updated only by `syncExecutor` or a re-install: after an admin changes the registry's executor,
  the previous executor still validates on an account until someone syncs it on that network.
- The executor in fresh install data is not checked against the registry; `syncExecutor` replaces it with the
  registry's.
- Validation calls the predecessor (`isKnownRecipient`) and the payer (`nativeMax`) — view calls.

## 5. `WelsentRootValidator`

### Immutables

`mandateValidator`, `recoveryModule` (the only installable modules), `registry`, `DEFAULT_DELAY` (≤ 72 h),
`MIN_DELAY` (non-zero, ≤ default), up to 24 per-chain unsponsored caps; `paymaster` and `welsentPaymaster` are read from
the mandate validator. Constants: `MAX_DELAY = 72 hours`, `WINDOW = 7 days`, `VERSION() = 14`.

### State

`webAuthnValidatorStorage[account]` (root key `(pubKeyX, pubKeyY)`; name and shape as ZeroDev's WebAuthn validator),
`scheduledOf[callDataHash][account] = {readyAt, epoch}`, `epochOf`, the owner's delay setting, `safeAddressOf`,
`safeProposalOf = {safe, readyAt, epoch}`. The delay and the exit address survive the owner's root key change; a recovery
that installs a new root key (`onUninstall(RECOVERED)` from `WelsentRecoveryModule`) clears the exit address and its
proposal (audit/INTERNAL_REVIEW.md R3-13: one a thief planted would outlive him; the new owner proposes one again under the delay).

### Install

`onInstall(abi.encode(x, y, authenticatorIdHash))`, or `abi.encode(MIGRATE, predecessor)`: copies the predecessor's
root key and delay (raised to `MIN_DELAY` if shorter) and, if the predecessor answers `safeAddressOf`, the exit address.
`onUninstall` deletes the key and bumps `epochOf` — every plan and exit proposal of that key is void. A root key change
is a scheduled root operation in which the account calls the root validator's `onUninstall` and `onInstall(newKey)`
directly (as the recovery module does).

### Signature formats

- `abi.encode(merkleData, passkeySignature)`; empty `merkleData` — the Passkey signed the `userOpHash`; else
  `merkleData = root ‖ abi.encode(bytes32[] proof)` and it signed EIP-191 of `root`, the hash being a leaf.
  `passkeySignature = abi.encode(authenticatorData, clientDataJSON, typeIndex, r, s, usePrecompiled)`, challenge at
  index 23. This is ZeroDev's multi-chain WebAuthn validator format.
- Gas-free: `0x01 ‖ abi.encode(uint48 validUntil, merkleData, passkeySignature)` over `sponsoredDigest`; accepted only
  with Welsent's gas approval (Pimlico's shared paymaster alone would let anyone send it with too little call gas, or
  out of order, and burn the nonce — audit/INTERNAL_REVIEW.md R3-17), `validUntil ≠ 0` (returned as the operation's
  `validUntil`).
- Welsent's gas approval (`_gasFixedByWelsent`) is either Welsent's own paymaster sponsoring (its signer signed every gas
  field), or — v13, so an unstaked or failing Welsent paymaster never stops a plan or a first operation — Pimlico's
  paymaster in its verifying mode (`paymasterAndData[52] >> 1 == 0`; never its ERC-20 mode, which takes the account's
  tokens) with the signature prefixed `0x03 ‖ 65-byte executor signature` over `executorSponsoredDigest(userOpHash)` by
  the executor the mandate module holds for the account (`executorOf`; none without the module). The rest of the
  signature follows the prefix: empty for a due plan, the gas-free or `userOpHash` form otherwise. The owner's signed
  digests do not change.
- A `userOpHash` signature carries no expiry; the nonce prevents replay.

### Validation decision

1. No paymaster (self-paid, R3-8): the signature must be `0x02 ‖ abi.encode(uint48 at, merkleData, passkeySignature)`
   over the userOpHash (else `SelfPaidSignatureRequired`); while a recovery is pending only an exit may be self-paid
   (`RecoveryPending`). `(verificationGasLimit + callGasLimit + preVerificationGas) × maxFeePerGas` is added to the
   account's day (`selfPaidOf[account]`: a new day once `at ≥ dayStart + 1 day`); the day's total must stay within
   `unsponsoredCap()` for this chain (an unlisted chain: 0), else `UnsponsoredGasTooHigh(total, cap)`. The operation is
   valid only in [at, at + 1 hour] (returned to the EntryPoint, intersected with a plan's own window): validation reads
   no clock, the EntryPoint makes `at` the time. A due plan or any other root operation then follows the rules below,
   with the owner's signature always required.
2. A plan exists for `keccak256(callData)` in the current epoch: revert if a recovery is pending; check the whitelist
   (after-delay rules); require Welsent's gas approval or the root key's `userOpHash` signature; delete
   the plan; return `validAfter = readyAt`, `validUntil = readyAt + WINDOW` (the EntryPoint enforces the window).
3. Otherwise, unless the callData is an exit: if it is the exact move (`_isUpgrade`), revert while a recovery is
   pending; else check the immediate rules (revert on violation); if it proposes an exit address, the signature's
   clientDataJSON must carry a signing origin (`NotInSigningWindow`).
4. Verify the signature (gas-free or `userOpHash` form).

A recovery is pending when `WelsentRecoveryModule.pending(account).readyAt ≠ 0`.

### The whitelist

callData must be Kernel `execute` with mode `SINGLE_CALL` (`0x00…`) or `BATCH_CALL` (`0x01` then zeros) — default
exec type only; decoded as Kernel decodes it. Per call:

| Rule set | Allowed |
|---|---|
| Immediate (signature applies at once) | `this.cancel`, `mandateValidator.removeSigner`, `this.schedule`, `this.setDelay(d)` with `d ≥ delayOf(account)` and `d ≤ MAX_DELAY`, `this.proposeSafeAddress` (window required) — anything else `MustBeScheduled` |
| Immediate, recovery pending | `this.cancel`, `mandateValidator.removeSigner` — anything else `RecoveryPending` |
| After the delay (plan) | any call to another contract, except `proposeSafeAddress`; a call to the account itself only `installModule` / `uninstallModule` of `(1, mandateValidator)` or `(2, recoveryModule)`, an install with a zero hook (the first 20 bytes of its init data) |

Refused everywhere: Kernel administration as a self-call (`upgradeTo`, `changeRootValidator`, `installValidations`,
`invalidateNonce`, other modules or module types, hooks), DELEGATECALL/static/try modes. `isValidSignatureWithSender`
always refuses, which closes Kernel's enable mode.

### Timelock

`schedule(hash)` (account): `readyAt = now + delayOf(account)` (`AlreadyScheduled` if a live plan has that hash).
`cancel(hash)` (account). `readyAtOf(account, hash)` — 0 if none. `voidPlans()` (account; called by the recovery module)
bumps the epoch and deletes the exit proposal. `setDelay(d)` (account): `MIN_DELAY ≤ d ≤ MAX_DELAY`; a raise passes as
immediate, a lowering only as a plan. A plan keeps the `readyAt` it was scheduled with.

### Emergency exit address

`proposeSafeAddress(safe)` (account, immediate, signing window only, never through a plan): `safe` must not be zero, the
account, this validator, the two modules, the registry, the EntryPoint or either paymaster; in effect from
`now + delayOf` via `applySafeAddress(account)` (anyone) while the epoch is unchanged. There is no removal; a new
proposal replaces it after the delay. An exit (`isExit`) is a non-empty single or batch whose every call either sends
native coin with empty data to `safe`, or is `transfer(safe, amount)` (68 bytes, value 0) to a target that is none of:
the account, this validator, the two modules, the registry, the EntryPoint, either paymaster. An exit needs the root
signature and passes during a recovery.

### Move to a newer version

`upgradeCallData(account, newRoot)` is the only accepted move, compared byte for byte; `newRoot.VERSION()` must exceed
this `VERSION()`. A Kernel batch (the mandate module's two calls only when the account has it — R3-21, an owner who took it
off still moves; the recovery module's two only when installed):

1. `registry.requireApproved(newRoot)` — at execution, so an unapproved or revoked version reverts the batch;
2. `changeRootValidator(0x01 ‖ newRoot, hook 0, abi.encode(MIGRATE, this), "")`;
3. uninstall this validator (its plans void);
4. install `newRoot.mandateValidator()` with `abi.encode(MIGRATE, mandateValidator)` and Kernel's `execute` selector;
5. uninstall the current mandate validator;
6. and 7., if the recovery module is installed: install `newRoot.recoveryModule()` with
   `abi.encode(MIGRATE, recoveryModule)`, uninstall the current one.

### Events

`WebAuthnRegistered`, `OperationScheduled`, `OperationCancelled`, `OperationExecuted`, `DelayChanged`, `PlansVoided`,
`SafeAddressProposed`, `SafeAddressSet`.

### Invariants worth attacking

- No code but Kernel's and the whitelisted modules' runs with the account's authority, whatever the root key signs.
- A signed operation takes effect at once only within the immediate set, an exit, or the exact move.
- A plan runs once, exactly as hashed, in `[readyAt, readyAt + 7 days]`, never while a recovery is pending, never after
  a root key change or `voidPlans`.
- A due plan never pays gas from the account at a third party's price, and never runs with gas a third party chose (it
  is consumed in validation, so too little call gas would burn it): Welsent's own paymaster, whose signature covers every
  gas field, or Pimlico's verifying mode with the executor's signature of its `userOpHash`, or the root key signed its
  `userOpHash` (R3-17); unsponsored operations are capped per chain.
- The exit sends only to `safeAddressOf`; the exit address only changes through a window-signed proposal plus the delay.
- A plan may call any external contract (e.g. token approvals) and, through direct calls, the modules' own
  `onInstall`/`onUninstall`: this is the owner's power after the delay.

## 6. `WelsentRecoveryModule`

### Parameters and state

Immutables: `mandateValidator`, `DELAY` (non-zero). Per account: `thresholdOf` (0 — not installed), `epochOf`,
key epochs, `keyList`, `pendingOf = {requestId, newX, newY, authenticatorIdHash, readyAt}`, `requestUsed[requestId]`.
Policies: threshold 1 with exactly 1 key, or 2 with exactly 2 or 3 keys (`InvalidPolicy`); no duplicate keys. 2 of 2 is
for two servers that recover an owner only together: both start a recovery, either one cancels it.

### Entry points

| Function | Caller | Checks | Effect |
|---|---|---|---|
| `onInstall(abi.encode(threshold, keys))` / `abi.encode(MIGRATE, predecessor)` | account | not installed; policy | sets keys (a move copies `thresholdOf`/`keysOf`) |
| `onUninstall` | account | installed, no pending recovery | `thresholdOf = 0`, epoch bump |
| `setRecoveryKeys(threshold, keys)` | account (root plan) | installed, no pending recovery | new keys, epoch bump |
| `initiate(account, request, approvals)` | anyone | installed; new key non-zero; `now ≤ validUntil`; `requestId` unused; no pending recovery; ≥ threshold approvals of `recoveryChallenge` | pending with `readyAt = now + DELAY`; as the account: `rootValidator.voidPlans()` and, if the mandate module is installed, `setFrozen(true)` |
| `cancelRecovery(account, {requestId, validUntil}, approvals)` | anyone | pending with that id; not expired; ≥ threshold approvals of `cancelChallenge` (one under 2 of 2) | pending deleted; `setFrozen(false)`; plans stay void |
| `resolve(account, request, keys, rootApproval, approvals)` | anyone | not expired; id unused; new root and/or `threshold ≠ 0` with `keccak256(abi.encode(keys)) == keysHash`; the current root key and ≥ threshold recovery keys signed `resolveChallenge` | id used; pending cancelled; new keys; new root (as `execute`) or else `voidPlans` + unfreeze |

> `resolve` (EVM and TRON): the root key's approval must be signed in the signing window (`NotInSigningWindow`), and no recovery key may be the root key, a mandate signer or the new root key — also for `setRecoveryKeys` and the module's install (`KeyHoldsAnotherRole`, R3-9). And the other way (R3-18): a recovery's new key, a `resolve`'s new root key beside unchanged recovery keys, the owner's new root key (`KeyIsARecoveryKey` in the root validator; TRON `setRootKey`) and, on TRON, a new signer are never a recovery key; a root key that already is one is refused as the root side of `resolve`.

| `execute(account)` | anyone | pending, `now ≥ readyAt` | as the account: root validator `onUninstall` + `onInstall(newX, newY, authenticatorIdHash)`; if the mandate module is installed, its `onUninstall` + `onInstall(executorsOf, executorOf, treasuryOf, newX, newY)` |

Approvals: `{x, y, webAuthn}` with key ids strictly increasing (`DuplicateKey`); approvals from non-keys are ignored,
valid ones counted. The root validator is the one Kernel names (`rootValidator()`, type byte `0x01`). Calls into the
account use `executeFromExecutor` with a batch in the default exec type.

Events: `RecoveryKeysSet`, `RecoveryInitiated`, `RecoveryCancelled`, `RecoveryExecuted`, `RecoveryResolved`.

### Invariants worth attacking

- A recovery never moves funds; it changes only the root key and the mandate signers. The executor, the treasury, the
  known recipients and the delay stay; the exit address is cleared (R3-13).
- At most one pending recovery; it cannot be replaced, only cancelled by the recovery keys or resolved together with
  the root key. The root key alone cannot cancel it.
- While pending: payouts frozen, no plan runs, no new plan, no move, no key change, no uninstall; the root key can only
  exit, remove a signer, cancel.
- The challenges carry no chain id: one approval is valid on every network where the same module and account address
  exist (CREATE2), and on a TRON wallet scoped to them (§7). `requestId`s are single-use per account and contract,
  shared by `initiate` and `resolve`.
- `execute` has no deadline after `readyAt`.
- The module must be installed on a network before the root key is lost; an account never deployed on a network
  cannot be recovered there by this module.

## 7. `WelsentWallet` (TRON)

### Factory, proxy, address

`WelsentWalletFactory` deploys one `WelsentWallet` implementation in its constructor and has no owner and no setter.
`createWallet(index, executor, executors, treasury, x, y)` (anyone) CREATE2-deploys a `WelsentWalletProxy` with salt
`keccak256(abi.encode(index, executor, executors, treasury, x, y))` (v11–v12 held a backup executor in the place of
`executors`) and calls `initialize` in the same transaction. The
proxy's init code is identical for every wallet (`initCodeHash()`); on TRON the address is
`keccak256(0x41 ‖ factory ‖ salt ‖ initCodeHash)[12:]`. The proxy keeps the factory's implementation as an immutable
and uses the ERC-1967 slot once the wallet has upgraded. Funds may arrive before creation.

`initialize(executor, executors, treasury, x, y)` (once; the implementation is pre-initialized in its constructor so it
can never be a wallet): sets the executor, `executors` = the `executors` argument, which must be one of the fixed
registries (`NoExecutorsRegistry`; zero too — the matching by the current executor of earlier factories is gone, R3-20),
the treasury, `rootKey = keccak256(abi.encode(x, y))` and `(x, y)` as signer of epoch 1. A registry in
the salt binds the wallet to it whatever executor it names (audit/INTERNAL_REVIEW.md R3-11: matching by the current
executor let one registry's admin take another environment's wallets, and left a wallet created after a rotation with
no registry).

### Immutables

`signingOrigin0..3`, `registry`, `DEFAULT_ROOT_DELAY` (≤ 72 h), `MIN_ROOT_DELAY` (non-zero, ≤ default),
`RECOVERY_DELAY` (non-zero), up to four fee tokens (`address(0)` = TRX), `allowances`, `NATIVE_MAX`, one to four
executors registries. Constants: `MAX_ROOT_DELAY = 72 hours`, `ROOT_WINDOW = 7 days`, `FEE_CAP_DIVISOR = 20`,
`MAX_ALLOWANCE_TOKENS = 10`, `VERSION() = 15`.

### Mandates — `executeMandates()`

Caller: `executors.executor()` if a registry is adopted, else the stored `executor` (`NotExecutor`). Reverts while a
recovery is pending. The calldata after the selector, not ABI-encoded, big-endian:

```
signerX 32 | signerY 32 | r 32 | s 32 | challengeIndex 2 | typeIndex 2 |
authenticatorData length 2 | bytes | clientDataJSON length 2 | bytes | item count 1 |
per item: token 20 | recipient 20 | amount 16 | feeAmount 16 | validUntil 6 | itemId 32 | proof length 1 | 32 × proof
```

The call reverts on an unregistered signer, a bad signature over the first item's root, zero items or malformed data
(including trailing bytes). Each later item whose leaf does not prove that root is skipped. Then per item:

| Code | Name | When |
|---|---|---|
| 1 | `SKIP_INVALID_ITEM` | `validUntil == 0`, zero recipient, or a forget with amount or fee |
| 2 | `SKIP_EXPIRED` | `now > validUntil` |
| 3 | `SKIP_ALREADY_PAID` | its bit is set, or its leaf is in `used` (items paid by an earlier version) |
| 4 | `SKIP_NOT_IN_MANDATE` | proves another root |
| 5 | `SKIP_INVALID_FEE` | fee with no treasury, in a token without an allowance, or above `amount / 20 + feeAllowance(token)` |
| 6 | `SKIP_KNOWN_RECIPIENTS_ONLY` | unknown recipient, known-only signer |
| 7 | `SKIP_NOT_SIGNED_IN_WINDOW` | unknown recipient, origin not a signing origin |
| 8 | `SKIP_INSUFFICIENT_FUNDS` | the balance would drop below the reserve plus this item's fee |
| 9 | `SKIP_TRANSFER_FAILED` | the transfer failed or moved other than `amount` |
| 10 | `SKIP_ALREADY_KNOWN` | an add (`amount == 0`) to a known recipient |

A skipped item is not marked paid and stays payable under its signature. A paid item sets its bit, makes its recipient
known and adds its fee to `reserved[token]` as read after the transfer. Its transfers have gas caps and copy at most one word back (TRX `NATIVE_SEND_GAS` 100 000, a token's `transfer` and `balanceOf` `TOKEN_SEND_GAS` 300 000 — R3-19): a recipient or token burning its energy fails only its own item (a TRX payee may run `collectFees` while it
is paid — audit/INTERNAL_REVIEW.md R3-12); the fee is not sent. An add with a fee checks that the balance covers
reserve plus fee. A forget (`FORGET_TOKEN = address(1)`, any signer, no window) sets its bit and clears
`knownRecipient`. The payout goes through `sendOut` (a call to itself, `onlySelf`), so a failed or short transfer
reverts only that call. Transfers are checked by balance, never by the return value (TRON USDT returns `false` after
moving funds); a fee-on-transfer token is refused.

`feeAllowance(token)`: zero unless `token` is one of the fixed fee tokens and `allowances` is set; otherwise
`min(allowances.allowanceOf(token), max)`, `max` = `NATIVE_MAX` for TRX, else `10 × 10^decimals`. It is read only when
the fee exceeds `amount / 20`.

**Reserve.** `collectFees(token)` (anyone) sends `reserved[token]` to `treasury`. A root operation may call a fee token
(one a reserve can be in, `_reservable`) only with `transfer` (`ReservedTokenCall`, so no approvals — also while its
reserve is zero), and after it every fee token the operation lowered must hold at least its reserve (`BelowReserve`); a
token it did not lower is not checked, so a shortfall from outside (a blacklist burning the balance) freezes nothing
else. `setTreasury` and `upgradeTo` first send every reserve to the current treasury; one that cannot be sent stays
reserved (audit/INTERNAL_REVIEW.md R3-14).

### Root operations

`executeRoot(calls, validUntil, merkleProof, auth, x, y)` (anyone): `(x, y)` must be the root key; `now ≤ validUntil`;
the Passkey signed `rootDigest(rootNonce, validUntil, calls)` or, with a proof, EIP-191 of the Merkle root it proves.
Unless every call is an exit, each call must be immediate:

| State | Immediate calls (target the wallet, value 0) |
|---|---|
| normal | `removeSigner`, `cancelScheduled`, `schedule`, `setRootDelay(d ≥ rootDelay(), ≤ 72 h)`, `proposeSafeAddress` (signing window required), `upgradeTo(v)` with `registry ≠ 0`, `v.VERSION() > VERSION()` and `registry.isApproved(v)` |
| recovery pending | `removeSigner`, `cancelScheduled` |

Then `rootNonce++`, the calls run (`CallFailed` reverts all), reserves are checked.

`schedule(callsHash)` (self) — `readyAt = now + rootDelay()`. `executeScheduled(calls)` (anyone): a live plan for
`keccak256(abi.encode(calls))`, `readyAt ≤ now ≤ readyAt + 7 days`, no pending recovery, no `proposeSafeAddress` in it;
runs the calls once with reserve checks. A plan may call anything, including the wallet's own admin functions and
`upgradeTo` of any implementation answering `proxiableUUID()` with the ERC-1967 slot. `cancelScheduled` (self).
`setRootKey`, `initiateRecovery`, `executeRecovery` and `resolve` bump `scheduleEpoch`, voiding every plan and the exit
proposal.

Self-only administration: `setRootDelay` (`MIN_ROOT_DELAY..72 h`; `rootDelay()` never returns less than
`MIN_ROOT_DELAY`), `setRootKey`, `upgradeTo`, `setTreasury`, `addSigner`, `addKnownOnlySigner`, `removeSigner`,
`setRecoveryKeys(threshold, keys, scopeModule, scopeAccount)`, `removeRecoveryKeys` (both refused while a recovery is
pending), `proposeSafeAddress`. Anyone: `applySafeAddress`, `adoptExecutors`, `collectFees`.

**Exit.** `safeAddress` is set like on EVM (window-signed proposal, `rootDelay()` later `applySafeAddress`; not zero,
the wallet or the registry). An exit is a non-empty call list where every call targets neither the wallet nor the
registry and either has empty data and targets `safeAddress` (TRX), or is `transfer(safeAddress, amount)` (68 bytes,
value 0). It runs at once, also during a recovery, and cannot spend reserves.

### Executors

The wallet reads `executors.executor()` on every `executeMandates`; `executors` never changes once set. A wallet without a
registry (created with zero in its place and an executor no fixed registry named at that moment, or upgraded from an
earlier version) uses its stored executor until
`adoptExecutors()` (anyone) finds the fixed registry whose executor equals it (for a wallet of an earlier version whose
backup executor revoked the primary: the backup); none — `NoExecutorsRegistry`. There is no function that sets the
executor directly.

### Recovery

Same policies, challenges and rules as `WelsentRecoveryModule` (`recoveryKeyCount` tells 2 of 2 from 2 of 3; zero — keys set
by an earlier implementation, which had no 2 of 2), with `RECOVERY_DELAY`: `initiateRecovery`,
`cancelRecovery`, `resolve`, `executeRecovery`. The challenges use the scope: `(recoveryScopeModule,
recoveryScopeAccount)` if set (both or neither — `InvalidScope`), else the wallet as both. Scoped to the owner's EVM
recovery module and account, the challenge equals the EVM module's, so one approval per recovery key serves both.
`executeRecovery` and a `resolve` with a new root: `rootKey` replaced, `signerEpoch` bumped (every signer gone), the new
key the only signer, plans voided, the exit address and its proposal cleared (audit/INTERNAL_REVIEW.md R3-13: one a thief planted would outlive him; the new owner proposes one again under the delay). The executor, treasury, known
recipients and delay stay.

### Compatibility with earlier wallets

`isRootKey` falls back to `rootX`/`rootY` when `rootKey` is zero; `used[leaf]` is still checked for items paid by
earlier versions; `adoptExecutors` reads the earlier backup-executor fields. Storage only appends:
`scripts/check-storage-layout.mjs` compares the source layout with `storage-layouts/WelsentWallet.json`.

### Events

One per state change (`Created`, `MandateItemSkipped`, `FeesCollected`, `RootOperation`, the signer, recovery, plan,
treasury, recipient, delay, exit-address and `ExecutorsAdopted` events; factory `WalletCreated`). `MandateItemUsed`,
`Initialized` and `ExecutorSet` are declared but never emitted.

### Invariants worth attacking

- Funds leave only by a paid item (exact amount to the signed recipient), `collectFees` (to the treasury), a root
  operation under its rules, or an exit.
- Root operations and plans never leave a fee token below its reserve.
- The address commits to the first key and the executor/treasury; nobody can create a wallet at that address with
  other parameters or other code.
- An upgrade keeps state compatible (append-only layout) and only goes forward at once; any other code waits the
  owner's delay.
- Native TRX payouts use `call` with all gas: re-entrancy from a recipient into `executeScheduled`, `collectFees` or
  `applySafeAddress` is possible and should be reviewed.
- An exit's target may be any contract other than the wallet and the registry; only the call's shape is constrained.

## 8. `WelsentRegistry`

Owner (non-zero) and `DELAY` (non-zero, immutable). `propose(version)` (owner): `version` has code and is not already
proposed; `approvedAt = now + DELAY`. `cancel(version)` (owner): cancels a proposal or revokes an approved version at
once. `isApproved` — `approvedAt ≠ 0 && now ≥ approvedAt`; no expiry. `requireApproved` reverts otherwise (the EVM
move's first call). Ownership: `transferOwnership` (owner) sets a pending owner, `ownerReadyAt = now + DELAY`;
`cancelOwnershipTransfer`; `acceptOwnership` by the pending owner from `ownerReadyAt` on (no upper bound). Events:
`VersionProposed`, `VersionCancelled`, `OwnerProposed`, `OwnerChanged`.

## 9. `WelsentAllowances`

Owner and `DELAY` as the registry. `propose(token, amount)` (owner) replaces any pending proposal, `readyAt = now +
DELAY`; `cancel(token)` (owner); `applyProposal(token)` (anyone, once due) sets `allowanceOf[token]`. No expiry; the
same ownership flow as the registry. `address(0)` is the native coin. The wallets bound what they take (§4, §7).
Events: `AllowanceProposed`, `AllowanceCancelled`, `AllowanceSet`, `OwnerProposed`, `OwnerChanged`.

## 10. `WelsentAdmins` and `WelsentExecutors`

**`WelsentAdmins`** (abstract; base of the escrow and the executors registry): an owner and 1–8 admin P-256 keys
(non-zero, distinct), constants `ADMIN_DELAY = 24 hours`, `ADMIN_WINDOW = 7 days`, `MAX_ADMINS = 8`.

- An admin action: `AdminSignature {x, y, validUntil, webAuthn}`; the key must be an admin, `now ≤ validUntil`, the
  WebAuthn (UV required) over `adminDigest(adminNonce, validUntil, action)`; then `adminNonce++`
  (`AdminActionSigned`). One nonce for all actions of the contract: signatures are used in order, each once.
- Admin list: `proposeAdmins(list, sig)` (action `keccak256(abi.encode("PROPOSE_ADMINS", keccak256(abi.encode(list))))`)
  or `proposeAdminsByOwner(list)`; `applyAdmins(list)` (anyone) in `[readyAt, readyAt + 7 days]`, the list matching the
  announced hash, replaces all admins; `cancelAdmins(sig)` (action `("CANCEL_ADMINS", pendingHash)`) or
  `cancelAdminsByOwner()`. A list the owner announced is cancelled or replaced only by the owner — an admin's `cancelAdmins` / `proposeAdmins` reverts `OwnerAdminsPending` (R3-7) — while that list can still apply: past its window it no longer holds the admins back (R3-21).
- Ownership: `transferOwnership` (owner) → `acceptOwnership` by the pending owner in `[readyAt, readyAt + 7 days]`;
  `cancelOwnerChange` (owner).
- Any single admin key holds the contract's full admin authority; a stolen admin key can also cancel every announced
  list.

**`WelsentExecutors`**: `executor` (non-zero), `executorSince`. `setExecutor(executor, sig)` — action
`keccak256(abi.encode("SET_EXECUTOR", executor))` — applies at once for every wallet that uses this registry
(`ExecutorChanged`). The owner cannot name an executor.

## 11. `WelsentPaymaster`

An ERC-4337 v0.7 verifying paymaster (Solady `Ownable`, `UUPSUpgradeable`) behind `WelsentPaymasterProxy`, an ERC-1967
proxy that sets the implementation and calls `initialize(owner, signer)` in its constructor (its CREATE2 address commits
to the implementation, owner and first signer). The implementation's owner is `0xdead`, so it cannot be initialized.

- `paymasterAndData = paymaster 20 | verificationGasLimit 16 | postOpGasLimit 16 | validUntil 6 | validAfter 6 |
  signature 65` (exactly 129 bytes, else revert).
- `validatePaymasterUserOp` (EntryPoint only, view): EIP-191 of `sponsorHash(userOp, validUntil, validAfter)` =
  `keccak256(abi.encode(sender, nonce, keccak256(initCode), keccak256(callData), accountGasLimits,
  uint256(paymasterAndData[20:52]), preVerificationGas, gasFees, chainId, paymaster, validUntil, validAfter))` must
  recover to `signer`; returns no context and the window. `postOp` is never used.
- Owner: `setSigner`, `withdrawTo`, `addStake`, `unlockStake`, `withdrawStake`, upgrades. Anyone: `deposit()`.
- It sponsors whatever its signer signs (not limited to Welsent accounts); its deposit is the only value at risk from
  the signer key. It reads no account state.

## 12. `WelsentAcquiringEscrow`

### Receivers

`PaymentTerms {paymentId, token, company, treasury, maxFee, refundTo}` (`token = address(0)` — native coin;
`refundTo = 0` — unbound). The receiver is a Solady `LibClone` minimal proxy of `WelsentAcquiringReceiver`, at
`receiverOf(terms) = keccak256(create2Prefix ‖ escrow ‖ keccak256(abi.encode(terms)) ‖ initCodeHash)[12:]`,
`create2Prefix` `0xff` (EVM) or `0x41` (TRON), fixed in the constructor. The payer sends a plain transfer; the receiver
is deployed by the first release or refund. It accepts native coin and moves funds only on the escrow's call: native
by `safeTransferETH`, tokens checked by balance (exact drop; the return value is ignored, TRON USDT returns `false`).

### Entry points

| Function | Caller | Rules |
|---|---|---|
| `release(terms, fee)` | operator | `company ≠ 0`; `treasury ≠ 0` if `fee > 0`; balance of `terms.token` > 0; `fee ≤ balance`; `feeTaken + fee ≤ maxFee`; `fee` to the treasury, the rest of the whole balance to the company |
| `refund(terms, token, to, amount, fee)` | operator | bound payment only, `to == refundTo` |
| `refundSigned(terms, token, to, amount, fee, sig)` | anyone, admin-signed | `to ≠ 0`; bound — `to == refundTo`; action `keccak256(abi.encode("REFUND", receiver, token, to, amount, fee))` |
| `setOperator(operator, sig)` | anyone, admin-signed | action `keccak256(abi.encode("SET_OPERATOR", operator))`; at once; zero disables |
| `disableOperator()` | owner or the operator | at once; operator becomes zero |

Both refunds: any token the receiver holds; `amount > 0`; `amount + fee ≤ balance`; a fee only in `terms.token`, with a
treasury, within what is left of `maxFee` (shared with releases); `amount` to `to`, then `fee` to the treasury — two
`Refunded` events, the payer's first. The owner's other powers are `WelsentAdmins`' (admin list reserve, ownership).
`operatorSince` is recorded on every operator change and read by no function. Events: `Released`, `Refunded`,
`OperatorChanged`, `OperatorDisabled`, plus `WelsentAdmins`' events.

### Invariants worth attacking

- Released funds go only to `terms.company` and `terms.treasury`; fees of one receiver (releases and refunds) never
  exceed `maxFee`; only `terms.token` is released.
- A bound payment leaves only to `refundTo` (plus the fee to the treasury); an unbound one is refunded only with an
  admin's signature.
- Changing any term gives another receiver address.
- An admin signature is bound to the escrow, chain, nonce and exact refund or operator.

## 12a. `WelsentEscrow`

Not deployed yet. An ERC-1967 proxy (`WelsentEscrowProxy`) that calls `initialize(owner, operator, admins, threshold)` in
its constructor; the implementation fixes the CREATE2 prefix, `MIN_HOLD`, `BUCKET`, `UPGRADE_DELAY` and the signing
window's origins, and cannot be initialized itself.

### Terms and receivers

`Template {version = 1, mode, token, merchant, authority, treasury, welsentBps, platform, platformBps, maxGasPerRelease,
maxGasPerRefund, holdPeriod, ext = 0}`, `Terms {template, index, refundTo}`. The receiver is a minimal clone at
`keccak256(create2Prefix ‖ escrow ‖ salt ‖ initCodeHash)[12:]`,
`salt = keccak256(abi.encode(keccak256(abi.encode(template)), index, refundTo))`. `receiverOf` reverts for invalid terms:
`welsentBps ≤ 200`, `platformBps ≤ 5000` and zero exactly without a platform, `MIN_HOLD ≤ holdPeriod ≤ 7 days`, the
merchant, the treasury and the platform different from each other, the token and the escrow; `refundTo` only with `mode`
1 (INSTANT) and never one of them. Clones point at `receiverImplementation`, which no upgrade can change.

`@welsent/signing/merchant-escrow` computes the same addresses, refusals, digests and calls off chain. The contract never
sees the merchant's signature of a template; whoever shows or pays an address checks it there: one Passkey signature
covers templates of several networks, its challenge is `keccak256(abi.encode(keccak256("Welsent.EscrowTemplates.v1"), root))`
over the sorted-pair Merkle root of `keccak256(abi.encode(keccak256("Welsent.EscrowTemplate.v1"), chainId, escrow,
templateHash))`. The bare root is not signed: a payout mandate is.

### Accounting

Per receiver and token: `out` — everything that has left or was set aside, ever; `frozen`; `owedTotal`; `seq` — the
number of movements. `free = balance − frozen − owedTotal`.

A contract cannot know when money arrived, so a notice records the total: `giveNotice` stores `out + free` (everything
that has arrived so far) for the current `BUCKET` of time; a second notice in the bucket only raises it. From
`(bucket + 1) × BUCKET + holdPeriod` on `releaseNoticed` releases `notice − out`, at most `free`: what came after the
notice stays, what left meanwhile is not released twice, and nobody can delay somebody else's notice.

### Entry points

| Function | Caller | Rules |
|---|---|---|
| `release(terms, token, amount, welsentFee, gasSurcharge, seq)` | operator | `seq` is the stored one; `0 < amount ≤ free`; `welsentFee ≤ welsentBps`; `gasSurcharge ≤ maxGasPerRelease` and ≤ 20% of the amount; the platform gets exactly `platformBps`; the merchant the rest |
| `refundPayer(terms, token, amount, gas, seq)` | operator | only to `refundTo`, `amount − gas`; `gas` — the network fee, to the treasury: `≤ maxGasPerRefund` and ≤ 20% of the amount |
| `refundSigned(terms, token, to, amount, gas, refundId, validUntil, proof)` | operator | `gas` as above and part of what is signed; signed by the template's `authority` in the signing window, or by a key it certified there (≤ 365 days); once; never to a recipient of releases or the receiver itself; bound terms — only to `refundTo` |
| `giveNotice(terms, token)`, `releaseNoticed(terms, token, bucket)` | anyone | above; to `refundTo` whole when bound (the caller pays the network), otherwise the usual shares with Welsent's fee at its cap and no surcharge |
| `payOwed(receiver, token, recipient)` | anyone | pays a part that could not be delivered |
| `freeze`, `releaseFrozen(terms, token, amount, reasonHash, signatures)` | anyone, signed by the admins | `≤ free` / `≤ frozen`; released only to the merchant with the usual shares |
| `setOperator(operator, signatures)` / `disableOperator()` | admins / the owner or the operator | at once |
| `proposeUpgrade(implementation, codeHash, migrationHash)` | owner | applied by anyone `UPGRADE_DELAY` later, within 7 days (`applyUpgrade`); the owner or the admins cancel |

A token other than `template.token` goes whole, without shares or a refund's `gas`. A platform or treasury that cannot be paid (blocked by the
token's issuer) is owed its part and does not stop the merchant; a merchant that cannot be paid stops the release, a payer
that cannot be paid — the refund. Native
transfers get 100,000 gas. Only for networks whose native coin is not also an ERC-20 token; the deploy script accepts only
the mainnets checked for that.

### Limits

- A bound payer that cannot be paid (blocked by the issuer, or a contract that refuses the native coin) stops the notice:
  only the operator (`release`) or the admins (`freeze`, `releaseFrozen`) can then pay the merchant.
- After its first release a receiver has code. A native payment with 2,300 gas (a contract's `transfer`) then reverts and
  stays with the sender; for the native coin use a new `index` after each release.
- `seq` can be taken by a stranger's due notice before the operator's call, once per such notice; the operator repeats it.
- A stolen operator key can cut a bound refund into parts and move at most 20% of it, only to the treasury (as with the
  gas surcharge of releases).
- Shares are rounded down: a release of a few base units gives the platform nothing. Only the operator chooses the parts.
- Only plain ERC-20 tokens: a token that calls its recipient lets the platform stop a release.
- If the issuer destroys a receiver's balance, an earlier notice also covers money that came later.

`authority = keccak256(abi.encode(uint8 scheme, bytes key))`; scheme 1 — P-256, `key = abi.encode(x, y)`. Signed values:
`keccak256(abi.encode(keccak256("Welsent.EscrowRefund.v2"), chainId, escrow, receiver, token, to, amount, gas,
refundId, validUntil))` and `keccak256(abi.encode(keccak256("Welsent.EscrowDelegate.v1"), chainId, escrow, templateHash, keyHash,
validUntil))`.

**`WelsentQuorumAdmins`** works as `WelsentAdmins` (§10) with these differences. An action needs `adminThreshold` signatures
of different admins over one nonce; no two keys of a list have the same `x`. A list announced by the owner waits
`UPGRADE_DELAY`, not 24 hours — otherwise a stolen owner key would replace the admins who can cancel its upgrade — and a new
owner waits as long: until then the owner still cancels everything a thief with a copy of the key announced. Applying a list
raises the nonce: what was signed under the earlier list and threshold is void. `AdminsChangeScheduled` says whether the
owner announced it. Domain `keccak256("WelsentEscrowAdmin.v1")`.

### Invariants worth attacking

- Money leaves a receiver only to the merchant, the platform, the treasury, the bound payer, or an address the
  `authority` signed.
- `balance ≥ frozen + owedTotal`; frozen money moves only by the admins and only to the merchant.
- Nothing is released by anyone earlier than `holdPeriod` after a notice given while it was there.
- Everything that had a notice can leave before an upgrade announced after it applies (mainnet: 8 days > 7 days + 1 hour),
  as long as the admins are the real ones. An owner's `AdminsChangeScheduled` or an `OwnerChangeScheduled` nobody expected
  is therefore the same alarm as `UpgradeProposed`: cancel it, give notices, take no new payments.

## 13. `WelsentAccessKeyBackup`

`store(owner, blob, signature)` (anyone): `blob.length ≤ 16 384`, the EIP-191 signature over
`digestOf(owner, nonces[owner], blob)` recovers to `owner` (non-zero); `nonces[owner]++`, blob replaced
(`BackupStored`). `backupOf(owner)`, `nonces(owner)`. The domain is `keccak256("Welsent.AccessKeyBackup.v1")`. The
blob is ciphertext; an old signed write cannot be replayed (nonce) or used on another chain or contract. No owner, no
upgrade.

## 14. Deployment parameters

EVM contracts are deployed through the canonical CREATE2 deployer, so each has the same address on every EVM network
with the same constructor arguments. `script/WelsentDeployments.sol` holds the salts and arguments; the scripts read
their inputs (profile, registry owner, executors registries, paymaster signer, …) from the environment, and
`script/WelsentAddresses.s.sol` prints the resulting addresses without sending anything.

| Contract | Salt | Constructor |
|---|---|---|
| `WelsentRegistry` | `welsent.registry.v1` | owner, delay |
| `WelsentAllowances` | `welsent.allowances.v1` | owner, delay |
| `WelsentExecutors` | `welsent.executors.v2` | owner, executor, admins |
| `WelsentPaymaster` / proxy | `welsent.paymaster-implementation.v1` / `welsent.paymaster.v1` | — / implementation, owner, signer |
| `WelsentMandateValidator` | `welsent.mandate-validator.v14` | Pimlico paymaster, Welsent paymaster, origins, allowances, native maxima, executors registries |
| `WelsentRecoveryModule` | `welsent.recovery-module.v16` | mandate validator, recovery delay |
| `WelsentRootValidator` | `welsent.root-validator.v14` | mandate validator, recovery module, registry, default delay, minimum delay, unsponsored caps |
| `WelsentAcquiringEscrow` | `welsent.acquiring-escrow.v9` | owner, operator, `0xff`, admins |
| `WelsentEscrow` / proxy | `welsent.escrow-implementation.v10` / `welsent.escrow.v10` | `0xff`, delays, origins / implementation, `initialize(owner, operator, admins, threshold)` |
| `WelsentAccessKeyBackup` | `welsent.access-key-backup.v1` | — |

(Salts are `keccak256` of the strings.) A new version of the mandate validator changes the recovery module's and the
root validator's addresses, which name it.

Profile values in the code:

| Parameter | Mainnet profile | Testnet profile |
|---|---|---|
| Default root delay / recovery delay | 24 h / 24 h | 5 min / 5 min |
| Minimum root delay | 1 h | 5 min |
| Registry and allowances `DELAY` | 7 days | 1 h |
| Signing origins | `https://sign.welsent.com` | also `https://sign.welsent.dev`, `http://localhost:5190` |
| `WelsentEscrow`: minimum hold / notice bucket / upgrade delay | 3 days / 1 h / 8 days | 5 min / 1 min / 1 h |
| Unsponsored caps, native maxima | per chain, `unsponsoredCaps()`, `nativeMaxes()` | per chain |

`test/DeploymentDelays.t.sol` checks the delays of both profiles. The TRON factory is deployed by
`deploy/tron/deploy-wallet-factory.mjs` with the same origins and delays per profile, USDT and TRX as fee tokens and
`NATIVE_MAX` = 50 TRX; the TRON escrow by `deploy/tron/deploy-escrow.mjs` with prefix `0x41`.

## 15. Build and test

```bash
git submodule update --init --recursive    # lib/forge-std, lib/solady
forge build
BASE_SEPOLIA_RPC_URL=<Base Sepolia RPC URL> forge test
```

`WelsentMandateValidator.t.sol`, `WelsentRootValidator.t.sol`, `WelsentRecoveryModule.t.sol`, `WelsentWallet.t.sol`,
`Upgrade.t.sol` and `UpgradeDeployed.t.sol` fork Base Sepolia at `FORK_BLOCK` (`test/KernelFixture.sol`: the same state every run, after the testnet deployments the tests read) (the real Kernel v3.1 factory and EntryPoint v0.7;
`test/KernelFixture.sol`) and fail without `BASE_SEPOLIA_RPC_URL`. The fork has no P-256 precompile; the tests place
the P-256 verifier's code at `0x…0100`. The TRON wallet is tested on the EVM fork. Without an RPC:

```bash
forge test --match-contract 'WelsentEscrow|AcquiringEscrowTest|AccessKeyBackupTest|DeploymentDelaysTest'
```

Storage layout of the in-place upgradable `WelsentWallet` (needs `forge`):

```bash
node scripts/check-storage-layout.mjs            # fails on a moved, retyped, removed or inserted variable
node scripts/check-storage-layout.mjs --update   # record the layout of a newly deployed implementation
```
