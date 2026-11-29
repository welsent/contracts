# Solana programs

Reference for `welsent_wallet` (`solana/programs/welsent_wallet`) and `welsent_escrow`
(`solana/programs/welsent_escrow`): Anchor 1.0.2 programs in Rust. It describes what the code does; where this text and
the code disagree, the code is right.

Off-chain encodings of every instruction, digest and address below are in `signing/` (`@welsent/signing`:
`src/solana.ts`, `src/solana-escrow.ts`); the tests build every transaction with them.

## 1. Conventions and shared mechanics

### Program ids and build features

| Program | `declare_id!` the code is built with | Cargo features |
|---|---|---|
| `welsent_wallet` | `Gvpc6y36EFfeQR3MwtEbLA5FBV4W2nUs4gFix661N1SY` | `mainnet` |
| `welsent_escrow` | `4QeuP7M4hfFHmYJeYa1ARiJUzqLLAEbnCZ2zJv6Ykf9B`; with `prd`: `3Ne6ndpPUSmh8s5stv3vaXG19o9JKEsXctj5vR44uqGT` | `mainnet`, `prd` |

The `mainnet` feature changes constants (both programs) and nothing else:

| Constant | Program | Default build | `mainnet` |
|---|---|---|---|
| `CHAIN_ID` (bound into every signed digest) | both | 103 | 101 |
| `RECOVERY_DELAY` | wallet | 5 min | 24 h |
| `SCHEDULE_DELAY` (owner's delay when none is set) | wallet | 5 min | 24 h |
| `MIN_ROOT_DELAY` | wallet | 5 min | 1 h |
| `SIGNING_ORIGINS` | wallet | `https://sign.welsent.com`, `https://sign.welsent.dev`, `http://localhost:5190` | `https://sign.welsent.com` |

Fixed in every build: `MAX_ROOT_DELAY` 72 h; `SCHEDULE_WINDOW` 7 days; wallet `ADMIN_DELAY` 24 h and `ADMIN_WINDOW`
7 days (executor registry); escrow `ADMIN_DELAY` 24 h and `ADMIN_WINDOW` 7 days; `MAX_SIGNERS` 10;
`MAX_RECOVERY_KEYS` 3; `MAX_ADMINS` 8; `MAX_VERSIONS` 8; `MAX_ALLOWANCES` 16; `MAX_MEMO` 120 bytes.

Encodings: `word(x)` is a 32-byte big-endian integer, pubkeys and P-256 coordinates are 32 raw bytes, `‖` is
concatenation, `keccak256` is Keccak-256 (Ethereum's). Times are unix seconds from the `Clock` sysvar.

### Passkey (WebAuthn) verification

Neither program verifies P-256 itself. Every instruction that takes a Passkey assertion requires the **immediately
preceding** instruction of the transaction to be the secp256r1 precompile (`Secp256r1SigVerify1111111111111111111111111`,
SIMD-0075) and checks, through the instructions sysvar (`verify_webauthn`, the same code in both programs):

1. the precompile instruction verifies exactly one signature (`data[0] == 1`), and its signature, public key and
   message all live inside that instruction (all three instruction indices `0xffff`);
2. the signature's S is at most n/2 (the precompile accepts only low-S; `signing/` normalises S);
3. the public key is the compressed form of the expected key `(x, y)`;
4. the message is exactly `authenticatorData ‖ SHA-256(clientDataJSON)` of the assertion passed to the program;
5. `authenticatorData` is at least 37 bytes and its flags have UP (`0x01`) and UV (`0x04`);
6. `clientDataJSON` contains `"type":"webauthn.get"` and `"challenge":"<base64url(challenge), unpadded>"`.

Not checked on chain: the RP ID hash, the sign counter, the origin (except the signing-window check below), the JSON
structure beyond the substrings above.

**Signing window** (`signed_in_window`, wallet only): `clientDataJSON` contains `"challenge":"<challenge>"` followed
immediately by `,"origin":"<one of SIGNING_ORIGINS>"` and then either `}` or `,"crossOrigin":false`. A key that writes
its own `clientDataJSON` (a server-held P-256 key) can satisfy this; known-only signers (§2.4) exist for that reason.

## 2. `welsent_wallet`

A wallet is a PDA of the program; its funds sit in a separate **vault** PDA (system-owned, no data) that holds SOL and
owns the associated token accounts. The vault address is derivable before the wallet account exists, so deposits can
arrive first.

### 2.1 Accounts

| Account | Seeds | Created by (rent payer) | Holds |
|---|---|---|---|
| Wallet | `["wallet", wallet_seed]` | `create_wallet` / `create_wallet_v2` (payer) | index, executor, root key, root nonce, signers (≤ 10), bumps |
| Vault | `["vault", wallet]` | never (system account) | SOL; owner of the token accounts |
| Settings | `["settings", wallet]` | `create_wallet*`; `execute_scheduled` if missing | treasury |
| Executors | `["executors", wallet]` | `create_wallet_v2`; `sync_executor` / `execute_scheduled` if missing | `backup`: the linked executor registry; `primary_revoked` (unused) |
| Mandate | `["mandate", wallet, root]` | `register_mandate` (executor) | root, signer key, `in_window` |
| Used item | `["used", wallet, item_leaf]` | each mandate item (executor) | nothing — existence is the mark |
| Known recipient | `["known", wallet, recipient]` | a mandate item (executor) | `known` |
| Signer policy | `["signer-policy", wallet]` | `execute_scheduled` | key ids of known-only signers |
| Root delay | `["root-delay", wallet]` | `execute_root_set_delay` / `execute_scheduled` (payer) | the owner's delay |
| Scheduled | `["scheduled", wallet, actions_hash]` | `execute_root_schedule` (payer) | root key at scheduling, `ready_at`, guard epoch |
| Recovery | `["recovery", wallet]` | `execute_root_v2` / `execute_scheduled` (payer) | recovery keys, threshold, scope, key epoch, pending recovery |
| Recovery approvals | `["recovery-approvals", wallet, recovery_request_hash]` | `approve_recovery` (payer) | challenge, key epoch, approving key ids |
| Cancel approvals | `["recovery-cancel", wallet, request_id]` | `approve_cancel` (payer) | same layout |
| Resolve approvals (the root key's only from the signing window, R3-9) | `["recovery-resolve", wallet, resolve_request_hash]` | `approve_resolve` (payer) | same, plus the root key's id |
| Used recovery request | `["recovery-request", wallet, request_id]` | `initiate_recovery` / `resolve` (payer) | nothing — each request id once |
| Guard | `["guard", wallet]` | `initiate_recovery`, `resolve`, `execute_root_propose_safe` (payer) | plans epoch, exit address, exit address proposal |
| Migration | `["migration", wallet]` | `execute_root_migrate` (payer) | target program, destination vault, `ready_at`, guard epoch |
| Version registry | `["registry"]` | `registry_initialize` (upgrade authority) | owner, delay, pending owner, approved programs (≤ 8) |
| Allowances | `["allowances"]` | `allowance_propose` (registry owner) | per-mint fee allowance (≤ 16) |
| Executor registry | `["executor-registry", id: u8]` | `initialize_executor_registry` (upgrade authority) | owner, executor, admin Passkeys (≤ 8), nonce, announced admin list |

Accounts read as "may not exist" (signer policy, recovery, guard, root delay, executors, allowances) are passed as
unchecked accounts with their seeds constrained; an absent or non-program-owned one reads as its default (no
known-only signers, no pending recovery, epoch 0, `SCHEDULE_DELAY`, no registry link, no allowance).

### 2.2 Roles

| Role | Who | May |
|---|---|---|
| Root key | The owner's Passkey (P-256), `wallet.root_x/y` | Sign root operations; most take effect only after the owner's delay (§2.5) |
| Signer | P-256 keys in `wallet.signers` (the root key is the first) | Sign mandates (§2.4) |
| Known-only signer | A signer whose key id is in the signer policy | Sign mandates that pay only recipients already known |
| Executor | `wallet.executor`, an ed25519 key | Submit mandate items and pay their rent; close its own rent-bearing marks. Moves nothing without a signed item |
| Treasury | `settings.treasury` | The only allowed destination of a fee leg |
| Recovery keys | 1-of-1 or 2-of-3 P-256 keys in the recovery account | Start, cancel and (with the root key) resolve a recovery |
| Executor registry admins | P-256 keys in an executor registry | Name the registry's executor at once; announce a new admin list |
| Executor registry owner | ed25519 key | Announce or cancel a new admin list (reserve when admin keys are lost) |
| Version registry owner | ed25519 key | Propose/cancel newer programs and fee allowances (after the registry delay); hand the registry over |
| Upgrade authority | The program's BPF upgradeable loader authority | Replace the program code; run the one-time `registry_initialize` and `initialize_executor_registry` |

Everything else (creating a wallet, running due plans, executing a recovery, migrating funds, applying due changes) is
open to any fee payer.

### 2.3 Wallet address and creation

- `create_wallet(index, executor, treasury, root_x, root_y)` — anyone. Wallet seed
  `keccak256(index ‖ executor ‖ treasury ‖ x ‖ y)`. Writes the wallet (signers = `[root]`, nonce 0) and settings
  (`treasury`, non-default). Emits `TreasurySet`, `WalletCreated`.
- `create_wallet_v2(index, executor, backup, treasury, root_x, root_y)` — anyone. Seed
  `keccak256(index ‖ executor ‖ backup ‖ treasury ‖ x ‖ y)`; also creates the executors account with
  `backup` = the given key (an executor registry's address, so the wallet is linked from the start).

Because the address commits to every parameter, creating a wallet (by anyone, front-run or not) can only produce the
state its address was derived for. The executor and treasury stored later may differ from the ones in the seed (§2.8,
`SetTreasury`); the address does not change.

### 2.4 Mandates (payouts)

A mandate is a Merkle root over payout items of possibly several networks, signed once by a signer's Passkey.
Paying is split into two kinds of transaction because an assertion plus a Merkle proof does not fit Solana's
1232-byte transaction.

**`register_mandate(root, signer_x, signer_y, webauthn)`** — the wallet's executor only (`OnlyExecutor`); the key must
be a current signer (`UnknownSigner`). Challenge `keccak256(keccak256("Welsent.Mandate.v1") ‖ root)` (no cluster or
wallet binding at this level: the leaves carry them). Creates the mandate account with
`in_window = signed_in_window(clientDataJSON, challenge)`. The assertion has no nonce: whoever holds it can register the
root again after `close_mandate`.

**Item leaf** (`item_leaf`):

```
keccak256(
  keccak256("SolanaMandateItem(uint256 chainId,bytes32 program,bytes32 wallet,bytes32 mint,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)")
  ‖ word(CHAIN_ID) ‖ program_id ‖ wallet ‖ mint ‖ recipient ‖ word(amount) ‖ fee_recipient ‖ word(fee_amount)
  ‖ word(valid_until) ‖ item_id)
```

`mint` is the default pubkey for SOL and `FORGET_MINT` (`0x00…01`) for a forget item. An item signed with a memo has
leaf `keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo))` with `MEMO_TAG = keccak256("Welsent.MandateItemMemo.v1")` — 96 bytes, so never a Merkle node (R3-6). The proof is a sorted-pair Keccak Merkle proof (`process_proof`, as the EVM
contracts).

**`execute_token_mandate(args)` / `execute_sol_mandate(args)`** — the executor only. Checks (the used mark and the
known account are created during account validation, before the handler's checks):

1. no recovery pending (`RecoveryPending`);
2. the `recipient` / `fee_recipient` accounts are the ones in `args`;
3. `now ≤ valid_until` (`MandateExpired`); the mandate account belongs to this wallet and the proof leads from the leaf
   to its root (`MandateMismatch`); the mandate's signer is still a signer of the wallet (`UnknownSigner`);
4. the `used` account `["used", wallet, leaf-without-memo]` is created — it fails if it exists, so each item runs once;
5. tokens: the mint is owned by the passed token program (SPL Token or Token-2022); a Token-2022 mint with a non-zero
   transfer fee (current or scheduled) or a transfer hook program is refused (`UnsupportedMint`);
6. fee leg, if `fee_amount > 0`: `fee_recipient == settings.treasury` and
   `fee_amount ≤ amount / 20` or `fee_amount − amount / 20 ≤ allowance(mint)` (`InvalidFee`; §2.10);
7. known recipients: an item with `amount == 0` is refused if the recipient is already known (`AlreadyKnown`). If the
   recipient is not known: refused for a known-only signer (`KnownRecipientsOnly`) and for a mandate not signed in the
   signing window (`NotSignedInSigningWindow`); otherwise it becomes known (`RecipientKnown`).

Then, for each leg with a non-zero amount: tokens — the recipient's / treasury's associated token account is created if
missing (executor pays) and must be the ATA of that owner for the mint and token program; `transfer_checked` from the
vault's ATA signed by the vault PDA. SOL — a system transfer from the vault to the account. An item of amount 0 with a
fee 0 moves nothing and only records the recipient as known. Emits `MandateItemUsed`.

Items of one mandate run in any order; nothing in the program limits a mandate's total beyond its items.

**Memo variants** `execute_token_mandate_memo(args, memo)` / `execute_sol_mandate_memo(args, memo)`: same accounts plus
the instructions sysvar as the last remaining account. `memo` is 1–120 bytes (`InvalidMemo`) and the transaction must
contain, at any position, an instruction of the SPL Memo program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) whose
data equals `memo` (`MemoMissing`). The used mark is the leaf without the memo, so the memo and no-memo forms of the
same item share one mark.

**`forget_known_recipient(args)`** — the executor only; no recovery pending; `amount == 0 && fee_amount == 0`
(`InvalidForget`). The leaf uses `FORGET_MINT`; the usual item checks apply (proof, expiry, current signer) and its
used mark is created. Any signer may sign it, known-only included, without the signing window. If the known account
exists it is closed (lamports to the executor, reassigned to the system program) and `RecipientForgotten` is emitted;
the next payout to that recipient needs the signing window again.

**Rent reclaim (executor only):** `close_used_item(mint, args)` closes an item's used mark once
`now > valid_until` (`ItemNotExpired`); the account must be the mark derived from `mint` and `args` (`NotTheItem`).
After expiry the leaf itself is refused, so the mark is no longer needed. `close_mandate()` closes a mandate account at
any time; used marks keep refusing replays.

### 2.5 Root operations

**Digest** (`root_digest`):

```
keccak256(
  keccak256("SolanaRootOperation(uint256 chainId,bytes32 program,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)")
  ‖ word(CHAIN_ID) ‖ program_id ‖ wallet ‖ word(root_nonce) ‖ word(valid_until) ‖ keccak256(borsh(actions)))
```

`RootArgs = { actions, valid_until, merkle_proof, webauthn }`. With an empty proof the challenge is the digest; with a
proof (one signature for several networks) the challenge is
`keccak256("\x19Ethereum Signed Message:\n32" ‖ merkle_root)` where the root is computed from the digest and the proof.
The root key must sign it; `now ≤ valid_until` (`OperationExpired`); on success `root_nonce` increments, so root
operations of a wallet run in nonce order and each once. Emits `RootOperationExecuted { nonce, digest }`.

**`RootAction`** (borsh enum; variants are only appended):

| # | Variant | Where it can take effect |
|---|---|---|
| 0 | `AddSigner { x, y }` | `execute_scheduled` |
| 1 | `RemoveSigner { x, y }` | at once: `execute_root`, `execute_root_v2`; also scheduled |
| 2 | `SetRootKey { x, y }` | `execute_scheduled` (changes the root key only; `signers` unchanged) |
| 3 | `SetExecutor { executor }` | nowhere — `ExecutorByAdmins` (§2.8) |
| 4 | `SetRecoveryKeys { threshold, keys, scope_module, scope_account }` | `execute_scheduled` |
| 5 | `RemoveRecoveryKeys` | `execute_scheduled` |
| 6 | `CancelRecovery` | nowhere — `RootCannotCancelRecovery` (§2.6) |
| 7 | `Transfer { mint, to, amount }` | `execute_scheduled_transfer`, alone |
| 8 | `Schedule { actions_hash }` | `execute_root_schedule`, alone |
| 9 | `CancelScheduled { actions_hash }` | `execute_root_cancel_scheduled`, alone |
| 10 | `SetTreasury { treasury }` | `execute_scheduled` |
| 11 | `AddKnownOnlySigner { x, y }` | `execute_scheduled` |
| 12 | `SetRootDelay { delay }` | raise: `execute_root_set_delay`, alone; any value: `execute_scheduled` |
| 13 | `MigrateTo { program }` | `execute_root_migrate`, alone |
| 14 | `ProposeSafeAddress { safe }` | `execute_root_propose_safe`, alone |
| 15 | `Exit { mint, amount }` | `exit_to_safe`, alone |
| 16 | `SetBackupExecutor { backup }` | nowhere — `ExecutorByAdmins` |
| 17 | `CancelMigration` | `execute_root_cancel_migration`, alone, at once (also during a recovery) |

**Signed, at once:**

- `execute_root(args)` / `execute_root_v2(args)` — every action must be `RemoveSigner` (else `MustBeScheduled`,
  `ScheduleAlone`, `RootCannotCancelRecovery`). `_v2` also creates the recovery account if missing. Allowed while a
  recovery is pending.
- `execute_root_cancel_scheduled(args)` — `[CancelScheduled { h }]`; closes `["scheduled", wallet, h]` to the payer.
  Allowed while a recovery is pending. Emits `OperationCancelled`.
- `execute_root_set_delay(args)` — `[SetRootDelay { d }]`; no recovery pending; `d ≥ max(current delay, MIN_ROOT_DELAY)`
  where the current delay is the stored one or `SCHEDULE_DELAY` (`MustBeScheduled` otherwise); `d ≤ 72 h`.
- `execute_root_transfer` — always fails with `MustBeScheduled`.

**Scheduled:**

- `execute_root_schedule(args)` — `[Schedule { actions_hash }]`; no recovery pending. Creates
  `["scheduled", wallet, actions_hash]` with the current root key, the current guard epoch and
  `ready_at = now + owner's delay` (stored delay, at least `MIN_ROOT_DELAY`; `SCHEDULE_DELAY` if none). The actions are
  not inspected at this point; only their hash is committed. Emits `OperationScheduled`.
- `execute_scheduled(actions)` — anyone, unsigned. The scheduled account is found by `keccak256(borsh(actions))`, so
  only exactly the scheduled actions run (a wrong list finds no account). Requires: root key unchanged since scheduling
  and guard epoch unchanged (`ScheduleVoided`), `ready_at ≤ now ≤ ready_at + 7 days` (`ScheduleNotDue`,
  `ScheduleExpired`), no recovery pending. Applies the actions in order (below), closes the schedule to the payer,
  creates settings / signer policy / root delay / recovery / executors accounts if missing. Emits `OperationExecuted`.
- `execute_scheduled_transfer(actions)` — `[Transfer { mint, to, amount }]` only (`TransferAlone`); same due checks;
  SOL by system transfer, a token by `transfer_checked` to `to`'s ATA (created if missing, payer pays). Token-2022 mints
  with fees or hooks are accepted here; hook accounts follow as remaining accounts (never as signers). Emits
  `RootTransferExecuted`, `OperationExecuted`.

Applying actions (`apply_actions`): `AddSigner` / `AddKnownOnlySigner` — not already a signer, at most 10; the key's
known-only flag is set or cleared accordingly. `RemoveSigner` — must exist. `SetRecoveryKeys` — 1 of 1 or 2 of 3,
distinct keys, scope both zero or both set, no recovery pending; bumps the recovery key epoch. `RemoveRecoveryKeys` —
no recovery pending; threshold 0; bumps the epoch. `SetTreasury` — non-default. `SetRootDelay` —
`MIN_ROOT_DELAY ≤ d ≤ 72 h` (`DelayTooShort`, `DelayTooLong`). After applying, the signer policy keeps only ids of
current signers.

A new root key (scheduled `SetRootKey`, a recovery, a resolve) voids every earlier schedule through the root key
check; a recovery's start and a resolve void them through the guard epoch as well.

### 2.6 Recovery

Recovery keys are set by the root key (scheduled `SetRecoveryKeys`). Approvals are one assertion per transaction.

| Challenge | Formula |
|---|---|
| Recovery | `keccak256(keccak256("Welsent.Recovery.v1") ‖ module ‖ account ‖ request_id ‖ new_x ‖ new_y ‖ authenticator_id_hash ‖ word(valid_until))` |
| Cancel | `keccak256(keccak256("Welsent.RecoveryCancel.v1") ‖ module ‖ account ‖ request_id ‖ word(valid_until))` |
| Resolve | `keccak256(keccak256("Welsent.RecoveryResolve.v1") ‖ module ‖ account ‖ request_id ‖ new_x ‖ new_y ‖ authenticator_id_hash ‖ word(threshold) ‖ keys_hash ‖ word(valid_until))` |

`module`/`account` are the recovery scope if set (32-byte words, the owner's EVM smart account and recovery module, so
one approval is valid on every network), otherwise the wallet's address as both. No cluster id is included.

- `approve_recovery(request, key, webauthn)` — anyone submits; `key` is a recovery key; adds its key id to
  `["recovery-approvals", wallet, keccak256(request_id ‖ new_x ‖ new_y ‖ authenticator_id_hash ‖ word(valid_until))]`.
  The collected set resets when the stored challenge or key epoch differs.
- `initiate_recovery(request)` — anyone. Requires recovery keys, a non-zero new key that is not a recovery key
  (`KeyHoldsAnotherRole`, R3-18 — nor may `SetRootKey`, `AddSigner` or `AddKnownOnlySigner` name one), `now ≤ valid_until`, at least
  `threshold` approvals from current keys in the current epoch, and **no recovery already pending**. Creates
  `["recovery-request", wallet, request_id]` (each id once), closes the approvals, sets the pending recovery with
  `ready_at = now + RECOVERY_DELAY`, and voids plans (guard epoch + 1, exit address proposal cleared; `PlansVoided`).
- While a recovery is pending: mandate items, forget items, schedules, scheduled runs, set-delay, migrations, exit
  address proposals and recovery key changes are refused. The root key may still `RemoveSigner`, cancel a schedule and
  `exit_to_safe`.
- `approve_cancel(request, key, webauthn)` + `cancel_recovery(request)` — recovery keys at the threshold cancel the
  pending recovery with that `request_id` before `valid_until`. Approvals live in `["recovery-cancel", wallet, request_id]`.
  The root key cannot cancel a recovery.
- `approve_resolve(request, key, webauthn)` + `resolve(request, keys)` — the root key **and** the recovery keys at the
  threshold decide together, at once: a new root key (then the only signer) and/or new recovery keys
  (`abi_keys_hash(keys) == keys_hash`; `keccak256(abi.encode(bytes32[2][]))`; scope unchanged). Clears a pending
  recovery, marks the request id used, voids plans. A root key that is also a recovery key is refused, and so is a new
  root key that is one while the recovery keys stay (R3-18).
- `execute_recovery()` — anyone, once `now ≥ ready_at`: the new key becomes the root key and the only signer. There is
  no upper time bound. The exit address (`guard.safe`) and its proposal are cleared, as by a `resolve` with a new root
  key (audit/INTERNAL_REVIEW.md R3-13: one a thief planted would outlive him; the new owner proposes one again under the delay). Executors, treasury, recovery keys and funds are untouched.

### 2.7 Emergency exit address

- `execute_root_propose_safe(args)` — `[ProposeSafeAddress { safe }]`; no recovery pending; `safe` is not the default
  key, the wallet or the program; the root signature must be made in the signing window
  (`NotSignedInSigningWindow`). Stores a proposal with `ready_at = now + owner's delay` and the current guard epoch.
- `apply_safe_address()` — anyone, once due and if the epoch still matches (`NoSafeProposal`).
- `exit_to_safe(args)` — `[Exit { mint, amount }]`, signed by the root key, at once, **also while a recovery is
  pending**; sends SOL or a token (ATA created if missing; Token-2022 with fees/hooks accepted) from the vault to the
  applied exit address.

A recovery or resolve clears a pending proposal but not an applied exit address.

### 2.8 Executor registry

`wallet.executor` is the key every executor-only instruction compares with. It is changed only by `sync_executor`;
the root key's `SetExecutor` / `SetBackupExecutor` are refused.

- `initialize_executor_registry(id, owner, executor, admins)` — the program's upgrade authority (checked against the
  program's ProgramData), once per `id`.
- `set_registry_executor(executor, signature)` — an admin's Passkey, at once.
- `propose_registry_admins_signed(admins, signature)` / `propose_registry_admins_by_owner(admins)` — announce a list
  (1–8 distinct non-zero keys) by its hash; `apply_registry_admins(admins)` — anyone, from 24 h to 24 h + 7 days after.
  `cancel_registry_admins_signed(signature)` / `cancel_registry_admins_by_owner()` cancel it; a list the owner announced only the owner cancels or replaces (`OwnerAdminsPending`, R3-7).
- Admin challenge: `keccak256("WelsentExecutorsAdmin.v1" ‖ u64be(CHAIN_ID) ‖ program_id ‖ registry ‖ u64be(nonce) ‖ i64be(valid_until) ‖ action)`
  with `action` = `keccak256("SET_EXECUTOR" ‖ executor)`, `keccak256("PROPOSE_ADMINS" ‖ admins_hash)` or
  `keccak256("CANCEL_ADMINS" ‖ pending_hash)`; `admins_hash = keccak256(x₁ ‖ y₁ ‖ …)`. The registry nonce increments
  on each use; `now ≤ valid_until`.
- `sync_executor()` — anyone; `linked` is the account the wallet's executors account names now (`backup`; the default
  key when none — `ConstraintAddress` otherwise). If that is not this registry, it links the wallet only when `linked` is
  not an executor registry of this program (`LinkedToAnotherRegistry` — a wallet is never moved between registries,
  audit/INTERNAL_REVIEW.md R3-11) and the registry's executor equals the wallet's current executor (`NotItsRegistry`).
  Then copies the registry's executor into `wallet.executor`.

### 2.9 Version registry and migration

The registry lists other programs a wallet may move its funds to.

- `registry_initialize(owner, delay)` — the upgrade authority, once; `delay > 0`.
- `registry_propose(program)` — the owner; approved from `now + delay`. `registry_cancel(program)` — the owner, at once,
  for a pending or approved entry. `registry_transfer_owner(owner)` → `registry_accept_owner()` by the new owner after
  `delay`.
- `execute_root_migrate(args)` — `[MigrateTo { program }]`, root-signed, with `program` approved now and no recovery
  pending. Records in `["migration", wallet]` the destination: the vault of the wallet `program` derives with
  `wallet_seed(index, wallet.executor, settings.treasury, root)` (or `wallet_seed_v2` with the linked registry as
  `backup` when the executors account names one), `ready_at = now + owner's delay`, the guard epoch and the root key
  that approved it — a move runs only while that key is the root key (`ScheduleVoided`, R3-20: its destination is that
  key's new-program wallet).
- `execute_root_cancel_migration(args)` — `[CancelMigration]`, root-signed, at once, also while a recovery is pending:
  closes `["migration", wallet]` (rent to the payer), so the approved move never runs (audit/INTERNAL_REVIEW.md R3-15).
- `migrate_sol()` / `migrate_token()` — anyone, once due, epoch unchanged, no recovery pending, and the program still
  approved: the vault's whole SOL balance, or its whole balance of one token, to the recorded destination (the
  destination's ATA created if missing; Token-2022 with fees/hooks accepted). Repeatable for later deposits.

### 2.10 Fee allowances

The fee cap is `amount / 20 + allowance(mint)`. `allowance_propose(mint, amount)` (registry owner; replaces a pending
proposal), `allowance_cancel(mint)` (owner), `allowance_apply(mint)` (anyone, from `now + registry delay`). The value
used is capped in code: a token at 10 whole tokens by the mint's decimals, SOL (default key) at 50 000 000 lamports.
Without the account the allowance is 0.

### 2.11 Events

`WalletCreated`, `TreasurySet`, `MandateRegistered`, `MandateItemUsed`, `RecipientKnown`, `RecipientForgotten`,
`KnownOnlySignerAdded`, `RootOperationExecuted`, `OperationScheduled`, `OperationCancelled`, `OperationExecuted`,
`RootTransferExecuted`, `RootDelaySet`, `RecoveryApproved`, `RecoveryInitiated`, `RecoveryCancelled`,
`RecoveryResolved`, `RecoveryExecuted`, `PlansVoided`, `SafeAddressProposed`, `SafeAddressSet`, `ExitedToSafe`,
`RegistryExecutorChanged`, `ExecutorSynced`, `VersionProposed`, `VersionCancelled`, `MigrationApproved`, `Migrated`,
`AllowanceProposed`, `AllowanceCancelled`, `AllowanceSet`. `BackupExecutorSet` and `PrimaryRevoked` are declared but
never emitted.

## 3. `welsent_escrow`

An invoice payment goes to a **receiver** PDA derived from the payment's terms; Welsent's operator later releases it
to the company (minus a capped fee to the treasury) or refunds it. SPL Token only (no Token-2022) and SOL.

### 3.1 Accounts

| Account | Seeds | Holds |
|---|---|---|
| Config | `["config"]` | owner, operator |
| Admins | `["admins"]` | admin Passkeys (≤ 8), nonce, announced list hash, `pending_ready_at` |
| Admin change | `["admin-change"]` | announced owner and its `owner_ready_at` (operator fields unused) |
| Operator since | `["operator-since"]` | time of the last operator change or disable (written, not read by the program) |
| Receiver | `["receiver", terms_hash]` | system-owned, no data; holds SOL, owns its ATAs |
| Operation mark | `["op", op_id]` | nothing — existence is the mark |
| Refund approval | `["approval", refund_action]` | `valid_until` |

`terms_hash = keccak256(payment_id ‖ mint ‖ company ‖ treasury ‖ word(max_fee) ‖ refund_to)`. `mint` is the default
key for a SOL invoice; `refund_to` is the bound payer or the default key (unbound). Because the receiver address
commits to the terms, no signer can redirect a release, raise the cap or refund a bound payment elsewhere.

The receiver is off curve, so its ATA must be created before a payer's wallet sends to it (the ATA program allows any
payer to create it).

### 3.2 Roles

| Role | May |
|---|---|
| Operator (`config.operator`) | `release`, `release_sol`, `refund`, `refund_sol` (bound payer only), `close_operations`, disable itself |
| Admins (P-256 Passkeys) | Name the operator at once; approve an unbound refund; announce/cancel a new admin list |
| Owner (`config.owner`) | Disable the operator; announce/cancel a new owner; announce/cancel an admin list. Cannot name an operator or move funds |
| Upgrade authority | Replace the code; run `initialize` and `initialize_admins` once each |
| Anyone | Submit admin-signed instructions, `refund_signed*` with a valid approval, `apply_admins`, `accept_owner` (the announced owner signs) |

### 3.3 Setup and administration

- `initialize(owner, operator)` and `initialize_admins(keys)` — the upgrade authority (checked against ProgramData),
  once each (`init`).
- `set_operator_signed(operator, signature)` — an admin, at once (the default key disables).
- `disable_operator()` — the owner or the operator; sets the operator to the default key (`NothingPending` if already).
- `set_owner(owner)` (owner) announces; `accept_owner()` by the announced key from 24 h to 24 h + 7 days later;
  `cancel_change(false)` (owner) cancels; `cancel_change(true)` always fails.
- Admin lists: `propose_admins_signed` / `propose_admins_by_owner`, `apply_admins(keys)` (anyone, from 24 h to
  24 h + 7 days later, keys must hash to the announcement), `cancel_admins_signed` / `cancel_admins_by_owner`. A list the owner announced (`pending_by_owner`) is cancelled or replaced only by the owner: an admin's `cancel_admins_signed` / `propose_admins_signed` fails `OwnerAdminsPending` (R3-7).
- Admin challenge: `keccak256("WelsentAcquiringEscrowAdmin.v1" ‖ u64be(CHAIN_ID) ‖ program_id ‖ u64be(nonce) ‖ i64be(valid_until) ‖ action)`;
  actions `keccak256("SET_OPERATOR" ‖ operator)`, `keccak256("PROPOSE_ADMINS" ‖ admins_hash)`,
  `keccak256("CANCEL_ADMINS" ‖ pending_hash)`, and for refunds `refund_action` (below). Each signature increments the
  admins' nonce; `now ≤ valid_until`; Passkey checks as in §1. Emits `AdminActionSigned`.

### 3.4 Release

`release(terms, fee, op_id)` — operator. `mint == terms.mint`, company and treasury accounts match the terms, receiver
ATA balance `> 0`, `fee ≤ balance` and `fee ≤ max_fee`. Opens the treasury's and company's ATAs if missing (operator
pays), sends `fee` to the treasury and `balance − fee` to the company, then closes the receiver's ATA (rent to the
operator). `release_sol(terms, fee, op_id)` — the same for a SOL invoice with the receiver's whole lamport balance.
Emits `Released`.

There is no per-receiver state: `max_fee` caps the fee of each call that empties the receiver (every release, and a
refund only when it is the last of that token — section 3.5), not their sum.

### 3.5 Refunds

`amount > 0`, `amount + fee ≤ balance`; `fee` goes to the treasury in the same instruction, only in the invoice's own
mint (`FeeInOtherToken`), at most `max_fee`, and only when the refund empties the receiver of it (`amount + fee` = the
balance, else `FeeOnlyWhenEmptied` — audit/INTERNAL_REVIEW.md R3-10: otherwise one-unit refunds could each take
`max_fee`). A refund may return any SPL token the receiver holds (or SOL from any
receiver); a refund that empties the token account closes it. Emits `Refunded` for the payer and, if `fee > 0`, for the
treasury.

- Bound payer: `refund(terms, amount, fee, op_id)` / `refund_sol(...)` — operator, at once, only to `terms.refund_to`
  (`RefundMustBeScheduled` if unbound, `RefundDestinationBound` otherwise).
- Admin-approved, two transactions:
  1. `approve_refund(receiver, mint, to, amount, fee, signature)` — the program computes `action =
     keccak256("REFUND" ‖ receiver ‖ mint ‖ to ‖ word(amount) ‖ word(fee))` (SOL: default mint), which the admin signed;
     creates or renews `["approval", action]` with the signature's `valid_until` (at most a day ahead,
     `ApprovalTooLong`) and the signing admin's key id. The action is never taken as given, so a signature of another
     admin action cannot be spent here (R3-15).
  2. `refund_signed(terms, amount, fee, op_id)` / `refund_signed_sol(...)` — anyone; the approval PDA is derived from
     the actual receiver, mint, destination, amount and fee, so only exactly the approved refund finds it; before
     `valid_until`; the approving admin must still be an admin (`NotAnAdmin` — a removed key's approvals die with it,
     R3-17); for a bound payment the destination must still be `refund_to`; the approval closes to the sender.

A SOL account is either emptied or must keep its rent-exempt minimum (a runtime rule), so a partial SOL refund must
leave at least that much.

### 3.6 Each call once

Every release and refund creates `["op", op_id]`; a second call with the same `op_id` fails, so a resent transaction
cannot pay twice. `close_operations(op_ids)` (operator) closes given marks (remaining accounts, each checked as
`["op", op_id]` owned by the program) and returns their rent; closing a mark while a copy of its transaction can still
land re-enables that call.

### 3.7 Events

`Released`, `Refunded`, `OperatorChanged`, `OperatorDisabled`, `OwnerChangeScheduled`, `OwnerChanged`,
`ChangeCancelled`, `AdminsChanged`, `AdminsChangeScheduled`, `AdminsChangeCancelled`, `AdminActionSigned`.

## 4. Upgrade authority

Both programs are deployed with the BPF upgradeable loader and are upgradeable by their upgrade authority. That key can
replace the code that signs for every wallet vault and escrow receiver, so until it is removed it is a fully trusted
party. It also runs the one-time setup instructions (`registry_initialize`, `initialize_executor_registry`,
`initialize`, `initialize_admins`), which check the signer against the program's ProgramData.

`solana/finalize.ts` removes it: it refuses unless the signer is the current upgrade authority, the deployed ELF equals
`solana/target/deploy/<name>.so` byte for byte (followed only by zero padding), and the version registry (wallet) or the
config (escrow) is initialized. Without `--apply` it only checks; with it, it sends the loader's `SetAuthority` with no
new authority and reads the result back. Once removed, the code cannot change; a newer wallet version is a separate
program reached through the version registry (§2.9).

## 5. Invariants worth attacking

Wallet:

- No vault transfer happens except: a mandate item proven against a registered root signed by a current signer; a
  scheduled `Transfer` after the owner's delay; `exit_to_safe` to an applied exit address; a migration to the vault the
  owner's `MigrateTo` recorded. The executor alone cannot move funds.
- Each item pays at most once (used mark keyed by the leaf without memo; after `close_used_item` the item is expired).
- A fee leg goes only to `settings.treasury` and never exceeds `amount / 20 + allowance`.
- A recipient is paid for the first time only from a mandate whose assertion passed the signing-window check and whose
  signer is not known-only.
- A scheduled plan runs only with its exact actions, after its delay, within 7 days, under the same root key and guard
  epoch, with no recovery pending.
- Recovery: no recovery replaces a pending one; it takes `RECOVERY_DELAY`; only the recovery keys cancel it; nothing but
  the root key changes on execution.
- Passkey checks (§1): the precompile instruction must be the one immediately before and verify the given key over
  the given message; a signature for one wallet, program, cluster or nonce must not verify for another.

Points to look at specifically:

- `SetRootKey` changes the root key but leaves `signers` as they are (the earlier root key stays a mandate signer until
  removed); a recovery or resolve replaces `signers` with the new key.
- Recovery, cancel and resolve challenges do not commit to the recovery key epoch: stored approvals reset on a key
  change, but a published assertion of a key that is still a recovery key can be submitted again until the request's
  `valid_until`.
- Cancel approvals are keyed by `request_id` only; an approval with another `valid_until` resets those collected.
- `exit_to_safe` works while a recovery is pending; a recovery or resolve that installs a new root key clears the exit
  address (R3-13).
- A wallet not yet linked (`create_wallet`, or `create_wallet_v2` with a non-registry `backup`) links to the first
  registry synced while that registry's executor equals the wallet's; once linked it never moves (R3-11).
- Mandate registration has no nonce; the registered root and its `in_window` flag come from whichever signer's
  assertion is registered first for that root.
- Error messages (`InvalidFee` "a tenth", "24-hour" in `MustBeScheduled` / `TimelockNotElapsed`) do not reflect the
  current constants; the constants above are what the code enforces.

Escrow:

- Funds leave a receiver only to the terms' company and treasury (release), the bound payer, or an admin-approved
  destination; the fee is in the invoice mint and at most `max_fee` per call that empties the receiver.
- Each `op_id` once while its mark exists.
- Admin actions share one nonce: a compromised admin can keep spending it with valid refund approvals of its own until
  the owner replaces the admin list (24 hours, R3-7).

## 6. Build and test

- Build: `solana/build.sh` runs `anchor build --no-idl` in the `solanafoundation/anchor:v1.0.2` Docker image (nothing
  installed on the host; other `anchor` arguments may be passed instead). Outputs and the program keypairs are in
  `solana/target/deploy` (git-ignored). Build with `--features mainnet` for mainnet-beta constants (§1).
- Test: `pnpm test` in this repository runs `scripts/test.mjs`, which runs `solana/test/wallet.test.ts` and
  `solana/test/escrow.test.ts` in LiteSVM against `solana/target/deploy/welsent_wallet.so` and `welsent_escrow.so`
  (skipped when they are not built, unless `SOLANA_TESTS=required`). The harness (`solana/test/harness.ts`) detects the
  program id the built `.so` accepts, signs WebAuthn assertions with software P-256 keys the way a browser does, builds
  every transaction with `@welsent/signing` and moves the clock. The tests run against the default (non-`mainnet`)
  build: cluster id 103 and 5-minute delays.
