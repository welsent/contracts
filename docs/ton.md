# TON contracts

Reference for auditors and integrators of Welsent's TON contracts. It describes what the code in `ton/` does; where this
text and the code disagree, the code is right.

| File | Contract | Purpose |
|---|---|---|
| `ton/welsent_wallet.tolk` | WelsentWallet (`VERSION = 15`) | A company's wallet controlled by P-256 Passkeys: payouts by signed mandates, root operations of the owner's Passkey, recovery |
| `ton/welsent_escrow.tolk` | Escrow | Invoice payments: forwards the operator's and admins' calls to a per-payment receiver, deploying it |
| `ton/welsent_escrow_receiver.tolk` | Receiver | Holds one payment (TON or jettons) and moves it only on the escrow's call |
| `ton/escrow-types.tolk` | — | Messages, terms and storage types shared by the escrow and the receiver |
| `ton/merchant_escrow.tolk` | Escrow for merchants (not deployed yet) | Receivers for many payments: decides who is calling and passes the action on; admins, owner, upgrade |
| `ton/merchant_escrow_receiver.tolk` | Its receiver | Holds the money; checks the terms, the caps and the merchant's signature |
| `ton/merchant_receiver_start.tolk` | The receiver's start code | What a receiver's address is made of; only takes the real code from the escrow |
| `ton/merchant-escrow-types.tolk`, `quorum-admins.tolk`, `signing-window.tolk` | — | Messages, terms and their checks; admins with a threshold; the signing window check |
| `ton/admins.tolk` | — | Admin Passkeys shared by the escrow and the executors registry |
| `ton/welsent_registry.tolk` | Version registry | Wallet code hashes approved after a public delay; lets a wallet take a newer code without the owner's delay |
| `ton/welsent_executors.tolk` | Executors registry | Names the executor of the wallets linked to it |

Out of scope: `ton/legacy/` (sources of earlier wallet versions, used by tests of `SetCode` moves) and `ton/jetton/`
(the third-party reference TEP-74 jetton from `ton-blockchain/tolk-bench`, used as a test token).

## 1. Conventions

- **Language and build.** Tolk 1.4.2 (`@ton/tolk-js`). All contracts are basechain contracts; every operation is an
  internal message (no contract has an external-message handler), so the sender of each message pays its gas.
- **Message parsing.** A body shorter than 32 bits is accepted as a plain transfer. A body whose 32-bit opcode is not
  one the contract knows is accepted and does nothing (deposits, comments, jetton notifications, excesses). Unknown
  opcodes never throw.
- **Addresses in signed data** are 32-byte account ids (the address hash); the wallet requires workchain 0 for every
  address it hashes (exit 409).
- **P-256 / WebAuthn.** The wallet and `admins.tolk` verify a WebAuthn assertion with `P256_CHKSIGNS` over
  `authenticatorData ‖ SHA-256(clientDataJSON)`. The contract rebuilds `clientDataJSON` as the fixed prefix
  `{"type":"webauthn.get","challenge":"` ‖ base64url(challenge, 43 characters, no padding) ‖ `clientDataRest`, so the
  challenge is exactly the one the contract computed. `clientDataRest` must be whole bytes in at most two cells (the
  root of the rest and at most one reference, no deeper references); the signature therefore covers the same bytes the
  signing-window check reads. Flags UP (0x01) and UV (0x04) must both be set. The `rpIdHash` in `authenticatorData` is
  not checked. The signature is `r ‖ s` (512 bits); any `s` is accepted, which is harmless because replay protection
  never depends on signature bytes.
- **Assertion cell** (`WebAuthn`): `signature: bits512`, `^authenticatorData`, `^clientDataRest` (`signing/`
  `webAuthnCell` builds it from a browser assertion; up to 254 bytes of rest).
- **Network.** The wallet's and the admins' `chainId` is a field of the initial data (239 — mainnet, 3 — testnet) and
  is signed into every digest. Independently, the wallet reads config parameter 19 (the global id): when it is `-3`
  (testnet), the recovery delay, the default root delay and the minimum root delay are 300 seconds.

## 2. Roles

| Role | Holder | May |
|---|---|---|
| Owner (root key) | The company owner's Passkey | Sign root operations; take part in `Resolve` |
| Signer | A Passkey, or a company server's P-256 key flagged known-only | Sign mandate items (payouts) |
| Recovery keys | 1 of 1 or 2 of 3 recovery Passkeys of the owner, or 2 of 2 server keys | Start, cancel (at the threshold; under 2 of 2 either one alone) and, with the root key, resolve a recovery |
| Executor | Welsent's off-chain service | Submit mandate items. It cannot create or alter a signed item |
| Treasury | Welsent's fee address, set in the wallet's settings | The only destination of a mandate's fee leg; the destination of escrow fees (from the terms) |
| Escrow operator | Welsent's off-chain service | Release payments; refund bound payments; disable itself |
| Escrow admins | 1–8 P-256 Passkeys | Name the operator; refund to any destination (unbound payments); propose or cancel the admin list |
| Escrow owner | Welsent's cold key | Propose or cancel the admin list without a signature; hand ownership over (24 h); disable the operator |
| Version registry owner | Welsent's cold key | Propose and cancel wallet code hashes; hand ownership over (registry delay) |
| Executors registry admins / owner | As for the escrow | Admins name the executor; the owner only proposes or cancels the admin list |

Anyone may send the messages that only carry signatures or apply something already due (root operations, scheduled
operations, recovery messages, `ApplySafeAddress`, `RefundSigned`, admin-signed messages, `ApplyAdmins`, `Forward`,
`SyncExecutor`).

## 3. `welsent_wallet.tolk`

### 3.1 Address and initial data

The address is the hash of the state init: the code and the initial data built by `signing/` `walletData`: `index`
(u256), `chainId`, the executor, the root key (also the only signer), and — when given — the settings with the
treasury, the version registry and the executors registry. Deposits (TON, jettons) may arrive before the account
exists; any message carrying the state init deploys it (in practice the executor's first message).

### 3.2 Storage

```
WalletStorage
  index: uint256
  chainId: uint32
  executor: address
  rootNonce: uint64
  root: ^RootCell
  signers: map<uint256, P256Key>        // key id = keccak256(x ‖ y); at most 10
  used: map<uint256, uint48>            // item leaf → its validUntil
  recovery: Maybe ^RecoveryState        // absent in data written by the first wallet code: no recovery keys

RootCell
  key: P256Key                           // x: uint256, y: uint256
  plans: map<uint256, uint48>            // actions hash → readyAt (absent: none)
  settings: Maybe ^WalletSettings        // absent: no treasury, no known recipients, defaults

WalletSettings (every field after `known` may be absent and then reads as its default)
  treasury: address?                     // null: fee legs refused
  known: map<uint256, bool>              // recipients paid (account id)
  knownOnly: map<uint256, bool>          // signer key ids restricted to known recipients
  rootDelay: uint32?                     // null: default (86400; testnet 300)
  registry: address?                     // the version registry; only from the initial data
  safe: address?                         // the exit address
  safeProposal: Maybe ^SafeProposal      // { safe: address, readyAt: uint48 }
  executors: Maybe ^Executors            // { backup: address, primaryRevoked: bool, registry: address? }

RecoveryState
  threshold: uint8                       // 0: no recovery keys
  keys: map<uint256, P256Key>
  scopeModule: uint160, scopeAccount: uint160   // both 0: this wallet
  pending: Maybe ^PendingRecovery        // { requestId, newX, newY, readyAt: uint48 }
  usedRequests: map<uint256, bool>
```

The plans live in the root key's cell: replacing the root key writes a new cell with no plans, so every plan of the
previous key is void. Treasury, known recipients, registries and the exit address are kept across a new root key.
`Executors.backup` and `primaryRevoked` are not used by this code (no backup executor sends anything); `registry` is
the executors registry. `load()` accepts every shorter layout listed above, which is what lets a wallet created by
earlier code take this code by `SetCode` and keep its state.

### 3.3 Messages

| Opcode | Message | Sender | Effect |
|---|---|---|---|
| `0x57e1c001` | `ExecuteMandate` | Executor | One payout item (3.4) |
| `0x57e1c002` | `ExecuteRoot` | Anyone | A root operation signed by the root key (3.5) |
| `0x57e1c003` | `InitiateRecovery` | Anyone | Starts a recovery with the threshold of approvals (3.8) |
| `0x57e1c004` | `ExecuteRecovery` | Anyone | Finishes a due recovery |
| `0x57e1c005` | `ExecuteScheduled` | Anyone | Runs a due plan, exactly its actions, no signature |
| `0x57e1c006` | `ExecuteApprovedUpgrade` | The version registry | A root operation without a version number: handled as `ExecuteRoot` with no immediate `SetCode` |
| `0x57e1c00a` | `ExecuteApprovedUpgradeV2` | The version registry | A root operation with an approved code hash and version (3.7) |
| `0x57e1c007` | `ApplySafeAddress` | Anyone | The proposed exit address takes effect once due |
| `0x57e1c008` | `CancelRecoveryByKeys` | Anyone | Recovery keys at the threshold (under 2 of 2 — either one) cancel the pending recovery |
| `0x57e1c009` | `Resolve` | Anyone | Root key and recovery keys together replace the root key and/or the recovery keys at once |
| `0x57e1c00c` | `ExecutorFromRegistry` | The linked executors registry | Sets the executor (3.10) |
| `0x57e1c00d` | `LinkRegistry` | — | Refused (446) since v14; earlier code linked an unlinked wallet to any registry, once |

### 3.4 Mandates (`ExecuteMandate`)

Body: `queryId`, `^MandateItem`, `proof: map<uint8, uint256>`, `^signer (P256Key)`, `^WebAuthn`.
`MandateItem`: `jettonWallet: address?` (this wallet's own jetton wallet of the token; null — TON), `recipient`,
`amount: coins`, `validUntil: uint48`, `itemId: uint256`, `^FeeLeg { feeRecipient, feeAmount: coins }`, and optionally
a `Maybe ^memo` after the fee leg.

Leaf (keccak256 over 32-byte words, the same scheme as the other networks):

```
ITEM_TYPEHASH = keccak256("TonMandateItem(uint256 chainId,bytes32 wallet,bytes32 token,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)")
leaf = keccak256(ITEM_TYPEHASH ‖ chainId ‖ wallet ‖ token ‖ recipient ‖ amount ‖ feeRecipient ‖ feeAmount ‖ validUntil ‖ itemId)
       token = account id of jettonWallet, or 0 for TON
with a memo: leaf' = keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo bytes)), MEMO_TAG = keccak256("Welsent.MandateItemMemo.v1") (R3-6)
root = sorted-pair keccak256 Merkle root of leaf' with proof (empty proof: root = leaf')
challenge = keccak256(MANDATE_DOMAIN ‖ root), MANDATE_DOMAIN = keccak256("Welsent.Mandate.v1")
```

Checks, in order: sender is the executor (400); no recovery pending (433); memo, if present, is 1–120 whole bytes in
one cell without references (432); `now ≤ validUntil` (401); the signer's key id is in `signers` (402); the WebAuthn
assertion of the signer over `challenge` (408, 403). Then:

- **Forget item** — `jettonWallet` is `0:000…01` (`FORGET_TOKEN`): amount, fee and memo must be 0/absent (443); the
  recipient is removed from `known` (a no-op if it was not known); nothing is sent. Any signer, no signing window.
- **Fee leg** — when `feeAmount > 0`: the treasury is set and equals `feeRecipient` (428), and
  `feeAmount ≤ amount / 20 + allowance`, allowance = 1 TON (10^9 nanoton) for a TON item and 1 000 000 base units for
  a jetton item (428).
- **Recipient not known** — the signer is not known-only (429); the assertion was made in the signing window (427);
  the recipient becomes known. An item with `amount = 0` only adds the recipient (its fee leg is still paid).
- **Recipient known** — `amount > 0` (442).
- The leaf is marked used (404 if it already is); of the 4 `used` entries after the new leaf (wrapping to the first)
  the expired ones are pruned (an expired item cannot run anyway). Leaves are hashes, so these are a random sample: the
  map stays near its live entries, and the call's gas does not grow with it (audit/INTERNAL_REVIEW.md R3-12).
- **Value**: the call must carry `0.05 TON × jetton legs + 0.01 TON` (419), where a jetton item has a leg for a
  non-zero amount and one for a non-zero fee.
- **Transfers**: a TON leg is a non-bounceable message of exactly the amount (fees paid separately); a jetton leg is a
  TEP-74 `transfer` (`0x0f8a7ea5`) to the item's jetton wallet with 0.05 TON, `query_id` = the leaf's low 64 bits,
  response destination = the executor. A memo is the recipient leg's text comment (op 0 + bytes): the body of a TON
  transfer, or the forward payload of a jetton transfer with 1 nanoton forwarded.
- **TON accounting**: the wallet reserves what it held before the call less the item's TON amounts and returns the
  rest of the call's value to the executor. A bounced jetton transfer changes nothing: the item stays used.

**Signing window.** `signedInWindow` reads `clientDataRest` byte by byte: right after the challenge it must be
`","origin":"<origin>"` followed by `}` or `,"crossOrigin":false`. Accepted origins: `https://sign.welsent.com`; and,
only when the wallet's `chainId ≠ 239`, also `https://sign.welsent.dev` and `http://localhost:5190`.

### 3.5 Root operations (`ExecuteRoot`)

Body: `queryId`, `actions: map<uint8, cell>` (each value a `RootAction`, run in key order), `validUntil: uint48`,
`proof: map<uint8, uint256>`, `^WebAuthn`.

```
ROOT_TYPEHASH = keccak256("TonRootOperation(uint256 chainId,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)")
actionsHash = cell hash of the actions dictionary root (0 if empty)
digest = keccak256(ROOT_TYPEHASH ‖ chainId ‖ wallet ‖ rootNonce ‖ validUntil ‖ actionsHash)
challenge = digest                                                         (empty proof)
challenge = keccak256("\x19Ethereum Signed Message:\n32" ‖ merkleRoot(digest, proof))   (one signature for several networks)
```

Checks: `now ≤ validUntil` (401); the root key's assertion over `challenge`; every action must be allowed at once
(below), otherwise 433 during a recovery and 420 otherwise; an operation with an `Exit` needs 0.05 TON of call value per
jetton exit plus 0.01 TON (419). Then `rootNonce` is incremented and the actions are applied. A failed action reverts the
whole operation. With an `Exit`, the wallet then keeps what it held before the call less the TON exits and returns the
rest of the call to its sender: the exit's fees come from the call, never from the wallet's TON (audit/INTERNAL_REVIEW.md
R3-14).

| Tag | Action | Signed operation applies it at once | In a plan |
|---|---|---|---|
| `0x01` | `AddSigner {key}` | No | Adds (405 exists, 407 above 10); clears a known-only flag of that key |
| `0x02` | `RemoveSigner {key}` | Yes (also during a recovery) | Removes (406) and its known-only flag |
| `0x03` | `SetRootKey {key}` | No | New root key; every plan void |
| `0x04` | `SetExecutor` | Refused (445) | Refused (445) |
| `0x05` | `SetCode {^code}` | Only a registry-approved code with a higher version, no recovery pending (3.7) | `setCodePostponed` |
| `0x06` | `SetRecoveryKeys {threshold, keys, scopeModule, scopeAccount}` | No | 1 of 1, 2 of 3 or 2 of 2 only, scope both zero or both set (410); not while a recovery is pending (433) |
| `0x07` | `RemoveRecoveryKeys` | No | Not while pending (433) |
| `0x08` | `CancelRecovery` | Refused (434) | Refused (434) |
| `0x09` | `SendMessage {mode: uint8, ^message}` | No | `sendRawMessage` of any MessageRelaxed; mode +32 refused (418) |
| `0x0a` | `Schedule {actionsHash}` | Yes, unless a recovery is pending | Refused (426) |
| `0x0b` | `CancelScheduled {actionsHash}` | Yes | Refused (426) |
| `0x0c` | `SetTreasury {treasury}` | No | Sets the treasury |
| `0x0d` | `AddKnownOnlySigner {key}` | No | Adds a signer flagged known-only |
| `0x0e` | `SetRootDelay {delay}` | When `delay ≥` current delay and `≤ 72 h`, no recovery pending | 1 h (testnet 300 s) to 72 h (435, 430) |
| `0x0f` | `ProposeSafeAddress {safe}` | Only when signed in the signing window (427), no recovery pending | Refused (427) |
| `0x10` | `Exit {jettonWallet?, amount}` | Yes (also during a recovery) | Runs; the TON exits of one operation together keep the 0.05 TON storage reserve (419, R3-21) |
| `0x11` | `SetBackupExecutor` | Refused (445) | Refused (445) |

**Plans.** `Schedule` stores `actionsHash → now + rootDelay` (421 if present; of the 4 plans after the new one, wrapping,
those past their window are pruned — a bounded scan, R3-21). From `readyAt` until `readyAt + 7 days`, anyone sends `ExecuteScheduled` with the exact actions dictionary
(422 not scheduled, 424 not due, 425 expired, 433 while a recovery is pending); the plan is deleted and the actions run
without a signature. The same actions can be scheduled again only by a new signed `Schedule`. Getter
`scheduledReadyAt(hash)` returns 0 for a missing or expired plan.

**Root delay.** The effective delay is the chosen `rootDelay`, or 24 h (testnet 300 s) when none was chosen, and never
less than 1 h (testnet 300 s). The recovery delay is fixed: 24 h (testnet 300 s).

### 3.6 Exit address

`ProposeSafeAddress` (signed in the signing window, at once) stores `{safe, readyAt = now + rootDelay}`; `safe` must
be basechain and not the wallet itself (440). `ApplySafeAddress` (anyone) makes it the exit address once due (436 none,
424 not due); a newer proposal replaces an earlier one. `Exit` sends, at once and also during a recovery, to the exit
address (436 if none): TON — `amount` out of what the wallet held before the call, keeping 0.05 TON (419); a jetton —
a TEP-74 transfer of `amount` through the given jetton wallet with 0.05 TON from the call, excess to the exit address.

### 3.7 Code changes and the version registry

`SetCode` normally waits the owner's delay as a plan. It applies at once only through the wallet's own version
registry (`settings.registry`, fixed by the initial data; 431 otherwise): the registry forwards the owner's signed
`ExecuteRoot` as `ExecuteApprovedUpgradeV2 {approvedHash, version, ^ExecuteRoot}`, and a `SetCode` in it is immediate
when no recovery is pending, the code's cell hash equals `approvedHash` and `version > 13`. All other actions of that
operation follow the normal rules, and the root key's signature is still required. `ExecuteApprovedUpgrade`
(`0x57e1c006`, no version) is handled with version 0, so its `SetCode` is never immediate. The address, balance and
data stay; the new code must read this data layout.

### 3.8 Recovery

All recovery challenges are those of the EVM `RecoveryModule`, with no chain id, so one approval per recovery key
covers the owner's wallets on every network. `module`/`account` are the configured scope, or this wallet's account
id for both when no scope is set.

```
recovery = keccak256(keccak256("Welsent.Recovery.v1")       ‖ module ‖ account ‖ requestId ‖ newX ‖ newY ‖ authenticatorIdHash ‖ validUntil)
cancel   = keccak256(keccak256("Welsent.RecoveryCancel.v1") ‖ module ‖ account ‖ requestId ‖ validUntil)
resolve  = keccak256(keccak256("Welsent.RecoveryResolve.v1")‖ module ‖ account ‖ requestId ‖ newX ‖ newY ‖ authenticatorIdHash ‖ threshold ‖ keysHash ‖ validUntil)
keysHash = keccak256(abi.encode(bytes32[2][] keys)) of the keys in map-key order
```

Approvals are a `map<uint8, ^Approval {key, ^WebAuthn}>`; each recovery key counts once, entries whose key id is not
a recovery key are skipped, and an invalid assertion from a recovery key fails the message.

- **`InitiateRecovery`** — recovery keys exist (412); no recovery pending (433: a pending request is never replaced);
  new key non-zero (417); not expired (401); `requestId` unused (413); threshold reached (414). Records
  `readyAt = now + 24 h`, marks the request used, voids every plan and the exit-address proposal. While pending:
  mandates, `ExecuteScheduled`, `Schedule`, immediate `SetCode`/`SetRootDelay`/`ProposeSafeAddress` and recovery-key
  changes are refused; `RemoveSigner`, `CancelScheduled` and `Exit` still work.
- **`ExecuteRecovery`** — anyone, after `readyAt` (416), with no upper bound: the new key becomes the root key and the
  only signer, all known-only flags are cleared, plans are void, the exit address and its proposal are cleared
  (audit/INTERNAL_REVIEW.md R3-13: one a thief planted would outlive him; the new owner proposes one again under the delay) (so does a `Resolve` with a new root key). Treasury, known recipients, registries and recovery keys stay.
- **`CancelRecoveryByKeys`** — the threshold of recovery keys (under 2 of 2 — one) over `cancel` for the pending `requestId` (415, 401,
  414). The root key cannot cancel a recovery in any way.
- **`Resolve`** — the root key's approval (437 if the key is not the root key) and the threshold of recovery keys over
  `resolve`; not expired, `requestId` unused (shared with recovery requests). It sets a new root key (if `newX/newY` is
  non-zero; then it is the only signer and known-only flags are cleared) and/or new recovery keys from `keys` (if
  `threshold ≠ 0`; `keysHash` must match, 438; policy 410); at least one of the two (439). A pending recovery is
  cancelled, plans and the exit-address proposal are void. The scope stays.

### 3.9 Executor and executors registry

`SetExecutor` and `SetBackupExecutor` are refused; the owner never chooses the executor. The executor changes only by
`ExecutorFromRegistry` from the wallet's linked executors registry (446 if unlinked or another sender). A wallet whose
initial data names the executors registry (part of its address) is linked from creation, for good. `LinkRegistry` is
refused (446): on v13 it let the executor link an unlinked wallet to any address, which then held the executor seat
for good (audit/INTERNAL_REVIEW.md R3-11); a wallet made without a registry keeps its stored executor. Mandates are accepted only from
`storage.executor`.

### 3.10 Get-methods

`rootNonce`, `isSigner(x, y)`, `isUsed(leaf)`, `rootKey() → (x, y)`, `executor`, `executors() → (backup?, primaryRevoked)`
(unused fields), `executorsRegistry`, `version` (15), `recoveryState() → (threshold, scopeModule, scopeAccount,
pendingRequestId, pendingReadyAt)`, `scheduledReadyAt(actionsHash)`, `isRecoveryKey(x, y)`, `rootDelay`,
`safeAddress`, `safeProposal() → (safe?, readyAt)`, `treasury`, `isKnownOnlySigner(x, y)`,
`isKnownRecipient(accountId)`.

### 3.11 Exit codes

| Code | Meaning | Code | Meaning |
|---|---|---|---|
| 400 | Not the executor | 424 | Not due yet |
| 401 | Expired | 425 | Plan past its 7-day window |
| 402 | Unknown signer | 426 | `Schedule`/`CancelScheduled` inside a plan |
| 403 | Bad signature or malformed `clientDataRest` | 427 | Not signed in the signing window |
| 404 | Item already used | 428 | Fee leg not to the treasury or above the cap |
| 405 | Signer exists | 429 | Known-only signer paying an unknown recipient |
| 406 | Signer not found | 430 | Root delay above 72 h |
| 407 | More than 10 signers | 431 | Upgrade message not from the version registry |
| 408 | UP/UV flags missing | 432 | Bad memo |
| 409 | Address not on workchain 0 | 433 | Recovery pending |
| 410 | Recovery policy (1/1, 2/3, scope) | 434 | Root key cannot cancel a recovery |
| 412 | No recovery keys | 435 | Root delay below the minimum |
| 413 | Request id used | 436 | No exit address / no or undue proposal |
| 414 | Not enough approvals | 437 | Resolve approval not by the root key |
| 415 | No (matching) pending recovery | 438 | Keys do not match `keysHash` |
| 416 | Recovery timelock not over | 439 | Resolve changes nothing |
| 417 | Zero new key | 440 | Invalid exit address |
| 418 | `SendMessage` with mode +32 | 442 | Amount 0 to a known recipient |
| 419 | Call value too small / TON exit above balance | 443 | Malformed forget item |
| 420 | Action must be scheduled | 445 | Executor is the registry's |
| 421 | Already scheduled | 446 | Not the wallet's executors registry / `LinkRegistry` |
| 422 | Not scheduled | 447 | A recovery key not under its own key id |
| | | 448 | A recovery key is (or would become) the root key, a signer or the new root key — also `SetRootKey`, `AddSigner`, `AddKnownOnlySigner`, a recovery's new key and `Resolve` (R3-18) |

411 and 441 are defined but never thrown.

## 4. `admins.tolk` — admin Passkeys

Used by the escrow (domain `0x57e1ad01`) and the executors registry (domain `0x57e1ad11`).

```
AdminState { chainId: uint32, nonce: uint64, keys: map<uint256, bool>, pendingHash: uint256, pendingReadyAt: uint32 }
  key id = cell hash of P256Key { x: uint256, y: uint256 }
AdminSignature { key: P256Key, validUntil: uint32, ^WebAuthn }
challenge = cell hash of AdminDigest { domain: uint32, chainId: uint32, contract: address, nonce: uint64, validUntil: uint32, action: uint256 }
```

`useAdminSignature`: the key is an admin's (522), `now ≤ validUntil` (524), a valid WebAuthn assertion with UP and UV
(523), then `nonce += 1`. There is one nonce per contract: every admin action consumes it, so an admin signature is
valid only for the next action and is invalidated by any other admin action executed first. No origin check applies
to admin assertions.

Admin list: `AdminList { keys: map<uint8, P256Key> }`, 1–8 distinct non-zero keys (525). Propose: the owner without a
signature, or anyone with an admin's signature of `cell hash of {tag 0x57e1ad03, listHash}`; stores the list hash with
`readyAt = now + 24 h`, replacing any pending proposal. Apply: anyone, with the exact list (526), from `readyAt` to
`readyAt + 7 days` (517, 518, 519); the list replaces all keys. Cancel: the owner, or an admin's signature of
`{tag 0x57e1ad04, pendingHash}` (517 if nothing pending; 511 for a non-owner without a signature). A list the owner announced (`pendingByOwner`) only the owner cancels or replaces: an admin's signed `CancelAdmins` / `ProposeAdmins` exits 527 (R3-7).

## 5. Escrow: `welsent_escrow.tolk`, `welsent_escrow_receiver.tolk`, `escrow-types.tolk`

### 5.1 Terms and receivers

```
Terms { paymentId: uint256, minter: address, company: address, ^TermsTail { treasury: address, maxFee: coins, refundTo: address? } }
ReceiverStorage { master: address (the escrow), termsHash: uint256, feeTaken: coins, used: map<uint256, bool> }
```

A payment's receiver address is the hash of the receiver code (from the escrow's storage) and the initial
`ReceiverStorage { escrow, cell hash of Terms, 0, empty }`, so the payer can pay before it exists. `minter = 0:000…0`
marks an invoice in TON. Every escrow → receiver message carries the state init (deploying or re-deploying the
receiver), the call's remaining value (mode 64) and is bounceable; a refusal bounces back to the escrow, whose
bounce handler keeps the value.

### 5.2 Escrow storage

```
EscrowStorage { owner: address, operatorAddress: address, ^receiverCode, changes: Maybe ^AdminChanges, ^AdminState }
AdminChanges { nextOperator, operatorReadyAt (unused), nextOwner: address, ownerReadyAt: uint32 }
```

The escrow has no `SetCode` and no message that withdraws its own TON balance.

### 5.3 Escrow messages

| Opcode | Message | Sender | Checks at the escrow | Forwards |
|---|---|---|---|---|
| `0x57e1e001` | `Release {opId, ^terms, jettonWallet, amount, fee, close?}` | Operator (510) | — | `ReceiverRelease` `0x57e1e011` |
| `0x57e1e008` | `ReleaseTon {opId, ^terms, amount, fee, close?}` | Operator (510) | — | `ReceiverReleaseTon` `0x57e1e014` |
| `0x57e1e002` | `Refund {opId, ^terms, jettonWallet, to, amount, fee, close?}` | Operator (510) | Terms bound and `to = refundTo` (504) | `ReceiverRefund` `0x57e1e012` |
| `0x57e1e004` | `RefundTon {opId, ^terms, to, amount, fee, close?}` | Operator (510) | Terms bound and `to = refundTo` (504) | `ReceiverRefundTon` `0x57e1e013` |
| `0x57e1e015` | `RefundSigned {opId, ^terms, jettonWallet?, to, amount, fee, ^AdminSignature, close?}` | Anyone | Bound terms: `to = refundTo` (504); `amount > 0` (505); value ≥ 0.15 TON (jetton) / 0.05 TON (TON) (506); admin signature of `cell hash of SignedRefundKey {opId, ^RefundKey {termsHash, jettonWallet?, to, amount, fee}}` (the operation id signed — R3-15: a relayer cannot send it with an id the receiver already used) | `ReceiverRefund` or `ReceiverRefundTon` (null jetton wallet) |
| `0x57e1e016` | `SetOperatorSigned {newOperator, ^AdminSignature}` | Anyone | Admin signature of `cell hash of {0x57e1ad02, newOperator}` | Sets the operator at once |
| `0x57e1e00c` | `DisableOperator` | Owner or operator (512) | Not already disabled (517) | Operator := the escrow's own address |
| `0x57e1e017` | `ProposeAdmins {^list, signature?}` | Owner, or anyone with an admin signature | Section 4 | — |
| `0x57e1e018` | `ApplyAdmins {^list}` | Anyone | Section 4 | — |
| `0x57e1e019` | `CancelAdmins {signature?}` | Owner, or anyone with an admin signature | Section 4 | — |
| `0x57e1e007` | `SetOwner {newOwner}` | Owner (511) | Announces `newOwner`, ready in 24 h (overwrites a previous announcement) | — |
| `0x57e1e00a` | `AcceptOwner` | The announced owner (520) | From `readyAt` to `readyAt + 7 days` (517–519) | Owner := new owner |
| `0x57e1e00b` | `CancelChange {ofOperator}` | Owner (511) | `ofOperator` must be false and a change announced (517) | Clears the announcement |

`close` is one optional bit at the very end of the operator's messages (absent means false). The `excessesTo` the
receiver returns value to is the sender of the escrow message: the operator, or whoever submitted `RefundSigned`.

### 5.4 Receiver behaviour

Every receiver call: sender is the escrow (500), terms hash matches (501), `opId` not used (502; then recorded). The
fee of any call is added to `feeTaken`, which must stay `≤ maxFee` (503); releases and refunds share the cap. A fee is
only in the invoice's asset (528): no fee on a jetton leg of an invoice in TON, none on a `ReceiverRefundTon` of a
jetton invoice (`maxFee` is in the invoice's units). "Held"
below is the receiver's TON before the call (original balance minus the call's value).

| Call | Amount checks (505) | Value required (506) | Sends |
|---|---|---|---|
| `ReceiverRelease` | `amount > 0`, `fee ≤ amount` | ≥ 0.13 TON | Jetton transfer `fee` → treasury, `amount − fee` → company (zero legs skipped) |
| `ReceiverRefund` | `amount > 0`; bound terms: `to = refundTo` (504) | ≥ 0.08 TON, 0.13 TON with a fee | Jetton transfer `amount` → `to`, `fee` → treasury |
| `ReceiverReleaseTon` | minter is `0:000…0` (521); `0 < amount ≤ held`, `fee ≤ amount` | ≥ 0.04 TON | TON `fee` → treasury, `amount − fee` → company |
| `ReceiverRefundTon` | `amount > 0`, `amount + fee ≤ held`; bound: `to = refundTo` (504) | ≥ 0.03 TON | TON `amount` → `to`, `fee` → treasury |

Jetton transfers are TEP-74 `transfer` to the named jetton wallet with 0.05 TON each, `query_id` = the low 64 bits of
`opId`, response destination `excessesTo`. TON legs are non-bounceable with fees paid from the call. Afterwards the
receiver keeps `keep` (held for a jetton call; held minus what it sent for a TON call), at least 0.01 TON, and returns
the rest of the balance to `excessesTo`: the payer's TON is never spent on a call.

**Closing.** With `close` set and `keep ≤ 0.01 TON`, the receiver instead sends its whole balance to `excessesTo`
(mode 128) and stays with zero balance — not destroyed, so `used` and `feeTaken` hold for the payment (audit R3-10: a
destroyed receiver was re-deployed with `feeTaken = 0` while its jettons stayed in its jetton wallet). Its storage fee
accrues as the account's debt, paid from the next message that reaches it. With `keep > 0.01 TON` the flag is ignored
(the call still runs).

A jetton transfer refused by the jetton wallet bounces to the receiver and changes nothing; the operation stays used.

### 5.5 What the escrow does not bind

- The receiver cannot learn which jetton a jetton wallet holds; the jetton wallet is named by the caller (operator or
  admin). `ReceiverRelease` does not check the terms' minter. A release still pays only the terms' company and
  treasury, within `maxFee`.
- `amount` is chosen by the caller; more than the jetton wallet holds makes the transfer bounce.
- An admin's signature does not cover `opId` or `close`; it is single-use through the admin nonce.

### 5.6 Get-methods and exit codes

Escrow: `escrowOperator`, `escrowOwner`, `ownerChange() → (nextOwner, readyAt)`, `adminState() → (chainId, nonce,
pendingHash, pendingReadyAt)`, `isAdmin(keyHash)`, `receiverAddress(termsHash)`. Receiver: `isUsed(opId)`, `feeTaken`,
`master`.

| Code | Meaning | Code | Meaning |
|---|---|---|---|
| 500 | Receiver: not the escrow | 512 | Neither owner nor operator |
| 501 | Wrong terms | 517 | Nothing pending / operator already disabled / `ofOperator` set |
| 502 | Operation id used | 518 | Not due |
| 503 | Fee cap exceeded | 519 | Past the 7-day window |
| 504 | Refund destination not allowed | 520 | Not the announced owner |
| 505 | Amount | 521 | TON release of a jetton invoice |
| 506 | Call value too small | 522–527 | Admin errors (section 4) |
| 528 | Fee in another asset than the invoice's | | |
| 510 | Not the operator | 511 | Not the owner |

513–516 are defined but never thrown.

## 5a. Escrow for merchants: `merchant_escrow.tolk`, `merchant_escrow_receiver.tolk`

Not deployed yet. The rules of `WelsentEscrow` (`docs/evm-tron.md` §12a): terms with a platform's share, releases by the
operator within caps, a release by anyone `holdPeriod` after a notice, refunds signed by the merchant, a freeze.

### 5a.1 Who decides what

The escrow finds the caller's role and sends `ReceiverCall { version, role, chainId, excessesTo, terms, action }`; the
receiver obeys only the escrow and checks the rest. The caller's value pays the call, the rest returns to the caller; a
call the receiver throws on leaves its value at the escrow.

| Message to the escrow | Role | Actions |
|---|---|---|
| `0x57e1e101 CallByOperator` | Operator | `Release`, `RefundPayer`, `RefundSigned`, `SendOther` |
| `0x57e1e102 CallByAnyone` | Anyone | `GiveNotice`, `ReleaseNoticed`, `PayOwed`, `ReleaseCleared`, `PrepareWallet` |
| `0x57e1e103 CallByAdmins` | Admins, at least 0.25 TON | `Freeze`, `ReleaseFrozen`, `Unfreeze` |

`ReceiverStorage { escrow, termsHash, version, state }`. The address is the hash of `merchant_receiver_start.tolk` and the
storage with version 0 and no state. The start code takes only `ReceiverUpgrade` from the escrow. `withCode` in a call
sends the current code ahead of it (0.08 TON, the rest returns): for a receiver without code or with an earlier one. Admin
calls always do. Without it such a receiver refuses the call (its code: 607; the start code: 63). Every call brings the
receiver at least 0.1 TON (608): it pays for itself and fills the storage reserve, so a payer's TON never does.

### 5a.2 A jetton operation: prove, then pay

A contract cannot read its jetton balance. The receiver sends `amount + frozen + owedTotal` to itself: its jetton wallet
refuses when there is less, and otherwise notifies it. The notification counts only from the own jetton wallet, with the
receiver as the initiator and the number of the waiting operation. Then the money leaves.

A release is paid in two steps. A wallet the issuer blocked sends a transfer back without telling the receiver, so the
merchant's part goes first, with the receiver as the address for the excesses; the platform and the treasury are paid when
that message comes from the merchant's own wallet, about this transfer. `Finished` 0 after a release therefore means that
the merchant was paid.

- The addresses of the own and the merchant's jetton wallets are asked from the terms' minter once (TEP-89), in the first
  operation.
- One operation at a time: a second one ends with 630. No answer for 10 minutes: the next operation takes its place, and
  a late proof pays nothing. A refused or dropped operation uses up neither `seq` nor a signed refund.
- No answer from the merchant's wallet for 10 minutes: the shares stay here and are free again; the merchant's part counts
  as gone, and if it came back, as new money that needs a new notice. No shares are charged however often it is repeated.
  The next call settles this, not a timer.
- The own wallet refuses the merchant's part: nothing is paid, everything is free again (634); `seq` has grown.
- `SendOther` also carries `seq` and raises it.
- An amount above 2^100 is refused (632), a freeze above it too (622): sums always fit.
- A proof is compared with the current `frozen`: a freeze sent meanwhile works at once and stops the payment.
- A platform's, treasury's or refund's part the own jetton wallet refuses is `owed` to its recipient (`PayOwed`, anyone). A part the recipient's wallet
  refuses returns to the balance and is free again.
- Terms without a minter are in TON: no proof, paid at once.
- A refund's `gas` — its network fee, part of `amount` — goes to the treasury, the rest to the payer: at most
  `maxGasPerRefund` of the terms and 20% of the amount (623). It leaves together with the refund, after the proof: an
  operation that is refused or dropped costs nothing. The fees of all `RefundPayer` calls of a receiver together (the last
  value of `receiverState`) stay within the caps of one: see 5a.6. A notice released to a bound payer has none: its caller paid the network.

The result is `Finished { queryId, code, seq }` to the caller: 0 — done; 630 busy, 631 another `seq`, 632 the amount, 633 no
due notice, 634 the balance is smaller or the wallet refused, 635 an earlier notice covers as much.

`Freeze` needs no proof, so it may name more than there is, also when it lands after the money left. `Unfreeze` takes a
freeze back, and what `ReleaseFrozen` cleared of it: the money is free again under the notices it had. `ReleaseFrozen` is
only for money that is there: what it clears waits for `ReleaseCleared` by anyone and would take the next payment.

### 5a.3 Notices

`GiveNotice` records `out` + free by the hour. `ReleaseNoticed` takes the latest due one and releases what has not left
since: to the payer when the terms name one, otherwise with the shares, Welsent's fee at its cap, no surcharge. There are
at most as many notices as hours in `holdPeriod`, and each needs new money.

### 5a.4 Signatures

A merchant's refund and a server key's certificate sign the digests of `WelsentEscrow` over TON values: the account id for an
address, 0 for TON, the cell hash of `Template` (with `maxGasPerRefund` in its first cell, before the tail). A used refund is kept until it expires (30 days at most). Admin signatures
are as in section 4, with domain `0x57e1ad21`, over one nonce for all `threshold` admins. A list names no `x` twice: a
signature is checked by `x` and the parity of `y`.

### 5a.5 Changes

Operator — the admins, at once; the owner or the operator only stops it. Admin list — 24 hours after the admins announced it,
8 days after the owner did; applying it starts a new nonce, so earlier signatures are void. Owner — 8 days: until then the
owner still cancels what a thief with a copy of the key announced. Code of the escrow and the receivers — the owner announces, anyone applies
8 days later, the owner or the admins cancel. Windows are 7 days. The testnet (config param 19) has 5 minutes for the
shortest hold, 1 minute for a notice's bucket, 1 hour for the 8 days.

### 5a.6 Limits

- Anyone can keep a receiver busy for the seconds of one proof at about 0.02 TON a time, or of a refused one (a notice of
  more than there is) at about 0.004; the operator repeats its call.
- If the payer's own wallet refuses a refund, the money returns here without a word, but its network fee has left.
  The operator repeats it, with no more `gas` than the caps leave; a signed refund needs a new signature of the merchant.
- While the issuer blocks the merchant's wallet, every attempt to release keeps the receiver busy for 10 minutes.
- If the issuer blocks the receiver's transfers to a bound payer, a notice makes the money `owed` to that payer, and it
  waits for the unblocking: nobody can give it to the merchant.
- Right after a new receiver code was applied, an admins' call to a receiver with a waiting operation is refused (607) and
  its signatures are spent: call `UpgradeReceiver` first, when the operation ended.
- The receiver's storage costs about 0.008 TON a year (config param 18 since 2026-04-29); each operation fills a reserve of 0.05. With `close` the reserve
  returns, unless payers' TON, frozen or owed money is there. A debt past the network's limit freezes
  the account: in the sandbox a closed receiver still worked after 10 years and was frozen after 25. Anyone revives it with a
  message that carries its last code and data and some TON; the books and the frozen sum are kept.
- A payer's TON pays the gas of its own message and, when the reserve is spent, the storage.
- If the issuer takes jettons from the receiver, a notice that covers more than is left fails (634); the operator releases
  the rest.
- The escrow needs some TON of its own for storage.
- A receiver's first call that moves jettons must carry about 0.6 TON (0.08 of it delivers the code), later ones about 0.45;
  what is left returns. When a receiver throws (608 for too little), the value stays on the escrow: emulate a call before
  sending it.

In the sandbox with the reference jetton: the first release with three parts ≈ 0.11 TON (it also deploys the recipients'
jetton wallets), the next ≈ 0.055, a notice ≈ 0.021.

### 5a.7 Exit codes

| Code | Meaning | Code | Meaning |
|---|---|---|---|
| 600 | Receiver: not the escrow | 614 | Refund valid for more than 30 days |
| 601 | Terms hash mismatch | 615 | Refund already used |
| 602 | Invalid terms | 616, 617 | Certificate expired; valid for more than 365 days |
| 603 | Invalid shares | 618 | Not signed in the signing window |
| 604 | Invalid hold | 619 | Unknown signature scheme |
| 605 | Refund address not allowed | 620 | `SendOther` of the terms' own asset |
| 606 | Not this role's action | 621 | More than is frozen |
| 607 | The receiver's code is not the current one | 640–642 | Not the operator; not the owner; neither |
| 608 | Call value too small | 643–645 | Nothing announced; not due; expired |
| 609, 610 | Fee above its cap; surcharge above its cap | 646 | Not the announced owner |
| 622 | `Freeze` of nothing or of more than 2^100 | | |
| 611 | The terms name no payer | 647, 648 | An upgrade is announced; another upgrade |
| 612 | Not the authority's key | 529, 530 | Number of signatures; the same admin twice |

## 6. `welsent_registry.tolk` — version registry

```
RegistryStorage { owner: address, delay: uint32, approvals: map<uint256, Approved { approvedAt: uint32, version: uint32 }>, pendingOwner: address?, ownerReadyAt: uint32 }
```

`delay` is fixed by the initial data.

| Opcode | Message | Sender | Effect |
|---|---|---|---|
| `0x57e1f001` | `Propose {codeHash, version}` | Owner (600) | `approvedAt = now + delay` (601 if the hash is already listed) |
| `0x57e1f002` | `Cancel {codeHash}` | Owner (600) | Removes a proposal or an approval at once (602) |
| `0x57e1f003` | `Forward {wallet, codeHash, ^root}` | Anyone | If approved (`now ≥ approvedAt`, 602): sends `ExecuteApprovedUpgradeV2 {queryId, codeHash, version, root}` to `wallet` with the remaining value, bounceable |
| `0x57e1f004` | `TransferOwnership {newOwner}` | Owner (600) | Pending owner, ready after `delay` (overwrites any pending one) |
| `0x57e1f005` | `AcceptOwnership` | Pending owner (600) | After `ownerReadyAt` (603, 604); no upper bound |

The registry does not inspect `root`; the wallet checks the owner's signature and that the `SetCode` code hash equals
`codeHash`. The version number is whatever the owner proposed; the wallet only compares it with its own `VERSION`.
Get-methods: `approvedAt(codeHash)` (0 — none), `versionOf(codeHash)`, `registryOwner`.

## 7. `welsent_executors.tolk` — executors registry

```
RegistryStorage { owner: address, executor: address, ^AdminState }
```

| Opcode | Message | Sender | Effect |
|---|---|---|---|
| `0x57e1e021` | `SetExecutorSigned {executor, ^AdminSignature}` | Anyone with an admin signature of `cell hash of {0x57e1ad12, executor}` | Sets the executor at once |
| `0x57e1e022` | `SyncExecutor {wallet}` | Anyone | Sends `ExecutorFromRegistry {queryId, executor}` (`0x57e1c00c`) to `wallet`, non-bounceable, with the remaining value |
| `0x57e1e023` / `0x57e1e024` / `0x57e1e025` | `ProposeRegistryAdmins` / `ApplyRegistryAdmins` / `CancelRegistryAdmins` | As in section 4 | Admin list changes |

A wallet learns a new executor only when someone sends `SyncExecutor` for it. The owner has no other power and there
is no ownership transfer. Get-methods: `registryExecutor`, `registryOwner`, `adminState`, `isAdmin(keyHash)`. Error
530 is defined but never thrown (the executor may be any address).

## 8. Properties worth attacking

1. **Executor power.** The executor can only submit items a registered signer signed for this wallet, chain id and
   exact amounts; it chooses when (before expiry) and whether. It cannot link a wallet to a registry (v14); a wallet
   made without one keeps its stored executor, replaced only by a version upgrade.
2. **Signing window.** A first payout to a recipient (and every exit-address proposal) requires the window origin in
   `clientDataJSON`. A server key writes its own `clientDataJSON`, hence the known-only flag; `rpIdHash` is not
   checked. The staging and localhost origins are accepted whenever the wallet's own `chainId ≠ 239`: the address
   commits to `chainId`, so whoever derives a mainnet wallet's address must use 239.
3. **Fee cap.** `feeAmount ≤ amount/20 + allowance`; the jetton allowance is 1 000 000 base units whatever the token's
   decimals; an amount-0 add item can carry a fee up to the allowance.
4. **Timelock.** Only cancellations, `Schedule`, a non-shortening `SetRootDelay`, an approved higher-version `SetCode`,
   a window-signed `ProposeSafeAddress` and `Exit` run at once. A new root key voids all plans. Plans have no nonce:
   the same action set may run again only after a new signed `Schedule`.
5. **Recovery ranks above root.** The root key can neither cancel a recovery nor change recovery keys while one is
   pending; it can still remove signers and `Exit` to an exit address that was in effect before. With a scope set,
   recovery challenges do not contain this wallet's address: approvals apply to every wallet with the same scope.
6. **Recovery keys map.** Recovery keys are stored as `map<keyId, key>` and approvals count by `keyId(approval.key)`
   among the map keys. `keysHash` of a `Resolve` covers only the values, so `setRecoveryKeys` (used by `Resolve` and
   `SetRecoveryKeys`) requires every map key to be `keyId` of its value (447): a relayer cannot re-key the signed
   values to its own key ids (audit/INTERNAL_REVIEW.md R3-1).
7. **Version registry.** The registry owner's version number is trusted for "newer"; the owner's signature is still
   required for any code change.
8. **Escrow.** A closed receiver keeps its state with zero balance; if its storage debt ever passes the network's
   freeze limit (0.1 TON — decades for its size) it is frozen, and jettons reaching it after that cannot be moved. A
   jetton invoice's fee is in whatever jetton wallet the caller names (the receiver cannot tell its minter), within
   `maxFee`. The escrow's own TON (bounced calls, top-ups) cannot be
   withdrawn. A bound payment can be refunded only to `refundTo`, by the operator or with an admin signature; an
   unbound one only with an admin signature.
9. **Admins.** One nonce per contract; a pending admin list the owner announced is cancelled or replaced only by the
   owner (527), one an admin announced — by the owner or any admin (audit/INTERNAL_REVIEW.md R3-7).
10. **`ExecuteScheduled` value.** A jetton `Exit` inside a plan is not required to carry 0.05 TON in the call; it is
    paid from the wallet's balance.

## 9. Build and test

```bash
pnpm install && pnpm --filter @welsent/signing build
pnpm test                                     # ton/test/*.test.ts in @ton/sandbox (and Solana when built)
npx tsx deploy/ton/compile.ts welsent_wallet.tolk   # prints BoC size and code hash
```

Tests build every message with `signing/` (`ton.ts`, `ton-escrow.ts`, `ton-executors.ts`, `ton-merchant-escrow.ts`) and check exact exit codes:
`wallet.test.ts`, `wallet-v12.test.ts` (known recipients), `send-message.test.ts`, `recovery.test.ts`,
`recovery-v11.test.ts` (recovery above root, the recovery policies and 2 of 2, exit address, executors registry), `registry.test.ts`, `escrow.test.ts`
and `merchant-escrow.test.ts` (with the reference jetton; the last compares the package's receiver addresses, refused terms
and refund signature checks with the contract's answers, and ends with random sequences against a model of the money: `FUZZ_RUNS`, `FUZZ_STEPS`, `FUZZ_SEED`). Several start from `ton/legacy/` code and move to the current code by `SetCode`.

`artifacts/ton/` holds `welsent_wallet-v1.json` … `welsent_wallet-v15.json` (BoC and code hash of every wallet code a
wallet may run; v13 and v14 are in `ton/legacy/`), `welsent_escrow.json`, `welsent_escrow_receiver.json` and
`merchant_receiver_start.json` — the start code of the merchant escrow's receivers: a receiver's address is made of it,
so whoever recomputes an address offline (`tonReceiverAddress`) takes it from here.
Code hashes of the current sources with Tolk 1.4.2:

| Contract | Code hash |
|---|---|
| `welsent_wallet.tolk` (v15) | `c86ba752539d96c752bddb5e1b187240287ad059b5715c521d18410ab7027b48` |
| `legacy/v14_welsent_wallet.tolk` | `81fda4f2e99bf5097e1ba20a190940a6bdf397a2193ee5eb9d7b4062c89ce854` |
| `legacy/v13_welsent_wallet.tolk` | `8d1fed86020fcfed6ab16e9ff949679c30a5a2f421091384e3285a24a4898bdb` |
| `welsent_escrow.tolk` | `33fdee83938098c1fdb4797e1bdf48c4dd71fc9c4bd6bea9469382b64b68c907` |
| `welsent_escrow_receiver.tolk` | `4269f8371eb6f6330ebb0704b682b2c2f0baa767566d472f25723733ad3450be` |
| `merchant_receiver_start.tolk` | `4fc791f935ce6b27a9553122b30404ac3165973503506ee029f88d5be99727dc` |
| `welsent_registry.tolk` | `101749aeee612df080a8a141da65e08433454482e488678d35d45300a7690ced` |
| `welsent_executors.tolk` | `5ea29e0383f63fcdb626659b39b7f13bc70a589df3feec949b7f81ad6237067d` |

The registry and executors-registry code is not in `artifacts/`; compile it with `deploy/ton/compile.ts`.
