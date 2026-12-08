# Internal security review: known issues

This is the list of findings of Welsent's internal security review of the contracts in this repository: the EVM and
TRON Solidity contracts (`src/Welsent*.sol`), the Solana programs (`solana/programs/welsent_wallet`,
`solana/programs/welsent_escrow`) and the TON contracts (`ton/*.tolk`). It is not an audit. It is meant for external
auditors as a list of known issues and how each one is handled in the current code.

**How the findings were found.** Three passes, by the ID prefix:

- **Per contract** (`MV`, `RM`, `WW`, `SW`, `SE`, `TW`, `TE`, `AE`, `AB`, `X`): a line-by-line review of every contract.
- **Second review** (`R2-*`): the same contracts read again from a clean slate.
- **AI-assisted audit rounds** (`R3-*`): independent reviewers with a clean context, one per network family (EVM, TRON,
  Solana, TON), read-only, asked to break the invariants of [`docs/THREAT_MODEL.md`](../docs/THREAT_MODEL.md), including
  chains of contracts, economic attacks and the agreement between a contract and `@welsent/signing`. Each finding was
  confirmed with a throwaway test before it counted; each fix carries a test in the suites. Rounds were repeated until
  one found no High or Critical issue: the second round found none, rechecked the first round's fixes, and the paths it
  found still open were fixed too (R3-17 … R3-21).

None of them is an independent audit by an external firm.

**Severity.** **Critical**: funds can be stolen or frozen. **High**: a guarantee breaks under a realistic attack.
**Medium**: a guarantee weakens, or a failure is costly. **Low**: defence in depth. **Info**: a note.

**Status.** **Open**: not resolved in the code; the issue holds today. **Fixed**: the code now prevents it; the section
says how (contract, function, check) and which tests cover it. **Accepted**: by design; the section states the residual
risk and why it is accepted.

Terms used below: the *executor* is Welsent's off-chain service key that submits payouts (mandate items) signed by a
wallet's Passkeys; the *operator* is the escrow key that releases and refunds invoice payments; the *root key* is the
wallet owner's Passkey; *recovery keys* are the owner's recovery Passkeys. `signing/` (`@welsent/signing`) holds the
TypeScript encodings of every signed structure.

## Summary

| ID | Severity | Network / contract | Title | Status |
|---|---|---|---|---|
| SW-1 / SE-3 | **Critical** | Solana: `welsent_wallet`, `welsent_escrow` | The program upgrade authority can replace the code of every wallet and escrow | Open (Solana is not on mainnet) |
| R3-21 | Info | TON wallet; EVM `WelsentAdmins`, `WelsentRootValidator`; round-2 Info | Split exits, a zero jetton wallet, plan pruning (TON); an expired owner list, moving without the mandate module (EVM); accepted items | Fixed / Accepted |
| R3-20 | Low | Solana wallet, `finalize.ts`; TRON factory | A move outlived a root key change; finalizing before the admin/registry setup; the registry still matched by executor | Fixed |
| R3-19 | Low | TRON `WelsentWallet`; EVM `WelsentMandatePayer` | A hostile TRX payee or a token's `decimals()` still reverted a whole payout set | Fixed |
| R3-18 | Low | All wallets: key roles | A recovery key could still become the root key or a signer outside the paths R3-9 checked | Fixed |
| R3-17 | Medium | EVM `WelsentRootValidator`; Solana `welsent_escrow` | A stranger burned due plans with too little gas (EVM); a removed admin's refund approvals stayed spendable (Solana) | Fixed |
| R3-16 | Low | TRON, Solana, TON wallets; every network's forget | A skipped item stays payable beside a re-signed one; a forget does not void items signed before it | Accepted (executor-side) |
| R3-15 | Low | Solana wallet and escrow, TON escrow; Info of every network | A move could not be cancelled (Solana); an admin signature could be spent elsewhere or burned by its relayer (Solana, TON escrows) | Fixed (Info accepted) |
| R3-14 | Low | TRON, TON wallets; EVM `WelsentMandatePayer` | Reserves froze or leaked the owner's root operations (TRON); jetton exits burned the wallet's TON (TON); one recipient reverted a payout set (EVM) | Fixed |
| R3-13 | Low | All networks: deployment profile, exit address | A testnet build or profile could reach mainnet unnoticed; a thief's exit address outlived a recovery | Fixed |
| R3-12 | Medium | TRON: `WelsentWallet`; TON: `welsent_wallet.tolk` | A reentrant TRX payee doubled the treasury's fee reserve (TRON); payouts froze by gas at ~1 100 live `used` marks (TON) | Fixed |
| R3-11 | Medium | TRON, Solana, TON: executor registries | One registry's admin (or a leaked executor key) could take other wallets' executor seat for good; a TRON wallet created after a rotation had none | Fixed |
| R3-10 | Medium | Solana, TON: escrows | The escrow fee cap could be taken again and again: Solana by one-unit refunds, TON by closing a receiver that still held jettons | Fixed |
| R3-9 | **High** | All wallets: `resolve` | `resolve` re-keyed a wallet at once from blind signatures; a recovery key could be the root key | Fixed |
| R3-8 | **High** | EVM: `WelsentRootValidator` | One root signature drained the account's native coin through self-paid operations | Fixed |
| R3-7 | **High** | All escrows and executor registries | One stolen admin key could never be removed: any admin cancelled or replaced the owner's admin list | Fixed |
| R3-6 | **High** | TON, Solana: memo items | A memo item could be paid twice — once without its memo, once with it | Fixed |
| R3-1 | **High** | TON: `welsent_wallet.tolk` | A relayed `Resolve` could re-key the new recovery keys to the relayer's own key ids | Fixed |
| R3-2 | Low | Solana: `welsent_wallet` | Recovery, cancel and resolve challenges do not commit to the recovery key epoch | Accepted |
| R3-3 | Low | Solana: `welsent_wallet` | Cancel approvals of one request share an account regardless of `valid_until` | Accepted |
| R3-4 | Info | All escrows | Escrow fee cap: per release on Solana, per receiver on EVM/TRON and TON | Superseded by R3-10 |
| R3-5 | Info | Solana: `welsent_wallet` | Reviewed, no issue (`sync_executor` relinking — superseded by R3-11): request reuse, `sync_executor` relinking, `SetRootKey` and signers, `register_mandate`, `approve_refund` | Accepted |
| X-1 (MV-1, WW-1, SW-2, TW-1) | **High** | All wallets | Blind signing: front-end code chooses what a Passkey signs | Fixed (residual accepted) |
| AE-1 (SE-2, TE-1) | **High** | All escrows | The operator alone chooses the destination of an unbound refund | Fixed |
| R2-1 | **High** | EVM: `WelsentRootValidator` | A due scheduled operation pays gas from the account at the sender's price | Fixed |
| AE-2 (SE-4, TE-4) | Medium | All escrows | Escrow owner and operator are single hot keys | Fixed (residual accepted) |
| RM-1 | Medium | EVM: `WelsentRecoveryModule` | Recovery leaves other Kernel modules installed | Fixed |
| R2-8 | Medium | EVM (off-chain) | Mainnet accounts could be derived with a testnet root validator | Fixed (off-chain) |
| SE-1 | Medium | Solana: `welsent_escrow` | Anyone can `initialize` the escrow first | Fixed |
| SW-3 | Medium | Solana | No automated program tests | Fixed |
| TW-3 | Medium | TON | Sandbox tests outside the contracts' test run | Fixed |
| TE-2 | Medium | TON: `welsent_escrow_receiver` | Native TON sent to a receiver is swept to the operator | Fixed |
| MV-2 | Low | EVM: `WelsentMandateValidator` | Any paymaster is accepted | Fixed |
| RM-2 | Low | EVM: `WelsentRecoveryModule` | Recovery impossible without the mandate module | Fixed |
| WW-2 | Low | TRON: `WelsentWallet` | Upgrade storage safety rests on convention | Fixed |
| SW-4 | Low | Solana: `welsent_wallet` | One recovery key can wipe the others' approvals | Fixed |
| TW-2 | Low | TON: `welsent_wallet` | Jetton legs paid from the wallet's TON, excess to the executor | Fixed |
| R2-2 | Low | Solana: `welsent_wallet` | The treasury is not committed to by the wallet address | Fixed |
| R2-3 | Low | TON: `welsent_wallet` | Window check and signature read `clientDataRest` differently | Fixed |
| R2-4 | Low | Off-chain | No treasury configured means the executor as treasury | Fixed (off-chain) |
| AE-3 | Low | EVM, TRON: `WelsentAcquiringEscrow` | A payment that should be released can be refunded | Accepted |
| TE-3 | Low | TON: `welsent_escrow` | Release not bound to the invoice jetton or the whole balance | Accepted |
| X-2 | Info | All | Executor and operator are hot keys | Accepted |
| MV-3 | Info | EVM: `WelsentMandateValidator` | The executor can consume an item without paying it | Accepted |
| MV-4 | Info | EVM: `WelsentMandateValidator` | No upper bound on `validUntil` | Accepted |
| MV-5 | Info | EVM: `WelsentMandateValidator` | No on-curve check at install; `removeSigner` on an uninitialized account | Accepted |
| RM-3 | Info | EVM, TRON, TON | An unused, unexpired approval set can be submitted later by anyone | Accepted |
| RM-4 | Info | EVM: `WelsentRecoveryModule` | An invalid new owner key locks the root until another recovery | Accepted |
| AE-4 | Info | All escrows | Identical terms share one receiver and one fee cap | Accepted |
| AB-1 | Info | EVM: `WelsentAccessKeyBackup` | Earlier ciphertexts stay in chain history | Accepted |
| WW-3 | Info | TRON: `WelsentWallet` | `initialize` accepts a zero executor | Accepted |
| SW-5 | Info | Solana: `welsent_wallet` | Mandate root bound to its first signer; substring WebAuthn checks; rent | Accepted |
| SE-5 | Info | Solana: `welsent_escrow` | SPL Token only; tokens outside the associated account | Accepted |
| TW-4 | Info | TON: `welsent_wallet` | `usedRequests` only grows; low-S not enforced | Accepted |
| TE-5 | Info | TON: `welsent_escrow_receiver` | A bounced jetton transfer leaves the operation used | Accepted |
| R2-5 | Info | Solana: `welsent_wallet` | Plans of a root key revive if that key becomes root again | Accepted |
| R2-6 | Info | EVM, TRON, TON | Recovery approvals are not bound to the key epoch | Accepted |
| R2-7 | Info | All wallets | Earlier wallet versions do not enforce the signing window | Accepted |

---

## SW-1 / SE-3: The Solana program upgrade authority can replace the code of every wallet and escrow

**Critical. Solana, `welsent_wallet` and `welsent_escrow`. Open.**

The Solana programs run on devnet only: Welsent is not deployed on Solana mainnet
([`artifacts/deployments/mainnet.json`](../artifacts/deployments/mainnet.json)). If it is, the upgrade authority stays with
a cold key until the programs are externally audited, then `solana/finalize.ts` (below) removes it.

Both Solana programs are deployed as upgradeable programs. New program code can sign for every PDA the program owns:
every wallet vault (`["vault", wallet]`) and every escrow receiver. Whoever holds the upgrade authority, or steals it,
can therefore move the funds of every Solana wallet and every escrow receiver at once, with no Passkey. Until the
upgrade authority is removed it is a trusted party, contrary to the non-custodial guarantee that holds on the other
networks.

The upgrade authority also runs the one-time setup instructions that only it may call: `welsent_escrow::initialize` and
`initialize_admins` (SE-1), and `welsent_wallet::registry_initialize` and `initialize_executor_registry`.

`solana/finalize.ts` removes the upgrade authority (upgradeable loader `SetAuthority` with no new authority). It refuses
unless the program's ProgramData holds exactly the local build (`solana/target/deploy/<name>.so`, byte for byte plus zero
padding) and the program's singleton state is initialized (`welsent_wallet`: its `["registry"]`; `welsent_escrow`: its
`config`), so a finalized program can never be left without its setup. Once a program is immutable, a newer version is
a new program: the owner points the wallet at a program approved in the `["registry"]` account (`RootAction::MigrateTo`,
`execute_root_migrate`), and the funds move only to the vault that program derives for the same index, executor,
treasury and root key (`migrate_sol`, `migrate_token`, after the owner's delay).

---

## R3-21: Round-2 Info items

**Fixed.** TON (TON2-3): several TON `Exit`s of one operation each checked the 0.05 TON storage reserve on its own —
together they now keep it (419). TON2-4: an item with the jetton wallet `0:000…0` has the leaf of the TON item, so the
executor could spend a signed TON item in the jetton form paying nobody — refused (443). TON2-6: `Schedule` walked the
plans map like `markUsed` once did — now it looks at the 4 plans after the new one, wrapping (a stolen root key filling
the map no longer starves the owner's `Schedule`). EVM (EVM2-5): an owner's announced admin list past its window kept the
admins from proposing or cancelling — it no longer does. EVM2-4: an account whose owner took the mandate module off could
never move to a newer version — `upgradeCallData` now leaves the mandate calls out then (a 3-, 5- or 7-call batch).
Client comments fixed (TRON fee cap, the salt's third address, Solana `SetBackupExecutor`, EVM `RecoveryModule.cancel`).
Tests: `ton/test/{wallet,recovery-v11}.test.ts`, `test_anExpiredOwnerListNoLongerBlocksTheAdmins`,
`test_anAccountWithoutTheMandateModuleMoves`.

**Accepted.** TON2-2: a jetton invoice's fee is taken in whichever jetton wallet the operator names — the receiver
cannot tell its minter, and the invoice jetton's wallet cannot be in the terms (its address follows from the
receiver's, which follows from the terms); the fee only reaches the treasury, within `maxFee`, and only the operator
sends it. TON2-5: the stored chain id is not checked against the network (the code's own network checks are R3-13's);
Welsent writes the chain id from the network it deploys to. TON2-7: a wallet linked by v13's `LinkRegistry` keeps that
link (testnet only). TRON2-2: a TRX payee running a due plan during its payout can leave one item's fee reserved without
funds (a reentrancy flag would cost every payout). EVM2-6: the Arc and Tempo chain ids and caps are to be confirmed before
mainnet; `mainnet()` knows the test networks Welsent uses.

## R3-20: Moves after a root key change; finalizing too early; the executor-matching rule (Solana, TRON)

**Low — Fixed.** Solana (round-2 SOL2-2): an approved `MigrateTo` kept running after the owner rotated the root key,
paying the new program's wallet derived from the old key; `Migration` now records the approving root key and
`check_move` requires it to be the root key still. `finalize.ts` (SOL2-4) also requires the escrow's `["admins"]` and the
wallet's executor registries (`--registries`) before the program becomes immutable — without them no admin or no
registry could ever be set up. TRON (TRON2-3): the v14 factory still accepted zero in the registry's place and then
matched a registry by the current executor; now `initialize` takes only a listed registry (earlier addresses come
from their own factory and code). Found on the way: `_isRegistry` took the zero address for an unlisted registry slot —
it now refuses zero. Solana's `create_wallet` without a registry stays possible for wallets derived so (testnet);
Welsent derives new wallets with the registry once the backup executor key is gone from its configuration. Tests:
`solana/test/wallet.test.ts`, `test_theRegistrysExecutorSendsAndAnAdminChangesIt`.

## R3-19: A hostile payee or token still reverted a set (TRON, EVM)

**Low — Fixed.** R3-14 capped the EVM payer's transfers only. TRON (round-2 TRON2-1): the wallet sent TRX with all its
energy and copied any return data, so a contract recipient burning its energy reverted the whole `executeMandates` set,
the executor's energy spent; now TRX goes with `NATIVE_SEND_GAS`, a token's `transfer` and `balanceOf` with
`TOKEN_SEND_GAS`, one word copied at most — such an item is skipped (9). EVM (EVM2-2): the payer read a fee token's
`decimals()` (and the allowances registry) with all gas and the whole answer; now through `_readWord` with
`TOKEN_SEND_GAS` and one word. Tests: `test_aBurningPayeeFailsOnlyItsItem` (TRON),
`test_aTokenBurningGasInDecimalsFailsOnlyItsItem` (EVM). Whether TVM honours a call's energy argument as EVM honours gas
is to be checked on Nile.

## R3-18: A recovery key could still take another role (every network)

**Low — Fixed.** R3-9 kept a recovery key from being the root key or a mandate signer only when recovery keys are set.
A key still got both roles by a recovery onto a recovery key, a `resolve` that installs a new root key and keeps the
recovery keys, the owner's planned root key change, or `AddSigner` / `AddKnownOnlySigner`; then one signature of that
key counted as both sides of a `resolve` (EVM, TON) or the root key could never cancel what it started (round-2 EVM2-3,
TRON2-4, SOL2-3, TON2-1). Fix, on every network: a recovery's new key, a `resolve`'s new root key beside unchanged
recovery keys, the owner's new root key and a new signer must not be a recovery key (EVM `KeyHoldsAnotherRole`, the
root validator's `KeyIsARecoveryKey`; TRON `KeyHoldsAnotherRole`; Solana `KeyHoldsAnotherRole`; TON 448), and a root key
that already is one is refused as the root side of a `resolve`. EVM's mandate module does not know the recovery keys,
so its `addSigner` is not checked there (the recovery module still refuses a signer as a recovery key). Tests:
`test_aRecoveryKeyNeverBecomesTheRootKey` (EVM), `test_aRecoveryKeyTakesNoOtherRole` (TRON),
`solana/test/wallet.test.ts`, `ton/test/recovery-v11.test.ts`.

## R3-17: Plans burned with too little gas (EVM); approvals outliving their admin (Solana)

**Medium — Fixed.** EVM (round-2 EVM2-1): a due plan is consumed in validation, and on the unsigned path any of the
module's two paymasters was accepted — Pimlico's among them, which sponsors anyone's operation. A stranger sent a due
plan with a call gas limit too low to run it: consumed, reverted, the owner scheduled again and waited again, and so on
for every timelocked change; a gas-free (`0x01`) signature of another network could be sent the same way, burning the
owner's nonce there. Now both paths accept only Welsent's own paymaster, whose signature covers every gas field (or, for
a plan, the root key's signature of the very `userOpHash`). Test: `test_aStrangerCannotBurnAPlanWithTooLittleGas`.
v13 (2026-12-08) adds a second approval of the same strength, so plans and first operations do not depend on Welsent's
paymaster alone (unstaked, ERC-7562 bundlers refuse it): Pimlico's paymaster in its verifying mode with the account's
executor's signature of the very `userOpHash` (`0x03 ‖ signature`, `executorSponsoredDigest`) — gas, time and order
are then Welsent's, as with its own paymaster; Pimlico's ERC-20 mode is refused. A `minCallGas` bound in the owner's
signature was considered and dropped: it left a stranger the time and order of a plan whose call depends on state.
Tests: `test_theExecutorApprovesAPlanAndAGasFreeOperationThroughPimlico`, `test_theExecutorApprovalEdges` (the approval in front of the owner's own signature, Welsent's paymaster not reading it, Pimlico's data cut before its mode byte or in an unknown mode, an approval for another validator, a stale approval after `syncExecutor`, a pending recovery). The approval has no lifetime of its own: an approved operation not included (its gas price too low) stays valid while the plan's window, the gas-free signature's `validUntil` and Pimlico's own `validUntil` (in the `userOpHash`) last — the same gas, nonce and order, only later. Accepted (with MV-3): the executor key alone
can now do what only the paymaster signer could — send a due plan or a gas-free signature Welsent holds with too little
gas or at a moment of its choosing, burning it (griefing and lost delay, no theft: it runs nothing unscheduled and
nothing the owner did not sign). A rotated executor stops only once each account's copy is synced (`syncExecutor`),
so an executor rotation syncs every account on every network; anyone may call `syncExecutor`, and one landing between an approved operation's simulation and its inclusion fails it (availability only — it changes the value only after a rotation). The digest relies on the `userOpHash` carrying the chain (Kernel v3.1;
a Kernel with chain-agnostic replayable hashes would need `block.chainid` in it). The
executor's mandate signature still leaves gas out (`executorDigest`): an operation seen before it lands could be sent
with too little gas and its items consumed unpaid (MV-3); accepted — the executor sends to a bundler, not a public
mempool. Solana (SOL2-1): an admin's refund approval (`["approval", action]`) kept its `valid_until` of any length and
ran after its admin was removed — a stolen key could pre-approve refunds of unbound invoices not yet paid, and replacing
the admin list did not stop them. Now an approval runs at most a day ahead (`ApprovalTooLong`) and only while its
admin is an admin (`NotAnAdmin`; `refund_signed*` take the admins account). Test: `solana/test/escrow.test.ts`.

## R3-16: A skipped item stays payable; a forget does not void earlier items (every network)

**Low — Accepted, handled by the executor.** TRON-5: on TRON, Solana and TON an item the contract skips (the balance
fell short when it ran, a transfer failed) is not marked used and stays payable under its signature until `validUntil`
(EVM consumes it). If the payout is signed again as a new item, an executor holding both could pay both. The contracts
cannot tell when an item was signed, so no bound on `validUntil` fixes it; the executor signs a retry as the very same
item (same leaf) while the earlier one is valid, so one leaf is paid at most once. EVM-6: forgetting a recipient does
not void items to it signed before and still valid (an amount-0 add or a payout), which would make it known again; the
executor does not send such items after a forget. Both need the executor key to abuse; a signed item's validity is
the window (Welsent signs for 24 hours).

## R3-15: Cancelling a move; admin signatures spent elsewhere (Solana, TON); Info items

**Low — Fixed.** SOL-5: a `MigrateTo` the owner approved (or signed blind) could be voided only by a recovery's start or
a resolve; now `execute_root_cancel_migration` (`CancelMigration`, root-signed, at once, also during a recovery) closes
the move. SOL-6: the escrow's `approve_refund` took any 32-byte action, so an admin's signature of an operator change
or an admin list could be landed there first and its nonce burned; now it takes the refund's fields and computes
`refund_action` itself. TON-6: `RefundSigned`'s signature did not cover `opId`, so whoever relayed it could send it with
an id the receiver had used — the nonce spent, the refund lost; now the admin signs `SignedRefundKey {opId,
^RefundKey}` (Wallet signs that form for the escrow generation with receiver code `4269f837…` only, earlier escrows
keep theirs). SOL-8: the client comments now say that `CancelRecovery` is for programs before recovery ranked above
root. TON-10: `tonActionsHash`/`tonRootDigest` give 0 for no actions, as the wallet does. Tests:
`solana/test/{wallet,escrow}.test.ts`, `ton/test/escrow.test.ts`.

**Info — Accepted.** SOL-9: closing a wrapped-SOL receiver token account sends its unsynced lamports to the operator
(the operator pays that account's rent; a payer's wSOL is its synced balance). SOL-10: one Memo instruction satisfies
every memo item of its transaction (exchanges read the transaction's memo). TON-7: a TON item's fee may be up to its
allowance above a twentieth of the amount, so a signer's tiny items with full fees move TON to the treasury — the
treasury only, within each item's signed fee. TON-9: the R3-1 fix does not re-check recovery key ids written by earlier
code; no production wallet ran that code. TON-10: the escrow and the version registry keep bounced call values (no
withdrawal); `WalletSettings` has no free reference left (a new field needs a nested cell). TRON-9: mainnet signatures
need TRON's P-256 precompile at `0x100` (TIP-7951) active — checked before the mainnet deployment; without it every
signature check fails closed.

## R3-14: Reserves, exit fees and hostile recipients (TRON, TON, EVM)

**Low — Fixed.** TRON-3: the "transfer only" rule for a fee token applied only while its reserve was non-zero, so an
approval planned right after `collectFees` later let its spender take the fees reserved since; now it applies to every
fee token (`_reservable`). TRON-6: after a root operation every fee token had to hold its reserve, so a shortfall from
outside (USDT's blacklist burning the wallet's balance) froze every root operation, the exit included, and a reserve
that could not be sent refused `upgradeTo` and `setTreasury` for good; now only a token the operation lowered is checked,
and `_collectAll` leaves a reserve it cannot send reserved. TON-5: a root operation of jetton `Exit`s at exactly 0.05 TON
each made the wallet pay their compute and forwarding — a stolen root key burned its TON, also during a recovery; now
an operation with an exit carries 0.01 TON more (419), and the wallet keeps what it held less the TON exits and returns
the rest to the sender. EVM-4: `WelsentMandatePayer` sent the native coin with all gas, copied any return data and
decoded a token's answer strictly, so one recipient or token burning gas, returning a megabyte or a non-bool word reverted
the whole set — its other items consumed unpaid; now each transfer has a gas cap (`NATIVE_SEND_GAS`, `TOKEN_SEND_GAS`),
copies at most one word and reads it as is (none or 1 — success): such an item is skipped (9). Tests:
`test_theReserveNeverFreezesTheOwner` (TRON), `ton/test/recovery-v11.test.ts`, `test_aHostileRecipientFailsOnlyItsItem`
(EVM).

## R3-13: Network profile at deployment; the exit address after a recovery (every network)

**Low — Fixed.** Testnet delays (5 minutes) and testnet signing origins were chosen by a build flag or an environment
variable, with nothing tying them to the network deployed to: a default Solana build finalized on mainnet-beta, an
EVM or TRON deploy with `WELSENT_MAINNET` unset on a mainnet, or a TON wallet with a testnet chain id on mainnet would
keep them for good (SOL-7, TRON-7, TON-8, the EVM deployments). Fix: Solana — both programs answer `chain_id` (return
data), and `solana/finalize.ts` refuses unless it equals the RPC's cluster by genesis hash; EVM —
`WelsentDeployments.mainnet()` refuses the testnet profile off the test networks and the mainnet profile on them; TRON
— `deploy/tron/network.mjs` picks the host from the same switch as the profile; TON — the staging and local origins
count only on the testnet by config param 19, whatever the chain id (the delays already did). Separately (EVM-5, on
every network): an exit address a thief planted with a stolen root key stayed after the owner recovered, and a later
blind exit signature of the new owner paid it. Fix: a recovery that installs a new root key — executed, or a resolve
with a new key — clears the exit address and its proposal (EVM through `onUninstall(RECOVERED)`, TRON
`_clearSafeAddress`, Solana `clear_safe`, TON in `ExecuteRecovery`/`Resolve`); the owner's own key change keeps it.
Tests: `test_theProfileMatchesTheChain`, `test_onlyARecoveryClearsTheExitAddress`, the exit tests of
`WelsentWallet.t.sol`, `solana/test/{wallet,escrow}.test.ts`, `ton/test/{wallet,recovery-v11}.test.ts`.

## R3-12: A reentrant payee doubled the fee reserve (TRON); payouts froze by gas (TON)

**Medium — Fixed.** TRON: `_settleItem` read `reserved[token]` before paying out and wrote `reserve + fee` back after;
a TRX payee that is a contract could run `collectFees` (anyone) from its `receive()` — the reserve went to the treasury
and was then written back, counted twice: the owner paid the treasury more than signed, and a TRX balance below the
inflated reserve refused root operations (`BelowReserve`), the exit included. Fix: the fee is added to the reserve as
read after the transfer (`reserved[token] += fee`). Test: `test_aReentrantPayeeCannotDoubleTheReserve`. TON:
`markUsed` walked the whole `used` map from its first key to prune two expired marks — about 870 gas per live mark, so
near 1 100 live marks (payout rate × validity, or a signer's many far-dated items) every `ExecuteMandate` ran out of
gas, and a failed call prunes nothing. Fix: only the 4 marks after the new leaf (wrapping to the first) are looked at,
their expired ones dropped — a random sample, since leaves are hashes. Measured: 99.7k gas with no marks, 114k with
3 000 (was 964k at 1 000, out of gas at 3 000). Test: `ton/test/used.test.ts`.

## R3-11: A wallet's executor registry could be taken over (TRON, Solana, TON)

**Medium — Fixed.** A wallet takes its executor from Welsent's executors registry of its environment, but which
registry was found by matching: TRON `initialize` and `adoptExecutors` picked the first fixed registry whose executor
*now* equals the wallet's, and Solana `sync_executor` relinked a wallet to any registry with the wallet's executor, even
one linked elsewhere. An admin of one registry (another environment's — dev and stg share the testnet deployments) who
set its executor to the other registry's public executor key thus took that registry's wallets, then named its own
executor. On TRON a wallet created after a registry rotated its executor matched none and kept the old executor for
good. On TON `LinkRegistry` let the executor link an unlinked wallet to any address, which then held the seat. Fix:
TRON — the factory's salt carries the wallet's registry in the place a backup executor had (`createWallet(index,
executor, executors, treasury, x, y)`), `initialize` links the wallet to exactly that registry (one of the fixed ones,
else `NoExecutorsRegistry`; zero keeps the earlier matching for earlier addresses), `executors` never changes; wallet
`VERSION()` 14. Solana — `sync_executor` takes the account the wallet's link names (`linked`) and refuses to move a
wallet linked to an executor registry of the program (`LinkedToAnotherRegistry`); `create_wallet_v2` with the
registry as `backup` links at creation. TON — `LinkRegistry` is refused (446); a wallet is linked only by the registry in
its initial data. EVM installs the registry in the root-signed module data and was not affected. SOL-2 (a stolen
registry admin key held for good) is closed by R3-7. Tests: `test_theRegistryInTheAddressIsTheWalletsForGood` (TRON),
`solana/test/wallet.test.ts`, `ton/test/recovery-v11.test.ts`.

## R3-10: The escrow fee cap could be taken again and again (Solana, TON)

**Medium — Fixed.** R3-4 held that the operator could not take more than `maxFee` of a payment in fees; two ways
around it. Solana keeps no per-receiver state and checked a refund's fee only against `max_fee`: refunds of one unit,
each with `fee = max_fee` and a new operation id, moved nearly the whole payment to the Treasury. TON: a jetton
`Release` or `Refund` with `close` destroyed the receiver while jettons stayed in its jetton wallet (the receiver cannot
see that balance); the next call deployed it again with `feeTaken = 0` and an empty `used`, so the cap started over each
time. And a TON invoice's `maxFee` (nanotons) also capped fees taken in a jetton — 0.1 TON let 100 USDT through. Fix:
Solana — a refund takes a fee only when it empties the receiver of that token or SOL (`amount + fee` = the balance,
`FeeOnlyWhenEmptied`), as a release always does; there is still no per-receiver state (no rent per invoice). TON — a
closed receiver sends out its whole balance but is no longer destroyed: it stays with zero balance, its storage fee
accrues as the account's debt, and `used` and `feeTaken` hold for the payment; a fee is only in the invoice's asset
(528: none on a jetton leg of an invoice in TON, none on a `RefundTon` of a jetton invoice). EVM/TRON already counted
`feeTaken[receiver]`. Tests: `solana/test/escrow.test.ts` (one-unit refunds with the whole cap, token and SOL),
`ton/test/escrow.test.ts` (the whole cap again after a close, an operation from before the close, fees in another
asset).

## R3-9: `resolve` re-keyed a wallet at once from blind signatures (every network)

**High — Fixed.** `resolve` (the root key and the recovery keys together) installs a new root key — the only mandate
signer — and new recovery keys at once, with no delay; neither approval had to come from the signing window. A tampered
page could get the root Passkey and the recovery Passkey(s) to sign one resolve challenge naming the attacker's key and
take the wallet in one transaction, then pay new recipients through the real window. And nothing kept a recovery key
from being the root key: one blind signature then counted as both sides. Fix, on every network: the root key's approval
of a resolve must be made in Welsent's signing window (EVM `WelsentRecoveryModule.resolve`, TRON `WelsentWallet.resolve`
— `NotInSigningWindow`; Solana `approve_resolve` — `NotSignedInSigningWindow`; TON `Resolve` — 427), which shows the new
root key and recovery keys; and no recovery key may be the root key, a mandate signer or the root key the resolve installs
(`KeyHoldsAnotherRole`, TON 448) — when recovery keys are set by a root operation or by a resolve. Tests:
`test_resolveIsNeverBlind` / `test_aRecoveryKeyHoldsNoOtherRole` (EVM), `test_resolveIsNeverBlind` (TRON),
`solana/test/wallet.test.ts`, `ton/test/recovery-v11.test.ts`.

## R3-8: A root signature drained the account's native coin as bundler fees (EVM)

**High — Fixed.** An operation the account pays itself (no paymaster) was capped per operation only
(`unsponsoredCap()`), not in number. Operations that apply at once need no signing window (`removeSigner`, `schedule`,
`cancel`, a delay raise, an exit), `removeSigner` and `cancel` were allowed during a recovery, and one Passkey
signature over a Merkle root covers many userOpHashes: a stolen root key — or one blind signature — paid a cap per
operation to the attacker's bundler, again and again (a fork test drained 46 of 100 ETH in one bundle, a recovery
pending). Fix (`_validateSelfPaid`): a self-paid operation carries its time `at` in the signature
(`0x02 ‖ abi.encode(at, merkleData, passkey)`), is valid only in [at, at + 1 hour] (the EntryPoint enforces it, so `at`
is the time without validation reading the clock), and all of the account's self-paid operations cost together at most
the cap a day (`selfPaidOf`); while a recovery is pending only an exit may be self-paid. Sponsored operations are
unchanged. Test: `test_selfPaidOperationsShareADailyCap` (the day's cap, the next day, the old form refused, `at`
ahead or past its hour refused, only an exit during a recovery).

## R3-7: A stolen admin key could never be removed (every network)

**High — Fixed.** Every admin list change waits 24 hours, and any single admin could cancel an announced list at once
(`cancelAdmins` signed) or replace it with its own (`proposeAdmins` signed, restarting the delay) — the owner's reserve
list included. A thief holding one admin key could so stay an admin for good: on an escrow, sign unbound refunds to
itself and re-name itself operator after each `disableOperator`; on an executors registry, set the executor of every
linked wallet. Fix, on every network (`WelsentAdmins` for EVM/TRON escrows and `WelsentExecutors`, Solana
`welsent_escrow` and `welsent_wallet`'s executor registries, TON `admins.tolk`): a list the owner announced is marked so
(`adminsByOwner` / `pending_by_owner` / `pendingByOwner`) and only the owner cancels or replaces it — an admin's signed
cancel or proposal fails (`OwnerAdminsPending`, TON 527). A list an admin announced stays cancellable by any admin and
by the owner. Tests: `test/WelsentAcquiringEscrow.t.sol` (`test_theAdminListChangesAfter24Hours`),
`solana/test/escrow.test.ts`, `solana/test/wallet.test.ts`, `ton/test/escrow.test.ts`.

## R3-6: A memo item could be paid twice (TON, Solana)

**High — Fixed.** An item signed with a memo had the leaf `keccak256(leaf ‖ keccak256(memo))` — a 64-byte preimage, the
same form as an internal node of the sorted-pair Merkle tree. Whenever the plain leaf sorted below the memo's hash, the
executor could submit the item without its memo with the memo's hash as the first proof sibling: the proof reached the
signed root, the item was paid (without the comment an exchange needs) and marked used under its plain leaf; then the
item as signed was paid again under its memo leaf. Fix: the memo leaf is `keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo))`
with `MEMO_TAG = keccak256("Welsent.MandateItemMemo.v1")` — 96 bytes, never a node (`ton/welsent_wallet.tolk`
`executeMandate`, `welsent_wallet` `memo_leaf`, `signing/src/memo.ts`). EVM and TRON items carry no memo. Tests:
`ton/test/memo.test.ts`, `solana/test/wallet.test.ts` (the stripped item refused).

## R3-1: A relayed `Resolve` could re-key the new recovery keys (TON)

**High — Fixed.** `Resolve` carries the new recovery keys as `map<uint256, P256Key>`. Its `keysHash` (which the root key
and the recovery keys sign) covers only the key values in map-key order, and approvals are later counted by
`keyId(approval.key)` looked up among the map keys. Nothing checked that a map key was `keyId` of its value, and anyone
may send a signed `Resolve`: a relayer could keep the signed values, put its own keys' ids as the map keys (in the same
order), pass `keysHash`, and so make its own keys count as recovery keys — then start a recovery the root key cannot
stop. Only TON was affected: EVM, TRON and Solana take the keys as a list and derive the ids. Fix: `setRecoveryKeys`
(used by `Resolve` and `SetRecoveryKeys`) requires every map key to equal `keyId` of its value, else exit 447. Test:
`ton/test/recovery-v11.test.ts` (a re-keyed `Resolve` refused, the relayer's key no recovery key, the signed one applies).

## R3-2: Recovery challenges do not commit to the key epoch (Solana; the same on every network)

**Low — Accepted.** The recovery, cancel and resolve challenges bind the request, the wallet and the scope but not the
recovery key set's epoch. A key change makes approvals already collected stale (the approvals account keeps the epoch),
but a published assertion of a key that is still a recovery key can be submitted again until the request's
`validUntil`. An approval is that key's consent to that exact request; a key change that keeps the key does not revoke
it. The challenge is the same on every network (one signature serves all), so committing to a per-network epoch is not
wanted.

## R3-3: Cancel approvals keyed by the request id only (Solana)

**Low — Accepted.** `approve_cancel` collects into `["recovery-cancel", wallet, request_id]`; an approval of the same
request with another `valid_until` resets those collected. Only a recovery key can sign one. With one key (1 of 1) any
valid approval cancels on its own; with 2 of 3 an adversary able to start a recovery holds the threshold anyway, as on
every network. The executor builds one cancel request (one `valid_until`) for all holders.

## R3-4: The escrow fee cap differs per network

**Info — Superseded by R3-10.** EVM/TRON (`feeTaken[receiver]`) and TON (`feeTaken` of the receiver, which a close no
longer resets — R3-10) cap all releases and refund fees of a receiver together by `maxFee`. Solana keeps no
per-receiver state: `max_fee` caps the fee of each call that empties the receiver — every release, and a refund only
when it is the last of that token (R3-10; before, every refund). A second fee exists only when the payer paid again
after the receiver was emptied; per-receiver state would cost rent on every invoice.

## R3-5: Reviewed without an issue (Solana)

**Info.** `initiate_recovery` creates `["recovery-request", wallet, request_id]` with `init`, so a request runs once
(also after a cancel). `sync_executor` relinks a wallet only to an executor registry naming the wallet's current
executor, and registries are created only by the program's upgrade authority. `SetRootKey` leaves the mandate signers
as they are, as on every network: the root key and the signers are separate sets, and a root key change removes the
previous key as a signer in the same signed operation. `register_mandate` is the executor's only. `approve_refund`
stores an admin's approval of an action hash; `refund_signed` pays only an action with that hash.

## X-1 (MV-1, WW-1, SW-2, TW-1): Blind signing

**High. All wallets: EVM (`WelsentRootValidator`, `WelsentMandateValidator`), TRON (`WelsentWallet`), Solana
(`welsent_wallet`), TON (`welsent_wallet.tolk`). Fixed; residual risk accepted.**

**Issue.** A Passkey signs a 32-byte challenge: the Merkle root of a mandate, or the digest of a root operation. The
user cannot see what is inside; the web page that shows the payment also computes the challenge. Whoever controls the
code that builds what the Passkey signs (a compromised server or CDN, a supply-chain attack on the build, an insider)
can show one payout and have the Passkey sign a root that also pays an attacker, or a root operation (add a signer,
change the root key or executor, replace the code, change recovery keys) that hands the wallet over. The signature is
genuine, so no contract check stops it. MV-1 (EVM mandates), WW-1 (TRON), SW-2 (Solana) and TW-1 (TON) are this issue
on each wallet; before the fix every root operation took effect at once.

**Fix: root operations.**

- **Timelock on every chain.** A root signature takes effect at once only for cancellations and for scheduling. Anything
  else (a transfer, a signer or recovery key added, the root key, the executor, the treasury, new code, a module) is
  signed as a plan of the exact call data and runs only after the owner's delay, for 7 days, once; the owner cancels it
  meanwhile, and a new root key voids every plan of the earlier key.
  - EVM: `WelsentRootValidator.schedule` / `cancel` / `validateUserOp` (a due plan runs from `readyAt` with exactly the
    planned `callData`); the calls a signature applies at once are `WelsentMandateValidator.removeSigner`,
    `WelsentRootValidator.cancel`, `schedule`, a `setDelay` that raises the delay and `proposeSafeAddress` (in the
    signing window) — anything else reverts `MustBeScheduled` (`_checkCall`); `onUninstall` and `voidPlans` bump
    `epochOf`, voiding plans.
  - TRON: `WelsentWallet.executeRoot` refuses any call `_isImmediate` does not allow (`MustBeScheduled`);
    `schedule` / `executeScheduled` / `cancelScheduled`; `setRootKey` bumps `scheduleEpoch`.
  - Solana: `execute_root_schedule` records `["scheduled", wallet, keccak256(borsh(actions))]` with the root key of the
    time; `execute_scheduled` / `execute_scheduled_transfer` run it; a plan whose recorded root key is not the current
    one is refused (`ScheduleVoided`); `execute_root_transfer` (a transfer under a signature alone) is refused
    (`MustBeScheduled`).
  - TON: `Schedule(actionsHash)` / `ExecuteScheduled` / `CancelScheduled`; plans live in the root key's cell, so a new
    root key drops them.
- **The owner's delay** is `DEFAULT_DELAY` (24 hours on mainnet builds) unless the owner sets another between
  `MIN_DELAY` (1 hour on mainnet builds) and 72 hours (`WelsentRootValidator.setDelay`, `WelsentWallet.setRootDelay`,
  Solana `SetRootDelay`, TON `SetRootDelay`). Raising it applies at once; lowering it is itself scheduled under the
  current delay.
- **EVM module whitelist** (`WelsentRootValidator._checkCallData` / `_checkCall`): a root operation is only Kernel
  `execute` as a single or batch call (no delegatecall, static call or try mode); a call to the account itself may only
  install or uninstall `WelsentMandateValidator` (validator) or `WelsentRecoveryModule` (executor), without a hook;
  `upgradeTo`, `changeRootValidator`, `installValidations`, `invalidateNonce` and any other module are refused.
  `isValidSignatureWithSender` always refuses, which closes Kernel's enable mode (see RM-1).
- **Recovery ranks above root.** Starting a recovery voids every plan of the root key and freezes payouts
  (`WelsentRecoveryModule.initiate` calls `WelsentRootValidator.voidPlans` and `WelsentMandateValidator.setFrozen`; the
  same on TRON, Solana and TON); while it is pending the root key may only remove a signer, cancel its own plan, or exit
  to the emergency exit address.
- **Emergency exit address.** Proposed only by a root operation signed in the signing window
  (`proposeSafeAddress`, never through a plan), effective after the owner's delay (`applySafeAddress`). A root-signed
  operation whose every call sends funds to that address runs at once, at any time: a stolen root key can only send the
  funds to their owner's chosen address.
- **New code at once only from Welsent's registry.** A root signature applies new code without the delay only for a
  version approved in `WelsentRegistry` (EVM, TRON), the TON registry (`welsent_registry.tolk`) or the Solana
  `["registry"]` account, with a higher version number, never during a recovery. A version is approved only after a
  public delay (`WelsentRegistry.DELAY`: 7 days on mainnet builds) following its proposal by the registry owner.

**Fix: mandate items (payouts).**

- **Signing window for new recipients.** An item to a recipient the wallet has never paid is valid only if the Passkey
  signed in Welsent's signing window: the clientDataJSON, right after the exact challenge, carries
  `","origin":"<window origin>"` closed by `}` or `,"crossOrigin":false`. The recipient is known from then on.
  - EVM: `WelsentMandateValidator._checkItem` with `WelsentSigningWindow.originHash`, origins fixed at deployment
    (`signingOrigin0..3`); state `recipientState`.
  - TRON: `WelsentWallet.isSigningOrigin` with the same `WelsentSigningWindow` library.
  - Solana: `SIGNING_ORIGINS` (mainnet build: `https://sign.welsent.com` only), checked in `register_mandate` (kept as
    `in_window`); known recipients are `["known", wallet, recipient]` accounts.
  - TON: `signedInWindow` / `afterChallengeIs` (mainnet global id: the production origin only).
  - Testnet builds additionally accept staging and local origins; a browser allows the production RP id only on its
    own origins, so these cannot be used with production Passkeys.
- **Known-only signers.** A signer added with `addKnownOnlySigner` (a company's server key, which writes its own
  clientDataJSON) never pays an unknown recipient, whatever its clientDataJSON claims.
- **Fee leg.** The fee leg goes only to the wallet's treasury and is at most a twentieth of the item plus the token's
  allowance. EVM: coarse bound in `WelsentMandateValidator._checkItem`, exact bound in `WelsentMandatePayer` (an item
  above it is skipped, `SKIP_INVALID_FEE`), allowance from `WelsentAllowances` bounded to ten whole tokens or the
  chain's native maximum. TRON: `WelsentWallet` with `WelsentAllowances`. Solana: the `["allowances"]` account. TON:
  fixed allowances in the code (1 TON on a TON item, 1 base unit on a jetton item). The treasury changes only by a
  scheduled root operation and survives a recovery.

**Tests.** `test/WelsentRootValidator.t.sol`, `test/WelsentMandateValidator.t.sol`, `test/WelsentWallet.t.sol`,
`test/Upgrade.t.sol`, `solana/test/wallet.test.ts`, `ton/test/wallet.test.ts`, `ton/test/wallet-v12.test.ts`,
`ton/test/recovery.test.ts`.

**Residual risk (accepted).** A tampered page can still change the amounts of payouts to recipients the wallet has
already paid; no outsider gains from that. The signing window is itself code served by Welsent: a compromise of that
code can still obtain a blind signature for a new recipient. A blind-signed root operation still becomes a visible,
cancellable plan, except a move to a registry-approved version, which applies at once under the owner's signature.

---

## AE-1 (SE-2, TE-1): The operator alone chooses the destination of an unbound refund

**High. All escrows: EVM and TRON `WelsentAcquiringEscrow`, Solana `welsent_escrow`, TON `welsent_escrow.tolk`. Fixed.**

**Issue.** When the payer paid manually or from an exchange, the payment terms bind no refund address
(`refundTo == address(0)`). `refund` then sent to any address the operator named, at any time, including payments that
passed AML and wait for release. A leaked operator key or an insider could take every in-flight unbound payment.
SE-2 (Solana) and TE-1 (TON) are the same issue.

**Fix.** The operator alone can refund only to the bound payer. A refund to an address the terms do not bind needs a
signature of one of the escrow's admins: a P-256 Passkey (WebAuthn, user verification required) whose signature commits
to the chain, the contract, the admins' nonce, a deadline and the exact action (receiver, token, destination, amount,
fee), and is used once.

- EVM / TRON: `WelsentAcquiringEscrow.refund` reverts `RefundDestinationBound` unless `terms.refundTo` is set and equals
  `to`; `refundSigned` checks `_useAdminSignature(refundAction(terms, token, to, amount, fee), signature)` from
  `WelsentAdmins` (a bound payment still only to its payer).
- Solana: `refund` requires `terms.refund_to` and `to == refund_to`; an unbound refund is `approve_refund` (admin
  signature verified through the secp256r1 precompile, recorded in an `["approval", action]` account) followed by
  `refund_signed` / `refund_signed_sol` before its `valid_until`.
- TON: the operator's `Refund` / `RefundTon` require `refundTo` and `to == refundTo` (`ERR_REFUND_BOUND`);
  `RefundSigned` (sent by anyone) verifies the admin signature over `refundActionOf(...)` (`useAdminSignature`,
  `ESCROW_ADMIN_DOMAIN`); the receiver again refuses a refund to anyone but the bound payer when `refundTo` is set.

The admin list (1 to 8 keys, replaced whole) changes only 24 hours after an admin or the owner announced it
(`proposeAdmins`, `applyAdmins`), unless an admin or the owner cancels it.

**Tests.** `test/WelsentAcquiringEscrow.t.sol`, `solana/test/escrow.test.ts`, `ton/test/escrow.test.ts`.

**Residual risk.** Any single admin Passkey can sign an unbound refund to any address; see AE-2.

---

## R2-1: A due scheduled operation pays gas from the account at the sender's price

**High. EVM, `WelsentRootValidator`. Fixed.**

**Issue.** A due scheduled root operation ran with no signature, so everything outside its `callData` (gas limits,
`gasFees`, `paymasterAndData`) was the sender's choice. Without a paymaster the account prefunds gas from its own native
coin; a stranger calling `handleOps` as beneficiary at a priority fee far above its own cost keeps the difference.
Shown on a fork: of an account's 1 ETH, 0.90 ETH left it (0.34 ETH to the stranger, the rest stranded in the account's
EntryPoint deposit). Any bot watching `OperationScheduled` could race the legitimate sender at `readyAt`. TRON, Solana
and TON are not affected: the submitter pays (on TON a stranger's message pays its gas from its own value).

**Fix.** In `WelsentRootValidator.validateUserOp` a due scheduled operation runs only if it is sponsored by one of the
mandate module's paymasters (`_sponsored`) or carries the root Passkey's signature over its `userOpHash` (the owner signs
the gas fields). In addition, any operation the account pays itself may cost at most this chain's `unsponsoredCap()`
(`_checkUnsponsoredGas`, `UnsponsoredGasTooHigh`).

**Tests.** `test/WelsentRootValidator.t.sol::test_aDueScheduledOperationNeverPaysGasFromTheAccount`.

---

## AE-2 (SE-4, TE-4): Escrow owner and operator are single hot keys

> A stolen admin key is removable by the owner's list since R3-7.

**Medium. All escrows. Fixed; residual risk accepted.**

**Issue.** The escrow owner was a single key that could `setOperator` at once, and so gain AE-1. SE-4 (Solana) and TE-4
(TON) are the same.

**Fix.** The owner no longer names the operator. The operator is set by an admin's Passkey signature
(`WelsentAcquiringEscrow.setOperator`, Solana `set_operator_signed`, TON `SetOperatorSigned`), and the new operator
starts clean (`operatorSince`). The owner's powers are reduced to a reserve: announcing a new admin list (applied 24
hours later, cancellable by an admin) for the case every admin key is lost, and handing ownership over (EVM/TRON
`transferOwnership` / `acceptOwnership`, Solana `set_owner` / `accept_owner`, TON `SetOwner` / `AcceptOwner`; 24 hours
after the announcement). A leaked owner key gains nothing at once. The owner or the operator itself stops the operator
immediately (`disableOperator`, Solana `disable_operator`, TON `DisableOperator`). Key custody of the owner and the
admins is outside the contracts.

**Residual risk (accepted).** The operator stays a hot key (X-2). Any one admin Passkey (1-of-N, not M-of-N) can at once
name an operator and sign unbound refunds; admin keys are hardware Passkeys, and a multisig per chain was judged too
heavy for every refund.

---

## RM-1: Recovery leaves other Kernel modules installed

**Medium. EVM, `WelsentRecoveryModule` / Kernel root validator. Fixed.**

**Issue.** Recovery reset the root validator and the mandate signers only. An executor, hook, fallback or extra
validator installed earlier (by an attacker who held the owner's device or obtained a blind-signed root operation,
X-1) stayed and could keep moving funds after the owner recovered.

**Fix.** The root validator is `WelsentRootValidator`: a root operation may install only `WelsentMandateValidator` and
`WelsentRecoveryModule`, without hooks; Kernel upgrade, root validator change and delegatecall are refused (X-1).
`isValidSignatureWithSender` always returns invalid, which closes Kernel's enable mode, where one root signature over an
enable digest installed any validator during validation, past every call check. A foreign module can no longer enter
the account, so recovery has nothing to leave behind.

**Tests.** `test/WelsentRootValidator.t.sol::test_enableModeIsClosed` (shown against ZeroDev's validator).

---

## R2-8: Mainnet accounts could be derived with a testnet root validator

**Medium. EVM, off-chain. Fixed (off-chain; not verifiable in this repository).**

**Issue.** The off-chain address derivation used one root validator constant, the testnets' one, whose whitelist names
the testnet `WelsentMandateValidator` (which accepts staging and local signing-window origins). Mainnet accounts would
have been created with it, and their re-installs and recoveries would bring the testnet modules back.

**Fix.** Each `WelsentRootValidator` deployment names its own `mandateValidator` and `recoveryModule` (immutables), and
the off-chain service chooses the root validator from the deployment's mandate module and refuses one that belongs to
another environment.

---

## SE-1: Anyone can `initialize` the Solana escrow first

**Medium. Solana, `welsent_escrow`. Fixed.**

**Issue.** `initialize` took any payer and set owner and operator from its arguments. Between deploying the program and
initializing it, anyone could initialize the singleton `config` with their own keys and become the operator.

**Fix.** `Initialize` requires the signer to be the program's upgrade authority, checked against its ProgramData
(`program.programdata_address() == program_data`, `program_data.upgrade_authority_address == payer`,
`OnlyUpgradeAuthority`). `initialize_admins`, and in `welsent_wallet` `registry_initialize` and
`initialize_executor_registry`, have the same constraint. `solana/finalize.ts` refuses to finalize an uninitialized
program (SW-1).

**Tests.** `solana/test/escrow.test.ts` ("someone else cannot initialize first…", "the upgrade authority initializes
it…").

---

## SW-3: No automated Solana program tests

**Medium. Solana. Fixed.**

**Issue.** Both programs were tested only by live runs.

**Fix.** `solana/test/wallet.test.ts` and `solana/test/escrow.test.ts` run the built programs in LiteSVM with the
encodings of `signing/`, and check every refusal by its exact error (wrong signer, expiry, replayed item, wrong token
accounts, foreign mandate, precompile misuse, recovery edge cases). `scripts/test.mjs` (`pnpm test`) runs them against
the built programs; each suite exits non-zero on a failed check.

---

## TW-3: TON sandbox tests outside the contracts' test run

**Medium. TON. Fixed.**

**Issue.** The sandbox tests lived in a separate package that was never run with the contracts, and some suites only
printed failures without failing.

**Fix.** The suites are in `ton/test/*.test.ts`, each exits non-zero on a failed check, and `scripts/test.mjs` runs them
(contracts compiled by tolk-js).

---

## TE-2: Native TON sent to a receiver is swept to the operator

**Medium. TON, `welsent_escrow_receiver.tolk`. Fixed.**

**Issue.** After every release or refund the receiver sent everything above 0.01 TON to the operator. TON a payer sent
to a jetton invoice's receiver by mistake was not refundable and went to Welsent on the next call.

**Fix.** A call must carry the value of its own transfers (`ERR_VALUE`), and `returnExcess` keeps what the receiver held
before the call (`heldBefore`), returning only the rest of the call's own value. `RefundTon` returns held TON to the
payer (to the bound payer only when `refundTo` is set). With the `close` flag the receiver sends its whole balance and
destroys itself only when at most `MIN_STORAGE` (0.01 TON) of its own TON would remain; otherwise the flag is ignored.

**Tests.** `ton/test/escrow.test.ts` ("a release keeps the payer's mistaken 1 TON at the receiver", TON refund cases).

---

## MV-2: Any paymaster is accepted

**Low. EVM, `WelsentMandateValidator`. Fixed.**

**Issue.** Validation required only `paymasterAndData.length >= 20`. A paymaster pays from its own deposit, but one that
charges the account in tokens could use an allowance the account granted.

**Fix.** The module's paymasters are immutables set at deployment (`paymaster`, and optionally `welsentPaymaster`);
`_checkOperation` refuses an operation not sponsored by one of them (`isPaymaster`). An unsponsored mandate operation is
refused.

**Tests.** `test/WelsentMandateValidator.t.sol::test_onlyTheModulesPaymasterSponsors`.

---

## RM-2: Recovery impossible without the mandate module

**Low. EVM, `WelsentRecoveryModule`. Fixed.**

**Issue.** `execute` reverted when the account had no mandate executor (the mandate module uninstalled), so the root
key could never be recovered.

**Fix.** `_replaceRoot` re-initializes `WelsentMandateValidator` only when the account has an executor there; otherwise
only the root key changes. `_freeze` likewise skips the mandate module when it is absent.

**Tests.** `test/WelsentRecoveryModule.t.sol::test_recoveryWorksAfterTheMandateModuleWasUninstalled`.

---

## WW-2: TRON upgrade storage safety rests on convention

**Low. TRON, `WelsentWallet` (behind `WelsentWalletProxy`). Fixed.**

**Issue.** `upgradeTo` only checks that the target answers `proxiableUUID` with the ERC-1967 slot; storage compatibility
between versions was a convention ("only append").

**Fix.** `scripts/check-storage-layout.mjs` compares the current `forge inspect … storageLayout` of `WelsentWallet` with
the recorded deployed layout in `storage-layouts/WelsentWallet.json`: every variable must keep its slot, offset and type
(struct members included); new ones may only be appended. Shown to fail on a variable inserted in the middle and on
reordered struct fields, and to pass on one appended.

---

## SW-4: One recovery key can wipe the others' approvals

**Low. Solana, `welsent_wallet`. Fixed.**

**Issue.** `approve_recovery` reset the approvals account of a request id when an approval for a different request under
the same id arrived. With 2-of-3, one compromised or mistaken key could reset the others' approvals.

**Fix.** The approvals account is `["recovery-approvals", wallet, recovery_request_hash(request)]`, seeded by the hash of
the whole request (id, new key, authenticator id, expiry), so another request under the same id collects its own
approvals.

**Tests.** `solana/test/wallet.test.ts` ("a recovery key approving another request under the same id is kept apart").

---

## TW-2: Jetton legs paid from the wallet's TON, excess to the executor

**Low. TON, `welsent_wallet.tolk`. Fixed.**

**Issue.** Each jetton leg sent 0.05 TON from the wallet's balance with the executor as `sendExcessesTo`. If the executor
attached less than the legs cost, the customer's TON paid for them and the remainder went to Welsent, up to about 0.1
TON per item.

**Fix.** A mandate call must carry `JETTON_TRANSFER_VALUE` (0.05 TON) per jetton leg plus `MANDATE_MARGIN`, else exit
419 (`ERR_VALUE`). `returnCallValue` reserves what the wallet held before the call minus the item's own TON amounts and
returns only the rest of the call's value to the executor.

**Tests.** `ton/test/wallet.test.ts` (too little TON for the legs refused with 419, balance unchanged).

---

## R2-2: The Solana treasury is not committed to by the wallet address

**Low. Solana, `welsent_wallet`. Fixed.**

**Issue.** EVM (the account's init code), TRON (the factory salt) and TON (the initial state) commit to the treasury in
the wallet address. The Solana wallet PDA committed to index, executor and root key only, and `init_settings` let the
executor key set the treasury once. A leaked executor key could set the treasury of a wallet not yet initialized and,
with a tampered page, take fee legs.

**Fix.** The wallet PDA's seed is `wallet_seed = keccak256(index ‖ executor ‖ treasury ‖ x ‖ y)` and `create_wallet`
writes that treasury into `settings` (a zero treasury is refused). `init_settings` no longer exists; afterwards the
treasury changes only by a scheduled `RootAction::SetTreasury`.

**Tests.** `solana/test/wallet.test.ts` (another treasury is another address; re-creating at the address with another
treasury and the old `init_settings` are refused).

---

## R2-3: The TON window check and the signature read `clientDataRest` differently

**Low. TON, `welsent_wallet.tolk`. Fixed.**

**Issue.** The signature hashed the bits of `clientDataRest` and its continuation; `afterChallengeIs` read them byte by
byte and skipped a partial byte. Whoever builds the cells could split the signed bytes off a byte boundary so that the
origin check reads a shifted stream.

**Fix.** `verifyWebAuthn` refuses (403, `ERR_SIGNATURE`) a `clientDataRest` or continuation that is not whole bytes, a
`clientDataRest` with more than one reference, or a continuation with any reference. The signature and the window check
read exactly the same bytes.

**Tests.** `ton/test/wallet.test.ts` ("the same signed bytes split off a byte boundary refused (403)"; whole bytes in two
cells pay).

---

## R2-4: No treasury configured means the executor as treasury

**Low. Off-chain. Fixed (off-chain; not verifiable in this repository).**

**Issue.** The off-chain service gave a new customer wallet the executor as its treasury when no treasury was
configured. On EVM, TRON and TON the treasury is part of the address, so such wallets would send their fee legs to the
hot executor key until each owner signed a `SetTreasury`.

**Fix.** The off-chain service refuses to derive a customer wallet's address without a configured treasury. On chain,
a zero treasury is refused where the treasury is set (`WelsentMandateValidator` `ZeroTreasury`, Solana `create_wallet`)
and refuses every fee leg where it is checked.

---

## AE-3: A payment that should be released can be refunded

**Low. EVM and TRON, `WelsentAcquiringEscrow` (same on Solana and TON). Accepted.**

The operator can refund a payment that passed AML instead of releasing it, but only to the bound payer; an unbound
refund needs an admin's signature (AE-1). The contract cannot judge AML; the decision is an admin's.

---

## TE-3: The TON release is not bound to the invoice jetton or the whole balance

**Low. TON, `welsent_escrow.tolk` / `welsent_escrow_receiver.tolk`. Accepted.**

A TON contract cannot read which jetton a jetton wallet holds, so the operator names the jetton wallet and the amount
(`leg.jettonWallet`, `leg.amount`). A release still pays only the company and the treasury of the terms, but the fee cap
is counted in units of whichever jetton the operator chose. The executor passes the invoice jetton's wallet and its full
balance.

---

## X-2: Executor and operator are hot keys

**Info. All networks. Accepted.**

The executor and the escrow operator are online keys of Welsent's off-chain service. Their compromise cannot move
customer funds beyond signed mandate items (`WelsentMandateValidator`, `WelsentWallet`, Solana and TON wallets) and
cannot redirect a release or an unbound refund (`WelsentAcquiringEscrow`, AE-1); it can grief (consume items, MV-3) and
make bound refunds. The executor of every company wallet of an environment is named by its executors registry
(`WelsentExecutors` on EVM and TRON, Solana `ExecutorRegistry`, TON `welsent_executors.tolk`): one admin Passkey signature
replaces it at once for all of them; EVM accounts keep a copy that anyone updates (`WelsentMandateValidator.syncExecutor`).
The operator is replaced by an admin signature or stopped at once (`disableOperator`).

---

## MV-3: The executor can consume an item without paying it

**Info. EVM, `WelsentMandateValidator` / `WelsentMandatePayer`. Accepted.**

Items are marked used during validation (`usedBits`). An operation that reaches execution and reverts, or in which
`WelsentMandatePayer` skips the item (insufficient funds, failed transfer, fee above the exact cap), consumes it. Funds
stay; the payout needs a new signature. Only a compromised executor can cause this, and it gains nothing but griefing.
TRON differs: `WelsentWallet._settleItem` marks an item paid only after its transfer succeeded, so an item skipped in
`executeMandates` stays usable.

---

## MV-4: No upper bound on `validUntil`

**Info. EVM, `WelsentMandateValidator` (same on the other wallets). Accepted.**

A signed item stays executable until its expiry while its signer is registered. Clients keep expiries short; removing
the signer (`removeSigner`, applied at once) stops it.

---

## MV-5: No on-curve check at install; `removeSigner` on an uninitialized account

**Info. EVM, `WelsentMandateValidator`. Accepted.**

`onInstall` does not check that the key is on the P-256 curve (an invalid key only fails to verify); `removeSigner`
works on an uninitialized account (its own storage only). Harmless.

---

## RM-3: An unused, unexpired approval set can be submitted later by anyone

**Info. EVM `WelsentRecoveryModule`, TRON `WelsentWallet`, TON `welsent_wallet.tolk`. Accepted.**

`initiate` can be submitted by anyone with a valid set of recovery-key approvals until the request's `validUntil`. A
pending request is never replaced (`initiate` reverts `RecoveryPending`), and each request id is used once
(`requestUsed`), so a stored approval set can only start a recovery the owner's recovery keys already approved, and only
when none is pending (for example after the recovery keys cancelled one with `cancelRecovery`). Clients keep
`validUntil` short.

---

## RM-4: An invalid new owner key locks the root until another recovery

**Info. EVM, `WelsentRecoveryModule`. Accepted.**

A new owner key that is not a valid P-256 point leaves the root key unusable until the recovery keys, which stay
valid, run another recovery. Clients derive the key from a real Passkey.

---

## AE-4: Identical terms share one receiver and one fee cap

**Info. All escrows. Accepted.**

The receiver address is derived from the hash of the terms, so identical terms share a receiver and a fee cap; the
`paymentId` in the terms is made unique per payment. How the cap is counted differs per network:

- EVM / TRON: `feeTaken[receiver]` accumulates the fees of every release and refund against `terms.maxFee`.
- TON: the receiver's `feeTaken` accumulates likewise; a receiver closed with the `close` flag stays with zero balance
  and keeps `feeTaken` and `used` (R3-10).
- Solana: there is no per-receiver state; a `release` and a `refund` that empties the receiver each take at most
  `terms.max_fee` (a partial refund takes none, R3-10). Funds arriving at a receiver after it was emptied can be
  released again with up to `max_fee` more. The
  operator is the only caller of these instructions, and fees go only to the terms' treasury.

---

## AB-1: Earlier ciphertexts stay in chain history

**Info. EVM, `WelsentAccessKeyBackup`. Accepted.**

A write replaces the stored blob but not the chain history. The content is privacy-sensitive metadata (which Passkey
owns which wallets: addresses, public keys, credential ids), not a secret that moves funds; anyone with the Passkey's
PRF secret can read every version. Writes are signed by the owner key over domain, chain, contract, owner, nonce and
blob hash; the nonce grows on every write.

---

## WW-3: `initialize` accepts a zero executor

**Info. TRON, `WelsentWallet`. Accepted.**

`initialize` (called by `WelsentWalletFactory` in the creating transaction) accepts a zero executor; such a wallet has
no executors registry and executes no mandates. The factory's caller chooses; the executor derives addresses only with
Welsent's executor. The owner no longer sets the executor: it comes from the wallet's `WelsentExecutors` registry
(`adoptExecutors`, `executeMandates`).

---

## SW-5: Mandate root bound to its first signer; substring WebAuthn checks; rent

**Info. Solana, `welsent_wallet`. Accepted.**

A mandate root registers once (`register_mandate`) and remembers its signer: if that signer is removed, the root's items
stop even when another signer also signed it; a new mandate is needed. The WebAuthn checks match substrings of
clientDataJSON instead of parsing it, and the RP id hash is not checked, as on EVM; this is safe because a Passkey only
signs for its own RP. SOL payouts fail if they would leave the vault below rent exemption.

---

## SE-5: SPL Token only; tokens outside the associated account

**Info. Solana, `welsent_escrow`. Accepted.**

Only SPL Token (not Token-2022) mints are supported. Tokens that reach a receiver-owned account other than its
associated token account cannot be refunded.

---

## TW-4: `usedRequests` only grows; low-S not enforced

**Info. TON, `welsent_wallet.tolk`. Accepted.**

The recovery `usedRequests` map only grows. P-256 low-S is not enforced; replay protection does not depend on the
signature bytes (nonces, used-item marks and used request ids).

---

## TE-5: A bounced jetton transfer leaves the operation used

**Info. TON, `welsent_escrow_receiver.tolk`. Accepted.**

A jetton transfer that bounces leaves the operation id used and the fee counted. Welsent loses the fee, not the
customer; a new operation id retries.

---

## R2-5: Plans of a root key revive if that key becomes root again

**Info. Solana, `welsent_wallet`. Accepted.**

A plan is voided by comparing the current root key with the one that scheduled it (`ScheduleVoided`). Rotating A → B → A
within a plan's lifetime brings A's unexpired plans back (EVM and TRON use an epoch; TON drops the plans with the root
key's cell). Accepted: the owner holds A again in that case. Starting a recovery voids plans regardless.

---

## R2-6: Recovery approvals are not bound to the key epoch

**Info. EVM `WelsentRecoveryModule`, TRON `WelsentWallet`, TON `welsent_wallet.tolk`. Accepted.**

The recovery challenge (`recoveryChallenge`) binds the module, account, request id, new key, authenticator id and
expiry, but not the recovery-key epoch. Removing and re-adding the same recovery key revives its unused, unexpired
approvals. Accepted as RM-3: clients keep `validUntil` short.

---

## R2-7: Earlier wallet versions do not enforce the signing window

**Info. All wallets. Accepted.**

Wallet versions before the signing-window rule (for example the TON wallets in `ton/legacy/` before it, and EVM
accounts on an earlier `WelsentMandateValidator`) do not enforce it, and the executor treats their recipients as known.
The guarantees in X-1 hold only for wallets on the current versions; an earlier wallet must be upgraded or moved.
