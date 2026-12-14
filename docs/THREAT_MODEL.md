# Threat model

What the contracts protect, from whom, and the invariants an attack has to break. The invariants are stated once for
all four families (EVM, TRON, Solana, TON); each says where it is enforced. Per-contract detail is in
[`evm-tron.md`](./evm-tron.md), [`solana.md`](./solana.md) and [`ton.md`](./ton.md) («Invariants worth attacking»,
«Properties worth attacking»); known issues and their status are in [`../audit/INTERNAL_REVIEW.md`](../audit/INTERNAL_REVIEW.md);
what is in scope is in [`SCOPE.md`](./SCOPE.md).

## 1. What is protected

| Asset | Where it lives |
|---|---|
| A company's or person's funds | Their wallet: a Kernel smart account with our modules (EVM), `WelsentWallet` (TRON), the `welsent_wallet` vault PDA (Solana), `welsent_wallet.tolk` (TON) |
| An invoice payment before it is settled | Its receiver in the acquiring escrow (one receiver per payment and terms) |
| Welsent's fee | The treasury address fixed in each wallet's settings and each payment's terms |
| Control of a wallet | The owner's root Passkey, the mandate signers, the recovery keys, the exit address |
| Control of shared infrastructure | Version registries, executors registries, admin lists, fee allowances |

## 2. Actors and how far each is trusted

| Actor | Holds | Trusted for | Not trusted for |
|---|---|---|---|
| Owner | The root Passkey | Everything about their wallet — after the owner's delay for anything but the immediate set | — |
| Mandate signer | A Passkey (a person) or a P-256 server key | Signing exact payout items | Anything but the items it signed; a server key never pays a new recipient (known-only) |
| Recovery keys | Passkeys or a recovery key | Replacing the root key and signers after `RECOVERY_DELAY` | Moving funds |
| Executor | Welsent's hot key per network (the executors registry names it) | Submitting signed items and due plans, choosing when | Choosing what, how much or to whom |
| Escrow operator | Welsent's hot key per escrow | Releasing to the terms' company and treasury; refunding a bound payer | Any other destination; refunding an unbound payer |
| Escrow / registry admins | Welsent staff Passkeys on the admin list | An unbound refund, an operator change, one nonce at a time | Releasing or refunding outside the terms |
| Registry owner | Welsent's cold key | Proposing versions and allowances (public, delayed) | Changing any wallet's code — the wallet's owner still signs the move |
| Payer, recipient, token | Anyone | — | Everything: they may revert, re-enter, lie about decimals or send to the wrong place |
| Relayer, bundler, mempool | Anyone | Delivering transactions | Their content: every signed field is bound to the wallet, program/contract, chain and nonce |

## 3. Attackers

- **A1 — Welsent's backend or executor key is compromised.** The attacker submits whatever it can to every wallet.
- **A2 — all of Welsent's hot keys are compromised**, including the escrow operators and admin Passkeys (not the
  registry's cold key).
- **A3 — the registry's cold key is compromised.**
- **A4 — a signer is phished** into signing something other than what they think (blind signing).
- **A5 — a device holding the root key or a signer is stolen.**
- **A6 — a hostile payer, recipient or token contract** reverts, re-enters, burns gas or misreports.
- **A7 — a third party** front-runs, replays or relays with changed fields.

The goal for every attacker: take or freeze funds that are not theirs, or take more fee than the cap.

## 4. Invariants

Each invariant holds against every attacker above unless its line names an accepted limit.

### Funds leave a wallet only by these paths

| ID | Invariant | EVM | TRON | Solana | TON |
|---|---|---|---|---|---|
| W1 | Funds leave only by: a paid mandate item (exact amount to the signed recipient), a fee leg to the treasury, a root operation under its delay, an exit to the applied exit address, or a move to the next version the owner signed | `WelsentRootValidator` (whitelist of modules), `WelsentMandateValidator`/`WelsentMandatePayer` | `WelsentWallet` | `welsent_wallet` | `welsent_wallet.tolk` |
| W2 | The executor alone (A1, A2) cannot move funds: every item is proven against a root a current signer signed for this wallet, network and amounts | `validateUserOp` of the mandate validator | `executeMandate` | `execute_*_mandate` (secp256r1 instruction before) | `ExecuteMandate` (`P256_CHKSIGNS`) |
| W3 | Each item pays at most once | `usedBits` (consumed in validation) | used map | used mark PDA keyed by the leaf without memo | used marks |
| W4 | A fee leg goes only to the treasury and never exceeds `amount / 20 + allowance` (allowance per token, capped by a hard maximum in code) | mandate validator | `WelsentWallet` | `welsent_wallet` | `welsent_wallet.tolk` |
| W5 | A recipient is paid for the first time only from a mandate signed in the signing window, never by a known-only signer (A4 sees the recipient in the window; A1 with a server key cannot add one) | `WelsentSigningWindow` + mandate validator | `WelsentWallet` | `welsent_wallet` | `welsent_wallet.tolk` |
| W6 | Root operations and plans never leave a fee token below its reserve (fees the executor collected for the treasury) | — (no reserve on EVM) | `WelsentWallet` | `welsent_wallet` | `welsent_wallet.tolk` |
| W7 | A hostile payee or token (A6) cannot make a whole set of items revert or burn the wallet's gas | `WelsentMandatePayer` (gas-capped reads, per-item skip) | gas caps on TRX, `transfer`, `balanceOf` (R3-19) | per-item | per-item legs |

### The owner's delay

| ID | Invariant | Where |
|---|---|---|
| T1 | A signed root operation takes effect at once only if it is in the immediate set: cancellations, scheduling, a non-shortening delay change, an exit to the applied exit address, a window-signed exit-address proposal, a move to a newer registered version | `WelsentRootValidator`, `WelsentWallet`, `welsent_wallet`, `welsent_wallet.tolk` |
| T2 | A plan runs once, exactly as hashed, in `[readyAt, readyAt + 7 days]`, never while a recovery is pending, never after a root key change or `voidPlans` | same |
| T3 | A due plan never pays gas at a third party's price or with gas a third party chose (EVM: Welsent's paymaster, whose signature covers every gas field, or Pimlico's verifying mode with the executor's signature of the operation hash (v13; a leaked executor key can burn a plan by its gas or timing, not run anything — accepted with MV-3), or the root key signed the operation hash, R3-17) | `WelsentRootValidator`, `WelsentPaymaster` |
| T4 | The delay is 1–72 hours; shortening it waits the current delay | every wallet |

### Recovery

| ID | Invariant | Where |
|---|---|---|
| K1 | A recovery never moves funds: it changes only the root key and the mandate signers, and clears the exit address (R3-13) | `WelsentRecoveryModule`, every wallet |
| K2 | At most one pending recovery; it is cancelled only by the recovery keys (at the threshold; under 2 of 2 either one alone, which starts nothing by itself) or resolved with the root key; the root key alone cannot cancel it | same |
| K3 | While a recovery is pending: no payouts, no plan, no move, no key change, no uninstall; the root key can only exit (to the exit address in effect before), remove a signer or cancel its own plans | same |
| K4 | A recovery key never becomes the root key or a signer (R3-18), and `resolve` never re-keys from blind signatures (R3-9) | same |

### Escrow

| ID | Invariant | Where |
|---|---|---|
| E1 | Released funds go only to the terms' company and treasury; only the terms' token (or the native coin for the zero token) is released | `WelsentAcquiringEscrow`/`WelsentAcquiringReceiver`, `welsent_escrow`, `welsent_escrow.tolk`/`welsent_escrow_receiver.tolk` |
| E2 | Fees of one receiver, releases and refunds together, never exceed the terms' `maxFee` | same (Solana and TON: R3-10) |
| E3 | A bound payment is refunded only to `refundTo` (plus the fee to the treasury); an unbound one only with an admin's signature (A2 without admin Passkeys cannot redirect it) | same |
| E4 | Changing any term gives another receiver address | same (CREATE2 / PDA seeds / state init) |
| E5 | An admin signature is bound to the escrow, chain, nonce and exact refund or operator; one stolen admin key cannot stop the owner from replacing the admin list (R3-7) | `WelsentAdmins`, `welsent_escrow` admins, `admins.tolk` |

The escrow for merchants (`WelsentEscrow`, `ton/merchant_escrow.tolk`; not deployed yet) has its own rules: `docs/evm-tron.md`
§12a and `docs/ton.md` §5a. In short: money leaves only to the merchant, the platform, the treasury, the bound payer or an
address the merchant signed; anyone releases it `holdPeriod` after a notice; the admins freeze, and frozen money goes only
to the merchant; its cold owner key can upgrade it in 8 public days, and the owner or the admins cancel.

### Shared infrastructure

| ID | Invariant | Where |
|---|---|---|
| G1 | The registry's cold key (A3) can only propose versions and allowances, publicly and after a delay (7 days; 1 hour on testnets); a wallet's code changes only with its owner's signature | `WelsentRegistry`, `WelsentAllowances`, the Solana registry accounts, `welsent_registry.tolk` |
| G2 | An allowance never exceeds the hard maximum compiled into the wallet code | every wallet |
| G3 | A wallet linked to an executors registry stays linked to it; one registry's admin cannot take another wallet's executor seat (R3-11) | `WelsentExecutors`, the TRON factory, `welsent_wallet`, `welsent_executors.tolk` |
| G4 | A wallet's address commits to its first key, executor and treasury: nobody deploys other parameters or code at it | Kernel factory + install data, `WelsentWalletFactory`, PDA seeds, TON state init |
| G5 | A testnet build or deployment profile cannot run on mainnet unnoticed (R3-13) | every family |

### Signatures

| ID | Invariant | Where |
|---|---|---|
| S1 | A signature for one wallet, contract or program, chain and nonce never verifies for another (A7) | `@welsent/signing` encodings, checked by every contract |
| S2 | What a signer is shown is what the contract verifies: every transaction in the TON and Solana tests is built with `@welsent/signing`; `WelsentEscrow` runs its calls in `WelsentEscrowSigning.t.sol` | `signing/`, the tests of every family |

## 5. Accepted limits

The full list with reasons is in `INTERNAL_REVIEW.md` («Accepted»). The ones an auditor should weigh first:

- **SW-1 / SE-3 (Critical, open until mainnet):** the Solana programs' upgrade authority can replace their code. It is
  removed by `solana/finalize.ts` as the last step of the mainnet deployment, after the escrow is initialised.
- **The executor chooses when.** It can delay or withhold a signed item until it expires; it cannot change it (W2).
- **Recovery challenges carry no chain id** (EVM) or no wallet address with a scope set (TON): one approval is valid on
  every network where the same account exists — by design, so a lost key is recovered everywhere at once.
- **R3-16:** a skipped item stays payable beside a re-signed one, and a forget does not void items signed before it;
  the executor never submits both.
- **TRON2-2:** a TRX payee can trigger the owner's due plan during a payout; both succeed.
- **2 of 2 recovery:** one of the two server keys, stolen, cancels every recovery until the root key replaces the pair; with
  the root key stolen too, the owner cannot recover. Losing either key has the same effect as a permanent cancel.
- **TON escrow:** a closed receiver that ever passes the storage-freeze limit freezes jettons sent to it afterwards.

## 6. Property tests

Each invariant is covered by unit tests in its family (`test/`, `solana/test/`, `ton/test/`). These attack the money
invariants with random inputs — Foundry fuzzing (256 runs) on EVM and TRON, seeded random cases (the same every run)
in LiteSVM and the TON sandbox:

| Invariant | EVM | TRON | Solana | TON |
|---|---|---|---|---|
| W3 — an item pays once | `WelsentMandateValidator.t.sol` `testFuzz_anItemPaysOnce` | `WelsentWallet.t.sol` `testFuzz_anItemPaysOnce` | `wallet.test.ts` «property: 48 random fee legs…» | `wallet.test.ts` «property: 32 random fee legs…» |
| W4 — the fee cap | `testFuzz_theFeeLegNeverExceedsTheCap` | `testFuzz_theFeeNeverExceedsTheCap` | same as W3 | same as W3 |
| W4 — the fee only to the treasury | `testFuzz_theFeeLegGoesOnlyToTheTreasury` | unit (`test_refusesTheWrongCallerSignerAndAnotherWalletsItem…`) | unit («a fee leg to anyone but the treasury refused») | unit (428) |
| W2 — altered call data refused | `testFuzz_anyAlteredCallDataIsRefused` | unit | unit | unit |
| E1, E2 — releases within `maxFee`, the rest to the company | `WelsentAcquiringEscrow.t.sol` `testFuzz_releasesNeverExceedTheFeeCapAndPayTheCompanyTheRest` (shared with TRON) | same | `escrow.test.ts` «property: 12 payments in random parts…» | `escrow.test.ts` «property: 6 TON invoices in random parts…» |
| E3 — refunds only where the terms allow | `testFuzz_aRefundGoesOnlyWhereTheTermsAllow`, `testFuzz_onlyTheOperatorMovesFunds` (shared with TRON) | same | unit | unit |

The EVM fork tests run at a fixed Base Sepolia block (`FORK_BLOCK` in `test/KernelFixture.sol`): the same chain state
on every run.
