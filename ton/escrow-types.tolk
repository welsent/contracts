// Shared by welsent_escrow.tolk (the escrow) and welsent_escrow_receiver.tolk (one invoice payment's receiver).
import "admins"

const ERR_ONLY_MASTER = 500
const ERR_WRONG_TERMS = 501
const ERR_OP_USED = 502
const ERR_FEE_ABOVE_CAP = 503
const ERR_REFUND_BOUND = 504
const ERR_AMOUNT = 505
const ERR_VALUE = 506
const ERR_ONLY_OPERATOR = 510
const ERR_ONLY_OWNER = 511
// 512: `DisableOperator` from neither the owner nor the operator. 513–516 are defined but never thrown.
const ERR_ONLY_OWNER_OR_OPERATOR = 512
const ERR_BOUND_REFUND_IS_IMMEDIATE = 513
const ERR_REFUND_ALREADY_SCHEDULED = 514
const ERR_REFUND_NOT_DUE = 515
const ERR_REFUND_NOT_SCHEDULED = 516
// Announced changes (the owner change, the admin list): 517 also means the operator is already disabled or
// `CancelChange.ofOperator` is set.
const ERR_NOTHING_PENDING = 517
const ERR_CHANGE_NOT_DUE = 518
const ERR_CHANGE_EXPIRED = 519
const ERR_ONLY_PENDING_OWNER = 520
// A TON release of an invoice that is not in TON (its minter is not the zero address 0:000…0).
const ERR_NOT_A_TON_INVOICE = 521
// A fee in another asset than the invoice's: a jetton leg's fee on an invoice in TON, a RefundTon's fee on a jetton
// invoice (`maxFee` is in the invoice's units only).
const ERR_FEE_IN_OTHER_TOKEN = 528   // 522–527: admins.tolk

/// Whether the receiver closes itself after a release or a refund — its whole remaining balance to `excessesTo`, instead
/// of keeping MIN_STORAGE — only when at most MIN_STORAGE of the receiver's own TON would stay after the call (otherwise
/// the flag is ignored, never refused). The escrow's messages carry it as one optional bit at their very end (absent —
/// false); the escrow passes it to the receiver as the last bit of its call. A closed receiver is not destroyed: it stays
/// with zero balance (its storage fee accrues as the account's debt, paid from the next message that reaches it), so
/// `used` and `feeTaken` outlive it — `maxFee` and operation-id uniqueness hold for the payment, not per lifetime
/// (audit/INTERNAL_REVIEW.md R3-10: a destroyed receiver was deployed again with `feeTaken` 0 while its jettons stayed).
type CloseFlag = bool

fun CloseFlag.packToBuilder(self, mutate b: builder) {
    b.storeBool(self);
}

fun CloseFlag.unpackFromSlice(mutate s: slice): CloseFlag {
    return s.remainingBitsCount() > 0 ? s.loadBool() : false;
}

struct TermsTail {
    treasury: address               // fee destination: the Welsent treasury
    maxFee: coins                   // fee cap for all releases and refunds of the payment, in the jetton's units (nanoton in TON)
    refundTo: address?              // the bound refund destination (the payer); null — unbound: refunded only with an admin's signature
}

/// Whether a refund may go to `to`: anywhere for unbound terms, otherwise only to `refundTo`. The operator's `Refund` and
/// `RefundTon` additionally require bound terms; an unbound payment is refunded only with an admin's `RefundSigned`.
fun refundDestinationOk(tail: TermsTail, to: address): bool {
    if (tail.refundTo == null) {
        return true;
    }
    return tail.refundTo! == to;
}

/// One invoice payment's terms; the receiver's address commits to this cell's hash.
struct Terms {
    paymentId: uint256              // the payment's id (unique per payment)
    minter: address                 // the invoice jetton's minter (not checked by a jetton release); 0:000…0 — an invoice in TON
    company: address                // release destination: the company's wallet
    tail: Cell<TermsTail>
}

/// The receiver's initial (and only) state: its address is the hash of this and its code.
struct ReceiverStorage {
    master: address                 // the escrow: the only sender the receiver obeys
    termsHash: uint256
    feeTaken: coins
    used: map<uint256, bool>        // operation ids already run
}

// The operator → the escrow.
struct (0x57e1e001) Release {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    jettonWallet: address           // the receiver's jetton wallet, named by the operator (the receiver cannot check its jetton)
    amount: coins                   // chosen by the operator: the fee to the treasury, the rest to the company
    fee: coins
    close: CloseFlag                // the last bit, optional
}

// These messages can exceed one cell only with amounts beyond any real one: with `amount` and `fee` each below 2^64 base
// units they take at most 137 bits together with `close`, and the message fits one cell.
@overflow1023_policy("suppress")
struct (0x57e1e002) Refund {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    jettonWallet: address           // the receiver's jetton wallet of any jetton it holds
    to: address
    amount: coins                   // to the payer
    fee: coins                      // to the treasury, within `maxFee` together with the releases' fees
    close: CloseFlag                // the last bit, optional
}

/// The operator → the escrow: TON the receiver holds back to `to`, only for bound terms and only to `refundTo`.
struct (0x57e1e004) RefundTon {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    to: address
    amount: coins
    fee: coins                      // to the treasury, within `maxFee`
    close: CloseFlag                // the last bit, optional
}

/// One refund an admin signs; its cell hash is the signed action (`amount` and `fee` together within 233 bits).
@overflow1023_policy("suppress")
struct RefundKey {
    termsHash: uint256
    jettonWallet: address?
    to: address
    amount: coins
    fee: coins
}

/// What an admin signs for a refund: the operation id with its RefundKey — so whoever relays the signature cannot send
/// it with an id the receiver already used and burn the admin nonce for nothing (audit/INTERNAL_REVIEW.md R3-15).
struct SignedRefundKey {
    opId: uint256
    key: Cell<RefundKey>
}


/// The owner → the escrow: announces `newOwner`, who may accept 24 hours later (`AcceptOwner`); a new announcement
/// replaces an earlier one.
struct (0x57e1e007) SetOwner {
    queryId: uint64
    newOwner: address
}

/// The operator → the escrow: an invoice in TON (minter 0:000…0) — `amount` of the TON the receiver holds, the fee to
/// the treasury, the rest to the company.
struct (0x57e1e008) ReleaseTon {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    amount: coins
    fee: coins
    close: CloseFlag                // the last bit, optional
}

/// The announced owner → the escrow: takes ownership from 24 hours after `SetOwner` until 7 days after that. The owner
/// may cancel the announcement meanwhile (`CancelChange`).
struct (0x57e1e00a) AcceptOwner {
    queryId: uint64
}

struct (0x57e1e00b) CancelChange {
    queryId: uint64
    ofOperator: bool                // must be false (517): only the owner change can be cancelled; the operator has no timelock
}

/// The owner or the operator itself → the escrow: no operator from now on, at once — the escrow's own address stands in
/// (it never sends these calls). An admin names the next one (`SetOperatorSigned`).
struct (0x57e1e00c) DisableOperator {
    queryId: uint64
}

// ---- Admin Passkeys (admins.tolk) ----

/// Anyone (the operator, in practice) → the escrow: a refund an admin signed, at once — through a jetton wallet of the
/// receiver (`jettonWallet`) or of its TON (null). For bound terms only to `refundTo`; for unbound ones to the address
/// the admin chose. The signature covers `RefundKey`, not `opId` or `close`.

@overflow1023_policy("suppress")
struct (0x57e1e015) RefundSigned {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    jettonWallet: address?
    to: address
    amount: coins
    fee: coins
    signature: Cell<AdminSignature>
    close: CloseFlag
}

/// An admin names the operator — at once; `SET_OPERATOR_ACTION` with the address is what it signs.
struct (0x57e1e016) SetOperatorSigned {
    queryId: uint64
    newOperator: address
    signature: Cell<AdminSignature>
}

struct SetOperatorAction {
    tag: uint32                     // 0x57e1ad02
    newOperator: address
}

/// An admin (signed) or the owner (no signature) announces a new admin list; anyone applies it 24 hours later.
struct (0x57e1e017) ProposeAdmins {
    queryId: uint64
    admins: Cell<AdminList>
    signature: Cell<AdminSignature>?
}

struct (0x57e1e018) ApplyAdmins {
    queryId: uint64
    admins: Cell<AdminList>
}

/// An admin (signed) or the owner (no signature) stops an announced admin list.
struct (0x57e1e019) CancelAdmins {
    queryId: uint64
    signature: Cell<AdminSignature>?
}

/// The announced owner change (a zero `ownerReadyAt` — none). The operator fields are not used: an admin changes the
/// operator at once.
struct AdminChanges {
    nextOperator: address
    operatorReadyAt: uint32
    nextOwner: address
    ownerReadyAt: uint32
}

// The escrow → a receiver. Every call carries the receiver's state init, deploying it if needed.
struct ReleaseLeg {
    jettonWallet: address
    amount: coins
    fee: coins
}

struct RefundLeg {
    jettonWallet: address
    to: address
    amount: coins
    fee: coins
}

struct (0x57e1e011) ReceiverRelease {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    leg: Cell<ReleaseLeg>
    excessesTo: address             // the escrow message's sender: the jetton transfers' excess and the call's rest return to it
    close: bool                     // the receiver closes itself after the transfers (see CloseFlag)
}

// These messages can exceed one cell only with amounts beyond any real one: with `amount` and `fee` each below 2^64 base
// units they take at most 137 bits together with `close`, and the message fits one cell.
@overflow1023_policy("suppress")
struct (0x57e1e013) ReceiverRefundTon {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    to: address
    amount: coins
    fee: coins
    excessesTo: address
    close: bool
}

struct (0x57e1e014) ReceiverReleaseTon {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    amount: coins
    fee: coins
    excessesTo: address
    close: bool
}

struct (0x57e1e012) ReceiverRefund {
    queryId: uint64
    opId: uint256
    terms: Cell<Terms>
    leg: Cell<RefundLeg>
    excessesTo: address
    close: bool
}
