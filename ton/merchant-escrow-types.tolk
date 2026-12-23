// Shared by merchant_escrow.tolk (the escrow) and merchant_escrow_receiver.tolk (a receiver, the address payers send to).
import "admins"
import "quorum-admins"

const ERR_ONLY_ESCROW = 600
const ERR_WRONG_TERMS = 601
const ERR_INVALID_TERMS = 602
const ERR_INVALID_SHARES = 603
const ERR_INVALID_HOLD = 604
const ERR_INVALID_REFUND_ADDRESS = 605
const ERR_ROLE = 606
const ERR_VERSION = 607                // the receiver's code is not the escrow's current one: call with `withCode`
const ERR_LOW_VALUE = 608
const ERR_FEE_CAP = 609
const ERR_GAS_CAP = 610
const ERR_NO_BOUND_PAYER = 611
const ERR_NOT_THE_AUTHORITY = 612
const ERR_REFUND_EXPIRED = 613
const ERR_REFUND_TOO_LONG = 614
const ERR_REFUND_USED = 615
const ERR_CERTIFICATE_EXPIRED = 616
const ERR_CERTIFICATE_TOO_LONG = 617
const ERR_NOT_IN_WINDOW = 618
const ERR_UNKNOWN_SCHEME = 619
const ERR_OTHER_ASSET = 620            // SendOther names the terms' own asset, or the own jetton wallet is not known yet
const ERR_NOT_FROZEN = 621
const ERR_INVALID_AMOUNT = 622
const ERR_REFUND_GAS_CAP = 623
// Not exceptions: the code of `Finished`, with the rest of the call's value.
const REFUSED_BUSY = 630               // another operation waits for its proof
const REFUSED_SEQ = 631
const REFUSED_AMOUNT = 632             // nothing, or more than what is free
const REFUSED_NOT_DUE = 633
const REFUSED_PROOF = 634              // the balance is smaller, or the own jetton wallet refuses to send: nothing left
const REFUSED_NOTHING_NEW = 635        // an earlier notice already covers as much
// The escrow: 511, 522–527 admins.tolk, 529–530 quorum-admins.tolk.
const ERR_NOT_OPERATOR = 640
const ERR_NOT_OWNER = 641
const ERR_OWNER_OR_OPERATOR = 642
const ERR_NONE_PENDING = 643
const ERR_NOT_DUE = 644
const ERR_EXPIRED = 645
const ERR_NOT_PENDING_OWNER = 646
const ERR_UPGRADE_PENDING = 647
const ERR_UPGRADE_MISMATCH = 648

const MAX_WELSENT_BPS = 200
const MAX_PLATFORM_BPS = 5000
const MAX_GAS_BPS = 2000
const MAX_HOLD = 604800                // 7 days
const MAX_AMOUNT = 1 << 100            // more than any jetton has; sums of a few still fit `coins`

const ROLE_ANYONE = 0
const ROLE_OPERATOR = 1
const ROLE_ADMINS = 2

/// Read from the network itself (config param 19, the global id), so no deployment gives mainnet the testnet's delays.
@inline_ref
fun onTestnet(): bool {
    val param = blockchain.configParam(19);
    return (param != null) && (param!.beginParse().loadInt(32) == -3);
}

/// The shortest hold: 3 days, the testnet 5 minutes.
fun minHold(): int {
    return onTestnet() ? 300 : 259200;
}

/// Notices are counted per hour, on the testnet per minute.
fun noticeBucket(): int {
    return onTestnet() ? 60 : 3600;
}

/// 8 days — longer than the longest hold and a bucket; the testnet 1 hour.
fun upgradeDelay(): int {
    return onTestnet() ? 3600 : 691200;
}

struct TemplateTail {
    treasury: address
    welsentBps: uint16               // cap of Welsent's fee
    platform: address?               // null — none
    platformBps: uint16              // exactly this share of every release
    maxGasPerRelease: coins          // cap of one release's gas surcharge, in the asset's units
    holdPeriod: uint32               // seconds from a notice to the release by anyone
    ext: uint256                     // 0; a later version may put the hash of an extension here
}

/// What a merchant signs once per asset (the cell's hash): where their releases go and at most at what price.
struct Template {
    version: uint8                   // 1
    mode: uint8                      // 0 BATCH — many payments, 1 INSTANT — one
    minter: address?                 // the jetton's minter; null — TON
    merchant: address
    authority: uint256               // who signs refunds: keccak256(abi.encode(uint8 scheme, bytes key)); 0 — nobody
    maxGasPerRefund: coins           // cap of the network fee kept from one refund (no room for it in the tail)
    tail: Cell<TemplateTail>
}

/// The receiver's address commits to this cell's hash.
struct Terms {
    template: Cell<Template>
    index: uint256                   // BATCH: the receiver's number; INSTANT: the payment id
    refundTo: address?               // INSTANT only: the payer, when known
}

/// The receiver's address is the hash of the initial state (version 0, no state) and of merchant_receiver_start.tolk.
struct ReceiverStorage {
    escrow: address
    termsHash: uint256
    version: uint16                  // of the receiver's code; 0 — none yet
    state: Cell<ReceiverState>?      // null — never called
}

/// The terms' asset at this receiver. Free — what is on the balance beyond `frozen` and `owedTotal`.
struct Account {
    out: coins                       // everything that has left or was frozen or owed, ever
    frozen: coins
    cleared: coins                   // the part of `frozen` the admins released and nobody has paid out yet
    owedTotal: coins
    refundGas: coins                 // the network fees `RefundPayer` has taken so far
    seq: uint32                      // movements of money so far
    notices: map<uint32, coins>      // by bucket: everything that had arrived by then; both grow
    owed: map<address, coins>        // parts the receiver's own jetton wallet refused to send
}

/// An operation that waits for the jetton wallets' addresses, for the proof of the balance, or for the merchant's wallet to
/// say that it took the merchant's part.
struct Pending {
    kind: uint8
    startedAt: uint32
    stage: uint2                     // 0 — the proof, 1 — the minter, 2 — the merchant's wallet
    amount: coins
    welsentFee: coins                // in stage 2 — the platform's part, not sent yet
    gasSurcharge: coins              // of a refund — its network fee; in stage 2 — the treasury's part, not sent yet
    budget: coins                    // the caller's TON kept for the transfers
    queryId: uint64
    excessesTo: address
    close: bool
    refund: Cell<PendingRefund>?
}

struct PendingRefund {
    to: address
    usedKey: uint256                 // validUntil ‖ the digest's low 224 bits; 0 — no signature
}

struct ReceiverState {
    terms: Cell<Terms>
    jettonWallet: address?           // the receiver's own wallet of the terms' jetton, as its minter said
    merchantWallet: address?         // the merchant's wallet of that jetton, as the minter said
    lastRefundTo: address?           // whom a bounced refund is owed to
    counter: uint32                  // of operations, in the jetton transfers' query ids
    reserve: coins                   // TON kept for storage, not the payers'
    account: Cell<Account>
    pending: Cell<Pending>?
    usedRefunds: map<uint256, bool>  // by PendingRefund.usedKey, the earliest to expire first
}

// ---- What a receiver does: the `action` cell of the escrow's messages ----

/// The operator: `amount` to the platform (its exact share), the treasury (the fee and the surcharge) and the merchant.
/// `seq` is the number of movements so far: a call sent twice moves money once. `close`: the receiver keeps no TON.
/// A jetton's shares leave only after the merchant's wallet took the merchant's part.
struct (0x57e1e301) Release {
    seq: uint32
    amount: coins
    welsentFee: coins
    gasSurcharge: coins
    close: bool
}

/// The operator: `amount` less `gas` back to the payer bound in the terms, `gas` — the network fee — to the treasury.
struct (0x57e1e302) RefundPayer {
    seq: uint32
    amount: coins
    gas: coins
    close: bool
}

/// The operator: to the address, for the amount and less the network fee the merchant's key signed.
struct (0x57e1e303) RefundSigned {
    to: address
    amount: coins
    gas: coins
    refundId: uint256
    validUntil: uint32
    close: bool
    proof: Cell<RefundProof>
}

/// The operator: TON (null) or another jetton sent here by mistake — whole, to the merchant or the bound payer.
struct (0x57e1e304) SendOther {
    seq: uint32
    jettonWallet: address?
    amount: coins
    toPayer: bool
}

/// Anyone: records that `amount` is free here now; `holdPeriod` later anyone may release it.
struct (0x57e1e305) GiveNotice {
    amount: coins
}

/// Anyone: what the latest due notice covers and has not left yet.
struct (0x57e1e306) ReleaseNoticed {
}

/// Anyone: a part that could not be sent.
struct (0x57e1e307) PayOwed {
    recipient: address
}

/// Anyone: frozen money the admins released, to the merchant with the usual shares.
struct (0x57e1e308) ReleaseCleared {
    amount: coins
}

/// Anyone: learns the jetton wallets' addresses ahead.
struct (0x57e1e309) PrepareWallet {
}

/// The admins.
struct (0x57e1e30a) Freeze {
    amount: coins
    reasonHash: uint256
}

/// The admins: `amount` of the frozen money may go to the merchant (ReleaseCleared). At once, without a proof.
struct (0x57e1e30b) ReleaseFrozen {
    amount: coins
    reasonHash: uint256
}

/// The admins: takes back `amount` of a freeze, also of one that named more than there was (and of what ReleaseFrozen
/// cleared of it). The money is free again, under the notices it had.
struct (0x57e1e30c) Unfreeze {
    amount: coins
    reasonHash: uint256
}

type ReceiverAction = Release | RefundPayer | RefundSigned | SendOther | GiveNotice | ReleaseNoticed | PayOwed | ReleaseCleared
    | PrepareWallet | Freeze | ReleaseFrozen | Unfreeze

/// A key and its signature. Scheme 1 — a P-256 Passkey.
struct KeySignature {
    scheme: uint8
    key: P256Key
    webauthn: Cell<AdminWebAuthn>
}

/// The authority itself (`authority` null), or a key with the authority's certificate valid until `certifiedUntil`.
struct RefundProof {
    signer: Cell<KeySignature>
    certifiedUntil: uint32
    authority: Cell<KeySignature>?
}

// ---- The escrow → a receiver ----

struct (0x57e1e201) ReceiverCall {
    queryId: uint64
    version: uint16
    role: uint8                      // who the escrow found behind the call
    chainId: uint32
    excessesTo: address
    terms: Cell<Terms>
    action: cell
}

struct (0x57e1e202) ReceiverUpgrade {
    queryId: uint64
    version: uint16
    excessesTo: address
    code: cell
}

/// A receiver → whoever called: the operation ended (0) or was refused, with the rest of its value.
struct (0x57e1e203) Finished {
    queryId: uint64
    code: uint16
    seq: uint32
}

// ---- → the escrow ----

struct (0x57e1e101) CallByOperator {
    queryId: uint64
    withCode: bool                   // the receiver has no code yet or an earlier one: send it first
    terms: Cell<Terms>
    action: cell
}

struct (0x57e1e102) CallByAnyone {
    queryId: uint64
    withCode: bool
    terms: Cell<Terms>
    action: cell
}

struct (0x57e1e103) CallByAdmins {
    queryId: uint64
    terms: Cell<Terms>
    action: cell
    signatures: Cell<QuorumSignatures>
}

/// What the admins sign for a receiver.
struct (0x57e1ad22) AdminReceiverAction {
    termsHash: uint256
    action: cell
}

/// Anyone: the receiver takes the escrow's current receiver code.
struct (0x57e1e104) UpgradeReceiver {
    queryId: uint64
    termsHash: uint256
}

/// The admins name the operator, at once; null — none.
struct (0x57e1e105) SetOperator {
    queryId: uint64
    newOperator: address?
    signatures: Cell<QuorumSignatures>
}

struct (0x57e1ad23) SetOperatorAction {
    newOperator: address?
}

/// The owner or the operator itself, at once.
struct (0x57e1e106) DisableOperator {
    queryId: uint64
}

/// The admins (signed) or the owner (`signatures` null).
struct (0x57e1e107) ProposeAdmins {
    queryId: uint64
    admins: Cell<QuorumList>
    signatures: Cell<QuorumSignatures>?
}

struct (0x57e1e108) ApplyAdmins {
    queryId: uint64
    admins: Cell<QuorumList>
}

struct (0x57e1e109) CancelAdmins {
    queryId: uint64
    signatures: Cell<QuorumSignatures>?
}

struct (0x57e1e10a) SetOwner {
    queryId: uint64
    newOwner: address
}

struct (0x57e1e10b) AcceptOwner {
    queryId: uint64
}

struct (0x57e1e10c) CancelOwnerChange {
    queryId: uint64
}

/// New code of the escrow and (or) of the receivers; `nonce` makes every proposal's hash its own.
struct Upgrade {
    nonce: uint64
    escrowCode: cell?
    receiverCode: cell?
}

/// The owner; only the hash is stored, the message itself is the public announcement.
struct (0x57e1e10d) ProposeUpgrade {
    queryId: uint64
    upgrade: Cell<Upgrade>
}

/// Anyone, when due and for 7 days after that.
struct (0x57e1e10e) ApplyUpgrade {
    queryId: uint64
    upgrade: Cell<Upgrade>
}

/// The admins (signed) or the owner (`signatures` null).
struct (0x57e1e10f) CancelUpgrade {
    queryId: uint64
    signatures: Cell<QuorumSignatures>?
}

struct (0x57e1ad24) CancelUpgradeAction {
    upgradeHash: uint256
}

// ---- Terms ----

fun inBasechain(account: address): bool {
    val (workchain, _) = account.getWorkchainAndHash();
    return workchain == BASECHAIN;
}

/// Who is never a recipient: the jetton's minter and the escrow itself.
@inline_ref
fun isOwnOrMinter(template: Template, escrow: address, account: address): bool {
    return (account == escrow) || ((template.minter != null) && (account == template.minter!));
}

/// A refund never goes to a recipient of releases: that would be a release without its shares.
@inline_ref
fun refundable(template: Template, tail: TemplateTail, escrow: address, to: address): bool {
    return inBasechain(to) && (to != template.merchant) && (to != tail.treasury)
        && ((tail.platform == null) || (to != tail.platform!)) && !isOwnOrMinter(template, escrow, to);
}

@inline_ref
fun checkTerms(terms: Terms, escrow: address) {
    val t = terms.template.load();
    val tail = t.tail.load();
    assert ((t.version == 1) & (t.mode <= 1) & (tail.ext == 0)) throw ERR_INVALID_TERMS;
    assert (inBasechain(t.merchant) && inBasechain(tail.treasury) && (t.merchant != tail.treasury)) throw ERR_INVALID_TERMS;
    assert ((t.minter == null) || inBasechain(t.minter!)) throw ERR_INVALID_TERMS;
    assert (!isOwnOrMinter(t, escrow, t.merchant) && !isOwnOrMinter(t, escrow, tail.treasury)) throw ERR_INVALID_TERMS;
    if (tail.platform != null) {
        val platform = tail.platform!;
        assert (inBasechain(platform) && (platform != t.merchant) && (platform != tail.treasury)
            && !isOwnOrMinter(t, escrow, platform)) throw ERR_INVALID_TERMS;
    }
    assert ((tail.welsentBps <= MAX_WELSENT_BPS) & (tail.platformBps <= MAX_PLATFORM_BPS)) throw ERR_INVALID_SHARES;
    assert ((tail.platform == null) == (tail.platformBps == 0)) throw ERR_INVALID_SHARES;
    assert ((tail.holdPeriod >= minHold()) & (tail.holdPeriod <= MAX_HOLD)) throw ERR_INVALID_HOLD;
    if (terms.refundTo != null) {
        assert ((t.mode == 1) && refundable(t, tail, escrow, terms.refundTo!)) throw ERR_INVALID_REFUND_ADDRESS;
    }
}
