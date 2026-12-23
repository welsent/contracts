tolk 1.4.2

// A receiver of Welsent's escrow on TON (merchant_escrow.tolk; SECURITY-CRITICAL): the address payers send to. It obeys
// only the escrow, which says who is calling (`role`), and itself checks the terms, the caps and the merchant's signature.
//
// Accounting (one asset, the terms'): `out` — everything that has left or was set aside, ever; free — what is on the
// balance beyond `frozen` and `owedTotal`. A contract cannot know when money arrived, so a notice records the total that
// had arrived by then (`out` + free); `holdPeriod` later anyone releases it less what has left since.
//
// A jetton balance cannot be read, so it is proved: the receiver sends `amount` + `frozen` + `owedTotal` to itself; its
// jetton wallet refuses when there is less, and otherwise notifies it with itself as the initiator. Only then money is
// paid. One operation at a time: while a proof is on its way the money is away from the wallet. The wallet handles
// messages in order, so a bounce of an earlier transfer is always here before a later proof. The wallets' addresses come
// from the minter of the terms, once. An operation that gets no answer in 10 minutes gives way to the next one.
//
// A merchant whose wallet the issuer blocked sends the money back without a word. So the merchant's part goes first, and
// the platform and the treasury get theirs only when the merchant's wallet said it took it (its "excesses" message);
// without it they stay here, and no shares are ever charged on money that came back.
//
// TON the receiver holds: the payers' (the asset of terms without a minter, or sent by mistake), its storage `reserve`,
// and the `budget` of the waiting operation. A call pays for itself and gets the rest back.
import "admins"
import "merchant-escrow-types"
import "signing-window"

const MIN_STORAGE = ton("0.05")
const LEG_VALUE = ton("0.05")                // one jetton transfer
const LEGS_BUDGET = ton("0.17")              // three of them and the last message
const PROOF_VALUE = ton("0.14")
const PROOF_FORWARD = ton("0.07")            // what the notification comes back with: it pays the payout's compute
const SHARES_BUDGET = ton("0.12")            // what stays of it for the shares after the merchant's part
const LOOKUP_VALUE = ton("0.04")
const CALL_GAS = ton("0.05")
const PENDING_TTL = 600
const MAX_DELETED = 4                       // old notices and used refunds forgotten per call
const CLOSE_DUST = ton("0.01")               // the payers' TON a closing receiver may give away with its reserve
const BPS = 10000
const MAX_REFUND_VALIDITY = 2592000          // 30 days: used signatures are remembered until they expire
const MAX_CERTIFICATE = 31536000             // 365 days
const SCHEME_P256 = 1

const REFUND_TYPE = 0x650490abb5750a93ec691be6355210a4335839bfe63b93eae783f0190dab7690       // keccak256("Welsent.EscrowRefund.v2")
const CERTIFICATE_TYPE = 0x0b8ccb731ecc03bf28201b0cd1f5ca50f4f36a0ae0eb7660bcc2e6928f41ee05    // keccak256("Welsent.EscrowDelegate.v1")

// Pending.kind
const KIND_RELEASE = 1
const KIND_NOTICED = 2
const KIND_REFUND = 3
const KIND_NOTICE = 4
const KIND_OWED = 5
const KIND_CLEARED = 6
const KIND_PREPARE = 7
// Pending.stage
const STAGE_PROOF = 0
const STAGE_LOOKUP = 1
const STAGE_MERCHANT = 2
const PAYING = -1                            // from `execute`: the merchant's part left, the shares wait
// The low 3 bits of a jetton message's query id, above them the operation's number.
const LEG_PROOF = 0
const LEG_MERCHANT = 1
const LEG_PLATFORM = 2
const LEG_TREASURY = 3
const LEG_REFUND = 4
const LEG_LOOKUP = 5
const LEG_OTHER = 6
const LEG_LOOKUP_MERCHANT = 7

struct (0x0f8a7ea5) AskToTransfer {
    queryId: uint64
    jettonAmount: coins
    transferRecipient: address
    sendExcessesTo: address?
    customPayload: cell?
    forwardTonAmount: coins
    forwardPayload: RemainingBitsAndRefs
}

struct (0x7362d09c) TransferNotification {
    queryId: uint64
    jettonAmount: coins
    transferInitiator: address?
    forwardPayload: RemainingBitsAndRefs
}

struct (0x2c76b973) RequestWalletAddress {
    queryId: uint64
    ownerAddress: address
    includeOwnerAddress: bool
}

struct (0xd1735400) ResponseWalletAddress {
    queryId: uint64
    jettonWalletAddress: address?
    ownerAddress: Cell<address>?
}

struct (0xd53276db) ReturnExcessesBack {
    queryId: uint64
}

type ReceiverMessage = ReceiverCall | ReceiverUpgrade | TransferNotification | ResponseWalletAddress | ReturnExcessesBack

@pure
fun keccak2(a: slice, b: slice): uint256
    asm "2 PUSHINT" "HASHEXT_KECCAK256";

@pure
fun keccak4(a: slice, b: slice, c: slice, d: slice): uint256
    asm "4 PUSHINT" "HASHEXT_KECCAK256";

fun ReceiverStorage.load() {
    return ReceiverStorage.fromCell(contract.getData());
}

@inline_ref
fun save(storage: ReceiverStorage, state: ReceiverState) {
    var next = storage;
    next.state = state.toCell();
    contract.setData(next.toCell());
}

fun freeOf(account: Account, balance: coins): coins {
    val kept = account.frozen + account.owedTotal;
    return balance > kept ? balance - kept : 0;
}

/// The payers' TON before this message: not its value, not the storage reserve, not a waiting operation's budget.
@inline_ref
fun payersTon(state: ReceiverState, messageValue: coins): coins {
    val budget: coins = state.pending == null ? 0 as coins : state.pending!.load().budget;
    val own = messageValue + state.reserve + budget;
    val balance = contract.getOriginalBalance();
    return balance > own ? balance - own : 0;
}

/// Ends a call: the state is saved, `keep` (the payers' TON and a waiting budget) and the storage reserve stay, the rest
/// of the value returns with the result.
fun finish(storage: ReceiverStorage, state: ReceiverState, keep: coins, close: bool, excessesTo: address, queryId: uint64, code: uint16) {
    var next = state;
    next.reserve = close ? 0 : MIN_STORAGE;
    save(storage, next);
    if (!close) {
        reserveToncoinsOnBalance(keep + MIN_STORAGE, RESERVE_MODE_AT_MOST);
    }
    createMessage({
        bounce: BounceMode.NoBounce, value: 0, dest: excessesTo,
        body: Finished { queryId, code, seq: next.account.load().seq },
    }).send(SEND_MODE_CARRY_ALL_BALANCE + SEND_MODE_IGNORE_ERRORS);
}

/// The call ends, its operation waits: the state is saved, the budget stays, the rest of the value returns.
fun park(storage: ReceiverStorage, state: ReceiverState, op: Pending, payers: coins) {
    var next = state;
    next.pending = op.toCell();
    next.reserve = MIN_STORAGE;
    save(storage, next);
    reserveToncoinsOnBalance(payers + op.budget + MIN_STORAGE, RESERVE_MODE_AT_MOST);
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: op.excessesTo }).send(SEND_MODE_CARRY_ALL_BALANCE + SEND_MODE_IGNORE_ERRORS);
}

/// An operation without an answer in 10 minutes is over: its budget goes back, the shares that never left are free again.
fun dropExpired(mutate state: ReceiverState) {
    if (state.pending == null) {
        return;
    }
    val old = state.pending!.load();
    if (blockchain.now() < old.startedAt + PENDING_TTL) {
        return;
    }
    if (old.stage == STAGE_MERCHANT) {
        var account = state.account.load();
        account.out -= old.welsentFee + old.gasSurcharge;
        state.account = account.toCell();
    }
    createMessage({ bounce: BounceMode.NoBounce, value: old.budget, dest: old.excessesTo }).send(SEND_MODE_PAY_FEES_SEPARATELY);
    state.pending = null;
}

fun askWallet(minter: address, number: uint32, leg: int, holder: address) {
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: LOOKUP_VALUE,
        dest: minter,
        body: RequestWalletAddress { queryId: (number << 3) | leg, ownerAddress: holder, includeOwnerAddress: false },
    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
}

fun sendJettons(jettonWallet: address, number: uint32, leg: int, to: address, amount: coins, value: coins, forward: coins, excessesTo: address) {
    if (amount == 0) {
        return;
    }
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value,
        dest: jettonWallet,
        body: AskToTransfer {
            queryId: (number << 3) | leg,
            jettonAmount: amount,
            transferRecipient: to,
            sendExcessesTo: excessesTo,
            customPayload: null,
            forwardTonAmount: forward,
            forwardPayload: beginCell().storeBool(false).endCell().beginParse(),
        },
    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
}

/// One part of a payout, in the terms' asset.
fun payPart(state: ReceiverState, leg: int, to: address, amount: coins, excessesTo: address) {
    if (amount == 0) {
        return;
    }
    if (state.jettonWallet == null) {
        createMessage({ bounce: BounceMode.NoBounce, value: amount, dest: to }).send(SEND_MODE_PAY_FEES_SEPARATELY);
        return;
    }
    sendJettons(state.jettonWallet!, state.counter, leg, to, amount, LEG_VALUE, 0, excessesTo);
}

/// The platform and the treasury.
@inline_ref
fun payShares(state: ReceiverState, template: Template, toPlatform: coins, toTreasury: coins, excessesTo: address) {
    val tail = template.tail.load();
    if (tail.platform != null) {
        payPart(state, LEG_PLATFORM, tail.platform!, toPlatform, excessesTo);
    }
    payPart(state, LEG_TREASURY, tail.treasury, toTreasury, excessesTo);
}

/// The merchant first, then the platform's exact share and the treasury (the fee and the surcharge): TON at once, a jetton
/// when the merchant's wallet answers here (PAYING; `op` keeps the parts).
@inline_ref
fun paySplit(state: ReceiverState, template: Template, mutate op: Pending, amount: coins, welsentFee: coins): int {
    val share = mulDivFloor(amount, template.tail.load().platformBps, BPS);
    val toTreasury = welsentFee + op.gasSurcharge;
    val toMerchant = amount - share - toTreasury;
    if (state.jettonWallet == null) {
        payPart(state, LEG_MERCHANT, template.merchant, toMerchant, op.excessesTo);
        payShares(state, template, share, toTreasury, op.excessesTo);
        return 0;
    }
    payPart(state, LEG_MERCHANT, template.merchant, toMerchant, contract.getAddress());
    op.amount = amount;
    op.welsentFee = share;
    op.gasSurcharge = toTreasury;
    return PAYING;
}

/// The latest notice that is due: everything that had arrived by it (0 — none). The earlier ones cover less and are
/// deleted, a few per call: their number is not limited by the gas of one call.
fun dueNotice(notices: map<uint32, coins>, holdPeriod: uint32): (map<uint32, coins>, coins) {
    var kept = notices;
    val bucket = (blockchain.now() - holdPeriod) / noticeBucket() - 1;
    val due = kept.findKeyLessOrEqual(bucket as uint32);
    if (!due.isFound) {
        return (kept, 0);
    }
    var deleted = 0;
    while (deleted < MAX_DELETED) {
        val first = kept.findFirst();
        if (first.getKey() >= due.getKey()) {
            deleted = MAX_DELETED;
        } else {
            kept.delete(first.getKey());
            deleted += 1;
        }
    }
    return (kept, due.loadValue());
}

/// `balance` of the terms' asset is here for certain: does the operation or says why not. Returns what left and the code.
fun execute(mutate state: ReceiverState, terms: Terms, mutate op: Pending, balance: coins): (coins, int) {
    val template = terms.template.load();
    var account = state.account.load();
    val free = freeOf(account, balance);
    var paid: coins = 0;

    if (op.kind == KIND_PREPARE) {
        return (0, 0);
    }
    if (op.kind == KIND_NOTICE) {
        if (free == 0) {
            return (0, REFUSED_AMOUNT);
        }
        val tail = template.tail.load();
        var (notices, _) = dueNotice(account.notices, tail.holdPeriod);
        val arrived = account.out + free;
        val latest = notices.findLast();
        if (latest.isFound) {
            if (latest.loadValue() >= arrived) {
                return (0, REFUSED_NOTHING_NEW);
            }
        }
        notices.set(blockchain.now() / noticeBucket(), arrived);
        account.notices = notices;
        state.account = account.toCell();
        return (0, 0);
    }
    if (op.kind == KIND_OWED) {
        val to = op.refund!.load().to;
        val debt = account.owed.get(to);
        if (!debt.isFound | (balance < account.owedTotal)) {
            return (0, REFUSED_AMOUNT);
        }
        paid = debt.loadValue();
        account.owed.delete(to);
        account.owedTotal -= paid;
        state.account = account.toCell();
        state.lastRefundTo = to;
        payPart(state, LEG_REFUND, to, paid, op.excessesTo);
        return (paid, 0);
    }
    if (op.kind == KIND_CLEARED) {
        if ((op.amount == 0) | (op.amount > account.cleared) | (balance < op.amount + account.owedTotal)) {
            return (0, REFUSED_AMOUNT);
        }
        paid = op.amount;
        account.cleared -= paid;
        account.frozen -= paid;
        account.seq += 1;
        state.account = account.toCell();
        return (paid, paySplit(state, template, mutate op, paid, mulDivFloor(paid, template.tail.load().welsentBps, BPS)));
    }

    paid = op.amount;
    var welsentFee = op.welsentFee;
    var toPayer = op.kind == KIND_REFUND;
    if (op.kind == KIND_NOTICED) {
        // Counted again: a freeze may have come while the proof was on its way.
        val tail = template.tail.load();
        val (notices, arrived) = dueNotice(account.notices, tail.holdPeriod);
        account.notices = notices;
        paid = arrived > account.out ? arrived - account.out : 0;
        paid = min(paid, free);
        welsentFee = mulDivFloor(paid, tail.welsentBps, BPS);
        toPayer = terms.refundTo != null;
    }
    if ((paid == 0) | (paid > free)) {
        return (0, REFUSED_AMOUNT);
    }
    account.out += paid;
    account.seq += 1;
    if ((op.kind == KIND_REFUND) & (op.refund == null)) {
        account.refundGas += op.gasSurcharge;
    }
    state.account = account.toCell();
    if (!toPayer) {
        return (paid, paySplit(state, template, mutate op, paid, welsentFee));
    }
    var to = terms.refundTo;
    if (op.refund != null) {
        val refund = op.refund!.load();
        to = refund.to;
        if (refund.usedKey != 0) {
            state.usedRefunds.set(refund.usedKey, true);
        }
    }
    state.lastRefundTo = to;
    // The network fee; 0 for a notice: whoever released by it paid the network.
    payPart(state, LEG_REFUND, to!, paid - op.gasSurcharge, op.excessesTo);
    payPart(state, LEG_TREASURY, template.tail.load().treasury, op.gasSurcharge, op.excessesTo);
    return (paid, 0);
}

/// Sends the balance proof of a waiting operation.
fun sendProof(state: ReceiverState, op: Pending) {
    val account = state.account.load();
    var proved = op.amount + account.owedTotal;
    if ((op.kind != KIND_OWED) & (op.kind != KIND_CLEARED)) {
        proved += account.frozen;
    }
    sendJettons(state.jettonWallet!, state.counter, LEG_PROOF, contract.getAddress(), proved, PROOF_VALUE, PROOF_FORWARD, op.excessesTo);
}

/// Starts an operation: TON is paid at once, a jetton after the proof (and the lookup of the jetton wallets).
fun start(storage: ReceiverStorage, state: ReceiverState, terms: Terms, op: Pending, messageValue: coins, payers: coins) {
    var next = state;
    val template = terms.template.load();
    if (template.minter == null) {
        var now = op;
        val (paid, code) = execute(mutate next, terms, mutate now, payers);
        val account = next.account.load();
        val close = op.close & (code == 0) & (payers - paid <= CLOSE_DUST) & (account.frozen + account.owedTotal == 0);
        finish(storage, next, payers - paid, close, op.excessesTo, op.queryId, code);
        return;
    }
    val keep = next.pending == null ? payers : payers + next.pending!.load().budget;
    if (((op.amount == 0) & (op.kind != KIND_OWED) & (op.kind != KIND_PREPARE)) | (op.amount > MAX_AMOUNT)) {
        finish(storage, next, keep, false, op.excessesTo, op.queryId, REFUSED_AMOUNT);
        return;
    }
    if (next.pending != null) {
        finish(storage, next, keep, false, op.excessesTo, op.queryId, REFUSED_BUSY);
        return;
    }
    next.counter += 1;
    var waiting = op;
    waiting.startedAt = blockchain.now();
    if ((next.jettonWallet == null) | (next.merchantWallet == null)) {
        assert (messageValue >= 2 * LOOKUP_VALUE + PROOF_VALUE + LEGS_BUDGET + CALL_GAS + MIN_STORAGE) throw ERR_LOW_VALUE;
        waiting.stage = STAGE_LOOKUP;
        waiting.budget = PROOF_VALUE + LEGS_BUDGET;
        if (next.jettonWallet == null) {
            askWallet(template.minter!, next.counter, LEG_LOOKUP, contract.getAddress());
        }
        if (next.merchantWallet == null) {
            askWallet(template.minter!, next.counter, LEG_LOOKUP_MERCHANT, template.merchant);
        }
    } else {
        if (op.kind == KIND_PREPARE) {
            finish(storage, next, payers, false, op.excessesTo, op.queryId, 0);
            return;
        }
        assert (messageValue >= PROOF_VALUE + LEGS_BUDGET + CALL_GAS + MIN_STORAGE) throw ERR_LOW_VALUE;
        waiting.budget = LEGS_BUDGET;
        sendProof(next, waiting);
    }
    park(storage, next, waiting, payers);
}

/// keccak256(abi.encode(uint8 scheme, bytes key)) of a P-256 key, as in the EVM escrow.
@inline_ref
fun keyHashOf(signature: KeySignature): uint256 {
    return keccak2(
        beginCell().storeUint(signature.scheme, 256).storeUint(64, 256).storeUint(64, 256).endCell().beginParse(),
        beginCell().storeUint(signature.key.x, 256).storeUint(signature.key.y, 256).endCell().beginParse()
    );
}

fun accountId(account: address): uint256 {
    val (_, hash) = account.getWorkchainAndHash();
    return hash;
}

fun checkSignature(signature: KeySignature, digest: uint256, inWindow: bool, chainId: uint32) {
    assert (signature.scheme == SCHEME_P256) throw ERR_UNKNOWN_SCHEME;
    val webauthn = signature.webauthn.load();
    verifyWebAuthn(signature.key, digest, webauthn);
    if (inWindow) {
        assert (signedInWindow(chainId, webauthn)) throw ERR_NOT_IN_WINDOW;
    }
}

/// The template's authority signed this refund in the signing window, or a key it certified there signed it.
fun checkRefundProof(escrow: address, chainId: uint32, templateHash: uint256, authority: uint256, digest: uint256, proof: RefundProof) {
    val signer = proof.signer.load();
    val signerHash = keyHashOf(signer);
    if (proof.authority == null) {
        assert ((authority != 0) & (signerHash == authority)) throw ERR_NOT_THE_AUTHORITY;
        checkSignature(signer, digest, true, chainId);
        return;
    }
    val issuer = proof.authority!.load();
    assert ((authority != 0) & (keyHashOf(issuer) == authority)) throw ERR_NOT_THE_AUTHORITY;
    assert (blockchain.now() <= proof.certifiedUntil) throw ERR_CERTIFICATE_EXPIRED;
    assert (proof.certifiedUntil <= blockchain.now() + MAX_CERTIFICATE) throw ERR_CERTIFICATE_TOO_LONG;
    val certificate = keccak2(
        beginCell().storeUint(CERTIFICATE_TYPE, 256).storeUint(chainId, 256).storeUint(accountId(escrow), 256).endCell().beginParse(),
        beginCell().storeUint(templateHash, 256).storeUint(signerHash, 256).storeUint(proof.certifiedUntil, 256).endCell().beginParse()
    );
    checkSignature(issuer, certificate, true, chainId);
    // A server key signs without a window.
    checkSignature(signer, digest, false, chainId);
}

/// `gas` — the network fee of one refund, or of all the operator's refunds together (see `RefundPayer`).
fun checkRefundGas(template: Template, amount: coins, gas: coins) {
    assert ((gas <= template.maxGasPerRefund) & (gas <= mulDivFloor(amount, MAX_GAS_BPS, BPS))) throw ERR_REFUND_GAS_CAP;
}

/// The terms are this receiver's; a first call checks and stores them.
fun stateOf(storage: ReceiverStorage, terms: Cell<Terms>): ReceiverState {
    assert (terms.hash() == storage.termsHash) throw ERR_WRONG_TERMS;
    if (storage.state != null) {
        return storage.state!.load();
    }
    checkTerms(terms.load(), storage.escrow);
    val account: Account = {
        out: 0, frozen: 0, cleared: 0, owedTotal: 0, refundGas: 0, seq: 0, notices: createEmptyMap(), owed: createEmptyMap(),
    };
    return {
        terms, jettonWallet: null, merchantWallet: null, lastRefundTo: null, counter: 0, reserve: 0, account: account.toCell(), pending: null,
        usedRefunds: createEmptyMap(),
    };
}

fun operation(kind: uint8, amount: coins, msg: ReceiverCall): Pending {
    return {
        kind, startedAt: 0, stage: STAGE_PROOF, amount, welsentFee: 0, gasSurcharge: 0, budget: 0,
        queryId: msg.queryId, excessesTo: msg.excessesTo, close: false, refund: null,
    };
}

fun onCall(sender: address, messageValue: coins, msg: ReceiverCall) {
    val storage = ReceiverStorage.load();
    assert (sender == storage.escrow) throw ERR_ONLY_ESCROW;
    assert (msg.version == storage.version) throw ERR_VERSION;
    // Every call pays for itself and fills the storage reserve, so the payers' TON never does.
    assert (messageValue >= CALL_GAS + MIN_STORAGE) throw ERR_LOW_VALUE;
    var state = stateOf(storage, msg.terms);
    val payers = payersTon(state, messageValue);
    dropExpired(mutate state);
    val terms = msg.terms.load();
    val template = terms.template.load();
    val tail = template.tail.load();
    var account = state.account.load();
    // What stays besides the storage reserve when a call ends here.
    val keep = payers + (state.pending == null ? 0 as coins : state.pending!.load().budget);
    val action = ReceiverAction.fromCell(msg.action);
    match (action) {
        Release => {
            assert (msg.role == ROLE_OPERATOR) throw ERR_ROLE;
            assert (action.welsentFee <= mulDivFloor(action.amount, tail.welsentBps, BPS)) throw ERR_FEE_CAP;
            assert ((action.gasSurcharge <= tail.maxGasPerRelease) & (action.gasSurcharge <= mulDivFloor(action.amount, MAX_GAS_BPS, BPS))) throw ERR_GAS_CAP;
            if (action.seq != account.seq) {
                finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_SEQ);
                return;
            }
            var op = operation(KIND_RELEASE, action.amount, msg);
            op.welsentFee = action.welsentFee;
            op.gasSurcharge = action.gasSurcharge;
            op.close = action.close;
            start(storage, state, terms, op, messageValue, payers);
        }
        RefundPayer => {
            assert (msg.role == ROLE_OPERATOR) throw ERR_ROLE;
            assert (terms.refundTo != null) throw ERR_NO_BOUND_PAYER;
            if (action.seq != account.seq) {
                finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_SEQ);
                return;
            }
            // A payer's wallet that refuses sends the money back without a word, and the refund can be repeated: all the
            // fees together stay within the caps of one refund, or the payment would go to the treasury bit by bit.
            if (action.gas != 0) {
                checkRefundGas(template, action.amount, account.refundGas + action.gas);
            }
            var op = operation(KIND_REFUND, action.amount, msg);
            op.gasSurcharge = action.gas;
            op.close = action.close;
            start(storage, state, terms, op, messageValue, payers);
        }
        RefundSigned => {
            assert (msg.role == ROLE_OPERATOR) throw ERR_ROLE;
            assert (refundable(template, tail, storage.escrow, action.to) && (action.to != contract.getAddress())
                && ((terms.refundTo == null) || (action.to == terms.refundTo!))) throw ERR_INVALID_REFUND_ADDRESS;
            assert (blockchain.now() <= action.validUntil) throw ERR_REFUND_EXPIRED;
            assert (action.validUntil <= blockchain.now() + MAX_REFUND_VALIDITY) throw ERR_REFUND_TOO_LONG;
            checkRefundGas(template, action.amount, action.gas);
            val digest = keccak4(
                beginCell().storeUint(REFUND_TYPE, 256).storeUint(msg.chainId, 256).storeUint(accountId(storage.escrow), 256).endCell().beginParse(),
                beginCell().storeUint(accountId(contract.getAddress()), 256)
                    .storeUint(template.minter == null ? 0 : accountId(template.minter!), 256).storeUint(accountId(action.to), 256).endCell().beginParse(),
                beginCell().storeUint(action.amount, 256).storeUint(action.gas, 256).endCell().beginParse(),
                beginCell().storeUint(action.refundId, 256).storeUint(action.validUntil, 256).endCell().beginParse()
            );
            // Expired signatures cannot run again: forget a few of them.
            var forgotten = 0;
            var oldest = state.usedRefunds.findFirst();
            while (oldest.isFound & (forgotten < MAX_DELETED)) {
                if ((oldest.getKey() >> 224) >= blockchain.now()) {
                    forgotten = MAX_DELETED;
                } else {
                    state.usedRefunds.delete(oldest.getKey());
                    forgotten += 1;
                    oldest = state.usedRefunds.findFirst();
                }
            }
            val usedKey: uint256 = (action.validUntil << 224) | (digest & ((1 << 224) - 1));
            assert (!state.usedRefunds.exists(usedKey)) throw ERR_REFUND_USED;
            checkRefundProof(storage.escrow, msg.chainId, terms.template.hash(), template.authority, digest, action.proof.load());
            var op = operation(KIND_REFUND, action.amount, msg);
            op.gasSurcharge = action.gas;
            op.close = action.close;
            op.refund = PendingRefund { to: action.to, usedKey }.toCell();
            start(storage, state, terms, op, messageValue, payers);
        }
        SendOther => {
            assert (msg.role == ROLE_OPERATOR) throw ERR_ROLE;
            assert (!action.toPayer || (terms.refundTo != null)) throw ERR_NO_BOUND_PAYER;
            assert (messageValue >= LEG_VALUE + CALL_GAS + MIN_STORAGE) throw ERR_LOW_VALUE;
            if (action.seq != account.seq) {
                finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_SEQ);
                return;
            }
            account.seq += 1;
            val to = action.toPayer ? terms.refundTo! : template.merchant;
            if (action.jettonWallet == null) {
                assert (template.minter != null) throw ERR_OTHER_ASSET;
                if ((action.amount == 0) | (action.amount > payers)) {
                    finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_AMOUNT);
                    return;
                }
                state.account = account.toCell();
                createMessage({ bounce: BounceMode.NoBounce, value: action.amount, dest: to }).send(SEND_MODE_PAY_FEES_SEPARATELY);
                finish(storage, state, keep - action.amount, false, msg.excessesTo, msg.queryId, 0);
                return;
            }
            // Never the wallet of the terms' own jetton: that would pass the shares and the freeze.
            assert ((template.minter == null) || ((state.jettonWallet != null) && (state.jettonWallet! != action.jettonWallet!))) throw ERR_OTHER_ASSET;
            state.account = account.toCell();
            sendJettons(action.jettonWallet!, 0, LEG_OTHER, to, action.amount, LEG_VALUE, 0, msg.excessesTo);
            finish(storage, state, keep, false, msg.excessesTo, msg.queryId, 0);
        }
        GiveNotice => {
            start(storage, state, terms, operation(KIND_NOTICE, action.amount, msg), messageValue, payers);
        }
        ReleaseNoticed => {
            val (_, arrived) = dueNotice(account.notices, tail.holdPeriod);
            if (arrived <= account.out) {
                finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_NOT_DUE);
                return;
            }
            start(storage, state, terms, operation(KIND_NOTICED, arrived - account.out, msg), messageValue, payers);
        }
        PayOwed => {
            if (!account.owed.exists(action.recipient)) {
                finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_AMOUNT);
                return;
            }
            var op = operation(KIND_OWED, 0, msg);
            op.refund = PendingRefund { to: action.recipient, usedKey: 0 }.toCell();
            start(storage, state, terms, op, messageValue, payers);
        }
        ReleaseCleared => {
            if ((action.amount == 0) | (action.amount > account.cleared)) {
                finish(storage, state, keep, false, msg.excessesTo, msg.queryId, REFUSED_AMOUNT);
                return;
            }
            start(storage, state, terms, operation(KIND_CLEARED, action.amount, msg), messageValue, payers);
        }
        PrepareWallet => {
            start(storage, state, terms, operation(KIND_PREPARE, 0, msg), messageValue, payers);
        }
        Freeze => {
            // At once and without a proof, also while an operation waits: its proof is compared with the new `frozen`.
            assert (msg.role == ROLE_ADMINS) throw ERR_ROLE;
            assert ((action.amount > 0) & (account.frozen + action.amount <= MAX_AMOUNT)) throw ERR_INVALID_AMOUNT;
            account.frozen += action.amount;
            account.out += action.amount;
            state.account = account.toCell();
            finish(storage, state, keep, false, msg.excessesTo, msg.queryId, 0);
        }
        ReleaseFrozen => {
            assert (msg.role == ROLE_ADMINS) throw ERR_ROLE;
            assert ((action.amount > 0) & (account.cleared + action.amount <= account.frozen)) throw ERR_NOT_FROZEN;
            account.cleared += action.amount;
            state.account = account.toCell();
            finish(storage, state, keep, false, msg.excessesTo, msg.queryId, 0);
        }
        Unfreeze => {
            assert (msg.role == ROLE_ADMINS) throw ERR_ROLE;
            assert ((action.amount > 0) & (action.amount <= account.frozen)) throw ERR_NOT_FROZEN;
            account.frozen -= action.amount;
            account.out -= action.amount;
            account.cleared = min(account.cleared, account.frozen);
            state.account = account.toCell();
            finish(storage, state, keep, false, msg.excessesTo, msg.queryId, 0);
        }
    }
}

/// The waiting operation ends: `balance` was proved (null — refused).
fun complete(storage: ReceiverStorage, state: ReceiverState, op: Pending, balance: coins?, messageValue: coins) {
    var next = state;
    val payers = payersTon(state, messageValue);
    next.pending = null;
    if (balance == null) {
        finish(storage, next, payers, false, op.excessesTo, op.queryId, REFUSED_PROOF);
        return;
    }
    var current = op;
    val (_, code) = execute(mutate next, next.terms.load(), mutate current, balance!);
    if (code == PAYING) {
        current.stage = STAGE_MERCHANT;
        current.startedAt = blockchain.now();
        current.budget = SHARES_BUDGET;
        park(storage, next, current, payers);
        return;
    }
    finish(storage, next, payers, closes(next, op, payers, code), op.excessesTo, op.queryId, code);
}

@inline_ref
fun closes(state: ReceiverState, op: Pending, payers: coins, code: int): bool {
    val account = state.account.load();
    return op.close & (code == 0) & (payers <= CLOSE_DUST) & (account.frozen + account.owedTotal == 0);
}

/// The merchant's wallet took the merchant's part: the shares leave.
fun completeRelease(storage: ReceiverStorage, state: ReceiverState, op: Pending, messageValue: coins) {
    var next = state;
    val payers = payersTon(state, messageValue);
    next.pending = null;
    payShares(next, next.terms.load().template.load(), op.welsentFee, op.gasSurcharge, op.excessesTo);
    finish(storage, next, payers, closes(next, op, payers, 0), op.excessesTo, op.queryId, 0);
}

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy ReceiverMessage.fromSlice(in.body);
    match (msg) {
        ReceiverCall => {
            onCall(in.senderAddress, in.valueCoins, ReceiverCall {
                queryId: msg.queryId, version: msg.version, role: msg.role, chainId: msg.chainId, excessesTo: msg.excessesTo,
                terms: msg.terms, action: msg.action,
            });
        }
        ReceiverUpgrade => {
            var storage = ReceiverStorage.load();
            assert (in.senderAddress == storage.escrow) throw ERR_ONLY_ESCROW;
            val pending = storage.state == null ? null : storage.state!.load().pending;
            // Not between a proof and its payout. A code that is not newer is ignored.
            val waits = (pending != null) && (blockchain.now() < pending!.load().startedAt + PENDING_TTL);
            if ((msg.version > storage.version) & !waits) {
                storage.version = msg.version;
                contract.setData(storage.toCell());
                contract.setCodePostponed(msg.code);
            }
            createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: msg.excessesTo }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE + SEND_MODE_IGNORE_ERRORS);
        }
        TransferNotification => {
            // Payers' transfers notify too: only the own wallet, the receiver itself as the initiator, the awaited number.
            val storage = ReceiverStorage.load();
            if (storage.state == null) {
                return;
            }
            val state = storage.state!.load();
            if ((state.pending == null) | (state.jettonWallet == null)) {
                return;
            }
            val op = state.pending!.load();
            if ((in.senderAddress != state.jettonWallet!) | (op.stage != STAGE_PROOF) | (msg.queryId != ((state.counter << 3) | LEG_PROOF))) {
                return;
            }
            if ((msg.transferInitiator == null) || (msg.transferInitiator! != contract.getAddress())) {
                return;
            }
            complete(storage, state, op, msg.jettonAmount, in.valueCoins);
        }
        ResponseWalletAddress => {
            val storage = ReceiverStorage.load();
            if (storage.state == null) {
                return;
            }
            var state = storage.state!.load();
            if (state.pending == null) {
                return;
            }
            var op = state.pending!.load();
            val minter = state.terms.load().template.load().minter;
            if ((op.stage != STAGE_LOOKUP) | (in.senderAddress != minter!) | ((msg.queryId >> 3) != state.counter) | (msg.jettonWalletAddress == null)) {
                return;
            }
            val payers = payersTon(state, in.valueCoins);
            if ((msg.queryId & 7) == LEG_LOOKUP) {
                state.jettonWallet = msg.jettonWalletAddress;
            } else if ((msg.queryId & 7) == LEG_LOOKUP_MERCHANT) {
                state.merchantWallet = msg.jettonWalletAddress;
            }
            if ((state.jettonWallet == null) | (state.merchantWallet == null)) {
                park(storage, state, op, payers);
                return;
            }
            if (op.kind == KIND_PREPARE) {
                complete(storage, state, op, 0, in.valueCoins);
                return;
            }
            op.stage = STAGE_PROOF;
            op.budget = LEGS_BUDGET;
            sendProof(state, op);
            park(storage, state, op, payers);
        }
        ReturnExcessesBack => {
            // Any wallet sends these; only the merchant's, about the awaited transfer, says that it was taken.
            val storage = ReceiverStorage.load();
            if (storage.state == null) {
                return;
            }
            val state = storage.state!.load();
            if ((state.pending == null) | (state.merchantWallet == null)) {
                return;
            }
            val op = state.pending!.load();
            if ((in.senderAddress != state.merchantWallet!) | (op.stage != STAGE_MERCHANT) | (msg.queryId != ((state.counter << 3) | LEG_MERCHANT))) {
                return;
            }
            completeRelease(storage, state, op, in.valueCoins);
        }
        else => {
            // Top-ups, a payer's TON.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    val storage = ReceiverStorage.load();
    if (storage.state == null) {
        return;
    }
    var state = storage.state!.load();
    in.bouncedBody.skipBouncedPrefix();
    val opcode = in.bouncedBody.loadUint(32);
    val queryId = in.bouncedBody.loadUint(64);
    val leg = queryId & 7;
    val template = state.terms.load().template.load();
    if ((opcode == 0x2c76b973) & (template.minter != null)) {
        // The minter does not answer such requests.
        if ((in.senderAddress == template.minter!) & (state.pending != null) & ((queryId >> 3) == state.counter)) {
            complete(storage, state, state.pending!.load(), null, in.valueCoins);
        }
        return;
    }
    if ((opcode != 0x0f8a7ea5) | (state.jettonWallet == null)) {
        return;
    }
    if (in.senderAddress != state.jettonWallet!) {
        return;
    }
    if (leg == LEG_PROOF) {
        if ((state.pending != null) & (queryId == (state.counter << 3))) {
            complete(storage, state, state.pending!.load(), null, in.valueCoins);
        }
        return;
    }
    if ((leg == LEG_MERCHANT) & (state.pending != null) & ((queryId >> 3) == state.counter)) {
        val op = state.pending!.load();
        if (op.stage == STAGE_MERCHANT) {
            // The own wallet refused the merchant's part: nothing left, everything is free again.
            var account = state.account.load();
            account.out -= op.amount;
            state.account = account.toCell();
            complete(storage, state, op, null, in.valueCoins);
            return;
        }
    }
    // The own wallet refused a part after the proof (the issuer locked it): it is still here and stays owed.
    val amount = in.bouncedBody.loadCoins();
    var to: address? = null;
    if (leg == LEG_MERCHANT) {
        to = template.merchant;
    } else if (leg == LEG_PLATFORM) {
        to = template.tail.load().platform;
    } else if (leg == LEG_TREASURY) {
        to = template.tail.load().treasury;
    } else if (leg == LEG_REFUND) {
        to = state.lastRefundTo;
    }
    if (to == null) {
        return;
    }
    var account = state.account.load();
    val earlier = account.owed.get(to!);
    account.owed.set(to!, earlier.isFound ? amount + earlier.loadValue() : amount);
    account.owedTotal += amount;
    state.account = account.toCell();
    save(storage, state);
}

/// out, frozen, cleared, owed, seq; whether an operation waits; the receiver's code version.
get fun receiverState(): (int, int, int, int, int, bool, int, int) {
    val storage = ReceiverStorage.load();
    if (storage.state == null) {
        return (0, 0, 0, 0, 0, false, storage.version, 0);
    }
    val state = storage.state!.load();
    val account = state.account.load();
    val waits = (state.pending != null) && (blockchain.now() < state.pending!.load().startedAt + PENDING_TTL);
    return (account.out, account.frozen, account.cleared, account.owedTotal, account.seq, waits, storage.version, account.refundGas);
}

get fun jettonWallet(): address? {
    val storage = ReceiverStorage.load();
    return storage.state == null ? null : storage.state!.load().jettonWallet;
}

get fun owedTo(recipient: address): int {
    val storage = ReceiverStorage.load();
    if (storage.state == null) {
        return 0;
    }
    val debt = storage.state!.load().account.load().owed.get(recipient);
    return debt.isFound ? debt.loadValue() : 0;
}

/// The notice of `bucket` (0 — none): everything that had arrived by it.
get fun noticeOf(bucket: int): int {
    val storage = ReceiverStorage.load();
    if (storage.state == null) {
        return 0;
    }
    val notice = storage.state!.load().account.load().notices.get(bucket);
    return notice.isFound ? notice.loadValue() : 0;
}

/// The payers' TON here: the asset of terms without a minter, otherwise sent by mistake.
get fun tonHeld(): int {
    val storage = ReceiverStorage.load();
    return storage.state == null ? contract.getOriginalBalance() : payersTon(storage.state!.load(), 0);
}
