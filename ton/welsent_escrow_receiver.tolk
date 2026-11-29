tolk 1.4.2

// One invoice payment's receiver of the Welsent escrow on TON (welsent_escrow.tolk; SECURITY-CRITICAL). It holds the
// payer's jettons (in its jetton wallets) or TON and moves them only on the escrow's call: a release — the fee to the
// treasury, the rest to the company; a refund — to the bound payer when the terms have one, its network fee (`fee`) to
// the treasury in the same call. The fees of all releases and refunds share the terms' cap (`maxFee`), only in the
// invoice's own asset (a jetton leg's fee on an invoice in TON, a RefundTon's fee on a jetton invoice — refused). Each operation
// id runs once; a jetton transfer's query id is the operation id's low 64 bits. TON the receiver holds is never spent
// on a call (a call returns only the rest of its own value): it can be refunded to the bound payer (RefundTon) or, for
// an invoice in TON (minter 0:000…0), released (ReleaseTon). With `close` a release or a refund ends by sending the
// receiver's whole balance to `excessesTo` — only when no more than MIN_STORAGE of its own TON would stay after the call
// (a payer's TON is never swept; otherwise the flag is ignored). The receiver is not destroyed: it stays with zero
// balance and keeps `used` and `feeTaken`, so a later call cannot start the fee cap over (audit R3-10). Its storage
// fee accrues as the account's debt, paid from the next message that reaches it; nothing of its own is kept.
import "escrow-types"

const JETTON_TRANSFER_VALUE = ton("0.05")
// What the receiver keeps for its storage at least; the rest of a call's value returns to `excessesTo`.
const MIN_STORAGE = ton("0.01")
// What a call must carry beyond its jetton transfers: its own compute, forwarding and the excess message.
const CALL_MARGIN = ton("0.03")

struct (0x0f8a7ea5) AskToTransfer {
    queryId: uint64
    jettonAmount: coins
    transferRecipient: address
    sendExcessesTo: address?
    customPayload: cell?
    forwardTonAmount: coins
    forwardPayload: RemainingBitsAndRefs
}

type ReceiverMessage = ReceiverRelease | ReceiverRefund | ReceiverRefundTon | ReceiverReleaseTon

fun ReceiverStorage.load() {
    return ReceiverStorage.fromCell(contract.getData())
}

fun transfer(jettonWallet: address, to: address, amount: coins, excessesTo: address, queryId: uint64) {
    if (amount == 0) {
        return;
    }
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: JETTON_TRANSFER_VALUE,
        dest: jettonWallet,
        body: AskToTransfer {
            queryId,
            jettonAmount: amount,
            transferRecipient: to,
            sendExcessesTo: excessesTo,
            customPayload: null,
            forwardTonAmount: 0,
            forwardPayload: beginCell().storeBool(false).endCell().beginParse(),
        },
    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
}

/// TON the receiver held before this call: anything a payer sent it (audit/INTERNAL_REVIEW.md TE-2). It is the payer's,
/// not the caller's: a call never spends it and returns only the rest of its own value.
fun heldBefore(callValue: coins): coins {
    val original = contract.getOriginalBalance();
    return original > callValue ? original - callValue : 0;
}

/// After the transfers: the receiver keeps what it held before the call (at least MIN_STORAGE for its storage), the
/// rest — what is left of the call's own value — returns to `excessesTo`. `keep` is exactly the receiver's own TON that
/// stays after this call: what it held before it (a jetton call), less the TON this call sends out of it (a TON refund
/// or release). With `close` nothing is kept — the whole balance goes to `excessesTo`, the receiver stays with zero
/// balance (not destroyed: its `feeTaken` and `used` must outlive the call) — but only when `keep` is at most
/// MIN_STORAGE, so a payer's TON is never swept; above it the flag is ignored (no refusal: the call itself runs), and
/// that TON can be refunded with RefundTon, which may close the receiver then.
fun returnExcess(excessesTo: address, keep: coins, close: bool) {
    if (close & (keep <= MIN_STORAGE)) {
        createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: excessesTo })
            .send(SEND_MODE_CARRY_ALL_BALANCE + SEND_MODE_IGNORE_ERRORS);
        return;
    }
    reserveToncoinsOnBalance(keep > MIN_STORAGE ? keep : MIN_STORAGE, RESERVE_MODE_AT_MOST);
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: excessesTo }).send(SEND_MODE_CARRY_ALL_BALANCE + SEND_MODE_IGNORE_ERRORS);
}

/// The call came from the escrow, for this payment's terms, and its operation has not run: marks it.
fun accept(storage: ReceiverStorage, sender: address, terms: Cell<Terms>, opId: uint256): ReceiverStorage {
    assert (sender == storage.master) throw ERR_ONLY_MASTER;
    assert (terms.hash() == storage.termsHash) throw ERR_WRONG_TERMS;
    var next = storage;
    assert (next.used.addIfNotExists(opId, true)) throw ERR_OP_USED;
    return next;
}

/// A jetton leg's fee: none on an invoice in TON (its `maxFee` is in nanotons, not in that jetton's units).
fun checkJettonFee(terms: Terms, fee: coins) {
    if (fee > 0) {
        val (workchain, hash) = terms.minter.getWorkchainAndHash();
        assert (!((workchain == 0) & (hash == 0))) throw ERR_FEE_IN_OTHER_TOKEN;
    }
}

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy ReceiverMessage.fromSlice(in.body);
    match (msg) {
        ReceiverRelease => {
            var storage = accept(ReceiverStorage.load(), in.senderAddress, msg.terms, msg.opId);
            val terms = msg.terms.load();
            val tail = terms.tail.load();
            val leg = msg.leg.load();
            assert ((leg.amount > 0) & (leg.fee <= leg.amount)) throw ERR_AMOUNT;
            checkJettonFee(terms, leg.fee);
            // The call pays its own transfers: the TON the receiver holds is never spent on them.
            assert (in.valueCoins >= JETTON_TRANSFER_VALUE * 2 + CALL_MARGIN) throw ERR_VALUE;
            val held = heldBefore(in.valueCoins);
            storage.feeTaken += leg.fee;
            assert (storage.feeTaken <= tail.maxFee) throw ERR_FEE_ABOVE_CAP;
            contract.setData(storage.toCell());
            val queryId = msg.opId & 0xFFFFFFFFFFFFFFFF;
            transfer(leg.jettonWallet, tail.treasury, leg.fee, msg.excessesTo, queryId);
            transfer(leg.jettonWallet, terms.company, leg.amount - leg.fee, msg.excessesTo, queryId);
            returnExcess(msg.excessesTo, held, msg.close);
        }
        ReceiverRefund => {
            var storage = accept(ReceiverStorage.load(), in.senderAddress, msg.terms, msg.opId);
            val terms = msg.terms.load();
            val tail = terms.tail.load();
            val leg = msg.leg.load();
            checkJettonFee(terms, leg.fee);
            // Bound: only the payer.
            if (tail.refundTo != null) {
                assert (tail.refundTo! == leg.to) throw ERR_REFUND_BOUND;
            }
            assert (leg.amount > 0) throw ERR_AMOUNT;
            assert (in.valueCoins >= JETTON_TRANSFER_VALUE * (leg.fee > 0 ? 2 : 1) + CALL_MARGIN) throw ERR_VALUE;
            val held = heldBefore(in.valueCoins);
            // The refund's network fee to the treasury: one cap with the releases' fees.
            storage.feeTaken += leg.fee;
            assert (storage.feeTaken <= tail.maxFee) throw ERR_FEE_ABOVE_CAP;
            contract.setData(storage.toCell());
            val queryId = msg.opId & 0xFFFFFFFFFFFFFFFF;
            transfer(leg.jettonWallet, leg.to, leg.amount, msg.excessesTo, queryId);
            transfer(leg.jettonWallet, tail.treasury, leg.fee, msg.excessesTo, queryId);
            returnExcess(msg.excessesTo, held, msg.close);
        }
        ReceiverRefundTon => {
            var storage = accept(ReceiverStorage.load(), in.senderAddress, msg.terms, msg.opId);
            val terms = msg.terms.load();
            val tail = terms.tail.load();
            if (tail.refundTo != null) {
                assert (tail.refundTo! == msg.to) throw ERR_REFUND_BOUND;
            }
            // TON's fee only on an invoice in TON: a jetton invoice's `maxFee` is in that jetton's units.
            if (msg.fee > 0) {
                val (workchain, hash) = terms.minter.getWorkchainAndHash();
                assert ((workchain == 0) & (hash == 0)) throw ERR_FEE_IN_OTHER_TOKEN;
            }
            val held = heldBefore(in.valueCoins);
            assert ((msg.amount > 0) & (msg.amount + msg.fee <= held)) throw ERR_AMOUNT;
            assert (in.valueCoins >= CALL_MARGIN) throw ERR_VALUE;
            storage.feeTaken += msg.fee;
            assert (storage.feeTaken <= tail.maxFee) throw ERR_FEE_ABOVE_CAP;
            contract.setData(storage.toCell());
            // The transfers' own fees come out of the call's value (paid separately), not out of `amount` or `fee`.
            createMessage({ bounce: BounceMode.NoBounce, value: msg.amount, dest: msg.to }).send(SEND_MODE_PAY_FEES_SEPARATELY);
            if (msg.fee > 0) {
                createMessage({ bounce: BounceMode.NoBounce, value: msg.fee, dest: tail.treasury }).send(SEND_MODE_PAY_FEES_SEPARATELY);
            }
            returnExcess(msg.excessesTo, held - msg.amount - msg.fee, msg.close);
        }
        ReceiverReleaseTon => {
            var storage = accept(ReceiverStorage.load(), in.senderAddress, msg.terms, msg.opId);
            val terms = msg.terms.load();
            val tail = terms.tail.load();
            val (workchain, hash) = terms.minter.getWorkchainAndHash();
            assert ((workchain == 0) & (hash == 0)) throw ERR_NOT_A_TON_INVOICE;
            val held = heldBefore(in.valueCoins);
            assert ((msg.amount > 0) & (msg.amount <= held) & (msg.fee <= msg.amount)) throw ERR_AMOUNT;
            // The call pays the transfers' fees and the receiver's storage reserve: the payer's TON goes out whole.
            assert (in.valueCoins >= CALL_MARGIN + MIN_STORAGE) throw ERR_VALUE;
            storage.feeTaken += msg.fee;
            assert (storage.feeTaken <= tail.maxFee) throw ERR_FEE_ABOVE_CAP;
            contract.setData(storage.toCell());
            if (msg.fee > 0) {
                createMessage({ bounce: BounceMode.NoBounce, value: msg.fee, dest: tail.treasury }).send(SEND_MODE_PAY_FEES_SEPARATELY);
            }
            if (msg.amount > msg.fee) {
                createMessage({ bounce: BounceMode.NoBounce, value: msg.amount - msg.fee, dest: terms.company }).send(SEND_MODE_PAY_FEES_SEPARATELY);
            }
            returnExcess(msg.excessesTo, held - msg.amount, msg.close);
        }
        else => {
            // Jetton notifications, excesses, top-ups: accepted as is.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    // A jetton transfer the jetton wallet refused (not enough balance): nothing changes, the operation stays used.
}

get fun isUsed(opId: int): bool {
    return ReceiverStorage.load().used.exists(opId);
}

get fun feeTaken(): int {
    return ReceiverStorage.load().feeTaken;
}

get fun master(): address {
    return ReceiverStorage.load().master;
}
