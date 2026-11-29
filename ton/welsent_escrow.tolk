tolk 1.4.2

// Welsent acquiring escrow on TON (SECURITY-CRITICAL).
//  - Each invoice payment has its own receiver (welsent_escrow_receiver.tolk): its address is the hash of its initial
//    state — this escrow and the hash of the payment's terms — so the payer can pay before it exists.
//  - The operator releases a payment (the fee — capped by the terms — to the treasury, the rest to the company) or
//    refunds a bound payment to its payer; the escrow forwards the call to the receiver, deploying it. Each operation
//    id runs once per receiver (the receiver keeps them). TON sent to a receiver stays there; the operator can refund
//    it to the bound payer (RefundTon) and releases it for an invoice in TON (minter 0:000…0, ReleaseTon).
//  - A refund of an unbound payment (the terms have no `refundTo`) is signed by one of the escrow's admins — a Passkey
//    (P-256 WebAuthn, admins.tolk) — and runs at once (RefundSigned). Anyone sends it; the operator alone cannot.
//  - A refund pays its own network fee: `fee` goes to the treasury in the same call, within the payment's `maxFee`
//    together with its releases.
//  - An admin names the operator at once (SetOperatorSigned). The admin list changes 24 hours after an admin or the
//    owner proposed it (ProposeAdmins, ApplyAdmins), unless an admin or the owner cancels it; the owner (a cold key) is
//    the reserve for losing every admin key, and hands ownership over (SetOwner, AcceptOwner, 24 hours). Each admin
//    signature commits to this escrow, the network, the admins' nonce, a deadline and the action, and is used once.
//  - DisableOperator: the owner or the operator itself stops the operator at once — the escrow's own address stands in
//    (`escrowOperator` returns it).
//  - Release, Refund, ReleaseTon, RefundTon and RefundSigned end with an optional `close` bit, passed on to the
//    receiver: after its transfers it sends its whole balance to the sender of the escrow message and stays with zero
//    balance, its `used` and `feeTaken` kept (not destroyed — audit R3-10). Every call carries the receiver's state
//    init, which deploys it on the first call.
//  - The escrow has no SetCode and no message that withdraws its own TON balance.
import "escrow-types"
import "admins"

// An admin-signed refund's call must carry what the receiver requires (welsent_escrow_receiver.tolk: a jetton refund
// with its fee 2 × 0.05 + 0.03, a TON refund 0.03) plus this escrow's forwarding.
const SIGNED_JETTON_REFUND_VALUE = ton("0.15")
const SIGNED_TON_REFUND_VALUE = ton("0.05")
const ADMIN_DELAY = 86400
const ADMIN_WINDOW = 604800
const SET_OPERATOR_TAG = 0x57e1ad02
/// What an escrow admin's WebAuthn challenge commits to first.
const ESCROW_ADMIN_DOMAIN = 0x57e1ad01

struct EscrowStorage {
    owner: address
    operatorAddress: address
    receiverCode: cell
    changes: Cell<AdminChanges>?             // an announced owner change; none yet — null
    admins: Cell<AdminState>                 // admins.tolk
}

type EscrowMessage = Release | Refund | RefundTon | RefundSigned | SetOwner | ReleaseTon | AcceptOwner | CancelChange
    | DisableOperator | SetOperatorSigned | ProposeAdmins | ApplyAdmins | CancelAdmins

fun EscrowStorage.load() {
    return EscrowStorage.fromCell(contract.getData())
}

fun receiverOf(storage: EscrowStorage, termsHash: uint256): AutoDeployAddress {
    val data: ReceiverStorage = { master: contract.getAddress(), termsHash, feeTaken: 0, used: createEmptyMap() };
    return { stateInit: { code: storage.receiverCode, data: data.toCell() } };
}

fun refundActionOf(opId: uint256, termsHash: uint256, jettonWallet: address?, to: address, amount: coins, fee: coins): uint256 {
    return SignedRefundKey { opId, key: RefundKey { termsHash, jettonWallet, to, amount, fee }.toCell() }.toCell().hash();
}

fun EscrowStorage.adminChanges(self): AdminChanges {
    return self.changes == null
        ? { nextOperator: self.operatorAddress, operatorReadyAt: 0, nextOwner: self.owner, ownerReadyAt: 0 }
        : self.changes!.load();
}

/// An announced change may apply now: announced, due, and still in its window.
fun checkDue(readyAt: uint32) {
    assert (readyAt != 0) throw ERR_NOTHING_PENDING;
    assert (blockchain.now() >= readyAt) throw ERR_CHANGE_NOT_DUE;
    assert (blockchain.now() <= readyAt + ADMIN_WINDOW) throw ERR_CHANGE_EXPIRED;
}

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy EscrowMessage.fromSlice(in.body);
    match (msg) {
        Release => {
            val storage = EscrowStorage.load();
            assert (in.senderAddress == storage.operatorAddress) throw ERR_ONLY_OPERATOR;
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: receiverOf(storage, msg.terms.hash()),
                body: ReceiverRelease {
                    queryId: msg.queryId, opId: msg.opId, terms: msg.terms,
                    leg: ReleaseLeg { jettonWallet: msg.jettonWallet, amount: msg.amount, fee: msg.fee }.toCell(),
                    excessesTo: in.senderAddress, close: msg.close,
                },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        Refund => {
            // The operator: a bound payment's payer only (an unbound one needs an admin's RefundSigned).
            val storage = EscrowStorage.load();
            assert (in.senderAddress == storage.operatorAddress) throw ERR_ONLY_OPERATOR;
            val tail = msg.terms.load().tail.load();
            assert ((tail.refundTo != null) & refundDestinationOk(tail, msg.to)) throw ERR_REFUND_BOUND;
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: receiverOf(storage, msg.terms.hash()),
                body: ReceiverRefund {
                    queryId: msg.queryId, opId: msg.opId, terms: msg.terms,
                    leg: RefundLeg { jettonWallet: msg.jettonWallet, to: msg.to, amount: msg.amount, fee: msg.fee }.toCell(),
                    excessesTo: in.senderAddress, close: msg.close,
                },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        ReleaseTon => {
            val storage = EscrowStorage.load();
            assert (in.senderAddress == storage.operatorAddress) throw ERR_ONLY_OPERATOR;
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: receiverOf(storage, msg.terms.hash()),
                body: ReceiverReleaseTon { queryId: msg.queryId, opId: msg.opId, terms: msg.terms, amount: msg.amount, fee: msg.fee, excessesTo: in.senderAddress, close: msg.close },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        RefundTon => {
            val storage = EscrowStorage.load();
            assert (in.senderAddress == storage.operatorAddress) throw ERR_ONLY_OPERATOR;
            val tail = msg.terms.load().tail.load();
            assert ((tail.refundTo != null) & refundDestinationOk(tail, msg.to)) throw ERR_REFUND_BOUND;
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: receiverOf(storage, msg.terms.hash()),
                body: ReceiverRefundTon { queryId: msg.queryId, opId: msg.opId, terms: msg.terms, to: msg.to, amount: msg.amount, fee: msg.fee, excessesTo: in.senderAddress, close: msg.close },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        RefundSigned => {
            // An admin's refund — at once, to the address the admin chose (a bound payment: only its payer).
            var storage = EscrowStorage.load();
            val tail = msg.terms.load().tail.load();
            assert (refundDestinationOk(tail, msg.to)) throw ERR_REFUND_BOUND;
            assert (msg.amount > 0) throw ERR_AMOUNT;
            assert (in.valueCoins >= (msg.jettonWallet == null ? SIGNED_TON_REFUND_VALUE : SIGNED_JETTON_REFUND_VALUE)) throw ERR_VALUE;
            var admins = storage.admins.load();
            val action = refundActionOf(msg.opId, msg.terms.hash(), msg.jettonWallet, msg.to, msg.amount, msg.fee);
            useAdminSignature(mutate admins, ESCROW_ADMIN_DOMAIN, action, msg.signature.load());
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
            if (msg.jettonWallet == null) {
                createMessage({
                    bounce: BounceMode.Only256BitsOfBody,
                    value: 0,
                    dest: receiverOf(storage, msg.terms.hash()),
                    body: ReceiverRefundTon { queryId: msg.queryId, opId: msg.opId, terms: msg.terms, to: msg.to, amount: msg.amount, fee: msg.fee, excessesTo: in.senderAddress, close: msg.close },
                }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            } else {
                createMessage({
                    bounce: BounceMode.Only256BitsOfBody,
                    value: 0,
                    dest: receiverOf(storage, msg.terms.hash()),
                    body: ReceiverRefund {
                        queryId: msg.queryId, opId: msg.opId, terms: msg.terms,
                        leg: RefundLeg { jettonWallet: msg.jettonWallet!, to: msg.to, amount: msg.amount, fee: msg.fee }.toCell(),
                        excessesTo: in.senderAddress, close: msg.close,
                    },
                }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            }
        }
        SetOperatorSigned => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            useAdminSignature(mutate admins, ESCROW_ADMIN_DOMAIN, SetOperatorAction { tag: SET_OPERATOR_TAG, newOperator: msg.newOperator }.toCell().hash(), msg.signature.load());
            storage.admins = admins.toCell();
            storage.operatorAddress = msg.newOperator;
            contract.setData(storage.toCell());
        }
        ProposeAdmins => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            val adminsHash = msg.admins.hash();
            adminKeysOf(msg.admins.load());
            authorizeAdminsChange(mutate admins, ESCROW_ADMIN_DOMAIN, in.senderAddress, storage.owner, PROPOSE_ADMINS_TAG, adminsHash, msg.signature);
            admins.pendingHash = adminsHash;
            admins.pendingReadyAt = blockchain.now() + ADMIN_DELAY;
            admins.pendingByOwner = msg.signature == null;
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
        }
        ApplyAdmins => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            checkDue(admins.pendingReadyAt);
            assert (msg.admins.hash() == admins.pendingHash) throw ERR_ADMINS_MISMATCH;
            admins.keys = adminKeysOf(msg.admins.load());
            admins.pendingHash = 0;
            admins.pendingReadyAt = 0;
            admins.pendingByOwner = false;
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
        }
        CancelAdmins => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            assert (admins.pendingReadyAt != 0) throw ERR_NOTHING_PENDING;
            authorizeAdminsChange(mutate admins, ESCROW_ADMIN_DOMAIN, in.senderAddress, storage.owner, CANCEL_ADMINS_TAG, admins.pendingHash, msg.signature);
            admins.pendingHash = 0;
            admins.pendingReadyAt = 0;
            admins.pendingByOwner = false;
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
        }
        SetOwner => {
            var storage = EscrowStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_ONLY_OWNER;
            var changes = storage.adminChanges();
            changes.nextOwner = msg.newOwner;
            changes.ownerReadyAt = blockchain.now() + ADMIN_DELAY;
            storage.changes = changes.toCell();
            contract.setData(storage.toCell());
        }
        AcceptOwner => {
            var storage = EscrowStorage.load();
            var changes = storage.adminChanges();
            assert (in.senderAddress == changes.nextOwner) throw ERR_ONLY_PENDING_OWNER;
            checkDue(changes.ownerReadyAt);
            storage.owner = changes.nextOwner;
            changes.ownerReadyAt = 0;
            storage.changes = changes.toCell();
            contract.setData(storage.toCell());
        }
        CancelChange => {
            var storage = EscrowStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_ONLY_OWNER;
            assert (!msg.ofOperator) throw ERR_NOTHING_PENDING;
            var changes = storage.adminChanges();
            assert (changes.ownerReadyAt != 0) throw ERR_NOTHING_PENDING;
            changes.ownerReadyAt = 0;
            storage.changes = changes.toCell();
            contract.setData(storage.toCell());
        }
        DisableOperator => {
            var storage = EscrowStorage.load();
            val disabled = contract.getAddress();
            assert ((in.senderAddress == storage.owner) | (in.senderAddress == storage.operatorAddress)) throw ERR_ONLY_OWNER_OR_OPERATOR;
            assert (storage.operatorAddress != disabled) throw ERR_NOTHING_PENDING;
            storage.operatorAddress = disabled;
            contract.setData(storage.toCell());
        }
        else => {
            // Anything else (a top-up, a comment) is accepted as is.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    // A receiver refused the call: its value stays here; the operation is visible as failed on the receiver.
}

get fun escrowOperator(): address {
    return EscrowStorage.load().operatorAddress;
}

get fun escrowOwner(): address {
    return EscrowStorage.load().owner;
}

/// The announced owner change: (owner, when it may apply — 0 none).
get fun ownerChange(): (address, int) {
    val changes = EscrowStorage.load().adminChanges();
    return (changes.nextOwner, changes.ownerReadyAt);
}

/// The admins: the network id, the next signed action's nonce, the announced list's hash and when it can be applied
/// (0 — none).
get fun adminState(): (int, int, int, int) {
    val admins = EscrowStorage.load().admins.load();
    return (admins.chainId, admins.nonce, admins.pendingHash, admins.pendingReadyAt);
}

/// Whether `keyHash` (the hash of a P256Key cell) is an admin's.
get fun isAdmin(keyHash: int): bool {
    return EscrowStorage.load().admins.load().keys.get(keyHash).isFound;
}

/// The receiver of a payment with terms of this cell hash.
get fun receiverAddress(termsHash: int): address {
    return receiverOf(EscrowStorage.load(), termsHash).calculateAddress();
}
