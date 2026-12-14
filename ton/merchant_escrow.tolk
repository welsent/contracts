tolk 1.4.2

// Welsent's escrow for merchants and invoices on TON (SECURITY-CRITICAL). It holds no payment: each receiver
// (merchant_escrow_receiver.tolk) is its own contract whose address is the hash of this escrow and the terms, and obeys
// only this escrow. The escrow decides who is calling and passes the action on:
//  - the operator (Welsent's hot key): releases, refunds to the bound payer or to an address the merchant signed;
//  - anyone: a notice, and what it allows `holdPeriod` later;
//  - the admins (Passkeys with a threshold, quorum-admins.tolk): a freeze and its release. They also name the operator and
//    cancel an upgrade;
//  - the owner (a cold key): an upgrade of this code or of the receivers', announced 8 days ahead; the reserve for lost
//    admin keys and a new owner, also 8 days (until then the owner cancels what a thief with a copy of the key
//    announced); stopping the operator.
// What a receiver may do with money it checks itself; nobody here can name a destination. Public calls come through the
// escrow too. A receiver is born with a tiny start code that only takes its real one from here, so the addresses do not
// depend on the code that is ever upgraded, and the real code travels once, not with every call. A call a receiver throws on leaves its value here.
import "admins"
import "quorum-admins"
import "merchant-escrow-types"

const ESCROW_DOMAIN = 0x57e1ad21
const CHANGE_DELAY = 86400
const CHANGE_WINDOW = 604800
// A signed call must reach the receiver with enough for it, or a relayer would waste the admins' signatures.
const ADMIN_CALL_VALUE = ton("0.25")
const CODE_VALUE = ton("0.08")            // one delivery of the receivers' code; what is left returns

struct ReceiverCode {
    start: cell                      // merchant_receiver_start.tolk: every receiver address is made of it; never changes
    current: cell
    version: uint16                  // from 1
}

struct Change {
    newOwner: address?
    ownerReadyAt: uint32             // 0 — none
    upgradeHash: uint256
    upgradeReadyAt: uint32           // 0 — none
    upgradeNonce: uint64             // of the next proposal
}

struct EscrowStorage {
    owner: address
    operatorAddress: address?
    receivers: Cell<ReceiverCode>
    admins: Cell<QuorumState>
    change: Cell<Change>
}

type EscrowMessage = CallByOperator | CallByAnyone | CallByAdmins | UpgradeReceiver | SetOperator | DisableOperator | ProposeAdmins
    | ApplyAdmins | CancelAdmins | SetOwner | AcceptOwner | CancelOwnerChange | ProposeUpgrade | ApplyUpgrade | CancelUpgrade

fun EscrowStorage.load() {
    return EscrowStorage.fromCell(contract.getData());
}

fun EscrowStorage.save(self) {
    contract.setData(self.toCell());
}

fun receiverOf(receivers: ReceiverCode, termsHash: uint256): AutoDeployAddress {
    val data: ReceiverStorage = { escrow: contract.getAddress(), termsHash, version: 0, state: null };
    return { stateInit: { code: receivers.start, data: data.toCell() } };
}

/// `withCode`: the receivers' code goes first (the messages arrive in this order), paid from the call's value.
fun callReceiver(storage: EscrowStorage, role: uint8, withCode: bool, queryId: uint64, terms: Cell<Terms>, action: cell, caller: address, value: coins) {
    val receivers = storage.receivers.load();
    if (withCode) {
        assert (value > CODE_VALUE) throw ERR_LOW_VALUE;
        reserveToncoinsOnBalance(contract.getOriginalBalance() - value, RESERVE_MODE_AT_MOST);
        createMessage({
            bounce: BounceMode.Only256BitsOfBody,
            value: CODE_VALUE,
            dest: receiverOf(receivers, terms.hash()),
            body: ReceiverUpgrade { queryId, version: receivers.version, excessesTo: caller, code: receivers.current },
        }).send(SEND_MODE_REGULAR);
    }
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: 0,
        dest: receiverOf(receivers, terms.hash()),
        body: ReceiverCall {
            queryId, version: receivers.version, role, chainId: storage.admins.load().chainId, excessesTo: caller, terms, action,
        },
    }).send(withCode ? SEND_MODE_CARRY_ALL_BALANCE : SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
}

/// Announced, due, and still in its window.
fun checkDue(readyAt: uint32) {
    assert (readyAt != 0) throw ERR_NONE_PENDING;
    assert (blockchain.now() >= readyAt) throw ERR_NOT_DUE;
    assert (blockchain.now() <= readyAt + CHANGE_WINDOW) throw ERR_EXPIRED;
}

/// The owner without signatures, anyone else with the admins'. An owner's announced list can be neither cancelled nor
/// replaced by the admins while it can still apply.
fun authorizeListChange(mutate admins: QuorumState, sender: address, owner: address, tag: uint32, hash: uint256, signatures: Cell<QuorumSignatures>?) {
    if (signatures == null) {
        assert (sender == owner) throw ERR_NOT_OWNER;
        return;
    }
    assert (!(admins.pendingByOwner & (admins.pendingReadyAt != 0) & (blockchain.now() <= admins.pendingReadyAt + CHANGE_WINDOW))) throw ERR_OWNER_ADMINS_PENDING;
    useQuorum(mutate admins, ESCROW_DOMAIN, AdminsAction { tag, adminsHash: hash }.toCell().hash(), signatures!);
}

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy EscrowMessage.fromSlice(in.body);
    match (msg) {
        CallByOperator => {
            val storage = EscrowStorage.load();
            assert ((storage.operatorAddress != null) && (in.senderAddress == storage.operatorAddress!)) throw ERR_NOT_OPERATOR;
            callReceiver(storage, ROLE_OPERATOR, msg.withCode, msg.queryId, msg.terms, msg.action, in.senderAddress, in.valueCoins);
        }
        CallByAnyone => {
            callReceiver(EscrowStorage.load(), ROLE_ANYONE, msg.withCode, msg.queryId, msg.terms, msg.action, in.senderAddress, in.valueCoins);
        }
        CallByAdmins => {
            var storage = EscrowStorage.load();
            assert (in.valueCoins >= ADMIN_CALL_VALUE) throw ERR_LOW_VALUE;
            var admins = storage.admins.load();
            useQuorum(mutate admins, ESCROW_DOMAIN, AdminReceiverAction { termsHash: msg.terms.hash(), action: msg.action }.toCell().hash(), msg.signatures);
            storage.admins = admins.toCell();
            storage.save();
            // Always with the code: a relayer who left it out would waste the signatures.
            callReceiver(storage, ROLE_ADMINS, true, msg.queryId, msg.terms, msg.action, in.senderAddress, in.valueCoins);
        }
        UpgradeReceiver => {
            val receivers = EscrowStorage.load().receivers.load();
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: receiverOf(receivers, msg.termsHash),
                body: ReceiverUpgrade { queryId: msg.queryId, version: receivers.version, excessesTo: in.senderAddress, code: receivers.current },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        SetOperator => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            useQuorum(mutate admins, ESCROW_DOMAIN, SetOperatorAction { newOperator: msg.newOperator }.toCell().hash(), msg.signatures);
            storage.admins = admins.toCell();
            storage.operatorAddress = msg.newOperator;
            storage.save();
        }
        DisableOperator => {
            var storage = EscrowStorage.load();
            assert (storage.operatorAddress != null) throw ERR_NONE_PENDING;
            assert ((in.senderAddress == storage.owner) || (in.senderAddress == storage.operatorAddress!)) throw ERR_OWNER_OR_OPERATOR;
            storage.operatorAddress = null;
            storage.save();
        }
        ProposeAdmins => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            quorumKeysOf(msg.admins.load());
            authorizeListChange(mutate admins, in.senderAddress, storage.owner, PROPOSE_ADMINS_TAG, msg.admins.hash(), msg.signatures);
            admins.pendingHash = msg.admins.hash();
            admins.pendingByOwner = msg.signatures == null;
            admins.pendingReadyAt = blockchain.now() + (msg.signatures == null ? upgradeDelay() : CHANGE_DELAY);
            storage.admins = admins.toCell();
            storage.save();
        }
        ApplyAdmins => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            checkDue(admins.pendingReadyAt);
            assert (msg.admins.hash() == admins.pendingHash) throw ERR_ADMINS_MISMATCH;
            val quorum = msg.admins.load();
            admins.keys = quorumKeysOf(quorum);
            admins.threshold = quorum.threshold;
            admins.nonce += 1;
            admins.pendingHash = 0;
            admins.pendingReadyAt = 0;
            admins.pendingByOwner = false;
            storage.admins = admins.toCell();
            storage.save();
        }
        CancelAdmins => {
            var storage = EscrowStorage.load();
            var admins = storage.admins.load();
            assert (admins.pendingReadyAt != 0) throw ERR_NONE_PENDING;
            authorizeListChange(mutate admins, in.senderAddress, storage.owner, CANCEL_ADMINS_TAG, admins.pendingHash, msg.signatures);
            admins.pendingHash = 0;
            admins.pendingReadyAt = 0;
            admins.pendingByOwner = false;
            storage.admins = admins.toCell();
            storage.save();
        }
        SetOwner => {
            var storage = EscrowStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_NOT_OWNER;
            var change = storage.change.load();
            change.newOwner = msg.newOwner;
            change.ownerReadyAt = blockchain.now() + upgradeDelay();
            storage.change = change.toCell();
            storage.save();
        }
        AcceptOwner => {
            var storage = EscrowStorage.load();
            var change = storage.change.load();
            assert ((change.newOwner != null) && (in.senderAddress == change.newOwner!)) throw ERR_NOT_PENDING_OWNER;
            checkDue(change.ownerReadyAt);
            storage.owner = change.newOwner!;
            change.newOwner = null;
            change.ownerReadyAt = 0;
            storage.change = change.toCell();
            storage.save();
        }
        CancelOwnerChange => {
            var storage = EscrowStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_NOT_OWNER;
            var change = storage.change.load();
            assert (change.ownerReadyAt != 0) throw ERR_NONE_PENDING;
            change.newOwner = null;
            change.ownerReadyAt = 0;
            storage.change = change.toCell();
            storage.save();
        }
        ProposeUpgrade => {
            var storage = EscrowStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_NOT_OWNER;
            var change = storage.change.load();
            assert ((change.upgradeReadyAt == 0) | (blockchain.now() > change.upgradeReadyAt + CHANGE_WINDOW)) throw ERR_UPGRADE_PENDING;
            val upgrade = msg.upgrade.load();
            assert ((upgrade.nonce == change.upgradeNonce) & ((upgrade.escrowCode != null) | (upgrade.receiverCode != null))) throw ERR_UPGRADE_MISMATCH;
            change.upgradeHash = msg.upgrade.hash();
            change.upgradeReadyAt = blockchain.now() + upgradeDelay();
            change.upgradeNonce += 1;
            storage.change = change.toCell();
            storage.save();
        }
        ApplyUpgrade => {
            var storage = EscrowStorage.load();
            var change = storage.change.load();
            checkDue(change.upgradeReadyAt);
            assert (msg.upgrade.hash() == change.upgradeHash) throw ERR_UPGRADE_MISMATCH;
            change.upgradeHash = 0;
            change.upgradeReadyAt = 0;
            storage.change = change.toCell();
            val upgrade = msg.upgrade.load();
            if (upgrade.receiverCode != null) {
                var receivers = storage.receivers.load();
                receivers.current = upgrade.receiverCode!;
                receivers.version += 1;
                storage.receivers = receivers.toCell();
            }
            storage.save();
            if (upgrade.escrowCode != null) {
                contract.setCodePostponed(upgrade.escrowCode!);
            }
        }
        CancelUpgrade => {
            var storage = EscrowStorage.load();
            var change = storage.change.load();
            assert (change.upgradeReadyAt != 0) throw ERR_NONE_PENDING;
            if (msg.signatures == null) {
                assert (in.senderAddress == storage.owner) throw ERR_NOT_OWNER;
            } else {
                var admins = storage.admins.load();
                useQuorum(mutate admins, ESCROW_DOMAIN, CancelUpgradeAction { upgradeHash: change.upgradeHash }.toCell().hash(), msg.signatures!);
                storage.admins = admins.toCell();
            }
            change.upgradeHash = 0;
            change.upgradeReadyAt = 0;
            storage.change = change.toCell();
            storage.save();
        }
        else => {
            // A top-up, a comment: accepted as is.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    // A receiver threw: the call's value stays here.
}

get fun escrowOwner(): address {
    return EscrowStorage.load().owner;
}

get fun escrowOperator(): address? {
    return EscrowStorage.load().operatorAddress;
}

/// The network id, the next action's nonce, the threshold, the announced list's hash and when it can be applied (0 — none).
get fun adminState(): (int, int, int, int, int) {
    val admins = EscrowStorage.load().admins.load();
    return (admins.chainId, admins.nonce, admins.threshold, admins.pendingHash, admins.pendingReadyAt);
}

get fun isAdmin(keyHash: int): bool {
    return EscrowStorage.load().admins.load().keys.get(keyHash).isFound;
}

/// The announced owner (null — none) and when they may accept.
get fun ownerChange(): (address?, int) {
    val change = EscrowStorage.load().change.load();
    return (change.newOwner, change.ownerReadyAt);
}

/// The announced upgrade's hash, when it can be applied (0 — none), the next proposal's nonce, the receivers' version.
get fun upgradeState(): (int, int, int, int) {
    val storage = EscrowStorage.load();
    val change = storage.change.load();
    return (change.upgradeHash, change.upgradeReadyAt, change.upgradeNonce, storage.receivers.load().version);
}

/// The receiver of these terms. Throws for invalid terms, so their address is never shown.
get fun receiverAddress(terms: cell): address {
    checkTerms(Terms.fromCell(terms), contract.getAddress());
    return receiverOf(EscrowStorage.load().receivers.load(), terms.hash()).calculateAddress();
}
