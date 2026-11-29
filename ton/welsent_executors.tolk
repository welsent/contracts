tolk 1.4.2

// Welsent's executors registry on TON (SECURITY-CRITICAL) — the model of src/WelsentExecutors.sol. It names the
// executor of the company wallets linked to it, by an admin's Passkey (admins.tolk), at once; there is no backup
// executor and the owner names none. A TON wallet cannot read this contract, so it keeps its own copy of the executor:
// anyone asks the registry to send a wallet its executor (SyncExecutor → ExecutorFromRegistry), and the wallet takes it
// only from the registry it is linked to (welsent_wallet.tolk). The admin list changes 24 hours after an admin or the
// owner (a cold key, the reserve) announced it, unless an admin or the owner cancels it. The owner has no other power
// and there is no ownership transfer.
import "admins"

const ADMIN_DELAY = 86400
const ADMIN_WINDOW = 604800
/// What an executors registry admin's WebAuthn challenge commits to first.
const EXECUTORS_ADMIN_DOMAIN = 0x57e1ad11
const SET_EXECUTOR_TAG = 0x57e1ad12
const ERR_ZERO_EXECUTOR = 530           // defined but never thrown: the executor may be any address
const ERR_NOTHING_PENDING = 517
const ERR_CHANGE_NOT_DUE = 518
const ERR_CHANGE_EXPIRED = 519

struct RegistryStorage {
    owner: address
    executor: address
    admins: Cell<AdminState>
}

/// An admin names the executor — at once; `SetExecutorAction` is what it signs.
struct (0x57e1e021) SetExecutorSigned {
    queryId: uint64
    executor: address
    signature: Cell<AdminSignature>
}

struct SetExecutorAction {
    tag: uint32                     // SET_EXECUTOR_TAG
    executor: address
}

/// Anyone → the registry: send `wallet` the executor (non-bounceable, the call's remaining value carries the message).
struct (0x57e1e022) SyncExecutor {
    queryId: uint64
    wallet: address
}

/// The registry → a wallet (welsent_wallet.tolk reads the same op).
struct (0x57e1c00c) ExecutorFromRegistry {
    queryId: uint64
    executor: address
}

/// An admin (signed) or the owner (no signature) announces a new admin list; anyone applies it 24 hours later.
struct (0x57e1e023) ProposeRegistryAdmins {
    queryId: uint64
    admins: Cell<AdminList>
    signature: Cell<AdminSignature>?
}

struct (0x57e1e024) ApplyRegistryAdmins {
    queryId: uint64
    admins: Cell<AdminList>
}

struct (0x57e1e025) CancelRegistryAdmins {
    queryId: uint64
    signature: Cell<AdminSignature>?
}

type RegistryMessage = SetExecutorSigned | SyncExecutor | ProposeRegistryAdmins | ApplyRegistryAdmins | CancelRegistryAdmins

fun RegistryStorage.load() {
    return RegistryStorage.fromCell(contract.getData())
}

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy RegistryMessage.fromSlice(in.body);
    match (msg) {
        SetExecutorSigned => {
            var storage = RegistryStorage.load();
            var admins = storage.admins.load();
            useAdminSignature(mutate admins, EXECUTORS_ADMIN_DOMAIN, SetExecutorAction { tag: SET_EXECUTOR_TAG, executor: msg.executor }.toCell().hash(), msg.signature.load());
            storage.admins = admins.toCell();
            storage.executor = msg.executor;
            contract.setData(storage.toCell());
        }
        SyncExecutor => {
            val storage = RegistryStorage.load();
            createMessage({
                bounce: BounceMode.NoBounce,
                value: 0,
                dest: msg.wallet,
                body: ExecutorFromRegistry { queryId: msg.queryId, executor: storage.executor },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        ProposeRegistryAdmins => {
            var storage = RegistryStorage.load();
            var admins = storage.admins.load();
            val adminsHash = msg.admins.hash();
            adminKeysOf(msg.admins.load());
            authorizeAdminsChange(mutate admins, EXECUTORS_ADMIN_DOMAIN, in.senderAddress, storage.owner, PROPOSE_ADMINS_TAG, adminsHash, msg.signature);
            admins.pendingHash = adminsHash;
            admins.pendingReadyAt = blockchain.now() + ADMIN_DELAY;
            admins.pendingByOwner = msg.signature == null;
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
        }
        ApplyRegistryAdmins => {
            var storage = RegistryStorage.load();
            var admins = storage.admins.load();
            assert (admins.pendingReadyAt != 0) throw ERR_NOTHING_PENDING;
            assert (blockchain.now() >= admins.pendingReadyAt) throw ERR_CHANGE_NOT_DUE;
            assert (blockchain.now() <= admins.pendingReadyAt + ADMIN_WINDOW) throw ERR_CHANGE_EXPIRED;
            assert (msg.admins.hash() == admins.pendingHash) throw ERR_ADMINS_MISMATCH;
            admins.keys = adminKeysOf(msg.admins.load());
            admins.pendingHash = 0;
            admins.pendingReadyAt = 0;
            admins.pendingByOwner = false;
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
        }
        CancelRegistryAdmins => {
            var storage = RegistryStorage.load();
            var admins = storage.admins.load();
            assert (admins.pendingReadyAt != 0) throw ERR_NOTHING_PENDING;
            authorizeAdminsChange(mutate admins, EXECUTORS_ADMIN_DOMAIN, in.senderAddress, storage.owner, CANCEL_ADMINS_TAG, admins.pendingHash, msg.signature);
            admins.pendingHash = 0;
            admins.pendingReadyAt = 0;
            admins.pendingByOwner = false;
            storage.admins = admins.toCell();
            contract.setData(storage.toCell());
        }
        else => {
            // Anything else (a top-up) is accepted as is.
        }
    }
}

get fun registryExecutor(): address {
    return RegistryStorage.load().executor;
}

get fun registryOwner(): address {
    return RegistryStorage.load().owner;
}

/// The admins: the network id, the next signed action's nonce, the announced list's hash and when it can be applied
/// (0 — none).
get fun adminState(): (int, int, int, int) {
    val admins = RegistryStorage.load().admins.load();
    return (admins.chainId, admins.nonce, admins.pendingHash, admins.pendingReadyAt);
}

get fun isAdmin(keyHash: int): bool {
    return RegistryStorage.load().admins.load().keys.get(keyHash).isFound;
}
