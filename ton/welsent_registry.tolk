tolk 1.4.2

// WelsentRegistry on TON — the wallet code versions a wallet may move to at once (SECURITY-CRITICAL). The model of
// src/WelsentRegistry.sol:
//  - Welsent's cold key (the owner) proposes a code hash with its version number; it is approved `delay` later (fixed by
//    the initial data), in public, so anyone can review the code meanwhile. The owner cancels a proposal or an approved
//    version at once. The owner changes with the same delay.
//  - A wallet whose settings name this registry takes a SetCode of an approved code at once: anyone sends Forward with
//    the wallet, the code hash and the owner's signed root operation; the registry checks the hash is approved and
//    forwards the operation to the wallet with the hash and the version (ExecuteApprovedUpgradeV2). The registry does
//    not inspect the operation: the wallet still checks the owner's signature, that the SetCode's code has exactly this
//    hash, and that the version is higher than its own, so an approved code never moves a wallet back to an older one.

const ERR_ONLY_OWNER = 600
const ERR_ALREADY_PROPOSED = 601
const ERR_NOT_APPROVED = 602
const ERR_NOTHING_PENDING = 603
const ERR_NOT_DUE = 604

/// When a code is approved, and its version number.
struct Approved {
    approvedAt: uint32
    version: uint32
}

struct RegistryStorage {
    owner: address
    delay: uint32
    approvals: map<uint256, Approved>        // code hash → when it is approved, its version
    pendingOwner: address?
    ownerReadyAt: uint32
}

struct (0x57e1f001) Propose {
    queryId: uint64
    codeHash: uint256
    version: uint32
}

struct (0x57e1f002) Cancel {
    queryId: uint64
    codeHash: uint256
}

struct (0x57e1f003) Forward {
    queryId: uint64
    wallet: address
    codeHash: uint256
    root: cell                               // the wallet's ExecuteRoot body the owner signed (not inspected here)
}

struct (0x57e1f004) TransferOwnership {
    queryId: uint64
    newOwner: address
}

struct (0x57e1f005) AcceptOwnership {
    queryId: uint64
}

/// To the wallet: welsent_wallet.tolk's ExecuteApprovedUpgradeV2, with the approved hash and its version.
struct (0x57e1c00a) ExecuteApprovedUpgradeV2 {
    queryId: uint64
    approvedHash: uint256
    version: uint32
    root: cell
}

type RegistryMessage = Propose | Cancel | Forward | TransferOwnership | AcceptOwnership

fun RegistryStorage.load() {
    return RegistryStorage.fromCell(contract.getData())
}

fun RegistryStorage.isApproved(self, codeHash: uint256): bool {
    val found = self.approvals.get(codeHash);
    if (!found.isFound) {
        return false;
    }
    return blockchain.now() >= found.loadValue().approvedAt;
}

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy RegistryMessage.fromSlice(in.body);
    match (msg) {
        Propose => {
            var storage = RegistryStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_ONLY_OWNER;
            assert (storage.approvals.addIfNotExists(msg.codeHash, { approvedAt: blockchain.now() + storage.delay, version: msg.version })) throw ERR_ALREADY_PROPOSED;
            contract.setData(storage.toCell());
        }
        Cancel => {
            var storage = RegistryStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_ONLY_OWNER;
            assert (storage.approvals.delete(msg.codeHash)) throw ERR_NOT_APPROVED;
            contract.setData(storage.toCell());
        }
        Forward => {
            val storage = RegistryStorage.load();
            assert (storage.isApproved(msg.codeHash)) throw ERR_NOT_APPROVED;
            val version = storage.approvals.get(msg.codeHash).loadValue().version;
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: msg.wallet,
                body: ExecuteApprovedUpgradeV2 { queryId: msg.queryId, approvedHash: msg.codeHash, version, root: msg.root },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        TransferOwnership => {
            var storage = RegistryStorage.load();
            assert (in.senderAddress == storage.owner) throw ERR_ONLY_OWNER;
            storage.pendingOwner = msg.newOwner;
            storage.ownerReadyAt = blockchain.now() + storage.delay;
            contract.setData(storage.toCell());
        }
        AcceptOwnership => {
            var storage = RegistryStorage.load();
            assert ((storage.pendingOwner != null) & (storage.ownerReadyAt != 0)) throw ERR_NOTHING_PENDING;
            assert (in.senderAddress == storage.pendingOwner!) throw ERR_ONLY_OWNER;
            assert (blockchain.now() >= storage.ownerReadyAt) throw ERR_NOT_DUE;
            storage.owner = storage.pendingOwner!;
            storage.pendingOwner = null;
            storage.ownerReadyAt = 0;
            contract.setData(storage.toCell());
        }
        else => {
            // Top-ups and comments are accepted as is.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    // A wallet refused a forwarded operation: its value stays here.
}

/// When a code hash is approved (0 — never proposed, or cancelled).
get fun approvedAt(codeHash: int): int {
    val found = RegistryStorage.load().approvals.get(codeHash);
    return found.isFound ? found.loadValue().approvedAt : 0;
}

/// The version number a code hash was proposed with (0 — none).
get fun versionOf(codeHash: int): int {
    val found = RegistryStorage.load().approvals.get(codeHash);
    return found.isFound ? found.loadValue().version : 0;
}

get fun registryOwner(): address {
    return RegistryStorage.load().owner;
}
