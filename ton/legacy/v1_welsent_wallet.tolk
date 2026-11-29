tolk 1.4.2

// WelsentWallet on TON — a Passkey wallet (docs/TESTNET_MIGRATION_PLAN.md stage 10; SECURITY-CRITICAL, audit before
// mainnet). The model of smart-contracts/src/WelsentWallet.sol (TRON) and the Solana welsent_wallet program, so one
// Passkey signature covers payouts on every network:
//  - The address is the hash of the initial state (this code + index, cluster, executor, root key): known before
//    anything exists, deposits may arrive first; the executor's first message deploys it.
//  - Mandates: the Welsent executor sends funds only as an exact item of a mandate a registered Passkey signed — a
//    Merkle root (keccak256, sorted pairs) over items of all networks, challenge keccak256(MANDATE_DOMAIN ‖ root). The
//    TON leaf binds the cluster, this wallet, its own jetton wallet of the token (none — TON), the recipient, the
//    amounts, the expiry and the item id. Each item once.
//  - Passkey signatures: P256_CHKSIGNS over authenticatorData ‖ SHA-256(clientDataJSON); clientDataJSON is rebuilt
//    here as the WebAuthn prefix ‖ base64url(challenge) ‖ the rest the browser wrote, so the challenge is exact.
//  - Root operations: signer changes, a new root key, a new executor, a new code (owner-only upgrade: recovery comes
//    that way at stage 11, the address stays) — signed by the root Passkey over rootDigest; several networks at once:
//    EIP-191 hash of the Merkle root of every network's digest.

const MANDATE_DOMAIN = 0x84d08c4166cf3c75ef445db0bce8d72fa63c57d72f92dfbb9068cff9e9022797   // keccak256("Welsent.Mandate.v1")
// keccak256("TonMandateItem(uint256 chainId,bytes32 wallet,bytes32 token,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)")
const ITEM_TYPEHASH = 0x957b65d731fda3e84986745a497b19574fb230ac3b561c1282776568582c7413
// keccak256("TonRootOperation(uint256 chainId,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)")
const ROOT_TYPEHASH = 0x292cfdf91f33210a248739a047bce7d658cbc0e0d1106b8e84d0bd9454e6df5b
const MAX_SIGNERS = 10

const ERR_ONLY_EXECUTOR = 400
const ERR_EXPIRED = 401
const ERR_UNKNOWN_SIGNER = 402
const ERR_SIGNATURE = 403
const ERR_ITEM_USED = 404
const ERR_SIGNER_EXISTS = 405
const ERR_SIGNER_NOT_FOUND = 406
const ERR_TOO_MANY_SIGNERS = 407
const ERR_FLAGS = 408
const ERR_WORKCHAIN = 409

// Value each outgoing jetton transfer carries (its fees; the excess returns to the executor).
const JETTON_TRANSFER_VALUE = ton("0.05")

struct P256Key {
    x: uint256
    y: uint256
}

struct WalletStorage {
    index: uint256
    chainId: uint32
    executor: address
    rootNonce: uint64
    root: Cell<P256Key>
    signers: map<uint256, P256Key>   // id = keccak256(x ‖ y)
    used: map<uint256, uint48>       // item leaf → its validUntil (pruned once expired)
}

struct FeeLeg {
    feeRecipient: address
    feeAmount: coins
}

struct MandateItem {
    jettonWallet: address?           // this wallet's jetton wallet of the token; null — TON
    recipient: address
    amount: coins
    validUntil: uint48
    itemId: uint256
    fee: Cell<FeeLeg>                // a cell of its own: the item does not fit 1023 bits with it
}

struct WebAuthn {
    signature: bits512               // r ‖ s
    authenticatorData: cell          // its bits: rpIdHash ‖ flags ‖ signCount (‖ extensions)
    clientDataRest: cell             // clientDataJSON after the challenge (starts with the closing quote); a ref continues it
}

struct (0x57e1c001) ExecuteMandate {
    queryId: uint64
    item: Cell<MandateItem>
    proof: map<uint8, uint256>
    signer: Cell<P256Key>
    webauthn: Cell<WebAuthn>
}

struct (0x57e1c002) ExecuteRoot {
    queryId: uint64
    actions: map<uint8, cell>        // each value: a RootAction; the digest commits to this dictionary's cell hash
    validUntil: uint48
    proof: map<uint8, uint256>
    webauthn: Cell<WebAuthn>
}

struct (0x01) AddSigner { key: P256Key }
struct (0x02) RemoveSigner { key: P256Key }
struct (0x03) SetRootKey { key: P256Key }
struct (0x04) SetExecutor { executor: address }
struct (0x05) SetCode { code: cell }
type RootAction = AddSigner | RemoveSigner | SetRootKey | SetExecutor | SetCode

type AllowedMessage = ExecuteMandate | ExecuteRoot

struct (0x0f8a7ea5) AskToTransfer {
    queryId: uint64
    jettonAmount: coins
    transferRecipient: address
    sendExcessesTo: address?
    customPayload: cell?
    forwardTonAmount: coins
    forwardPayload: RemainingBitsAndRefs
}

@pure
fun p256CheckSliceSignature(data: slice, signature: slice, publicKey: slice): bool
    asm "P256_CHKSIGNS";

@pure
fun keccak1(a: slice): uint256
    asm "ONE" "HASHEXT_KECCAK256";

@pure
fun keccak4(a: slice, b: slice, c: slice, d: slice): uint256
    asm "4 PUSHINT" "HASHEXT_KECCAK256";

@pure
fun sha256Of4(a: slice, b: slice, c: slice, d: slice): uint256
    asm "4 PUSHINT" "HASHEXT_SHA256";

fun WalletStorage.load() {
    return WalletStorage.fromCell(contract.getData())
}

fun WalletStorage.save(self) {
    contract.setData(self.toCell())
}

fun keyId(key: P256Key): uint256 {
    return keccak1(beginCell().storeUint(key.x, 256).storeUint(key.y, 256).endCell().beginParse());
}

/// The 32-byte account id of a basechain address (mandate items hold addresses as their hash).
fun accountId(addr: address): uint256 {
    val (workchain, hash) = addr.getWorkchainAndHash();
    assert (workchain == BASECHAIN) throw ERR_WORKCHAIN;
    return hash;
}

/// The sorted-pair Merkle root of `leaf` with `proof` (the EVM contracts' `_processProof`).
fun processProof(proof: map<uint8, uint256>, leaf: uint256): uint256 {
    var hash = leaf;
    var entry = proof.findFirst();
    while (entry.isFound) {
        val sibling = entry.loadValue();
        val (low, high) = hash <= sibling ? (hash, sibling) : (sibling, hash);
        hash = keccak1(beginCell().storeUint(low, 256).storeUint(high, 256).endCell().beginParse());
        entry = proof.iterateNext(entry);
    }
    return hash;
}

/// base64url without padding of 32 bytes (43 characters), as browsers write the challenge.
fun base64url(value: uint256): builder {
    var out = beginCell();
    var i = 0;
    while (i < 43) {
        // 256 bits = 42 full 6-bit groups + 4 bits (shifted left by 2 in the last character).
        val group = i < 42 ? (value >> (250 - 6 * i)) & 63 : (value & 15) << 2;
        val char = group < 26 ? 65 + group : group < 52 ? 71 + group : group < 62 ? group - 4 : group == 62 ? 45 : 95;
        out.storeUint(char, 8);
        i += 1;
    }
    return out;
}

/// The Passkey `key` signed a WebAuthn assertion of `challenge` with user presence and verification.
fun verifyWebAuthn(key: P256Key, challenge: uint256, webauthn: WebAuthn) {
    val auth = webauthn.authenticatorData.beginParse();
    val flags = auth.getMiddleBits(256, 8).loadUint(8);
    assert ((flags & 5) == 5) throw ERR_FLAGS;
    // {"type":"webauthn.get","challenge":"  (the CollectedClientData serialization the WebAuthn spec fixes)
    val prefix = beginCell()
        .storeUint(0x7b2274797065223a22776562617574686e2e676574222c, 184)
        .storeUint(0x226368616c6c656e6765223a22, 104)
        .endCell().beginParse();
    val rest = webauthn.clientDataRest.beginParse();
    val more = rest.remainingRefsCount() > 0 ? rest.preloadRef().beginParse() : beginCell().endCell().beginParse();
    val clientHash = sha256Of4(prefix, base64url(challenge).endCell().beginParse(), rest, more);
    val message = beginCell().storeSlice(auth).storeUint(clientHash, 256).endCell().beginParse();
    val compressed = beginCell().storeUint(2 + (key.y & 1), 8).storeUint(key.x, 256).endCell().beginParse();
    val signature = webauthn.signature as slice;
    assert (p256CheckSliceSignature(message, signature, compressed)) throw ERR_SIGNATURE;
}

fun itemLeaf(storage: WalletStorage, item: MandateItem, fee: FeeLeg): uint256 {
    val token: uint256 = item.jettonWallet == null ? 0 as uint256 : accountId(item.jettonWallet!);
    val a = beginCell().storeUint(ITEM_TYPEHASH, 256).storeUint(storage.chainId, 256).storeUint(accountId(contract.getAddress()), 256);
    val b = beginCell().storeUint(token, 256).storeUint(accountId(item.recipient), 256).storeUint(item.amount, 256);
    val c = beginCell().storeUint(accountId(fee.feeRecipient), 256).storeUint(fee.feeAmount, 256).storeUint(item.validUntil, 256);
    val d = beginCell().storeUint(item.itemId, 256);
    return keccak4(a.endCell().beginParse(), b.endCell().beginParse(), c.endCell().beginParse(), d.endCell().beginParse());
}

/// One leg of an item. A jetton transfer's query id is the leaf's low 64 bits: Wallet matches a bounced transfer to its
/// payout by it (the transfer is asynchronous; the item stays used, the payout fails).
fun sendLeg(item: MandateItem, to: address, amount: coins, executor: address, queryId: uint64) {
    if (amount == 0) {
        return;
    }
    if (item.jettonWallet == null) {
        createMessage({ bounce: BounceMode.NoBounce, value: amount, dest: to }).send(SEND_MODE_PAY_FEES_SEPARATELY);
        return;
    }
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: JETTON_TRANSFER_VALUE,
        dest: item.jettonWallet!,
        body: AskToTransfer {
            queryId,
            jettonAmount: amount,
            transferRecipient: to,
            sendExcessesTo: executor,
            customPayload: null,
            forwardTonAmount: 0,
            forwardPayload: beginCell().storeBool(false).endCell().beginParse(),
        },
    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
}

fun executeMandate(sender: address, msg: ExecuteMandate) {
    var storage = WalletStorage.load();
    assert (sender == storage.executor) throw ERR_ONLY_EXECUTOR;
    val item = msg.item.load();
    assert (blockchain.now() <= item.validUntil) throw ERR_EXPIRED;
    val signer = msg.signer.load();
    assert (storage.signers.exists(keyId(signer))) throw ERR_UNKNOWN_SIGNER;
    val fee = item.fee.load();
    val leaf = itemLeaf(storage, item, fee);
    val root = processProof(msg.proof, leaf);
    val challenge = keccak1(beginCell().storeUint(MANDATE_DOMAIN, 256).storeUint(root, 256).endCell().beginParse());
    verifyWebAuthn(signer, challenge, msg.webauthn.load());
    assert (storage.used.addIfNotExists(leaf, item.validUntil)) throw ERR_ITEM_USED;
    // Expired marks are dropped (a few per call): an expired item can never be executed again anyway.
    var pruned = 0;
    var entry = storage.used.findFirst();
    while (entry.isFound & (pruned < 2)) {
        val next = storage.used.iterateNext(entry);
        if (entry.loadValue() < blockchain.now()) {
            storage.used.delete(entry.getKey());
            pruned += 1;
        }
        entry = next;
    }
    storage.save();
    val queryId = leaf & 0xFFFFFFFFFFFFFFFF;
    sendLeg(item, item.recipient, item.amount, storage.executor, queryId);
    sendLeg(item, fee.feeRecipient, fee.feeAmount, storage.executor, queryId);
}

fun rootDigest(storage: WalletStorage, validUntil: uint48, actions: map<uint8, cell>): uint256 {
    val actionsHash: uint256 = actions.isEmpty() ? 0 as uint256 : actions.toLowLevelDict()!.hash();
    val a = beginCell().storeUint(ROOT_TYPEHASH, 256).storeUint(storage.chainId, 256).storeUint(accountId(contract.getAddress()), 256);
    val b = beginCell().storeUint(storage.rootNonce, 256).storeUint(validUntil, 256).storeUint(actionsHash, 256);
    return keccak4(a.endCell().beginParse(), b.endCell().beginParse(), beginCell().endCell().beginParse(), beginCell().endCell().beginParse());
}

fun executeRoot(msg: ExecuteRoot) {
    var storage = WalletStorage.load();
    assert (blockchain.now() <= msg.validUntil) throw ERR_EXPIRED;
    val digest = rootDigest(storage, msg.validUntil, msg.actions);
    var challenge = digest;
    if (!msg.proof.isEmpty()) {
        // "\x19Ethereum Signed Message:\n32" ‖ root
        val eip191 = beginCell()
            .storeUint(0x19457468657265756d205369676e6564204d6573736167653a0a3332, 224)
            .storeUint(processProof(msg.proof, digest), 256);
        challenge = keccak1(eip191.endCell().beginParse());
    }
    verifyWebAuthn(storage.root.load(), challenge, msg.webauthn.load());
    storage.rootNonce += 1;
    var entry = msg.actions.findFirst();
    while (entry.isFound) {
        val action = RootAction.fromCell(entry.loadValue());
        match (action) {
            AddSigner => {
                assert (storage.signers.addIfNotExists(keyId(action.key), action.key)) throw ERR_SIGNER_EXISTS;
                var count = 0;
                var signer = storage.signers.findFirst();
                while (signer.isFound) { count += 1; signer = storage.signers.iterateNext(signer); }
                assert (count <= MAX_SIGNERS) throw ERR_TOO_MANY_SIGNERS;
            }
            RemoveSigner => {
                assert (storage.signers.delete(keyId(action.key))) throw ERR_SIGNER_NOT_FOUND;
            }
            SetRootKey => {
                storage.root = action.key.toCell();
            }
            SetExecutor => {
                storage.executor = action.executor;
            }
            SetCode => {
                contract.setCodePostponed(action.code);
            }
        }
        entry = msg.actions.iterateNext(entry);
    }
    storage.save();
}

fun onInternalMessage(in: InMessage) {
    // A plain transfer (no body, or a text comment) is a deposit.
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy AllowedMessage.fromSlice(in.body);
    match (msg) {
        ExecuteMandate => executeMandate(in.senderAddress, msg),
        ExecuteRoot => executeRoot(msg),
        else => {
            // Any other message (a text comment, jetton notifications, excesses) is accepted as is.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    // A jetton transfer that failed returns its value; the item stays used (Wallet sees the payout failed).
}

get fun rootNonce(): int {
    return WalletStorage.load().rootNonce;
}

get fun isSigner(x: int, y: int): bool {
    return WalletStorage.load().signers.exists(keyId({ x, y }));
}

get fun isUsed(leaf: int): bool {
    return WalletStorage.load().used.exists(leaf);
}

get fun rootKey(): (int, int) {
    val root = WalletStorage.load().root.load();
    return (root.x, root.y);
}

get fun executor(): address {
    return WalletStorage.load().executor;
}
