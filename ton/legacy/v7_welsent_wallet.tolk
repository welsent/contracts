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
//  - Root operations: signer changes, a new root key, a new executor, a new code (owner-only upgrade, the address
//    stays), recovery keys — signed by the root Passkey over rootDigest; several networks at once: EIP-191 hash of the
//    Merkle root of every network's digest.
//  - Recovery (v2, stage 11): recovery Passkeys (1 of 1 or 2 of 3) start a 24-hour timelock; afterwards anyone may
//    execute it: the new Passkey becomes the root key and the only mandate signer. The root key cancels it meanwhile.
//    The approvals sign the EVM RecoveryModule challenge of the scope the root key set with the keys (the owner's EVM
//    smart account and that module; none — this wallet), so one approval per recovery Passkey covers every network.
//    v1 wallets get this code by SetCode; their storage has no recovery field yet and reads as "no recovery keys".
//  - Mandate calls pay their own way (v4, 2026-10-10, internal review TW-2): the executor's call must carry every
//    transfer's TON; the wallet's balance drops by exactly the item's TON amounts, the rest of the call returns to it.
//  - SendMessage (v3, stage 12): the root Passkey sends any message from the wallet — TON or a jetton transfer through
//    its own jetton wallet — so the owner can withdraw without Welsent's executor (the Wallet App's fallback). The root
//    key could already replace the code, so this adds no power; a message that would destroy the wallet is refused.
//  - 24-hour root timelock (v5, 2026-10-10, internal review X-1): a signed root operation applies at once only
//    cancellations — RemoveSigner, CancelRecovery, CancelScheduled — and Schedule(actionsHash); anything else (a signer
//    or recovery keys added, the root key, the executor, the code, a SendMessage) is signed as Schedule of the cell hash
//    of its actions dictionary. From 24 hours later, for 7 days, anyone sends ExecuteScheduled with exactly those actions
//    and they run once, without a signature. The plans live in the root key's cell: a new root key (its own scheduled
//    SetRootKey, or a recovery) is a new cell and voids every plan of the earlier key. Mandates never wait.
//  - Signing window (v6, 2026-10-11, internal review X-1): an item to a recipient the wallet has never paid is paid only
//    when the Passkey signed in Welsent's signing window — the clientDataJSON after the challenge is
//    `","origin":"<one of the window origins of the cluster>"` then `}` or `,"crossOrigin":false` — and the recipient is
//    known from then on. The fee leg goes only to the wallet's treasury (set in the initial state; SetTreasury — a root
//    action, scheduled) and is at most a tenth of the item. Treasury and known recipients live in the root cell after
//    the plans, kept across a new root key.
//    clientDataJSON's rest is whole bytes in at most two cells (R2-3, 2026-10-11): the signature and the window check
//    read the same bytes.
//  - Known-only signers (v7, 2026-10-11, API stage 1): a signer added with AddKnownOnlySigner (a company's server key for
//    its API payouts; scheduled like every signer change) never pays a recipient the wallet has not paid, whatever its
//    signature says — a server key writes its own clientDataJSON and could claim the signing window's origin. Their key
//    ids are in the settings after the known recipients (absent in a v6 wallet's settings: none); AddSigner,
//    RemoveSigner and a recovery clear the flag.

const MANDATE_DOMAIN = 0x84d08c4166cf3c75ef445db0bce8d72fa63c57d72f92dfbb9068cff9e9022797   // keccak256("Welsent.Mandate.v1")
// keccak256("TonMandateItem(uint256 chainId,bytes32 wallet,bytes32 token,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)")
const ITEM_TYPEHASH = 0x957b65d731fda3e84986745a497b19574fb230ac3b561c1282776568582c7413
// keccak256("TonRootOperation(uint256 chainId,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)")
const ROOT_TYPEHASH = 0x292cfdf91f33210a248739a047bce7d658cbc0e0d1106b8e84d0bd9454e6df5b
const MAX_SIGNERS = 10
const VERSION = 7
const FEE_CAP_DIVISOR = 10                   // v6: the fee leg is at most a tenth of the item
const RECOVERY_DELAY = 86400                 // 24 hours
const ROOT_DELAY = 86400                     // v5: a scheduled root operation runs 24 hours after it was signed…
const ROOT_WINDOW = 604800                   // …within 7 days
const RECOVERY_DOMAIN = 0x9c558b5a622d0912071b1b99e100bc0293c7ad5bf2b801ee544067fcefd217ef   // keccak256("Welsent.Recovery.v1")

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
const ERR_POLICY = 410
const ERR_DUPLICATE_KEY = 411
const ERR_NO_RECOVERY_KEYS = 412
const ERR_REQUEST_USED = 413
const ERR_NOT_ENOUGH_APPROVALS = 414
const ERR_NO_PENDING_RECOVERY = 415
const ERR_TIMELOCK = 416
const ERR_INVALID_NEW_OWNER = 417
const ERR_SEND_MODE = 418
const ERR_VALUE = 419
const ERR_MUST_BE_SCHEDULED = 420
const ERR_ALREADY_SCHEDULED = 421
const ERR_NOT_SCHEDULED = 422
const ERR_SCHEDULE_NOT_DUE = 424
const ERR_SCHEDULE_EXPIRED = 425
const ERR_NESTED_SCHEDULE = 426
const ERR_NOT_IN_SIGNING_WINDOW = 427         // v6: a recipient never paid, signed outside the signing window
const ERR_FEE = 428                           // v6: a fee leg not to the treasury, or above a tenth
const ERR_KNOWN_ONLY = 429                    // v7: a known-only signer paying a recipient never paid

// Value each outgoing jetton transfer carries (its fees; the excess returns to the executor).
const JETTON_TRANSFER_VALUE = ton("0.05")
// What a mandate call must carry beyond its jetton transfers: its own compute, the TON legs' forwarding and the excess
// message back to the executor (v4).
const MANDATE_MARGIN = ton("0.01")

struct P256Key {
    x: uint256
    y: uint256
}

/// The v1 storage: every wallet's data starts with it (a v1 wallet's data is exactly this).
struct WalletStorageV1 {
    index: uint256
    chainId: uint32
    executor: address
    rootNonce: uint64
    root: Cell<P256Key>
    signers: map<uint256, P256Key>   // id = keccak256(x ‖ y)
    used: map<uint256, uint48>       // item leaf → its validUntil (pruned once expired)
}

struct PendingRecovery {
    requestId: uint256
    newX: uint256
    newY: uint256
    readyAt: uint48
}

/// v2: the recovery keys (id = keccak256(x ‖ y)) and the scope their approvals sign (both 0 — this wallet).
struct RecoveryState {
    threshold: uint8                 // 0 — no recovery keys
    keys: map<uint256, P256Key>
    scopeModule: uint160
    scopeAccount: uint160
    pending: Cell<PendingRecovery>?
    usedRequests: map<uint256, bool>
}

struct WalletStorage {
    index: uint256
    chainId: uint32
    executor: address
    rootNonce: uint64
    root: cell                       // the root key (P256Key); v5: then what it scheduled (map<uint256, uint48>, actions hash → readyAt)
    signers: map<uint256, P256Key>
    used: map<uint256, uint48>
    recovery: Cell<RecoveryState>?   // absent in a v1 wallet's data
}

/// v6: where the fee legs go and the recipients the wallet has paid (account id → true); in the root cell after the plans.
/// v7: then the known-only signers (key id → true; not in a v6 wallet's settings).
struct WalletSettings {
    treasury: address?
    known: map<uint256, bool>
    knownOnly: map<uint256, bool>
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
struct (0x06) SetRecoveryKeys { threshold: uint8, keys: map<uint256, P256Key>, scopeModule: uint160, scopeAccount: uint160 }
struct (0x07) RemoveRecoveryKeys {}
struct (0x08) CancelRecovery {}
/// v3: an outgoing message of the wallet (`message` — a MessageRelaxed cell) with its send mode.
struct (0x09) SendMessage { mode: uint8, message: cell }
/// v5: the actions whose dictionary has this cell hash may run 24 hours later; and the owner's cancel of it.
struct (0x0a) Schedule { actionsHash: uint256 }
struct (0x0b) CancelScheduled { actionsHash: uint256 }
/// v6: where the fee legs go (scheduled, like the executor).
struct (0x0c) SetTreasury { treasury: address }
/// v7: a signer that pays only recipients the wallet has paid (scheduled, like AddSigner).
struct (0x0d) AddKnownOnlySigner { key: P256Key }
type RootAction = AddSigner | RemoveSigner | SetRootKey | SetExecutor | SetCode | SetRecoveryKeys | RemoveRecoveryKeys | CancelRecovery | SendMessage
    | Schedule | CancelScheduled | SetTreasury | AddKnownOnlySigner

struct RecoveryTerms {
    authenticatorIdHash: uint256
    validUntil: uint48
}

struct RecoveryRequest {
    requestId: uint256
    newX: uint256
    newY: uint256
    terms: Cell<RecoveryTerms>       // a cell of its own: the request does not fit 1023 bits with it
}

struct Approval {
    key: P256Key
    webauthn: Cell<WebAuthn>
}

/// Anyone may send it: the recovery keys' approvals decide.
struct (0x57e1c003) InitiateRecovery {
    queryId: uint64
    request: Cell<RecoveryRequest>
    approvals: map<uint8, Cell<Approval>>
}

/// Anyone may send it once the timelock is over.
struct (0x57e1c004) ExecuteRecovery {
    queryId: uint64
}

/// v5: anyone may send it once a scheduled root operation is due — its exact actions, no signature.
struct (0x57e1c005) ExecuteScheduled {
    queryId: uint64
    actions: map<uint8, cell>
}

type AllowedMessage = ExecuteMandate | ExecuteRoot | InitiateRecovery | ExecuteRecovery | ExecuteScheduled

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

fun WalletStorage.load(): WalletStorage {
    var data = contract.getData().beginParse();
    val base = data.loadAny<WalletStorageV1>();
    // A v1 wallet's data ends after `used`: it has no recovery keys yet.
    val recovery = data.remainingBitsCount() > 0 ? data.loadAny<Cell<RecoveryState>?>() : null;
    return {
        index: base.index, chainId: base.chainId, executor: base.executor, rootNonce: base.rootNonce, root: base.root as cell,
        signers: base.signers, used: base.used, recovery,
    };
}

fun noRecovery(): RecoveryState {
    return { threshold: 0, keys: createEmptyMap<uint256, P256Key>(), scopeModule: 0, scopeAccount: 0, pending: null, usedRequests: createEmptyMap<uint256, bool>() };
}

fun WalletStorage.recoveryState(self): RecoveryState {
    return self.recovery == null ? noRecovery() : self.recovery!.load();
}

fun WalletStorage.rootKey(self): P256Key {
    return self.root.beginParse().loadAny<P256Key>();
}

/// v5: the root operations the current root key scheduled (none in an earlier version's root cell).
fun WalletStorage.plans(self): map<uint256, uint48> {
    var data = self.root.beginParse();
    data.skipBits(512);
    return data.remainingBitsCount() > 0 ? data.loadAny<map<uint256, uint48>>() : createEmptyMap<uint256, uint48>();
}

/// v6: the treasury and the known recipients (none in an earlier version's root cell); v7: the known-only signers (none
/// in a v6 wallet's settings).
fun WalletStorage.settings(self): WalletSettings {
    var data = self.root.beginParse();
    data.skipBits(512);
    if (data.remainingBitsCount() > 0) {
        data.loadAny<map<uint256, uint48>>();
    }
    val stored = data.remainingBitsCount() > 0 ? data.loadMaybeRef() : null;
    if (stored == null) {
        return { treasury: null, known: createEmptyMap<uint256, bool>(), knownOnly: createEmptyMap<uint256, bool>() };
    }
    var fields = stored!.beginParse();
    val treasury = fields.loadAny<address?>();
    val known = fields.loadAny<map<uint256, bool>>();
    val knownOnly = fields.remainingBitsCount() > 0 ? fields.loadAny<map<uint256, bool>>() : createEmptyMap<uint256, bool>();
    return { treasury, known, knownOnly };
}

fun WalletStorage.writeRoot(mutate self, key: P256Key, plans: map<uint256, uint48>, settings: WalletSettings) {
    self.root = beginCell().storeAny<P256Key>(key).storeAny<map<uint256, uint48>>(plans).storeAny<Cell<WalletSettings>?>(settings.toCell()).endCell();
}

fun WalletStorage.setPlans(mutate self, plans: map<uint256, uint48>) {
    self.writeRoot(self.rootKey(), plans, self.settings());
}

fun WalletStorage.setSettings(mutate self, settings: WalletSettings) {
    self.writeRoot(self.rootKey(), self.plans(), settings);
}

/// A new root key: what the earlier key scheduled is gone; the treasury and the known recipients stay.
fun WalletStorage.setRootKey(mutate self, key: P256Key) {
    self.writeRoot(key, createEmptyMap<uint256, uint48>(), self.settings());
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

/// The next byte of `first`, then of `second` (clientDataRest and its continuation); -1 — none left.
fun takeByte(mutate first: slice, mutate second: slice): int {
    if (first.remainingBitsCount() >= 8) {
        return first.loadUint(8);
    }
    if (second.remainingBitsCount() >= 8) {
        return second.loadUint(8);
    }
    return -1;
}

/// Whether the bytes of `first` ‖ `second` start with `expected` (consumed as they match).
fun startsWith(mutate first: slice, mutate second: slice, expected: slice): bool {
    var want = expected;
    while (want.remainingBitsCount() >= 8) {
        if (takeByte(mutate first, mutate second) != want.loadUint(8)) {
            return false;
        }
    }
    return true;
}

/// One accepted origin: right after the challenge `","origin":"<origin>"`, then `}` or `,"crossOrigin":false`.
fun afterChallengeIs(webauthn: WebAuthn, origin: slice): bool {
    var rest = webauthn.clientDataRest.beginParse();
    var more = rest.remainingRefsCount() > 0 ? rest.preloadRef().beginParse() : beginCell().endCell().beginParse();
    val field = beginCell().storeUint(0x222c226f726967696e223a22, 96).storeSlice(origin).storeUint(0x22, 8).endCell().beginParse();
    if (!startsWith(mutate rest, mutate more, field)) {
        return false;
    }
    var restB = rest;
    var moreB = more;
    return startsWith(mutate rest, mutate more, beginCell().storeUint(0x7d, 8).endCell().beginParse())
        | startsWith(mutate restB, mutate moreB, beginCell().storeUint(0x2c2263726f73734f726967696e223a66616c7365, 160).endCell().beginParse());
}

/// v6: the Passkey signed in Welsent's signing window (mainnet, global id 239: production's only).
fun signedInWindow(chainId: uint32, webauthn: WebAuthn): bool {
    val production = beginCell().storeUint(0x68747470733a2f2f7369676e2e77656c73656e742e636f6d, 192).endCell().beginParse();   // https://sign.welsent.com
    if (afterChallengeIs(webauthn, production)) {
        return true;
    }
    if (chainId == 239) {
        return false;
    }
    val staging = beginCell().storeUint(0x68747470733a2f2f7369676e2e77656c73656e742e646576, 192).endCell().beginParse();      // https://sign.welsent.dev
    val local = beginCell().storeUint(0x687474703a2f2f6c6f63616c686f73743a35313930, 168).endCell().beginParse();              // http://localhost:5190
    return afterChallengeIs(webauthn, staging) | afterChallengeIs(webauthn, local);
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
    // Whole bytes in two parts and nothing beyond (internal review R2-3, 2026-10-11): what the signature hashes is
    // exactly what the signing window check reads byte by byte.
    assert (((rest.remainingBitsCount() % 8) == 0) & (rest.remainingRefsCount() <= 1)
        & ((more.remainingBitsCount() % 8) == 0) & (more.remainingRefsCount() == 0)) throw ERR_SIGNATURE;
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

fun executeMandate(sender: address, callValue: coins, msg: ExecuteMandate) {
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
    val webauthn = msg.webauthn.load();
    verifyWebAuthn(signer, challenge, webauthn);
    // v6: the fee leg only to the treasury, at most a tenth; a recipient never paid only from the signing window.
    var settings = storage.settings();
    if (fee.feeAmount > 0) {
        assert (settings.treasury != null) throw ERR_FEE;
        assert (fee.feeRecipient == settings.treasury!) throw ERR_FEE;
        assert (fee.feeAmount <= item.amount / FEE_CAP_DIVISOR) throw ERR_FEE;
    }
    val recipientId = accountId(item.recipient);
    if (!settings.known.exists(recipientId)) {
        // v7: never by a known-only signer, whose clientDataJSON is its own.
        assert (!settings.knownOnly.exists(keyId(signer))) throw ERR_KNOWN_ONLY;
        assert (signedInWindow(storage.chainId, webauthn)) throw ERR_NOT_IN_SIGNING_WINDOW;
        settings.known.set(recipientId, true);
        storage.setSettings(settings);
    }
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
    // The call pays its own transfers (v4): the customer's TON never covers Welsent's fees.
    val jettonLegs = item.jettonWallet == null ? 0 : (item.amount > 0 ? 1 : 0) + (fee.feeAmount > 0 ? 1 : 0);
    assert (callValue >= JETTON_TRANSFER_VALUE * jettonLegs + MANDATE_MARGIN) throw ERR_VALUE;
    val original = contract.getOriginalBalance();
    val held: coins = original > callValue ? original - callValue : 0;
    val tonOut: coins = item.jettonWallet == null ? item.amount + fee.feeAmount : 0;
    storage.save();
    val queryId = leaf & 0xFFFFFFFFFFFFFFFF;
    sendLeg(item, item.recipient, item.amount, storage.executor, queryId);
    sendLeg(item, fee.feeRecipient, fee.feeAmount, storage.executor, queryId);
    // The wallet keeps what it held less the item's TON amounts; what is left of the call returns to the executor.
    reserveToncoinsOnBalance(held > tonOut ? held - tonOut : 0, RESERVE_MODE_AT_MOST);
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: storage.executor }).send(SEND_MODE_CARRY_ALL_BALANCE + SEND_MODE_IGNORE_ERRORS);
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
    verifyWebAuthn(storage.rootKey(), challenge, msg.webauthn.load());
    // The timelock (v5): a signature applies at once only cancellations and Schedule.
    var check = msg.actions.findFirst();
    while (check.isFound) {
        val action = RootAction.fromCell(check.loadValue());
        var immediate = false;
        match (action) {
            RemoveSigner => { immediate = true; }
            CancelRecovery => { immediate = true; }
            Schedule => { immediate = true; }
            CancelScheduled => { immediate = true; }
            AddSigner => {}
            SetRootKey => {}
            SetExecutor => {}
            SetCode => {}
            SetRecoveryKeys => {}
            RemoveRecoveryKeys => {}
            SendMessage => {}
            SetTreasury => {}
            AddKnownOnlySigner => {}
        }
        assert (immediate) throw ERR_MUST_BE_SCHEDULED;
        check = msg.actions.iterateNext(check);
    }
    storage.rootNonce += 1;
    applyActions(mutate storage, msg.actions, false);
    storage.save();
}

/// v5: a scheduled root operation, once due — its exact actions, once; anyone may send it (and pays its gas).
fun executeScheduled(msg: ExecuteScheduled) {
    var storage = WalletStorage.load();
    val actionsHash: uint256 = msg.actions.isEmpty() ? 0 as uint256 : msg.actions.toLowLevelDict()!.hash();
    var plans = storage.plans();
    val found = plans.get(actionsHash);
    assert (found.isFound) throw ERR_NOT_SCHEDULED;
    val readyAt = found.loadValue();
    assert (blockchain.now() >= readyAt) throw ERR_SCHEDULE_NOT_DUE;
    assert (blockchain.now() <= readyAt + ROOT_WINDOW) throw ERR_SCHEDULE_EXPIRED;
    plans.delete(actionsHash);
    storage.setPlans(plans);
    applyActions(mutate storage, msg.actions, true);
    storage.save();
}

/// A new mandate signer (at most MAX_SIGNERS); v7: known-only or not — a key added again takes the new flag.
fun addSigner(mutate storage: WalletStorage, key: P256Key, knownOnly: bool) {
    val id = keyId(key);
    assert (storage.signers.addIfNotExists(id, key)) throw ERR_SIGNER_EXISTS;
    var count = 0;
    var signer = storage.signers.findFirst();
    while (signer.isFound) { count += 1; signer = storage.signers.iterateNext(signer); }
    assert (count <= MAX_SIGNERS) throw ERR_TOO_MANY_SIGNERS;
    var settings = storage.settings();
    if (knownOnly) {
        settings.knownOnly.set(id, true);
        storage.setSettings(settings);
    } else if (settings.knownOnly.delete(id)) {
        storage.setSettings(settings);
    }
}

/// The root actions in order: signed ones (cancellations and schedules), or `scheduled` ones once due.
fun applyActions(mutate storage: WalletStorage, actions: map<uint8, cell>, scheduled: bool) {
    var entry = actions.findFirst();
    while (entry.isFound) {
        val action = RootAction.fromCell(entry.loadValue());
        match (action) {
            AddSigner => {
                addSigner(mutate storage, action.key, false);
            }
            AddKnownOnlySigner => {
                addSigner(mutate storage, action.key, true);
            }
            RemoveSigner => {
                assert (storage.signers.delete(keyId(action.key))) throw ERR_SIGNER_NOT_FOUND;
                var settings = storage.settings();
                if (settings.knownOnly.delete(keyId(action.key))) {
                    storage.setSettings(settings);
                }
            }
            SetRootKey => {
                storage.setRootKey(action.key);
            }
            SetExecutor => {
                storage.executor = action.executor;
            }
            SetCode => {
                contract.setCodePostponed(action.code);
            }
            SetRecoveryKeys => {
                // Fixed policies only: 1 of 1, 2 of 3. A key change cancels a pending recovery.
                var count = 0;
                var key = action.keys.findFirst();
                while (key.isFound) { count += 1; key = action.keys.iterateNext(key); }
                assert (((action.threshold == 1) & (count == 1)) | ((action.threshold == 2) & (count == 3))) throw ERR_POLICY;
                assert ((action.scopeModule == 0) == (action.scopeAccount == 0)) throw ERR_POLICY;
                var state = storage.recoveryState();
                state.threshold = action.threshold;
                state.keys = action.keys;
                state.scopeModule = action.scopeModule;
                state.scopeAccount = action.scopeAccount;
                state.pending = null;
                storage.recovery = state.toCell();
            }
            RemoveRecoveryKeys => {
                var state = storage.recoveryState();
                state.threshold = 0;
                state.keys = createEmptyMap<uint256, P256Key>();
                state.scopeModule = 0;
                state.scopeAccount = 0;
                state.pending = null;
                storage.recovery = state.toCell();
            }
            CancelRecovery => {
                var state = storage.recoveryState();
                assert (state.pending != null) throw ERR_NO_PENDING_RECOVERY;
                state.pending = null;
                storage.recovery = state.toCell();
            }
            SendMessage => {
                // +32 would destroy the wallet once its balance is zero: its state (signers, nonce) must stay.
                assert ((action.mode & 32) == 0) throw ERR_SEND_MODE;
                sendRawMessage(action.message, action.mode);
            }
            Schedule => {
                assert (!scheduled) throw ERR_NESTED_SCHEDULE;
                var plans = storage.plans();
                // Expired plans are dropped (a few per call): they can never run.
                var pruned = 0;
                var plan = plans.findFirst();
                while (plan.isFound & (pruned < 2)) {
                    val next = plans.iterateNext(plan);
                    if (plan.loadValue() + ROOT_WINDOW < blockchain.now()) {
                        plans.delete(plan.getKey());
                        pruned += 1;
                    }
                    plan = next;
                }
                assert (plans.addIfNotExists(action.actionsHash, blockchain.now() + ROOT_DELAY)) throw ERR_ALREADY_SCHEDULED;
                storage.setPlans(plans);
            }
            CancelScheduled => {
                assert (!scheduled) throw ERR_NESTED_SCHEDULE;
                var plans = storage.plans();
                assert (plans.delete(action.actionsHash)) throw ERR_NOT_SCHEDULED;
                storage.setPlans(plans);
            }
            SetTreasury => {
                var settings = storage.settings();
                settings.treasury = action.treasury;
                storage.setSettings(settings);
            }
        }
        entry = actions.iterateNext(entry);
    }
}

/// The EVM RecoveryModule's challenge for the scope (none — this wallet as module and account). No chain id: one
/// approval covers the owner's wallets on every network.
fun recoveryChallenge(state: RecoveryState, request: RecoveryRequest, terms: RecoveryTerms): uint256 {
    val scoped = state.scopeAccount != 0;
    val module: uint256 = scoped ? state.scopeModule as uint256 : accountId(contract.getAddress());
    val account: uint256 = scoped ? state.scopeAccount as uint256 : accountId(contract.getAddress());
    val a = beginCell().storeUint(RECOVERY_DOMAIN, 256).storeUint(module, 256).storeUint(account, 256);
    val b = beginCell().storeUint(request.requestId, 256).storeUint(request.newX, 256).storeUint(request.newY, 256);
    val c = beginCell().storeUint(terms.authenticatorIdHash, 256).storeUint(terms.validUntil, 256);
    return keccak4(a.endCell().beginParse(), b.endCell().beginParse(), c.endCell().beginParse(), beginCell().endCell().beginParse());
}

fun initiateRecovery(msg: InitiateRecovery) {
    var storage = WalletStorage.load();
    var state = storage.recoveryState();
    assert (state.threshold != 0) throw ERR_NO_RECOVERY_KEYS;
    val request = msg.request.load();
    assert ((request.newX != 0) | (request.newY != 0)) throw ERR_INVALID_NEW_OWNER;
    val terms = request.terms.load();
    assert (blockchain.now() <= terms.validUntil) throw ERR_EXPIRED;
    assert (!state.usedRequests.exists(request.requestId)) throw ERR_REQUEST_USED;
    val challenge = recoveryChallenge(state, request, terms);
    var counted = createEmptyMap<uint256, bool>();
    var valid = 0;
    var entry = msg.approvals.findFirst();
    while (entry.isFound) {
        val approval = entry.loadValue().load();
        val id = keyId(approval.key);
        // Each recovery key counts once; a key that is not one is skipped (its approval proves nothing).
        if (state.keys.exists(id) & !counted.exists(id)) {
            verifyWebAuthn(approval.key, challenge, approval.webauthn.load());
            counted.set(id, true);
            valid += 1;
        }
        entry = msg.approvals.iterateNext(entry);
    }
    assert (valid >= state.threshold) throw ERR_NOT_ENOUGH_APPROVALS;
    state.usedRequests.set(request.requestId, true);
    state.pending = PendingRecovery {
        requestId: request.requestId, newX: request.newX, newY: request.newY, readyAt: blockchain.now() + RECOVERY_DELAY,
    }.toCell();
    storage.recovery = state.toCell();
    storage.save();
}

/// After the timelock: the new Passkey is the root key and the only mandate signer.
fun executeRecovery() {
    var storage = WalletStorage.load();
    var state = storage.recoveryState();
    assert (state.pending != null) throw ERR_NO_PENDING_RECOVERY;
    val pending = state.pending!.load();
    assert (blockchain.now() >= pending.readyAt) throw ERR_TIMELOCK;
    val key: P256Key = { x: pending.newX, y: pending.newY };
    storage.setRootKey(key);
    var signers = createEmptyMap<uint256, P256Key>();
    signers.set(keyId(key), key);
    storage.signers = signers;
    // v7: the new Passkey is an ordinary signer; no known-only signer is left.
    var settings = storage.settings();
    settings.knownOnly = createEmptyMap<uint256, bool>();
    storage.setSettings(settings);
    state.pending = null;
    storage.recovery = state.toCell();
    storage.save();
}

fun onInternalMessage(in: InMessage) {
    // A plain transfer (no body, or a text comment) is a deposit.
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy AllowedMessage.fromSlice(in.body);
    match (msg) {
        ExecuteMandate => executeMandate(in.senderAddress, in.valueCoins, msg),
        ExecuteRoot => executeRoot(msg),
        InitiateRecovery => initiateRecovery(msg),
        ExecuteRecovery => executeRecovery(),
        ExecuteScheduled => executeScheduled(msg),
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
    val root = WalletStorage.load().rootKey();
    return (root.x, root.y);
}

get fun executor(): address {
    return WalletStorage.load().executor;
}

get fun version(): int {
    return VERSION;
}

/// (threshold, scopeModule, scopeAccount, pending requestId, pending readyAt); threshold 0 — no recovery keys.
get fun recoveryState(): (int, int, int, int, int) {
    val state = WalletStorage.load().recoveryState();
    if (state.pending == null) {
        return (state.threshold, state.scopeModule, state.scopeAccount, 0, 0);
    }
    val pending = state.pending!.load();
    return (state.threshold, state.scopeModule, state.scopeAccount, pending.requestId, pending.readyAt);
}

/// v5: when the scheduled root operation with this actions hash may run; 0 — none that can (absent, voided by a new root
/// key, or past its window).
get fun scheduledReadyAt(actionsHash: int): int {
    val found = WalletStorage.load().plans().get(actionsHash);
    if (!found.isFound) {
        return 0;
    }
    val readyAt = found.loadValue();
    return blockchain.now() > readyAt + ROOT_WINDOW ? 0 : readyAt;
}

get fun isRecoveryKey(x: int, y: int): bool {
    val state = WalletStorage.load().recoveryState();
    return (state.threshold != 0) & state.keys.exists(keyId({ x, y }));
}

/// v6: where the fee legs go (null — not set: no fee leg is paid).
get fun treasury(): address? {
    return WalletStorage.load().settings().treasury;
}

/// v7: whether this signer pays only recipients the wallet has paid.
get fun isKnownOnlySigner(x: int, y: int): bool {
    return WalletStorage.load().settings().knownOnly.exists(keyId({ x, y }));
}

/// v6: whether the wallet has paid the recipient with this account id (its address hash).
get fun isKnownRecipient(recipientId: int): bool {
    return WalletStorage.load().settings().known.exists(recipientId);
}
