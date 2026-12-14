tolk 1.4.2

// WelsentWallet on TON — a company's Passkey wallet (SECURITY-CRITICAL). The model of src/WelsentWallet.sol and the
// Solana welsent_wallet program, so one Passkey signature covers payouts on every network:
//  - The address is the hash of the initial state (this code + index, chain id, executor, root key and, when given, the
//    settings): known before anything exists, deposits may arrive first; the executor's first message deploys it.
//  - Mandates: the executor sends funds only as an exact item of a mandate a registered signer signed — a Merkle root
//    (keccak256, sorted pairs) over items of all networks, challenge keccak256(MANDATE_DOMAIN ‖ root). The TON leaf
//    binds the chain id, this wallet, its own jetton wallet of the token (none — TON), the recipient, the amounts, the
//    expiry and the item id. Each item runs once. No payout runs while a recovery is pending.
//  - Passkey signatures: P256_CHKSIGNS over authenticatorData ‖ SHA-256(clientDataJSON); clientDataJSON is rebuilt
//    here as the WebAuthn prefix ‖ base64url(challenge) ‖ the rest the browser wrote, so the challenge is exact. The
//    rest is whole bytes in at most two cells: the signature and the signing-window check read the same bytes.
//  - Mandate calls pay their own way (audit/INTERNAL_REVIEW.md TW-2): the executor's call must carry every transfer's
//    fees; the wallet's balance drops by exactly the item's TON amounts, the rest of the call returns to the executor.
//  - Signing window (audit/INTERNAL_REVIEW.md X-1): an item to a recipient the wallet does not know is paid only when
//    the Passkey signed in Welsent's signing window — the clientDataJSON after the challenge is
//    `","origin":"<one of the window origins for this chain id>"` then `}` or `,"crossOrigin":false` — and the
//    recipient is known from then on. An item of amount 0 only adds the recipient. An item whose token is FORGET_TOKEN
//    (amount 0, fee 0, no memo) removes its recipient from the known ones — any signer, no window, nothing sent.
//  - Known-only signers: a signer added with AddKnownOnlySigner (e.g. a company server's key) never pays a recipient
//    the wallet does not know, whatever its signature says — a server key writes its own clientDataJSON and could claim
//    the signing window's origin. AddSigner, RemoveSigner and a new root key by recovery or Resolve clear the flag.
//  - Fee leg: only to the wallet's treasury (from the initial settings or SetTreasury), at most a twentieth of the
//    item's amount plus a fixed allowance (1 TON on a TON item, 1 000 000 base units on a jetton item).
//  - Memo: an item may carry a text comment in its signature — its leaf is keccak256(leaf ‖ keccak256(memo)) — as an
//    optional reference after the item's fee leg. The recipient's leg carries the comment: a TON transfer as its text
//    body, a jetton transfer as the forward payload with 1 nanoton forwarded.
//  - Root operations: signer changes, a new root key, recovery keys, the treasury, the owner's delay, a new code, any
//    outgoing message (SendMessage: the owner can withdraw without the executor; a mode that could destroy the wallet
//    is refused), the exit address and exits — signed by the root Passkey over rootDigest; several networks at once:
//    the EIP-191 hash of the Merkle root of every network's digest.
//  - Root timelock (audit/INTERNAL_REVIEW.md X-1): a signed root operation applies at once only RemoveSigner,
//    CancelScheduled, Schedule(actionsHash), a SetRootDelay that does not shorten the delay, a SetCode of a
//    registry-approved code of a higher version, a ProposeSafeAddress signed in the signing window, and Exit. Anything
//    else is signed as Schedule of the cell hash of its actions dictionary; from the owner's delay later, for 7 days,
//    anyone sends ExecuteScheduled with exactly those actions and they run once, without a signature. The plans live in
//    the root key's cell: a new root key voids every plan of the earlier key. Mandates never wait.
//  - The owner's delay (SetRootDelay): 1 hour to 72 hours; 24 hours when none was chosen (the testnet: 5 minutes for
//    the default and the minimum). The recovery delay is fixed: 24 hours (the testnet: 5 minutes).
//  - Code changes: SetCode keeps the address, the funds and the data; the new code must read this data layout. It
//    applies at once only through the wallet's version registry (welsent_registry.tolk, in the settings from creation),
//    which forwards the owner's signed root operation with the hash and version of a code it approved
//    (ExecuteApprovedUpgradeV2): exactly that code, a version above VERSION, no recovery pending. Any other code waits
//    the owner's delay.
//  - Recovery: recovery Passkeys (1 of 1, 2 of 3 or 2 of 2) start a 24-hour timelock; afterwards anyone may execute it: the new
//    Passkey becomes the root key and the only signer. The approvals sign the EVM RecoveryModule challenges of the scope
//    set with the keys (a module and account; none — this wallet), so one approval per recovery Passkey covers every
//    network.
//  - Recovery ranks above root: starting a recovery voids every plan of the root key and a proposed exit address, and
//    stops payouts while it is pending; meanwhile a signed root operation may only remove a signer, cancel a plan or
//    exit, and the recovery keys cannot be changed. The root key cannot cancel a recovery (CancelRecovery is refused);
//    the recovery keys cancel it at the threshold (CancelRecoveryByKeys; under 2 of 2 either one). A pending request is never replaced. The root
//    key and the recovery keys together decide at once (Resolve: a new root key and/or new recovery keys; it cancels a
//    pending recovery).
//  - Exit address: proposed by a root operation signed in the signing window (ProposeSafeAddress, never through a
//    plan), in effect the owner's delay later (ApplySafeAddress, anyone). Exit — TON (the storage reserve stays) or a
//    jetton through the wallet's own jetton wallet, to the exit address — applies at once, also during a recovery.
//  - Executor: the wallet's executors registry (welsent_executors.tolk) names who sends mandates; it sends the wallet
//    its executor (ExecutorFromRegistry) and the wallet takes it only from that registry. A wallet whose initial
//    settings name the registry (part of its address) is linked from the start, for good; LinkRegistry is refused
//    (446): the executor could link a wallet to a "registry" of its own and hold the seat for good (audit
//    INTERNAL_REVIEW.md R3-11), so a wallet made without a registry keeps its stored executor. The owner never chooses
//    the executor: SetExecutor and SetBackupExecutor are refused.
//  - Storage: `load()` and `settings()` accept every shorter layout written by earlier wallet code (ton/legacy/), so a
//    wallet on earlier code takes this code by SetCode and keeps its state.

const MANDATE_DOMAIN = 0x84d08c4166cf3c75ef445db0bce8d72fa63c57d72f92dfbb9068cff9e9022797   // keccak256("Welsent.Mandate.v1")
// keccak256("TonMandateItem(uint256 chainId,bytes32 wallet,bytes32 token,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)")
const ITEM_TYPEHASH = 0x957b65d731fda3e84986745a497b19574fb230ac3b561c1282776568582c7413
// keccak256("TonRootOperation(uint256 chainId,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)")
const ROOT_TYPEHASH = 0x292cfdf91f33210a248739a047bce7d658cbc0e0d1106b8e84d0bd9454e6df5b
const MAX_SIGNERS = 10
const VERSION = 15
const FEE_CAP_DIVISOR = 20                   // the fee leg is at most a twentieth of the item's amount…
// …plus a fixed allowance — 1 TON on a TON item, 1 000 000 base units (1 unit of a 6-decimal jetton) on a jetton item,
// whatever the jetton's decimals: a small payout can carry its whole network fee, with no minimum amount.
const TON_FEE_ALLOWANCE = 1000000000
const JETTON_FEE_ALLOWANCE = 1000000
const RECOVERY_DELAY = 86400                 // 24 hours (the testnet: TESTNET_DELAY)
const ROOT_DELAY = 86400                     // the default owner's delay: a scheduled root operation runs 24 hours after it was signed…
const ROOT_WINDOW = 604800                   // …within 7 days
const MAX_ROOT_DELAY = 259200                // the longest delay an owner may choose (72 hours)
const MIN_ROOT_DELAY = 3600                  // the shortest (1 hour; the testnet: TESTNET_DELAY)
const TESTNET_DELAY = 300                    // the testnet's default and minimum root delay and its recovery delay (5 minutes)
const TESTNET_GLOBAL_ID = -3                 // config param 19 of the testnet; mainnet's is -239
const RECOVERY_DOMAIN = 0x9c558b5a622d0912071b1b99e100bc0293c7ad5bf2b801ee544067fcefd217ef   // keccak256("Welsent.Recovery.v1")
// The EVM RecoveryModule's cancel and resolve domains — keccak256("Welsent.RecoveryCancel.v1"), keccak256("Welsent.RecoveryResolve.v1")
const CANCEL_DOMAIN = 0x48073014e596570c41c06cdaefa876570d9b24016ab089e7ea1c323b1a7ff370
// keccak256("Welsent.MandateItemMemo.v1"): the memo leaf's domain (signing/src/memo.ts).
const MEMO_TAG = 0xfc3916cd033885d7370f5cec7000678ab8a315fe2ddeeb4062e26713b740e48f
const RESOLVE_DOMAIN = 0x1b76b462fbc54588d14063bdc14167499b824389d1a8675e8a47c871358da95c
// What a TON exit leaves on the wallet (its storage fees).
const STORAGE_RESERVE = ton("0.05")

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
const ERR_DUPLICATE_KEY = 411                 // defined but never thrown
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
const ERR_NOT_IN_SIGNING_WINDOW = 427         // an unknown recipient or an exit address proposal signed outside the signing window
const ERR_FEE = 428                           // a fee leg not to the treasury, or above the cap (amount / 20 + allowance)
const ERR_KNOWN_ONLY = 429                    // a known-only signer paying an unknown recipient
const ERR_DELAY_TOO_LONG = 430                // a root delay above 72 hours
const ERR_NOT_REGISTRY = 431                  // an approved upgrade not from the wallet's version registry
const ERR_MEMO = 432                          // a memo not of whole bytes, 1 to 120 of them, in one cell
const ERR_RECOVERY_PENDING = 433              // refused while a recovery is pending (payouts, plans, recovery-key changes, a new recovery)
const ERR_ROOT_CANNOT_CANCEL = 434            // the root key cannot cancel a recovery (the recovery keys can)
const ERR_DELAY_TOO_SHORT = 435               // a root delay below the minimum
const ERR_NO_SAFE = 436                       // no exit address, or no proposed one
const ERR_NOT_ROOT_KEY = 437                  // a Resolve's root approval is not the root key's
const ERR_KEYS_MISMATCH = 438                 // a Resolve's keys do not match its keys hash
const ERR_NOTHING_TO_RESOLVE = 439            // a Resolve must change the root key, the recovery keys or both
const ERR_INVALID_SAFE = 440                  // an exit address of another workchain, or the wallet itself
const ERR_NOT_BACKUP = 441                    // defined but never thrown (as ERR_DUPLICATE_KEY)
const ERR_EXECUTOR_BY_ADMINS = 445            // SetExecutor / SetBackupExecutor: the executor is the registry's, not the owner's choice
const ERR_NOT_ITS_REGISTRY = 446              // an executor only from the wallet's executors registry; LinkRegistry (refused since v14)
const ERR_KEY_ID = 447                        // a recovery key is not stored under its own key id, keccak256(x ‖ y)
const ERR_KEY_ROLE = 448                      // a recovery key is (or would become) the root key, a mandate signer or the new root key (R3-9, R3-18)

const ERR_ZERO_TO_KNOWN = 442                 // an item of amount 0 (adds a recipient) to a recipient already known
const ERR_FORGET = 443                        // a forget item with an amount, a fee or a memo

// The token of an item that forgets its recipient (the 32-byte word 0x00…01 — the jetton wallet 0:00…01).
const FORGET_TOKEN = 1

const MAX_MEMO_BITS = 960                     // 120 bytes

// Value each outgoing jetton transfer carries (its fees; the excess returns to the executor).
const JETTON_TRANSFER_VALUE = ton("0.05")
// What a mandate call must carry beyond its jetton transfers: its own compute, the TON legs' forwarding and the excess
// message back to the executor.
const MANDATE_MARGIN = ton("0.01")

struct P256Key {
    x: uint256
    y: uint256
}

/// The first fields of every wallet's data (the data written by the first wallet code is exactly this).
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

/// The recovery keys (id = keccak256(x ‖ y)) and the scope their approvals sign (both 0 — this wallet).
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
    root: cell                       // the root key (P256Key), then its plans (map<uint256, uint48>, actions hash → readyAt), then Maybe ^WalletSettings
    signers: map<uint256, P256Key>
    used: map<uint256, uint48>
    recovery: Cell<RecoveryState>?   // absent in data written by the first wallet code: no recovery keys
}

/// The wallet's settings, in the root cell after the plans: where the fee legs go (null — no fee leg is paid), the known
/// recipients (account id → true), the known-only signers (key id → true), the owner's root delay (null — the default),
/// the version registry through which the wallet may move to newer code at once (only from the initial data; null —
/// none), the exit address (null — none), a proposed one, and the executors cell. Every field after `known` may be
/// absent in data written by earlier wallet code and then reads as its default (`settings()`).
struct WalletSettings {
    treasury: address?
    known: map<uint256, bool>
    knownOnly: map<uint256, bool>
    rootDelay: uint32?
    registry: address?
    safe: address?
    safeProposal: Cell<SafeProposal>?
    executors: Cell<Executors>?
}

/// `backup` and `primaryRevoked` are not used by this code (no backup executor sends anything); `registry` is the
/// wallet's executors registry (null — not linked; absent in a cell written by earlier code — read with `loadExecutors`).
struct Executors {
    backup: address
    primaryRevoked: bool
    registry: address?
}

/// An executors cell of any layout (one written by earlier code has no registry).
fun loadExecutors(stored: Cell<Executors>): Executors {
    var fields = (stored as cell).beginParse();
    val backup = fields.loadAddress();
    val primaryRevoked = fields.loadBool();
    val registry = fields.remainingBitsCount() > 0 ? fields.loadAny<address?>() : null;
    return { backup, primaryRevoked, registry };
}

/// A proposed exit address, in effect from `readyAt`.
struct SafeProposal {
    safe: address
    readyAt: uint48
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
/// An outgoing message of the wallet (`message` — a MessageRelaxed cell) with its send mode (+32 refused).
struct (0x09) SendMessage { mode: uint8, message: cell }
/// The actions whose dictionary has this cell hash may run the owner's delay later; and the owner's cancel of it.
struct (0x0a) Schedule { actionsHash: uint256 }
struct (0x0b) CancelScheduled { actionsHash: uint256 }
/// Where the fee legs go (scheduled).
struct (0x0c) SetTreasury { treasury: address }
/// A signer that pays only recipients the wallet knows (scheduled, like AddSigner).
struct (0x0d) AddKnownOnlySigner { key: P256Key }
/// The owner's root delay in seconds (1 hour — the testnet: 5 minutes — to 72 hours): one not shorter than the current
/// delay applies at once, a shorter one is scheduled.
struct (0x0e) SetRootDelay { delay: uint32 }
/// Proposes the exit address (only signed in the signing window, at once; never through a plan); in effect the owner's
/// delay later (ApplySafeAddress).
struct (0x0f) ProposeSafeAddress { safe: address }
/// `amount` to the exit address at once — TON (null jetton wallet) or a jetton through the wallet's own jetton wallet
/// (its fees paid by the call's value; from the wallet's balance inside a plan).
struct (0x10) Exit { jettonWallet: address?, amount: coins }
/// Refused (445): the owner never chooses an executor.
struct (0x11) SetBackupExecutor { backup: address? }
type RootAction = AddSigner | RemoveSigner | SetRootKey | SetExecutor | SetCode | SetRecoveryKeys | RemoveRecoveryKeys | CancelRecovery | SendMessage
    | Schedule | CancelScheduled | SetTreasury | AddKnownOnlySigner | SetRootDelay | ProposeSafeAddress | Exit | SetBackupExecutor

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

/// Anyone may send it once a scheduled root operation is due — its exact actions, no signature.
struct (0x57e1c005) ExecuteScheduled {
    queryId: uint64
    actions: map<uint8, cell>
}

/// The wallet's version registry forwards the owner's root operation with the hash of a code it approved, without a
/// version: handled as ExecuteRoot with version 0, so its SetCode is never immediate.
struct (0x57e1c006) ExecuteApprovedUpgrade {
    queryId: uint64
    approvedHash: uint256
    root: Cell<ExecuteRoot>
}

/// The version registry (welsent_registry.tolk) forwards the owner's root operation with an approved code's hash and
/// version number: a SetCode of exactly that code with a version above VERSION applies at once.
struct (0x57e1c00a) ExecuteApprovedUpgradeV2 {
    queryId: uint64
    approvedHash: uint256
    version: uint32
    root: Cell<ExecuteRoot>
}

/// Anyone — the proposed exit address takes effect once due.
struct (0x57e1c007) ApplySafeAddress {
    queryId: uint64
}

struct CancelRequest {
    requestId: uint256
    validUntil: uint48
}

/// Anyone — the recovery keys' approvals (the threshold) of cancelling the pending recovery.
struct (0x57e1c008) CancelRecoveryByKeys {
    queryId: uint64
    request: Cell<CancelRequest>
    approvals: map<uint8, Cell<Approval>>
}

struct ResolveTerms {
    authenticatorIdHash: uint256
    threshold: uint8                 // 0 — the recovery keys stay
    keysHash: uint256                // keccak256(abi.encode(keys)) of the values of `Resolve.keys` in map-key order
    validUntil: uint48
}

struct ResolveRequest {
    requestId: uint256
    newX: uint256                    // both 0 — the root key stays
    newY: uint256
    terms: Cell<ResolveTerms>
}

/// Anyone — the root key's and the recovery keys' approvals of a decision taken together, applied at once.
struct (0x57e1c009) Resolve {
    queryId: uint64
    request: Cell<ResolveRequest>
    keys: map<uint256, P256Key>      // the new recovery keys, each under its id keccak256(x ‖ y) (447 otherwise); empty when they stay
    rootApproval: Cell<Approval>
    approvals: map<uint8, Cell<Approval>>
}

/// The wallet's executors registry → the wallet: its executor now (welsent_executors.tolk's SyncExecutor).
struct (0x57e1c00c) ExecutorFromRegistry {
    queryId: uint64
    executor: address
}

/// Refused since v14 (446): earlier code let the executor of an unlinked wallet link it to any registry, once.
struct (0x57e1c00d) LinkRegistry {
    queryId: uint64
    registry: address
}

type AllowedMessage = ExecuteMandate | ExecuteRoot | InitiateRecovery | ExecuteRecovery | ExecuteScheduled | ExecuteApprovedUpgrade
    | ExecuteApprovedUpgradeV2 | ApplySafeAddress | CancelRecoveryByKeys | Resolve | ExecutorFromRegistry | LinkRegistry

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
fun keccak2(a: slice, b: slice): uint256
    asm "2 PUSHINT" "HASHEXT_KECCAK256";

@pure
fun sha256Of4(a: slice, b: slice, c: slice, d: slice): uint256
    asm "4 PUSHINT" "HASHEXT_SHA256";

fun WalletStorage.load(): WalletStorage {
    var data = contract.getData().beginParse();
    val base = data.loadAny<WalletStorageV1>();
    // Data written by the first wallet code ends after `used`: no recovery keys.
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

/// The root operations the current root key scheduled (none in a root cell written by the first wallet code).
fun WalletStorage.plans(self): map<uint256, uint48> {
    var data = self.root.beginParse();
    data.skipBits(512);
    return data.remainingBitsCount() > 0 ? data.loadAny<map<uint256, uint48>>() : createEmptyMap<uint256, uint48>();
}

/// The settings (defaults when the root cell has none); fields absent in data written by earlier code read as defaults.
fun WalletStorage.settings(self): WalletSettings {
    var data = self.root.beginParse();
    data.skipBits(512);
    if (data.remainingBitsCount() > 0) {
        data.loadAny<map<uint256, uint48>>();
    }
    val stored = data.remainingBitsCount() > 0 ? data.loadMaybeRef() : null;
    if (stored == null) {
        return {
            treasury: null, known: createEmptyMap<uint256, bool>(), knownOnly: createEmptyMap<uint256, bool>(), rootDelay: null, registry: null,
            safe: null, safeProposal: null, executors: null,
        };
    }
    var fields = stored!.beginParse();
    val treasury = fields.loadAny<address?>();
    val known = fields.loadAny<map<uint256, bool>>();
    val knownOnly = fields.remainingBitsCount() > 0 ? fields.loadAny<map<uint256, bool>>() : createEmptyMap<uint256, bool>();
    val rootDelay = fields.remainingBitsCount() > 0 ? fields.loadAny<uint32?>() : null;
    val registry = fields.remainingBitsCount() > 0 ? fields.loadAny<address?>() : null;
    val safe = fields.remainingBitsCount() > 0 ? fields.loadAny<address?>() : null;
    val safeProposal = fields.remainingBitsCount() > 0 ? fields.loadAny<Cell<SafeProposal>?>() : null;
    val executors = fields.remainingBitsCount() > 0 ? fields.loadAny<Cell<Executors>?>() : null;
    return { treasury, known, knownOnly, rootDelay, registry, safe, safeProposal, executors };
}

/// The testnet waits 5 minutes where mainnet waits 24 hours — read from the network itself (config param 19, the global
/// id), so no deployment can give mainnet the testnet's delays.
fun onTestnet(): bool {
    val param = blockchain.configParam(19);
    return (param != null) && (param!.beginParse().loadInt(32) == TESTNET_GLOBAL_ID);
}

fun recoveryDelay(): int {
    return onTestnet() ? TESTNET_DELAY : RECOVERY_DELAY;
}

/// The owner's root delay (24 hours — the testnet: 5 minutes — unless the owner chose another), never below the minimum.
fun WalletStorage.rootDelay(self): int {
    val chosen = self.settings().rootDelay;
    val delay: int = chosen == null ? (onTestnet() ? TESTNET_DELAY : ROOT_DELAY) : chosen! as int;
    // Never below the minimum (also for a smaller delay stored by earlier code).
    return delay < minRootDelay() ? minRootDelay() : delay;
}

/// The shortest root delay — an hour; the testnet's 5 minutes.
fun minRootDelay(): int {
    return onTestnet() ? TESTNET_DELAY : MIN_ROOT_DELAY;
}

/// The executor — the copy the executors registry sent; no backup.
fun WalletStorage.isExecutor(self, sender: address): bool {
    return sender == self.executor;
}

/// The wallet's executors registry (null — not linked).
fun WalletStorage.executorsRegistry(self): address? {
    val executors = self.settings().executors;
    return executors == null ? null : loadExecutors(executors!).registry;
}

/// The registry sends the wallet its executor; only the wallet's own executors registry is heard (446).
fun executorFromRegistry(sender: address, executor: address) {
    var storage = WalletStorage.load();
    val registry = storage.executorsRegistry();
    assert (registry != null) throw ERR_NOT_ITS_REGISTRY;
    assert (registry! == sender) throw ERR_NOT_ITS_REGISTRY;
    storage.executor = executor;
    storage.save();
}


/// A recovery of the wallet is pending.
fun WalletStorage.recovering(self): bool {
    return self.recoveryState().pending != null;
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

/// A new root key: what the earlier key scheduled is gone; the settings (treasury, known recipients, registries, exit
/// address) stay.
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

/// The Passkey signed in Welsent's signing window: https://sign.welsent.com; on the testnet (config param 19) and when the
/// wallet's chain id is not 239 (mainnet), also the staging and local origins — a wallet deployed on mainnet with a
/// testnet chain id still takes only production's (audit/INTERNAL_REVIEW.md R3-13).
fun signedInWindow(chainId: uint32, webauthn: WebAuthn): bool {
    val production = beginCell().storeUint(0x68747470733a2f2f7369676e2e77656c73656e742e636f6d, 192).endCell().beginParse();   // https://sign.welsent.com
    if (afterChallengeIs(webauthn, production)) {
        return true;
    }
    if ((chainId == 239) | !onTestnet()) {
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
    // Whole bytes in two parts and nothing beyond (audit/INTERNAL_REVIEW.md R2-3): what the signature hashes is exactly
    // what the signing window check reads byte by byte.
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

/// One leg of an item. A jetton transfer's query id is the leaf's low 64 bits, so a bounced transfer can be matched to
/// its payout (the transfer is asynchronous; the item stays used, the payout fails). `memo` (the recipient's leg only):
/// a text comment — a TON transfer's body; a jetton transfer's forward payload, 1 nanoton forwarded with it.
fun sendLeg(item: MandateItem, to: address, amount: coins, executor: address, queryId: uint64, memo: cell?) {
    if (amount == 0) {
        return;
    }
    val comment: cell? = memo == null ? null : beginCell().storeUint(0, 32).storeSlice(memo!.beginParse()).endCell();
    if (item.jettonWallet == null) {
        if (comment == null) {
            createMessage({ bounce: BounceMode.NoBounce, value: amount, dest: to }).send(SEND_MODE_PAY_FEES_SEPARATELY);
        } else {
            createMessage({ bounce: BounceMode.NoBounce, value: amount, dest: to, body: comment! }).send(SEND_MODE_PAY_FEES_SEPARATELY);
        }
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
            forwardTonAmount: comment == null ? 0 : 1,
            forwardPayload: comment == null
                ? beginCell().storeBool(false).endCell().beginParse()
                : beginCell().storeBool(true).storeRef(comment!).endCell().beginParse(),
        },
    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
}

/// An item's memo, if it was signed with one — an optional reference after its fee leg (absent in the encoding of an
/// item without one); whole bytes, 1 to 120, in one cell.
fun itemMemo(item: Cell<MandateItem>): cell? {
    var fields = (item as cell).beginParse();
    fields.loadAny<MandateItem>();
    if (fields.remainingBitsCount() == 0) {
        return null;
    }
    val memo = fields.loadMaybeRef();
    if (memo != null) {
        val text = memo!.beginParse();
        val bits = text.remainingBitsCount();
        assert ((bits > 0) & (bits <= MAX_MEMO_BITS) & (bits % 8 == 0) & (text.remainingRefsCount() == 0)) throw ERR_MEMO;
    }
    return memo;
}

fun executeMandate(sender: address, callValue: coins, msg: ExecuteMandate) {
    var storage = WalletStorage.load();
    assert (storage.isExecutor(sender)) throw ERR_ONLY_EXECUTOR;
    assert (!storage.recovering()) throw ERR_RECOVERY_PENDING;   // payouts stop while a recovery is pending
    val item = (msg.item as cell).beginParse().loadAny<MandateItem>();
    val memo = itemMemo(msg.item);
    assert (blockchain.now() <= item.validUntil) throw ERR_EXPIRED;
    val signer = msg.signer.load();
    assert (storage.signers.exists(keyId(signer))) throw ERR_UNKNOWN_SIGNER;
    val fee = item.fee.load();
    val base = itemLeaf(storage, item, fee);
    // Signed with a memo — keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo)): 96 bytes, so it is never a Merkle node
    // (keccak256 of two 32-byte words) and an item cannot be paid once with and once without its memo (audit R3-6).
    val leaf: uint256 = memo == null ? base
        : keccak1(beginCell().storeUint(MEMO_TAG, 256).storeUint(base, 256).storeUint(keccak1(memo!.beginParse()), 256).endCell().beginParse());
    val root = processProof(msg.proof, leaf);
    val challenge = keccak1(beginCell().storeUint(MANDATE_DOMAIN, 256).storeUint(root, 256).endCell().beginParse());
    val webauthn = msg.webauthn.load();
    verifyWebAuthn(signer, challenge, webauthn);
    // The fee leg only to the treasury, within the cap; an unknown recipient only from the signing window.
    var settings = storage.settings();
    val recipientId = accountId(item.recipient);
    // Forget the recipient — any signer, no window, nothing sent (not known: a no-op); the item is used as usual.
    if ((item.jettonWallet != null) && (accountId(item.jettonWallet!) == FORGET_TOKEN)) {
        assert ((item.amount == 0) & (fee.feeAmount == 0) & (memo == null)) throw ERR_FORGET;
        if (settings.known.delete(recipientId)) {
            storage.setSettings(settings);
        }
        markUsed(mutate storage, leaf, item.validUntil);
        assert (callValue >= MANDATE_MARGIN) throw ERR_VALUE;
        storage.save();
        returnCallValue(callValue, 0, storage.executor);
        return;
    }
    // A jetton wallet `0:000…0` hashes like no jetton wallet (TON): refused, so a signed TON item is never spent in the
    // jetton form, paying nobody (R3-21).
    assert (!((item.jettonWallet != null) && (accountId(item.jettonWallet!) == 0))) throw ERR_FORGET;
    if (fee.feeAmount > 0) {
        assert (settings.treasury != null) throw ERR_FEE;
        assert (fee.feeRecipient == settings.treasury!) throw ERR_FEE;
        val allowance = item.jettonWallet == null ? TON_FEE_ALLOWANCE : JETTON_FEE_ALLOWANCE;
        assert (fee.feeAmount <= item.amount / FEE_CAP_DIVISOR + allowance) throw ERR_FEE;
    }
    if (!settings.known.exists(recipientId)) {
        // Never by a known-only signer, whose clientDataJSON is its own.
        assert (!settings.knownOnly.exists(keyId(signer))) throw ERR_KNOWN_ONLY;
        assert (signedInWindow(storage.chainId, webauthn)) throw ERR_NOT_IN_SIGNING_WINDOW;
        settings.known.set(recipientId, true);
        storage.setSettings(settings);
    } else {
        // Amount 0 only adds a recipient not yet known.
        assert (item.amount > 0) throw ERR_ZERO_TO_KNOWN;
    }
    markUsed(mutate storage, leaf, item.validUntil);
    // The call pays its own transfers: the wallet's TON never covers the transfers' fees.
    val jettonLegs = item.jettonWallet == null ? 0 : (item.amount > 0 ? 1 : 0) + (fee.feeAmount > 0 ? 1 : 0);
    assert (callValue >= JETTON_TRANSFER_VALUE * jettonLegs + MANDATE_MARGIN) throw ERR_VALUE;
    val tonOut: coins = item.jettonWallet == null ? item.amount + fee.feeAmount : 0;
    storage.save();
    val queryId = leaf & 0xFFFFFFFFFFFFFFFF;
    sendLeg(item, item.recipient, item.amount, storage.executor, queryId, memo);
    sendLeg(item, fee.feeRecipient, fee.feeAmount, storage.executor, queryId, null);
    returnCallValue(callValue, tonOut, storage.executor);
}

/// How many marks after the new one a call looks at to drop expired ones.
const USED_SCAN = 4

/// Marks an item used (once); expired marks are dropped: an expired item can never be executed again. Only the
/// USED_SCAN marks after the new leaf are looked at (wrapping to the first): leaves are hashes, so these are a random
/// sample and the expired ones still go — the map stays near its live marks — while the call's gas no longer grows with
/// the map (audit/INTERNAL_REVIEW.md R3-12: scanning the whole map ran out of gas at ~1 100 live marks, which froze payouts).
fun markUsed(mutate storage: WalletStorage, leaf: uint256, validUntil: uint48) {
    assert (storage.used.addIfNotExists(leaf, validUntil)) throw ERR_ITEM_USED;
    var entry = storage.used.findKeyGreater(leaf);
    var wrapped = false;
    var looked = 0;
    while (looked < USED_SCAN) {
        if (!entry.isFound) {
            if (wrapped) {
                return;
            }
            wrapped = true;
            entry = storage.used.findFirst();
        }
        if (entry.getKey() == leaf) {
            return;   // back at the new mark: every other one was looked at
        }
        val next = storage.used.iterateNext(entry);
        if (entry.loadValue() < blockchain.now()) {
            storage.used.delete(entry.getKey());
        }
        entry = next;
        looked += 1;
    }
}

/// The wallet keeps what it held before the call less the item's TON amounts (`tonOut`); what is left of the call
/// returns to the executor.
fun returnCallValue(callValue: coins, tonOut: coins, executor: address) {
    val original = contract.getOriginalBalance();
    val held: coins = original > callValue ? original - callValue : 0;
    reserveToncoinsOnBalance(held > tonOut ? held - tonOut : 0, RESERVE_MODE_AT_MOST);
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: executor }).send(SEND_MODE_CARRY_ALL_BALANCE + SEND_MODE_IGNORE_ERRORS);
}

fun rootDigest(storage: WalletStorage, validUntil: uint48, actions: map<uint8, cell>): uint256 {
    val actionsHash: uint256 = actions.isEmpty() ? 0 as uint256 : actions.toLowLevelDict()!.hash();
    val a = beginCell().storeUint(ROOT_TYPEHASH, 256).storeUint(storage.chainId, 256).storeUint(accountId(contract.getAddress()), 256);
    val b = beginCell().storeUint(storage.rootNonce, 256).storeUint(validUntil, 256).storeUint(actionsHash, 256);
    return keccak4(a.endCell().beginParse(), b.endCell().beginParse(), beginCell().endCell().beginParse(), beginCell().endCell().beginParse());
}

/// `approvedHash` — a code the wallet's version registry approved (0 — none), `approvedVersion` its version (0 —
/// unknown): a SetCode of exactly it applies at once if the version is above VERSION and no recovery is pending.
/// `callValue` pays a jetton exit's fees.
fun executeRoot(msg: ExecuteRoot, approvedHash: uint256, approvedVersion: int, callValue: coins, sender: address) {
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
    val webauthn = msg.webauthn.load();
    verifyWebAuthn(storage.rootKey(), challenge, webauthn);
    // The timelock: a signature applies at once only RemoveSigner, CancelScheduled, Schedule, a delay not shorter than
    // the current one, an approved code of a higher version, an exit address proposal signed in the signing window and
    // Exit — while a recovery is pending only RemoveSigner, CancelScheduled and Exit.
    val recovering = storage.recovering();
    var jettonExits = 0;
    var exits = 0;
    var tonOut: coins = 0;
    var check = msg.actions.findFirst();
    while (check.isFound) {
        val action = RootAction.fromCell(check.loadValue());
        var immediate = false;
        match (action) {
            RemoveSigner => { immediate = true; }
            CancelRecovery => { throw ERR_ROOT_CANNOT_CANCEL; }
            Schedule => { immediate = !recovering; }
            CancelScheduled => { immediate = true; }
            AddSigner => {}
            SetRootKey => {}
            SetExecutor => { throw ERR_EXECUTOR_BY_ADMINS; }
            SetCode => {
                immediate = !recovering & (approvedHash != 0) & (action.code.hash() == approvedHash) & (approvedVersion > VERSION);
            }
            SetRecoveryKeys => {}
            RemoveRecoveryKeys => {}
            SendMessage => {}
            SetTreasury => {}
            AddKnownOnlySigner => {}
            SetBackupExecutor => { throw ERR_EXECUTOR_BY_ADMINS; }
            SetRootDelay => { immediate = !recovering & (action.delay >= storage.rootDelay()) & (action.delay <= MAX_ROOT_DELAY); }
            ProposeSafeAddress => {
                assert (signedInWindow(storage.chainId, webauthn)) throw ERR_NOT_IN_SIGNING_WINDOW;
                immediate = !recovering;
            }
            Exit => {
                immediate = true;
                exits += 1;
                if (action.jettonWallet != null) {
                    jettonExits += 1;
                } else {
                    tonOut += action.amount;
                }
            }
        }
        assert (immediate) throw (recovering ? ERR_RECOVERY_PENDING : ERR_MUST_BE_SCHEDULED);
        check = msg.actions.iterateNext(check);
    }
    // An exit's fees come from the call, never from the wallet's TON: the call carries its jetton transfers and a margin
    // for its own compute and forwarding, the wallet keeps what it held less the TON exits, the rest returns to the
    // sender (audit/INTERNAL_REVIEW.md R3-14: a stolen root key's repeated jetton exits burned the wallet's TON).
    assert (callValue >= JETTON_TRANSFER_VALUE * jettonExits + (exits > 0 ? MANDATE_MARGIN : 0 as coins)) throw ERR_VALUE;
    storage.rootNonce += 1;
    applyActions(mutate storage, msg.actions, false, callValue);
    storage.save();
    if (exits > 0) {
        returnCallValue(callValue, tonOut, sender);
    }
}

/// A scheduled root operation, once due — its exact actions, once; anyone may send it (and pays its gas).
fun executeScheduled(msg: ExecuteScheduled, callValue: coins) {
    var storage = WalletStorage.load();
    assert (!storage.recovering()) throw ERR_RECOVERY_PENDING;
    val actionsHash: uint256 = msg.actions.isEmpty() ? 0 as uint256 : msg.actions.toLowLevelDict()!.hash();
    var plans = storage.plans();
    val found = plans.get(actionsHash);
    assert (found.isFound) throw ERR_NOT_SCHEDULED;
    val readyAt = found.loadValue();
    assert (blockchain.now() >= readyAt) throw ERR_SCHEDULE_NOT_DUE;
    assert (blockchain.now() <= readyAt + ROOT_WINDOW) throw ERR_SCHEDULE_EXPIRED;
    plans.delete(actionsHash);
    storage.setPlans(plans);
    applyActions(mutate storage, msg.actions, true, callValue);
    storage.save();
}

/// A new mandate signer (at most MAX_SIGNERS), known-only or not (a plain AddSigner clears a stale known-only flag).
/// The key is none of the wallet's recovery keys (448, R3-18): a recovery key never becomes the root key or a signer —
/// by a recovery onto it, a resolve that keeps the recovery keys, the owner's key change or a new signer.
fun WalletStorage.requireNotARecoveryKey(self, key: P256Key) {
    val state = self.recoveryState();
    assert (!((state.threshold != 0) & state.keys.exists(keyId(key)))) throw ERR_KEY_ROLE;
}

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

/// The root actions in key order: signed ones allowed at once (`executeRoot`), or `scheduled` ones once due.
fun applyActions(mutate storage: WalletStorage, actions: map<uint8, cell>, scheduled: bool, callValue: coins) {
    var tonExited: coins = 0;   // the TON exits so far in this operation: together they keep the storage reserve (R3-21)
    var entry = actions.findFirst();
    while (entry.isFound) {
        val action = RootAction.fromCell(entry.loadValue());
        match (action) {
            AddSigner => {
                storage.requireNotARecoveryKey(action.key);
                addSigner(mutate storage, action.key, false);
            }
            AddKnownOnlySigner => {
                storage.requireNotARecoveryKey(action.key);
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
                storage.requireNotARecoveryKey(action.key);
                storage.setRootKey(action.key);
            }
            // The executor is the registry's, never the owner's choice (also inside a plan).
            SetExecutor => { throw ERR_EXECUTOR_BY_ADMINS; }
            SetBackupExecutor => { throw ERR_EXECUTOR_BY_ADMINS; }
            SetCode => {
                contract.setCodePostponed(action.code);
            }
            SetRecoveryKeys => {
                // Fixed policies only: 1 of 1, 2 of 3, 2 of 2; scope both zero or both set. Never while a recovery is pending.
                assert ((action.scopeModule == 0) == (action.scopeAccount == 0)) throw ERR_POLICY;
                var state = storage.recoveryState();
                assert (state.pending == null) throw ERR_RECOVERY_PENDING;
                setRecoveryKeys(mutate state, action.threshold, action.keys, keyId(storage.rootKey()), storage.signers, 0);
                state.scopeModule = action.scopeModule;
                state.scopeAccount = action.scopeAccount;
                storage.recovery = state.toCell();
            }
            RemoveRecoveryKeys => {
                var state = storage.recoveryState();
                assert (state.pending == null) throw ERR_RECOVERY_PENDING;
                state.threshold = 0;
                state.keys = createEmptyMap<uint256, P256Key>();
                state.scopeModule = 0;
                state.scopeAccount = 0;
                storage.recovery = state.toCell();
            }
            CancelRecovery => {
                // The root key never cancels a recovery, not even through a plan.
                throw ERR_ROOT_CANNOT_CANCEL;
            }
            ProposeSafeAddress => {
                // Only signed in the signing window (`executeRoot`), never through a plan.
                assert (!scheduled) throw ERR_NOT_IN_SIGNING_WINDOW;
                val (workchain, _) = action.safe.getWorkchainAndHash();
                assert ((workchain == BASECHAIN) & (action.safe != contract.getAddress())) throw ERR_INVALID_SAFE;
                var settings = storage.settings();
                settings.safeProposal = SafeProposal { safe: action.safe, readyAt: blockchain.now() + storage.rootDelay() }.toCell();
                storage.setSettings(settings);
            }
            Exit => {
                val safe = storage.settings().safe;
                assert (safe != null) throw ERR_NO_SAFE;
                if (action.jettonWallet == null) {
                    // TON from what the wallet held before this call; the storage reserve stays.
                    val original = contract.getOriginalBalance();
                    val held: coins = original > callValue ? original - callValue : 0;
                    assert (held >= tonExited + action.amount + STORAGE_RESERVE) throw ERR_VALUE;
                    tonExited += action.amount;
                    createMessage({ bounce: BounceMode.NoBounce, value: action.amount, dest: safe! }).send(SEND_MODE_PAY_FEES_SEPARATELY);
                } else {
                    createMessage({
                        bounce: BounceMode.Only256BitsOfBody,
                        value: JETTON_TRANSFER_VALUE,
                        dest: action.jettonWallet!,
                        body: AskToTransfer {
                            queryId: 0,
                            jettonAmount: action.amount,
                            transferRecipient: safe!,
                            sendExcessesTo: safe!,
                            customPayload: null,
                            forwardTonAmount: 0,
                            forwardPayload: beginCell().storeBool(false).endCell().beginParse(),
                        },
                    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
                }
            }
            SendMessage => {
                // +32 would destroy the wallet once its balance is zero: its state (signers, nonce) must stay.
                assert ((action.mode & 32) == 0) throw ERR_SEND_MODE;
                sendRawMessage(action.message, action.mode);
            }
            Schedule => {
                assert (!scheduled) throw ERR_NESTED_SCHEDULE;
                var plans = storage.plans();
                assert (plans.addIfNotExists(action.actionsHash, blockchain.now() + storage.rootDelay())) throw ERR_ALREADY_SCHEDULED;
                // Expired plans are dropped: of the USED_SCAN after the new one (wrapping; hashes, so a random sample), as
                // in `markUsed` — a walk of the whole map ran out of gas once a stolen root key filled it (R3-21).
                var plan = plans.findKeyGreater(action.actionsHash);
                var wrapped = false;
                var looked = 0;
                while (looked < USED_SCAN) {
                    if (!plan.isFound & !wrapped) {
                        wrapped = true;
                        plan = plans.findFirst();
                    }
                    if (!plan.isFound) {
                        looked = USED_SCAN;
                    } else if (plan.getKey() == action.actionsHash) {
                        looked = USED_SCAN;   // back at the new plan: every other one was looked at
                    } else {
                        val next = plans.iterateNext(plan);
                        if (plan.loadValue() + ROOT_WINDOW < blockchain.now()) {
                            plans.delete(plan.getKey());
                        }
                        plan = next;
                        looked += 1;
                    }
                }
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
            SetRootDelay => {
                assert (action.delay <= MAX_ROOT_DELAY) throw ERR_DELAY_TOO_LONG;
                assert (action.delay >= minRootDelay()) throw ERR_DELAY_TOO_SHORT;
                var settings = storage.settings();
                settings.rootDelay = action.delay;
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

/// The number of keys, at most 4.
fun keyCount(keys: map<uint256, P256Key>): int {
    var count = 0;
    var key = keys.findFirst();
    while (key.isFound & (count < 4)) {
        count += 1;
        key = keys.iterateNext(key);
    }
    return count;
}

/// The recovery keys and their policy (fixed: 1 of 1, 2 of 3, 2 of 2); the scope stays.
/// `rootId`, `signers`, `heirId` (0 — none): no recovery key may be the root key, a mandate signer or the root key a
/// Resolve installs — a recovery key that is also the root key would make one signature both sides of a Resolve (R3-9).
fun setRecoveryKeys(mutate state: RecoveryState, threshold: uint8, keys: map<uint256, P256Key>, rootId: uint256, signers: map<uint256, P256Key>, heirId: uint256) {
    val count = keyCount(keys);
    var key = keys.findFirst();
    while (key.isFound) {
        // Each key under its own id: approvals are counted by the id of the key that signed (audit/INTERNAL_REVIEW.md R3-1).
        assert (key.getKey() == keyId(key.loadValue())) throw ERR_KEY_ID;
        assert ((key.getKey() != rootId) & !signers.exists(key.getKey()) & (key.getKey() != heirId)) throw ERR_KEY_ROLE;
        key = keys.iterateNext(key);
    }
    assert (((threshold == 1) & (count == 1)) | ((threshold == 2) & ((count == 2) | (count == 3)))) throw ERR_POLICY;
    state.threshold = threshold;
    state.keys = keys;
}

/// The scope's module and account (none — this wallet as both): whose EVM RecoveryModule challenges the keys sign.
fun scopeOf(state: RecoveryState): (uint256, uint256) {
    val scoped = state.scopeAccount != 0;
    val module: uint256 = scoped ? state.scopeModule as uint256 : accountId(contract.getAddress());
    val account: uint256 = scoped ? state.scopeAccount as uint256 : accountId(contract.getAddress());
    return (module, account);
}

/// At least the threshold of the current recovery keys signed `challenge` (each key counts once).
fun countApprovals(state: RecoveryState, challenge: uint256, approvals: map<uint8, Cell<Approval>>): int {
    var counted = createEmptyMap<uint256, bool>();
    var valid = 0;
    var entry = approvals.findFirst();
    while (entry.isFound) {
        val approval = entry.loadValue().load();
        val id = keyId(approval.key);
        if (state.keys.exists(id) & !counted.exists(id)) {
            verifyWebAuthn(approval.key, challenge, approval.webauthn.load());
            counted.set(id, true);
            valid += 1;
        }
        entry = approvals.iterateNext(entry);
    }
    return valid;
}

/// Every plan of the root key and a proposed exit address are void.
fun WalletStorage.voidPlans(mutate self) {
    var settings = self.settings();
    settings.safeProposal = null;
    self.writeRoot(self.rootKey(), createEmptyMap<uint256, uint48>(), settings);
}

/// The recovery keys, at the threshold (under 2 of 2 — either one), stop the pending recovery; payouts resume, the plans stay void.
fun cancelRecoveryByKeys(msg: CancelRecoveryByKeys) {
    var storage = WalletStorage.load();
    var state = storage.recoveryState();
    assert (state.threshold != 0) throw ERR_NO_RECOVERY_KEYS;
    assert (state.pending != null) throw ERR_NO_PENDING_RECOVERY;
    val request = msg.request.load();
    assert (state.pending!.load().requestId == request.requestId) throw ERR_NO_PENDING_RECOVERY;
    assert (blockchain.now() <= request.validUntil) throw ERR_EXPIRED;
    val (module, account) = scopeOf(state);
    val challenge = keccak4(
        beginCell().storeUint(CANCEL_DOMAIN, 256).storeUint(module, 256).storeUint(account, 256).endCell().beginParse(),
        beginCell().storeUint(request.requestId, 256).storeUint(request.validUntil, 256).endCell().beginParse(),
        beginCell().endCell().beginParse(), beginCell().endCell().beginParse(),
    );
    val needed = keyCount(state.keys) == 2 ? 1 : state.threshold as int;
    assert (countApprovals(state, challenge, msg.approvals) >= needed) throw ERR_NOT_ENOUGH_APPROVALS;
    state.pending = null;
    storage.recovery = state.toCell();
    storage.save();
}

/// keccak256(abi.encode(bytes32[2][] keys)) of the values of `keys` in map-key order — the EVM module's keysHash.
fun keysHashOf(keys: map<uint256, P256Key>): uint256 {
    var parts = createEmptyMap<uint8, cell>();
    var count = 0;
    var entry = keys.findFirst();
    while (entry.isFound) {
        val key = entry.loadValue();
        parts.set(count, beginCell().storeUint(key.x, 256).storeUint(key.y, 256).endCell());
        count += 1;
        entry = keys.iterateNext(entry);
    }
    val header = beginCell().storeUint(32, 256).storeUint(count, 256).endCell().beginParse();
    if (count == 1) {
        return keccak2(header, parts.get(0).loadValue().beginParse());
    }
    if (count == 2) {
        return keccak4(header, parts.get(0).loadValue().beginParse(), parts.get(1).loadValue().beginParse(), beginCell().endCell().beginParse());
    }
    assert (count == 3) throw ERR_POLICY;
    return keccak4(header, parts.get(0).loadValue().beginParse(), parts.get(1).loadValue().beginParse(), parts.get(2).loadValue().beginParse());
}

/// The root key and the recovery keys decided together — at once: a new root key (the only mandate signer, as after a
/// recovery) and/or new recovery keys (the scope stays); a pending recovery is cancelled, the plans and a proposed exit
/// address are void. One kind of key alone never does this.
fun resolve(msg: Resolve) {
    var storage = WalletStorage.load();
    var state = storage.recoveryState();
    assert (state.threshold != 0) throw ERR_NO_RECOVERY_KEYS;
    val request = msg.request.load();
    val terms = request.terms.load();
    assert (blockchain.now() <= terms.validUntil) throw ERR_EXPIRED;
    assert (!state.usedRequests.exists(request.requestId)) throw ERR_REQUEST_USED;
    val newRoot = (request.newX != 0) | (request.newY != 0);
    assert (newRoot | (terms.threshold != 0)) throw ERR_NOTHING_TO_RESOLVE;
    if (terms.threshold != 0) {
        assert (keysHashOf(msg.keys) == terms.keysHash) throw ERR_KEYS_MISMATCH;
    }
    val (module, account) = scopeOf(state);
    val challenge = keccak4(
        beginCell().storeUint(RESOLVE_DOMAIN, 256).storeUint(module, 256).storeUint(account, 256).endCell().beginParse(),
        beginCell().storeUint(request.requestId, 256).storeUint(request.newX, 256).storeUint(request.newY, 256).endCell().beginParse(),
        beginCell().storeUint(terms.authenticatorIdHash, 256).storeUint(terms.threshold, 256).storeUint(terms.keysHash, 256).endCell().beginParse(),
        beginCell().storeUint(terms.validUntil, 256).endCell().beginParse(),
    );
    val rootApproval = msg.rootApproval.load();
    val root = storage.rootKey();
    assert ((rootApproval.key.x == root.x) & (rootApproval.key.y == root.y)) throw ERR_NOT_ROOT_KEY;
    // One key is never both sides (R3-18): a root key that is also a recovery key is refused, and a new root key that
    // stays beside the current recovery keys is not one of them.
    storage.requireNotARecoveryKey(root);
    if (newRoot & (terms.threshold == 0)) {
        storage.requireNotARecoveryKey({ x: request.newX, y: request.newY });
    }
    val rootWebauthn = rootApproval.webauthn.load();
    verifyWebAuthn(root, challenge, rootWebauthn);
    // At once, so never blind: the root key's approval was made in Welsent's signing window (R3-9).
    assert (signedInWindow(storage.chainId, rootWebauthn)) throw ERR_NOT_IN_SIGNING_WINDOW;
    assert (countApprovals(state, challenge, msg.approvals) >= state.threshold) throw ERR_NOT_ENOUGH_APPROVALS;
    state.usedRequests.set(request.requestId, true);
    state.pending = null;
    if (terms.threshold != 0) {
        val heirId: uint256 = newRoot ? keyId({ x: request.newX, y: request.newY }) : 0;
        setRecoveryKeys(mutate state, terms.threshold, msg.keys, keyId(root), storage.signers, heirId);
    }
    storage.recovery = state.toCell();
    storage.voidPlans();
    if (newRoot) {
        val key: P256Key = { x: request.newX, y: request.newY };
        storage.setRootKey(key);
        var signers = createEmptyMap<uint256, P256Key>();
        signers.set(keyId(key), key);
        storage.signers = signers;
        var settings = storage.settings();
        settings.knownOnly = createEmptyMap<uint256, bool>();
        // A new root key: the exit address and its proposal go (one a thief planted would outlive him — R3-13).
        settings.safe = null;
        settings.safeProposal = null;
        storage.setSettings(settings);
    }
    storage.save();
}

/// The proposed exit address takes effect once due (anyone may send it).
fun applySafeAddress() {
    var storage = WalletStorage.load();
    var settings = storage.settings();
    assert (settings.safeProposal != null) throw ERR_NO_SAFE;
    val proposal = settings.safeProposal!.load();
    assert (blockchain.now() >= proposal.readyAt) throw ERR_SCHEDULE_NOT_DUE;
    settings.safe = proposal.safe;
    settings.safeProposal = null;
    storage.setSettings(settings);
    storage.save();
}

fun initiateRecovery(msg: InitiateRecovery) {
    var storage = WalletStorage.load();
    var state = storage.recoveryState();
    assert (state.threshold != 0) throw ERR_NO_RECOVERY_KEYS;
    // A pending request is never replaced (two holders of one recovery key would restart it forever).
    assert (state.pending == null) throw ERR_RECOVERY_PENDING;
    val request = msg.request.load();
    assert ((request.newX != 0) | (request.newY != 0)) throw ERR_INVALID_NEW_OWNER;
    // The new root key is never a recovery key (448, R3-18).
    assert (!state.keys.exists(keyId({ x: request.newX, y: request.newY }))) throw ERR_KEY_ROLE;
    val terms = request.terms.load();
    assert (blockchain.now() <= terms.validUntil) throw ERR_EXPIRED;
    assert (!state.usedRequests.exists(request.requestId)) throw ERR_REQUEST_USED;
    val challenge = recoveryChallenge(state, request, terms);
    // Each recovery key counts once; a key that is not one is skipped (its approval proves nothing).
    assert (countApprovals(state, challenge, msg.approvals) >= state.threshold) throw ERR_NOT_ENOUGH_APPROVALS;
    state.usedRequests.set(request.requestId, true);
    state.pending = PendingRecovery {
        requestId: request.requestId, newX: request.newX, newY: request.newY, readyAt: blockchain.now() + recoveryDelay(),
    }.toCell();
    storage.recovery = state.toCell();
    // At once — every plan of the root key and a proposed exit address are void.
    storage.voidPlans();
    storage.save();
}

/// After the timelock (no upper bound): the new Passkey is the root key and the only mandate signer; the treasury, known
/// recipients, registries and recovery keys stay; the exit address is cleared (audit/INTERNAL_REVIEW.md R3-13: one a
/// thief planted would outlive him), the new owner proposes one again under the delay.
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
    // The new Passkey is an ordinary signer; no known-only signer is left; no exit address.
    var settings = storage.settings();
    settings.knownOnly = createEmptyMap<uint256, bool>();
    settings.safe = null;
    settings.safeProposal = null;
    storage.setSettings(settings);
    state.pending = null;
    storage.recovery = state.toCell();
    storage.save();
}

fun onInternalMessage(in: InMessage) {
    // A body shorter than 32 bits is a plain transfer: a deposit.
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    val msg = lazy AllowedMessage.fromSlice(in.body);
    match (msg) {
        ExecuteMandate => executeMandate(in.senderAddress, in.valueCoins, msg),
        ExecuteRoot => executeRoot(msg, 0, 0, in.valueCoins, in.senderAddress),
        ExecuteApprovedUpgrade => {
            // No version: its SetCode waits the owner's delay like any code.
            val registry = WalletStorage.load().settings().registry;
            assert (registry != null) throw ERR_NOT_REGISTRY;
            assert (in.senderAddress == registry!) throw ERR_NOT_REGISTRY;
            executeRoot(msg.root.load(), msg.approvedHash, 0, in.valueCoins, in.senderAddress);
        }
        ExecuteApprovedUpgradeV2 => {
            val registry = WalletStorage.load().settings().registry;
            assert (registry != null) throw ERR_NOT_REGISTRY;
            assert (in.senderAddress == registry!) throw ERR_NOT_REGISTRY;
            executeRoot(msg.root.load(), msg.approvedHash, msg.version, in.valueCoins, in.senderAddress);
        }
        ApplySafeAddress => applySafeAddress(),
        CancelRecoveryByKeys => cancelRecoveryByKeys(msg),
        Resolve => resolve(msg),
        ExecutorFromRegistry => executorFromRegistry(in.senderAddress, msg.executor),
        LinkRegistry => { throw ERR_NOT_ITS_REGISTRY; }
        InitiateRecovery => initiateRecovery(msg),
        ExecuteRecovery => executeRecovery(),
        ExecuteScheduled => executeScheduled(msg, in.valueCoins),
        else => {
            // Any other message (a text comment, jetton notifications, excesses) is accepted as is.
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    // A jetton transfer that failed returns its value; the item stays used, the payout failed.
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

/// The executors cell's `backup` (null — none) and `primaryRevoked` (neither is used by this code).
get fun executors(): (address?, bool) {
    val executors = WalletStorage.load().settings().executors;
    if (executors == null) {
        return (null, false);
    }
    val loaded = loadExecutors(executors!);
    return (loaded.backup, loaded.primaryRevoked);
}

/// The wallet's executors registry (null — not linked).
get fun executorsRegistry(): address? {
    return WalletStorage.load().executorsRegistry();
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

/// When the scheduled root operation with this actions hash may run; 0 — none that can (absent, voided by a new root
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

/// The owner's effective root delay in seconds.
get fun rootDelay(): int {
    return WalletStorage.load().rootDelay();
}

/// The exit address (null — none).
get fun safeAddress(): address? {
    return WalletStorage.load().settings().safe;
}

/// A proposed exit address and when it takes effect (null, 0 — none).
get fun safeProposal(): (address?, int) {
    val proposal = WalletStorage.load().settings().safeProposal;
    if (proposal == null) {
        return (null, 0);
    }
    val loaded = proposal!.load();
    return (loaded.safe, loaded.readyAt);
}

/// Where the fee legs go (null — not set: no fee leg is paid).
get fun treasury(): address? {
    return WalletStorage.load().settings().treasury;
}

/// Whether this signer pays only recipients the wallet knows.
get fun isKnownOnlySigner(x: int, y: int): bool {
    return WalletStorage.load().settings().knownOnly.exists(keyId({ x, y }));
}

/// Whether the recipient with this account id (its address hash) is known: paid or added by an item, not forgotten.
get fun isKnownRecipient(recipientId: int): bool {
    return WalletStorage.load().settings().known.exists(recipientId);
}
