// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentSigningWindow} from "./WelsentSigningWindow.sol";

/// Welsent's executors registry (`WelsentExecutors`): names the executor that sends mandates.
interface IWelsentExecutors {
    function executor() external view returns (address);
}

/// The fee cap's allowances: the tokens a fee may be in (up to four, fixed; `address(0)` — TRX), the registry their
/// amounts are set in (`WelsentAllowances`), and TRX's maximum.
struct FeeConfig {
    address[] tokens;
    address allowances;
    uint256 nativeMax;
}

/// The implementation's delays: the default root delay, the recovery delay and the shortest root delay an owner may choose.
struct WalletDelays {
    uint48 root;
    uint48 recovery;
    uint48 minRoot;
}

/// The version registry (`WelsentRegistry`).
interface IWelsentRegistry {
    function isApproved(address version) external view returns (bool);
}

/// @title WelsentWallet — a Passkey wallet for networks without ERC-4337 (TRON first; SECURITY-CRITICAL)
/// @notice One contract does what Kernel + WelsentMandateValidator + WelsentRecoveryModule do
/// on EVM networks, with the same formats, so one Passkey signature can cover operations on both:
///  - **Mandates** — the Welsent executor (msg.sender) sends funds only as an exact item of a mandate a registered
///    Passkey signed: Merkle root over items, challenge `keccak256(abi.encode(MANDATE_DOMAIN, root))`, the leaf binds the
///    chain and this wallet (as both "module" and "account"), each item once, before its expiry. The executor pays the
///    network resources (TRON energy); without a signed item it can move nothing.
///  - **Root operations** — any set of calls the wallet makes as itself (signer and recovery-key changes, a token
///    return, …), signed by the root Passkey over `rootDigest`. For several networks at once the
///    Passkey signs the EIP-191 hash of a sorted-pair Merkle root whose leaves are each network's operation hash — the
///    multi-chain convention of the EVM root validator. Anyone may submit; the signature decides.
///  - **Recovery** — recovery Passkeys (policy 1 of 1, 2 of 3 or 2 of 2) start a timelock (`RECOVERY_DELAY`); afterwards anyone
///    may execute it: the new Passkey becomes the root key and the only mandate signer. Only the recovery keys stop it
///    meanwhile (`cancelRecovery`; under 2 of 2 either one is enough), or the root key and the recovery keys together (`resolve`); the root key alone cannot.
///    The approvals sign the EVM `WelsentRecoveryModule` challenge of the scope the root key set with the keys — the owner's
///    EVM smart account and that module — so one approval per recovery Passkey covers the EVM account and this wallet.
///    Without a scope (no EVM account) the wallet itself is both "module" and "account".
///  - **Root key and code** — the root key replaces itself (`setRootKey`) and the wallet's code
///    (`upgradeTo`) only by a root operation, like `SetRootKey`/`SetCode` of the Solana and TON wallets.
///  - **Timelock** (audit/INTERNAL_REVIEW.md X-1) — a signed root operation takes effect at once only if every call in it
///    is a cancellation (`removeSigner`, `cancelScheduled`), `schedule`, a raise of the delay (`setRootDelay`), an
///    approved newer version (`upgradeTo`, below) or an exit address proposal (`proposeSafeAddress`, below), or if it is
///    an exit to the exit address. Anything else — a transfer, a signer or recovery keys added, the root key, the
///    treasury, other code — is signed as `schedule(keccak256(abi.encode(calls)))`; from the owner's delay
///    (`rootDelay`) later, for `ROOT_WINDOW` (7 days), anyone runs exactly those calls once with `executeScheduled`
///    (no signature: the schedule is the owner's). The root key `cancelScheduled`s it meanwhile; a new root key —
///    `setRootKey`, a recovery or `resolve` — voids everything scheduled. Mandates (payouts) never wait.
///  - **Signing window** (audit/INTERNAL_REVIEW.md X-1) — a mandate item to a recipient the wallet has never paid
///    is accepted only when the Passkey signed in Welsent's signing window (WebAuthn origin one of `signingOrigin0..3`,
///    fixed in the implementation); the recipient is known from then on. The fee leg goes only to the wallet's
///    `treasury` (set at creation, changed only by a root operation — scheduled).
///  - **Known-only signers** — a signer added with `addKnownOnlySigner` (a company's server key for its
///    API payouts) never pays a recipient the wallet has not paid, whatever its signature says: a server key writes its
///    own clientDataJSON and could claim the signing window's origin, so for it the window proves nothing.
///  - **The owner's delay** — `setRootDelay`, from `MIN_ROOT_DELAY` (non-zero, set at deployment) to `MAX_ROOT_DELAY`
///    (72 hours); a wallet that never chose waits `DEFAULT_ROOT_DELAY`. Raising it applies at once, lowering it waits
///    the current delay. A stored delay below the minimum counts as the minimum (`rootDelay`). Recovery keeps its own
///    fixed `RECOVERY_DELAY`.
///  - **A newer version at once** — `upgradeTo` an implementation `WelsentRegistry` approved (Welsent's cold key
///    proposed it, approved a public delay later) whose `VERSION` is higher applies under the owner's signature alone,
///    never while a recovery is pending; any other code waits the owner's delay. The address, the funds and the state stay.
///  - **Payouts** — `executeMandates` takes a set's items in one compact call (no ABI padding,
///    the fee recipient implied: the treasury), checks the Passkey signature once for all of them and pays each it can;
///    an item that cannot be paid (expired, already paid, short of funds, …) is skipped with `MandateItemSkipped`, the
///    others go through. Each item is marked paid by one bit (`usedBits`, its index the low 64 bits of its signed
///    `itemId`): 256 items share a storage slot. The fee leg is not sent: it stays on the wallet, `reserved` for the
///    treasury, and `collectFees` (anyone) sends what is reserved there. The owner never spends below the reserve: a root
///    operation must leave every reserved token's balance at least its reserve and cannot approve a reserved token, and
///    a new treasury or new code takes the reserve to the current treasury first.
///  - **The fee cap** — an item's fee may be at most a twentieth of it (`FEE_CAP_DIVISOR`) plus its token's allowance
///    (`feeAllowance`): the tokens are fixed in the implementation (up to four; `address(0)` — TRX), their amounts live
///    in `WelsentAllowances` (Welsent's cold key, a public delay), bounded here by `MAX_ALLOWANCE_TOKENS` whole tokens
///    (by the token's `decimals`) and `NATIVE_MAX`. A small payout carries its whole network fee, its wallet's creation on
///    the first one included, with no minimum amount. A forged signature still takes at most a twentieth plus the
///    allowance of an item. A fee is reserved only in a token with an allowance, so the reserved tokens are those, fixed.
///  - **Energy** — the packed call is read with `calldataload`, the first item once; the signing window's origin is read
///    only for a recipient the wallet has not paid; the funds check rides on the transfer. Creation writes few slots: the
///    root key is kept as its hash (`rootKey`; `executeRoot` takes the key), the first signer epoch is implied, the proxy
///    keeps its first implementation in its code. `executeMandates` takes its packed data without ABI wrapping (bandwidth).
///  - **Recovery ranks above root** (every key conflict has a winner in bounded time; 2 of 2 excepted: one
///    of its keys, stolen, cancels every recovery until the root key replaces the pair):
///    starting a recovery voids what the root key scheduled (and a proposed exit address) and stops payouts at once; while
///    it is pending a signed root operation may only remove a signer, cancel a plan or exit to the exit address — no
///    plan runs, no new code; the root key cannot cancel a recovery (`cancelRecovery` takes the recovery keys at the
///    threshold, any of them), a pending request is never replaced, and recovery keys never change meanwhile; the root key
///    and the recovery keys together decide at once (`resolve`: a new root key and/or new recovery keys).
///  - **Emergency exit address** — proposed by a root operation signed in the signing window (`proposeSafeAddress`,
///    never through a plan), in effect the owner's delay later (`applySafeAddress`, anyone); a signed root operation whose
///    every call sends to it — a token's `transfer(safeAddress, amount)` or TRX with no data — runs at once, at any time.
///  - **The executor from Welsent's registry** — the wallet's `WelsentExecutors` (`executors` — one of the registries
///    fixed at deployment, one per Welsent environment) names who sends mandates, set by an admin's Passkey, at once for
///    every wallet of the environment; the owner names no executor. The registry is in the wallet's address (the
///    factory's `executors_`, one of the fixed ones): the wallet is linked to it at creation, whatever executor the
///    registry names then, and never to another (audit/INTERNAL_REVIEW.md R3-11 — matching registries by their current
///    executor let one registry's admin take another's wallets, and stranded a wallet created after a rotation). A
///    wallet whose `executors` is not set yet (created by an earlier implementation, or with zero in that place) adopts
///    the registry whose executor is its own (`adoptExecutors`, anyone); until then its stored `executor` sends.
///  - **A known recipient added without a transfer, and forgotten** — an item with `amount == 0` to a
///    recipient the wallet does not know only makes it known: nothing goes to the recipient, its fee (the gas Welsent
///    sponsors, at most the token's allowance — a twentieth of nothing) is reserved for the treasury as usual; like any
///    first payout to it, it needs the signing window and never comes from a known-only signer; to a known recipient it
///    is skipped (`SKIP_ALREADY_KNOWN`). An item whose `token` is `FORGET_TOKEN` (`address(1)`), with `amount` and
///    `feeAmount` zero, forgets its recipient (`RecipientForgotten`): any signer (known-only too), no window, no fee; the
///    next payout to it needs the window again. No storage added: `knownRecipient` is cleared.
/// The wallet is a `WelsentWalletProxy` created by `WelsentWalletFactory` at an address that commits to its first
/// Passkey and not to the code: an upgrade keeps the address, and so do its funds and history.
contract WelsentWallet {
    /// ERC-1967 implementation slot of the proxy the wallet runs behind.
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    /// The code's version (a function, so a test can stand in for a newer one).
    function VERSION() public view virtual returns (uint256) {
        return 15;
    }
    /// The fee leg is at most amount / FEE_CAP_DIVISOR (5%) plus the token's allowance.
    uint256 public constant FEE_CAP_DIVISOR = 20;
    /// The energy a transfer may use — TRX to a contract recipient (its `receive`) and a token's `transfer` and
    /// `balanceOf`: a recipient or token that burns it fails its own item, not the whole set (audit/INTERNAL_REVIEW.md
    /// R3-19, as R3-14 on EVM). Return data is never copied beyond one word.
    uint256 public constant NATIVE_SEND_GAS = 100_000;
    uint256 public constant TOKEN_SEND_GAS = 300_000;
    /// A token's allowance is at most this many whole tokens (by its own `decimals`).
    uint256 public constant MAX_ALLOWANCE_TOKENS = 10;
    /// keccak256 of the signing window origins accepted for a payout to a new recipient (zero — unused). In the
    /// implementation's code, so every wallet running it has them.
    bytes32 public immutable signingOrigin0;
    bytes32 public immutable signingOrigin1;
    bytes32 public immutable signingOrigin2;
    bytes32 public immutable signingOrigin3;
    /// How long a recovery waits; set at deployment (`script/WelsentDeployments.sol`).
    uint48 public immutable RECOVERY_DELAY;
    /// How long after it is signed a scheduled root operation can run, and for how long after that.
    /// The owner chooses the root delay (`setRootDelay`); a wallet whose owner never did waits this long — set at
    /// deployment (`script/WelsentDeployments.sol`), at most `MAX_ROOT_DELAY`.
    uint48 public immutable DEFAULT_ROOT_DELAY;
    uint48 public constant MAX_ROOT_DELAY = 72 hours;
    /// The shortest root delay an owner may choose (non-zero, at most `DEFAULT_ROOT_DELAY`; set at deployment).
    uint48 public immutable MIN_ROOT_DELAY;
    uint48 public constant ROOT_WINDOW = 7 days;
    bytes32 public constant MANDATE_DOMAIN = keccak256("Welsent.Mandate.v1");
    bytes32 public constant RECOVERY_DOMAIN = keccak256("Welsent.Recovery.v1");
    /// The EVM WelsentRecoveryModule's cancel and resolve domains (the same challenges: one approval covers every network).
    bytes32 public constant CANCEL_DOMAIN = keccak256("Welsent.RecoveryCancel.v1");
    bytes32 public constant RESOLVE_DOMAIN = keccak256("Welsent.RecoveryResolve.v1");
    bytes32 public constant ITEM_TYPEHASH = keccak256(
        "MandateItem(uint256 chainId,address module,address account,address token,address recipient,uint256 amount,address feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)"
    );
    bytes32 public constant ROOT_TYPEHASH =
        keccak256("RootOperation(uint256 chainId,address account,uint256 nonce,uint48 validUntil,bytes32 callsHash)");

    struct MandateItem {
        address token; // address(0) — the network's native coin (TRX)
        address recipient;
        uint256 amount;
        address feeRecipient;
        uint256 feeAmount; // 0 — no fee leg
        uint48 validUntil;
        bytes32 itemId;
    }

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct RecoveryRequest {
        bytes32 requestId;
        bytes32 newX;
        bytes32 newY;
        bytes32 authenticatorIdHash;
        uint48 validUntil;
    }

    /// The recovery keys cancel the pending recovery `requestId`.
    struct CancelRequest {
        bytes32 requestId;
        uint48 validUntil;
    }

    /// What the root key and the recovery keys decide together (zero `newX`/`newY` — the root key stays; zero
    /// `threshold` — the recovery keys stay, else `keysHash` = keccak256(abi.encode(keys))).
    struct ResolveRequest {
        bytes32 requestId;
        bytes32 newX;
        bytes32 newY;
        bytes32 authenticatorIdHash;
        uint8 threshold;
        bytes32 keysHash;
        uint48 validUntil;
    }

    struct SafeProposal {
        address safe;
        uint48 readyAt;
        uint208 epoch;
    }

    struct Approval {
        bytes32 x;
        bytes32 y;
        WebAuthn.WebAuthnAuth webAuthn;
    }

    struct Pending {
        bytes32 requestId;
        bytes32 newX;
        bytes32 newY;
        uint48 readyAt;
    }

    struct Scheduled {
        uint48 readyAt;
        uint208 epoch;
    }

    address public executor;
    bytes32 public rootX;
    bytes32 public rootY;
    uint256 public rootNonce;
    /// Bumped by a recovery: every mandate signer registered before it is gone.
    uint256 public signerEpoch;
    mapping(bytes32 signerId => uint256 epoch) internal signerEpochOf;
    mapping(bytes32 leaf => bool) public used;

    uint8 public recoveryThreshold; // 0 — no recovery keys
    uint256 public recoveryEpoch;
    mapping(bytes32 keyId => uint256 epoch) internal recoveryKeyEpoch;
    Pending internal pendingRecovery;
    mapping(bytes32 requestId => bool) public requestUsed;
    /// Whose recovery challenge the approvals sign (`address(0)` — this wallet's own).
    address public recoveryScopeModule;
    address public recoveryScopeAccount;
    /// Storage below is append-only (an upgraded wallet keeps every field above in place).
    /// Bumped by a new root key and by a recovery: what was scheduled is void.
    uint256 public scheduleEpoch;
    mapping(bytes32 callsHash => Scheduled) internal scheduledOf;
    /// Where the fee legs go; recipients the wallet has paid (no signing window needed for them).
    address public treasury;
    mapping(address recipient => bool) public knownRecipient;
    /// Signers that pay known recipients only (set with the signer, cleared when it is added again or
    /// removed).
    mapping(bytes32 signerId => bool) public knownOnly;
    /// The owner's root delay; unset — `DEFAULT_ROOT_DELAY`.
    bool internal rootDelaySet;
    uint48 internal customRootDelay;
    /// Paid mandate items, one bit each (index: the low 64 bits of the item's `itemId`); the fees signed in
    /// paid items and not yet collected, by token (`address(0)` — TRX); the tokens that ever had a reserve.
    mapping(uint256 word => uint256 bits) internal usedBits;
    mapping(address token => uint256 amount) public reserved;
    address[] internal reservedTokens;
    mapping(address token => bool) internal reserveListed;
    /// keccak256(abi.encode(x, y)) of the root key (`keyIdOf`); zero — a wallet created by an earlier implementation,
    /// whose root key is `rootX`/`rootY`.
    bytes32 public rootKey;
    /// The emergency exit address (zero — none) and a proposed one (in effect from `readyAt` while the
    /// schedule epoch stands).
    address public safeAddress;
    SafeProposal public safeProposal;
    /// An earlier implementation's backup executor and whether it revoked the primary: never set by this one, read only
    /// by `adoptExecutors`.
    address public backupExecutor;
    bool public primaryRevoked;
    /// The wallet's executors registry (`WelsentExecutors`; zero — not adopted yet).
    address public executors;
    /// How many recovery keys there are; zero — set by an earlier implementation (1 of 1 or 2 of 3, by the threshold).
    uint8 public recoveryKeyCount;

    event Initialized(address executor, bytes32 rootX, bytes32 rootY);
    /// A wallet's creation in one event (its executor, treasury and root key).
    event Created(address executor, address treasury, bytes32 rootX, bytes32 rootY);
    event MandateItemUsed(bytes32 indexed leaf, bytes32 indexed itemId);
    /// An item of `executeMandates` not paid, and why (`SKIP_*`); the others of the call went through.
    event MandateItemSkipped(bytes32 indexed itemId, uint8 reason);
    event FeesCollected(address indexed token, address indexed treasury, uint256 amount);
    event RootOperation(uint256 indexed nonce, bytes32 digest);
    event ExecutorSet(address executor);
    event SignerAdded(bytes32 indexed signerId, bytes32 x, bytes32 y);
    event KnownOnlySignerAdded(bytes32 indexed signerId);
    event SignerRemoved(bytes32 indexed signerId);
    event RecoveryKeysSet(uint8 threshold, bytes32[] keyIds, address scopeModule, address scopeAccount);
    event RecoveryInitiated(bytes32 indexed requestId, bytes32 newX, bytes32 newY, uint48 readyAt);
    event RecoveryCancelled(bytes32 indexed requestId);
    event RecoveryExecuted(bytes32 indexed requestId, bytes32 newX, bytes32 newY);
    event RootKeySet(bytes32 x, bytes32 y);
    event Upgraded(address indexed implementation);
    event OperationScheduled(bytes32 indexed callsHash, uint48 readyAt);
    event OperationCancelled(bytes32 indexed callsHash);
    event OperationExecuted(bytes32 indexed callsHash);
    event TreasurySet(address treasury);
    event RecipientKnown(address indexed recipient);
    /// A known recipient forgotten by a signed item (the next payout to it needs the signing window again).
    event RecipientForgotten(address indexed recipient);
    event RootDelaySet(uint48 delay);
    event RecoveryResolved(bytes32 indexed requestId, bytes32 newX, bytes32 newY, uint8 threshold);
    event SafeAddressProposed(address indexed safe, uint48 readyAt);
    event SafeAddressSet(address indexed safe);
    /// The wallet's executors registry adopted.
    event ExecutorsAdopted(address executors);

    error AlreadyInitialized();
    error NotExecutor();
    error NotSelf();
    error InvalidItem();
    error ItemExpired();
    error ItemAlreadyUsed(bytes32 leaf);
    error SignerNotRegistered();
    error InvalidSignature();
    error OperationExpired();
    error CallFailed(uint256 index, bytes result);
    error TransferFailed(address token, address to);
    error InvalidPolicy(uint8 threshold, uint256 keyCount);
    error DuplicateKey(bytes32 keyId);
    error InvalidNewOwner();
    error RequestExpired(bytes32 requestId);
    error RequestAlreadyUsed(bytes32 requestId);
    error NotEnoughApprovals(uint256 valid, uint8 threshold);
    error NoRecoveryKeys();
    error NoPendingRecovery();
    error TimelockNotElapsed(uint48 readyAt);
    error InvalidScope();
    error InvalidImplementation(address implementation);
    /// A signed root operation with a call that takes effect only through `schedule` (the owner's delay).
    error MustBeScheduled(uint256 index);
    error AlreadyScheduled(bytes32 callsHash);
    error NotScheduled(bytes32 callsHash);
    error ScheduleNotDue(uint48 readyAt);
    error ScheduleExpired(uint48 readyAt);
    /// An item to a recipient never paid, signed outside the signing window.
    error NotSignedInSigningWindow(address recipient);
    error KnownRecipientsOnly(address recipient);
    error InvalidFee();
    error SigningOrigins();
    error DelayTooLong(uint48 delay);
    error ZeroRecoveryDelay();
    /// A malformed `executeMandates` call.
    error MalformedMandates();
    /// A root operation that would leave less than the fees reserved for the treasury, or approves a reserved token.
    error BelowReserve(address token);
    error ReservedTokenCall(address token);
    error NothingToCollect(address token);
    /// More than four fee allowances, or tokens and amounts of different lengths.
    error FeeAllowances();
    /// The root key given to `executeRoot` is not the wallet's.
    error NotRootKey();
    /// `sendOut` would leave less than `keep` (the reserve and the item's fee).
    error InsufficientFunds();
    /// A recovery is pending (what a root operation may do is limited, payouts stop).
    error RecoveryPending();
    error DelayTooShort(uint48 delay);
    error NotInSigningWindow();
    error InvalidSafeAddress(address safe);
    error NoSafeProposal();
    error SafeProposalNotDue(uint48 readyAt);
    error NotTheRootKey();
    error KeysMismatch();
    error KeyHoldsAnotherRole(bytes32 keyId);
    error NothingToResolve();
    error NoExecutorsRegistry();

    /// The versions a wallet may move to at once (`WelsentRegistry`; zero — none).
    address public immutable registry;

    /// The tokens with a fee cap allowance (`feeAllowance`), fixed in the implementation: up to four. Their
    /// amounts are read from `allowances`, bounded by `MAX_ALLOWANCE_TOKENS` / `NATIVE_MAX`.
    address internal immutable allowanceToken0;
    address internal immutable allowanceToken1;
    address internal immutable allowanceToken2;
    address internal immutable allowanceToken3;
    /// The allowances' registry (`WelsentAllowances`: Welsent's cold key, a public delay; zero — none).
    address public immutable allowances;
    /// The executors registries a wallet may adopt (one per Welsent environment; zero — unused).
    address internal immutable executorRegistry0;
    address internal immutable executorRegistry1;
    address internal immutable executorRegistry2;
    address internal immutable executorRegistry3;
    /// TRX's maximum allowance (sun), whatever the registry sets.
    uint256 public immutable NATIVE_MAX;
    /// How many of `allowanceToken0..3` are set — the tokens a fee may be reserved in.
    uint256 internal immutable allowanceCount;
    /// This implementation's address: what `implementation()` answers before the wallet's first upgrade (the proxy
    /// keeps its first implementation in its code, the slot stays empty until then).
    address internal immutable self;

    /// Why `executeMandates` skipped an item.
    uint8 public constant SKIP_INVALID_ITEM = 1;
    uint8 public constant SKIP_EXPIRED = 2;
    uint8 public constant SKIP_ALREADY_PAID = 3;
    uint8 public constant SKIP_NOT_IN_MANDATE = 4;
    uint8 public constant SKIP_INVALID_FEE = 5;
    uint8 public constant SKIP_KNOWN_RECIPIENTS_ONLY = 6;
    uint8 public constant SKIP_NOT_SIGNED_IN_WINDOW = 7;
    uint8 public constant SKIP_INSUFFICIENT_FUNDS = 8;
    uint8 public constant SKIP_TRANSFER_FAILED = 9;
    /// An item that only adds its recipient (`amount == 0`), already known.
    uint8 public constant SKIP_ALREADY_KNOWN = 10;
    /// The `token` of an item that forgets its recipient (with `amount` and `feeAmount` zero) — never a real token.
    address public constant FORGET_TOKEN = address(1);
    /// Bytes of an item in `executeMandates` before its proof.
    uint256 internal constant PACKED_ITEM = 111;

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    /// The implementation itself is never a wallet: nobody can initialize it.
    /// @param signingOrigins the signing window origins (e.g. "https://sign.welsent.com"), one to four.
    /// @param registry_ the version registry.
    /// @param delays the default root delay (at most `MAX_ROOT_DELAY`), the recovery delay (non-zero) and the shortest
    /// root delay an owner may choose (non-zero, at most the default).
    /// @param fees the tokens with a fee cap allowance (`address(0)` — TRX), the registry of their amounts and TRX's
    /// maximum.
    /// @param executorRegistries the `WelsentExecutors` of each Welsent environment (one to four).
    constructor(string[] memory signingOrigins, address registry_, WalletDelays memory delays, FeeConfig memory fees, address[] memory executorRegistries) {
        if (executorRegistries.length == 0 || executorRegistries.length > 4) revert NoExecutorsRegistry();
        address[4] memory registries;
        for (uint256 i = 0; i < executorRegistries.length; i++) {
            if (executorRegistries[i] == address(0)) revert NoExecutorsRegistry();
            registries[i] = executorRegistries[i];
        }
        (executorRegistry0, executorRegistry1, executorRegistry2, executorRegistry3) = (registries[0], registries[1], registries[2], registries[3]);
        (uint48 rootDelay_, uint48 recoveryDelay_) = (delays.root, delays.recovery);
        if (delays.minRoot == 0 || delays.minRoot > rootDelay_) revert DelayTooShort(delays.minRoot);
        MIN_ROOT_DELAY = delays.minRoot;
        if (fees.tokens.length > 4) revert FeeAllowances();
        address[4] memory tokens;
        for (uint256 i = 0; i < fees.tokens.length; i++) tokens[i] = fees.tokens[i];
        (allowanceToken0, allowanceToken1, allowanceToken2, allowanceToken3) = (tokens[0], tokens[1], tokens[2], tokens[3]);
        allowanceCount = fees.tokens.length;
        (allowances, NATIVE_MAX) = (fees.allowances, fees.nativeMax);
        self = address(this);
        if (rootDelay_ > MAX_ROOT_DELAY) revert DelayTooLong(rootDelay_);
        if (recoveryDelay_ == 0) revert ZeroRecoveryDelay();
        registry = registry_;
        DEFAULT_ROOT_DELAY = rootDelay_;
        RECOVERY_DELAY = recoveryDelay_;
        rootX = bytes32(uint256(1));
        if (signingOrigins.length == 0 || signingOrigins.length > 4) revert SigningOrigins();
        bytes32[4] memory hashes;
        for (uint256 i = 0; i < signingOrigins.length; i++) {
            if (bytes(signingOrigins[i]).length == 0) revert SigningOrigins();
            hashes[i] = keccak256(bytes(signingOrigins[i]));
        }
        (signingOrigin0, signingOrigin1, signingOrigin2, signingOrigin3) = (hashes[0], hashes[1], hashes[2], hashes[3]);
    }

    /// Called once by the factory in the creating transaction. The first Passkey is the root key and a mandate signer.
    /// Writes the executor, the executors registry, the treasury, the root key's hash and the signer (epoch 1, the
    /// wallet-wide epoch implied). The registry is `executors_` (part of the address), which must be one of the fixed
    /// registries (`NoExecutorsRegistry`).
    function initialize(address executor_, address executors_, address treasury_, bytes32 x, bytes32 y) external {
        if (rootKey != bytes32(0) || rootX != bytes32(0) || rootY != bytes32(0)) revert AlreadyInitialized();
        if (x == bytes32(0) && y == bytes32(0)) revert InvalidNewOwner();
        executor = executor_;
        // Always a fixed registry: the matching by `executor_` an earlier factory's wallets had is gone — another registry's
        // admin could make it match first (R3-20). Earlier addresses are created by their own factory and code.
        if (!_isRegistry(executors_)) revert NoExecutorsRegistry();
        executors = executors_;
        treasury = treasury_;
        rootKey = keyIdOf(x, y);
        signerEpochOf[signerIdOf(x, y)] = 1;
        emit Created(executor_, treasury_, x, y);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ mandates (executor)

    /// The executor pays the items of one signed set, in one call, each it can. The calldata after the selector,
    /// not ABI-wrapped, packed (big-endian, no padding):
    ///   signerX 32 | signerY 32 | r 32 | s 32 | challengeIndex 2 | typeIndex 2 | authenticatorData length 2 | data |
    ///   clientDataJSON length 2 | data | item count 1 | items
    /// and each item: token 20 | recipient 20 | amount 16 | feeAmount 16 | validUntil 6 | itemId 32 | proof length 1 |
    /// proof 32 each. Its leaf is `itemLeaf` with the treasury as fee recipient (none without a fee). The first item's
    /// root is what the Passkey signed: a bad signature, signer or caller refuses the call; an item that cannot be paid
    /// is skipped (`MandateItemSkipped`).
    function executeMandates() external {
        // The registry's executor (the stored one until the wallet adopts its registry).
        address own = executors;
        if (msg.sender != (own == address(0) ? executor : IWelsentExecutors(own).executor())) revert NotExecutor();
        if (pendingRecovery.readyAt != 0) revert RecoveryPending(); // Payouts stop while a recovery is pending
        bytes calldata data = msg.data[4:];
        (SignedSet memory set, MandateItem memory item, bytes32 leaf, uint256 cursor) = _signedSet(data);
        for (uint256 i = 0; i < set.count; i++) {
            // The first item was read with the header (its proof gave the root); the others are read here.
            if (i != 0) {
                bytes32[] memory proof;
                (item, proof, cursor) = _packedItem(data, cursor);
                leaf = itemLeaf(item);
                if (_processProofMemory(proof, leaf) != set.root) {
                    emit MandateItemSkipped(item.itemId, SKIP_NOT_IN_MANDATE);
                    continue;
                }
            }
            uint8 skipped = _itemProblem(item, leaf, set);
            if (skipped == 0) skipped = _settleItem(item);
            if (skipped != 0) emit MandateItemSkipped(item.itemId, skipped);
        }
        if (cursor != data.length) revert MalformedMandates();
    }

    /// Sends what is reserved for the treasury in `token` there (anyone may: it goes nowhere else).
    function collectFees(address token) external {
        uint256 amount = reserved[token];
        if (amount == 0) revert NothingToCollect(token);
        reserved[token] = 0;
        _send(token, treasury, amount, 0);
        emit FeesCollected(token, treasury, amount);
    }

    /// One payout transfer of `executeMandates`, by the wallet itself so a failure reverts only it. Refused
    /// (`InsufficientFunds`) when it would leave less than `keep` — the reserve and the item's fee.
    function sendOut(address token, address to, uint256 amount, uint256 keep) external onlySelf {
        _send(token, to, amount, keep);
    }

    /// What an item's fee may be above a twentieth of it, in `token` (`address(0)` — TRX); 0 — none. One of the
    /// fixed tokens only; the amount set in `allowances`, at most ten whole tokens (by the token's `decimals`) / `NATIVE_MAX`.
    function feeAllowance(address token) public view returns (uint256) {
        if (!_reservable(token) || allowances == address(0)) return 0;
        (bool ok, bytes memory result) = allowances.staticcall(abi.encodeWithSignature("allowanceOf(address)", token));
        if (!ok || result.length != 32) return 0;
        uint256 set = abi.decode(result, (uint256));
        uint256 max = NATIVE_MAX;
        if (token != address(0)) {
            (ok, result) = token.staticcall(abi.encodeWithSelector(0x313ce567));
            if (!ok || result.length < 32) return 0;
            uint256 decimals = abi.decode(result, (uint256));
            if (decimals > 36) return 0;
            max = MAX_ALLOWANCE_TOKENS * 10 ** decimals;
        }
        return set < max ? set : max;
    }

    /// Whether the item with this `itemId` was paid (its bit).
    function itemPaid(bytes32 itemId) public view returns (bool) {
        uint256 index = uint64(uint256(itemId));
        return usedBits[index >> 8] & (1 << (index & 0xff)) != 0;
    }

    /// The tokens a reserve can be in (some may be zero): the tokens with a fee allowance, fixed.
    function reserveTokens() public view returns (address[] memory tokens) {
        tokens = new address[](allowanceCount);
        address[4] memory all = [allowanceToken0, allowanceToken1, allowanceToken2, allowanceToken3];
        for (uint256 i = 0; i < tokens.length; i++) tokens[i] = all[i];
    }

    /// Whether a fee may be reserved in `token` — one with a fee allowance.
    function _reservable(address token) internal view returns (bool) {
        uint256 count = allowanceCount;
        return (count > 0 && token == allowanceToken0) || (count > 1 && token == allowanceToken1)
            || (count > 2 && token == allowanceToken2) || (count > 3 && token == allowanceToken3);
    }

    // ------------------------------------------------------------------ root operations (anyone submits)

    /// With the root key (`x`, `y`): the wallet keeps only its hash.
    function executeRoot(
        Call[] calldata calls,
        uint48 validUntil,
        bytes32[] calldata merkleProof,
        WebAuthn.WebAuthnAuth calldata auth,
        bytes32 x,
        bytes32 y
    ) external {
        if (!isRootKey(x, y)) revert NotRootKey();
        if (block.timestamp > validUntil) revert OperationExpired();
        uint256 nonce = rootNonce;
        bytes32 digest = rootDigest(nonce, validUntil, calls);
        // One network: the digest itself. Several: EIP-191 of the Merkle root of every network's operation hash.
        bytes32 challenge = merkleProof.length == 0
            ? digest
            : keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", _processProof(merkleProof, digest)));
        if (!WebAuthn.verify(abi.encodePacked(challenge), true, auth, x, y)) revert InvalidSignature();
        // The timelock: a signature applies at once only to cancellations, `schedule`, a longer delay, an approved newer
        // version, an exit address proposal (made in the signing window) or an exit to the exit address — while a
        // recovery is pending only a signer's removal, a plan's cancellation or the exit.
        bool recovering = pendingRecovery.readyAt != 0;
        bool exit = _isExit(calls);
        if (!exit) {
            for (uint256 i = 0; i < calls.length; i++) {
                if (!_isImmediate(calls[i], recovering)) revert MustBeScheduled(i);
                if (_proposesSafe(calls[i]) && !isSigningOrigin(WelsentSigningWindow.originHash(auth.clientDataJSON, auth.challengeIndex))) {
                    revert NotInSigningWindow();
                }
            }
        }
        rootNonce = nonce + 1;
        emit RootOperation(nonce, digest);
        uint256[4] memory before = _reserveBalances();
        _run(calls);
        _requireReserves(before);
    }

    /// Runs a root operation the root key scheduled, once, between its `readyAt` and `ROOT_WINDOW` after; anyone submits.
    function executeScheduled(Call[] calldata calls) external {
        bytes32 callsHash = keccak256(abi.encode(calls));
        Scheduled memory planned = scheduledOf[callsHash];
        if (planned.readyAt == 0 || planned.epoch != scheduleEpoch) revert NotScheduled(callsHash);
        if (block.timestamp < planned.readyAt) revert ScheduleNotDue(planned.readyAt);
        if (block.timestamp > planned.readyAt + ROOT_WINDOW) revert ScheduleExpired(planned.readyAt);
        if (pendingRecovery.readyAt != 0) revert RecoveryPending();
        // An exit address is proposed only by a signature made in the signing window, never through a plan.
        for (uint256 i = 0; i < calls.length; i++) {
            if (_proposesSafe(calls[i])) revert MustBeScheduled(i);
        }
        delete scheduledOf[callsHash];
        emit OperationExecuted(callsHash);
        uint256[4] memory before = _reserveBalances();
        _run(calls);
        _requireReserves(before);
    }

    /// When the scheduled root operation with these calls' hash may run (0 — none: cancelled, run, or voided).
    function readyAtOf(bytes32 callsHash) external view returns (uint48) {
        Scheduled memory planned = scheduledOf[callsHash];
        return planned.epoch == scheduleEpoch ? planned.readyAt : 0;
    }

    // ------------------------------------------------------------------ administration (root operations only)

    /// Plans the root operation whose calls hash to `callsHash` (`keccak256(abi.encode(calls))`).
    function schedule(bytes32 callsHash) external onlySelf {
        Scheduled memory current = scheduledOf[callsHash];
        if (current.readyAt != 0 && current.epoch == scheduleEpoch) revert AlreadyScheduled(callsHash);
        uint48 readyAt = uint48(block.timestamp) + rootDelay();
        scheduledOf[callsHash] = Scheduled({readyAt: readyAt, epoch: uint208(scheduleEpoch)});
        emit OperationScheduled(callsHash, readyAt);
    }

    /// The owner's root delay, `MIN_ROOT_DELAY` to `MAX_ROOT_DELAY` (72 hours). Raising it applies at once; lowering it waits the current delay.
    function setRootDelay(uint48 delay) external onlySelf {
        if (delay > MAX_ROOT_DELAY) revert DelayTooLong(delay);
        if (delay < MIN_ROOT_DELAY) revert DelayTooShort(delay);
        (rootDelaySet, customRootDelay) = (true, delay);
        emit RootDelaySet(delay);
    }

    /// The owner's delay or the default, never below `MIN_ROOT_DELAY` (a shorter stored delay waits the minimum).
    function rootDelay() public view returns (uint48) {
        uint48 delay = rootDelaySet ? customRootDelay : DEFAULT_ROOT_DELAY;
        return delay < MIN_ROOT_DELAY ? MIN_ROOT_DELAY : delay;
    }

    function cancelScheduled(bytes32 callsHash) external onlySelf {
        Scheduled memory current = scheduledOf[callsHash];
        if (current.readyAt == 0 || current.epoch != scheduleEpoch) revert NotScheduled(callsHash);
        delete scheduledOf[callsHash];
        emit OperationCancelled(callsHash);
    }

    /// A new root key (the owner's new Passkey, or a new owner's). Mandate signers are separate: the same root operation
    /// adds or removes them.
    function setRootKey(bytes32 x, bytes32 y) external onlySelf {
        if (x == bytes32(0) && y == bytes32(0)) revert InvalidNewOwner();
        _requireNotARecoveryKey(x, y);
        rootKey = keyIdOf(x, y);
        scheduleEpoch += 1; // what the previous key scheduled is void
        emit RootKeySet(x, y);
    }

    /// The wallet's new code: only an implementation that declares the same proxy slot (a Welsent wallet), so a wrong
    /// address cannot leave the wallet without code. The state stays; versions only append to it.
    function upgradeTo(address newImplementation) external onlySelf {
        if (newImplementation.code.length == 0) revert InvalidImplementation(newImplementation);
        _collectAll(); // other code need not honour the reserve
        (bool success, bytes memory result) = newImplementation.staticcall(abi.encodeWithSelector(this.proxiableUUID.selector));
        if (!success || result.length != 32 || abi.decode(result, (bytes32)) != IMPLEMENTATION_SLOT) {
            revert InvalidImplementation(newImplementation);
        }
        assembly {
            sstore(IMPLEMENTATION_SLOT, newImplementation)
        }
        emit Upgraded(newImplementation);
    }

    /// Anyone, once, for a wallet without `executors` (created by an earlier implementation): the wallet adopts the
    /// registry whose executor is the one that sends for it now (its backup, if that revoked the primary); none —
    /// `NoExecutorsRegistry`.
    function adoptExecutors() external {
        if (executors != address(0)) return;
        address current = primaryRevoked && backupExecutor != address(0) ? backupExecutor : executor;
        address adopted = _registryOf(current);
        if (adopted == address(0)) revert NoExecutorsRegistry();
        executors = adopted;
        emit ExecutorsAdopted(adopted);
    }

    /// Whether `candidate` is one of the registries fixed at deployment.
    function _isRegistry(address candidate) internal view returns (bool) {
        return candidate != address(0) && (candidate == executorRegistry0 || candidate == executorRegistry1
            || candidate == executorRegistry2 || candidate == executorRegistry3);
    }

    /// The registry (one fixed at deployment) whose executor is `current` now; zero — none.
    function _registryOf(address current) internal view returns (address) {
        address[4] memory registries = [executorRegistry0, executorRegistry1, executorRegistry2, executorRegistry3];
        for (uint256 i = 0; i < 4; i++) {
            if (registries[i] != address(0) && IWelsentExecutors(registries[i]).executor() == current) return registries[i];
        }
        return address(0);
    }

    /// Where the fee legs go — a root operation, hence scheduled (the owner's delay).
    function setTreasury(address treasury_) external onlySelf {
        _collectAll(); // what is reserved belongs to the treasury it was reserved for
        treasury = treasury_;
        emit TreasurySet(treasury_);
    }

    /// Whether `originHash` (keccak256 of a WebAuthn origin) is one of the signing window's.
    function isSigningOrigin(bytes32 originHash) public view returns (bool) {
        return originHash != bytes32(0)
            && (originHash == signingOrigin0 || originHash == signingOrigin1 || originHash == signingOrigin2 || originHash == signingOrigin3);
    }

    function addSigner(bytes32 x, bytes32 y) external onlySelf {
        _requireNotARecoveryKey(x, y);
        _addSigner(x, y, false);
    }

    /// A signer that pays only recipients the wallet has already paid (a company's server key). Like every signer
    /// change but its removal, a root operation the owner schedules (the owner's delay).
    function addKnownOnlySigner(bytes32 x, bytes32 y) external onlySelf {
        _requireNotARecoveryKey(x, y);
        _addSigner(x, y, true);
    }

    /// A recovery key never takes another role — the root key or a mandate signer — wherever a key is given one
    /// (audit/INTERNAL_REVIEW.md R3-18: R3-9 checked it only when recovery keys are set).
    function _requireNotARecoveryKey(bytes32 x, bytes32 y) internal view {
        if (isRecoveryKey(x, y)) revert KeyHoldsAnotherRole(keyIdOf(x, y));
    }

    function removeSigner(bytes32 signerId) external onlySelf {
        delete signerEpochOf[signerId];
        delete knownOnly[signerId];
        emit SignerRemoved(signerId);
    }

    /// Replaces the recovery keys (fixed policies: 1 of 1, 2 of 3, 2 of 2) and the scope of their approvals (`scopeModule`,
    /// `scopeAccount`: the owner's EVM WelsentRecoveryModule and smart account; both zero — this wallet). Never while a
    /// recovery is pending.
    function setRecoveryKeys(uint8 threshold, bytes32[2][] calldata keys, address scopeModule, address scopeAccount) external onlySelf {
        if ((scopeModule == address(0)) != (scopeAccount == address(0))) revert InvalidScope();
        if (pendingRecovery.readyAt != 0) revert RecoveryPending();
        (recoveryScopeModule, recoveryScopeAccount) = (scopeModule, scopeAccount);
        _setRecoveryKeys(threshold, keys, 0, 0);
    }

    /// No key may be the root key, a mandate signer or the root key a `resolve` installs (`newX`, `newY`): a recovery key
    /// that is also the root key would make one signature both sides of `resolve` (audit/INTERNAL_REVIEW.md R3-9).
    function _setRecoveryKeys(uint8 threshold, bytes32[2][] calldata keys, bytes32 newX, bytes32 newY) internal {
        if (!((threshold == 1 && keys.length == 1) || (threshold == 2 && (keys.length == 2 || keys.length == 3)))) revert InvalidPolicy(threshold, keys.length);
        uint256 epoch = recoveryEpoch + 1;
        recoveryEpoch = epoch;
        bytes32[] memory keyIds = new bytes32[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) {
            bytes32 keyId = keyIdOf(keys[i][0], keys[i][1]);
            if (recoveryKeyEpoch[keyId] == epoch) revert DuplicateKey(keyId);
            if ((keys[i][0] == newX && keys[i][1] == newY) || isRootKey(keys[i][0], keys[i][1]) || isSigner(keys[i][0], keys[i][1])) {
                revert KeyHoldsAnotherRole(keyId);
            }
            recoveryKeyEpoch[keyId] = epoch;
            keyIds[i] = keyId;
        }
        recoveryThreshold = threshold;
        recoveryKeyCount = uint8(keys.length);
        emit RecoveryKeysSet(threshold, keyIds, recoveryScopeModule, recoveryScopeAccount);
    }

    /// No recovery keys: every key goes. Never while a recovery is pending.
    function removeRecoveryKeys() external onlySelf {
        if (pendingRecovery.readyAt != 0) revert RecoveryPending();
        recoveryEpoch += 1;
        recoveryThreshold = 0;
        recoveryKeyCount = 0;
        (recoveryScopeModule, recoveryScopeAccount) = (address(0), address(0));
        emit RecoveryKeysSet(0, new bytes32[](0), address(0), address(0));
    }

    /// Proposes `safe` as the exit address, in effect the owner's delay later. Only from a root operation signed in
    /// the signing window (`executeRoot`), never through a plan (`executeScheduled`).
    function proposeSafeAddress(address safe) external onlySelf {
        if (safe == address(0) || safe == address(this) || safe == registry) revert InvalidSafeAddress(safe);
        uint48 readyAt = uint48(block.timestamp) + rootDelay();
        safeProposal = SafeProposal({safe: safe, readyAt: readyAt, epoch: uint208(scheduleEpoch)});
        emit SafeAddressProposed(safe, readyAt);
    }

    /// The proposed exit address takes effect once due (anyone may submit).
    function applySafeAddress() external {
        SafeProposal memory proposal = safeProposal;
        if (proposal.readyAt == 0 || proposal.epoch != scheduleEpoch) revert NoSafeProposal();
        if (block.timestamp < proposal.readyAt) revert SafeProposalNotDue(proposal.readyAt);
        delete safeProposal;
        safeAddress = proposal.safe;
        emit SafeAddressSet(proposal.safe);
    }

    // ------------------------------------------------------------------ recovery (anyone submits)

    function initiateRecovery(RecoveryRequest calldata request, Approval[] calldata approvals) external {
        uint8 threshold = recoveryThreshold;
        if (threshold == 0) revert NoRecoveryKeys();
        if (request.newX == bytes32(0) && request.newY == bytes32(0)) revert InvalidNewOwner();
        if (block.timestamp > request.validUntil) revert RequestExpired(request.requestId);
        if (requestUsed[request.requestId]) revert RequestAlreadyUsed(request.requestId);
        // A pending request is never replaced (two holders of one recovery key would restart it forever).
        if (pendingRecovery.readyAt != 0) revert RecoveryPending();
        _requireNotARecoveryKey(request.newX, request.newY);
        _requireApprovals(recoveryChallenge(request), approvals, threshold);
        requestUsed[request.requestId] = true;
        uint48 readyAt = uint48(block.timestamp) + RECOVERY_DELAY;
        pendingRecovery = Pending({requestId: request.requestId, newX: request.newX, newY: request.newY, readyAt: readyAt});
        // At once — what the root key scheduled (and a proposed exit address) is void; payouts stop while pending.
        scheduleEpoch += 1;
        emit RecoveryInitiated(request.requestId, request.newX, request.newY, readyAt);
    }

    /// The recovery keys, at the threshold (any of them; under 2 of 2 — either one), stop the pending recovery; payouts resume, the root key's
    /// earlier plans stay void. Anyone may submit.
    function cancelRecovery(CancelRequest calldata request, Approval[] calldata approvals) external {
        uint8 threshold = recoveryThreshold;
        if (threshold == 0) revert NoRecoveryKeys();
        if (pendingRecovery.readyAt == 0 || pendingRecovery.requestId != request.requestId) revert NoPendingRecovery();
        if (block.timestamp > request.validUntil) revert RequestExpired(request.requestId);
        if (recoveryKeyCount == 2) threshold = 1;
        _requireApprovals(cancelChallenge(request), approvals, threshold);
        _cancelPending();
    }

    /// The root key and the recovery keys (at the threshold) together decide at once — a new root key (the only
    /// mandate signer, as after a recovery) and/or new recovery keys (the scope stays); a pending recovery is cancelled and
    /// every plan is void. One kind of key alone never does this. Anyone may submit.
    function resolve(ResolveRequest calldata request, bytes32[2][] calldata keys, Approval calldata rootApproval, Approval[] calldata approvals)
        external
    {
        uint8 threshold = recoveryThreshold;
        if (threshold == 0) revert NoRecoveryKeys();
        if (block.timestamp > request.validUntil) revert RequestExpired(request.requestId);
        if (requestUsed[request.requestId]) revert RequestAlreadyUsed(request.requestId);
        bool newRoot = request.newX != bytes32(0) || request.newY != bytes32(0);
        if (!newRoot && request.threshold == 0) revert NothingToResolve();
        if (request.threshold != 0 && keccak256(abi.encode(keys)) != request.keysHash) revert KeysMismatch();
        bytes32 challenge = resolveChallenge(request);
        if (!isRootKey(rootApproval.x, rootApproval.y)) revert NotTheRootKey();
        // One key is never both sides (R3-18): a root key that is also a recovery key (made so before it) is refused, and a
        // new root key that stays beside the current recovery keys is not one of them.
        _requireNotARecoveryKey(rootApproval.x, rootApproval.y);
        if (newRoot && request.threshold == 0) _requireNotARecoveryKey(request.newX, request.newY);
        if (!WebAuthn.verify(abi.encodePacked(challenge), true, rootApproval.webAuthn, rootApproval.x, rootApproval.y)) revert NotTheRootKey();
        // At once, so never blind: the root key's approval was made in Welsent's signing window (R3-9).
        if (!isSigningOrigin(WelsentSigningWindow.originHash(rootApproval.webAuthn.clientDataJSON, rootApproval.webAuthn.challengeIndex))) {
            revert NotInSigningWindow();
        }
        _requireApprovals(challenge, approvals, threshold);
        requestUsed[request.requestId] = true;
        _cancelPending();
        if (request.threshold != 0) _setRecoveryKeys(request.threshold, keys, request.newX, request.newY);
        scheduleEpoch += 1;
        if (newRoot) {
            rootKey = keyIdOf(request.newX, request.newY);
            signerEpoch = _signerEpoch() + 1;
            _addSigner(request.newX, request.newY, false);
            _clearSafeAddress();
            emit RootKeySet(request.newX, request.newY);
        }
        emit RecoveryResolved(request.requestId, request.newX, request.newY, request.threshold);
    }

    /// After the timelock: the new Passkey is the root key and the only mandate signer.
    function executeRecovery() external {
        Pending memory recovering = pendingRecovery;
        if (recovering.readyAt == 0) revert NoPendingRecovery();
        if (block.timestamp < recovering.readyAt) revert TimelockNotElapsed(recovering.readyAt);
        delete pendingRecovery;
        rootKey = keyIdOf(recovering.newX, recovering.newY);
        signerEpoch = _signerEpoch() + 1;
        scheduleEpoch += 1; // what the lost key scheduled is void
        _addSigner(recovering.newX, recovering.newY, false);
        _clearSafeAddress();
        emit RecoveryExecuted(recovering.requestId, recovering.newX, recovering.newY);
    }

    /// A recovery that installs a new root key clears the exit address and its proposal: one a thief planted would
    /// outlive him otherwise (audit/INTERNAL_REVIEW.md R3-13); the new owner proposes one again under the delay.
    function _clearSafeAddress() internal {
        delete safeProposal;
        if (safeAddress != address(0)) {
            safeAddress = address(0);
            emit SafeAddressSet(address(0));
        }
    }

    // ------------------------------------------------------------------ views and pure helpers (also used off-chain)

    function chainId() external view returns (uint256) {
        return block.chainid;
    }

    function pending() external view returns (Pending memory) {
        return pendingRecovery;
    }

    /// The code this wallet runs (through its proxy).
    function implementation() external view returns (address impl) {
        assembly {
            impl := sload(IMPLEMENTATION_SLOT)
        }
        if (impl == address(0)) impl = self; // not upgraded yet — the proxy's first implementation, this one
    }

    /// ERC-1822: what `upgradeTo` checks on the implementation it switches to.
    function proxiableUUID() external pure returns (bytes32) {
        return IMPLEMENTATION_SLOT;
    }

    function signerIdOf(bytes32 x, bytes32 y) public pure returns (bytes32) {
        return keccak256(abi.encode(x, y));
    }

    function keyIdOf(bytes32 x, bytes32 y) public pure returns (bytes32) {
        return keccak256(abi.encode(x, y));
    }

    function isSigner(bytes32 x, bytes32 y) public view returns (bool) {
        uint256 epoch = signerEpochOf[signerIdOf(x, y)];
        return epoch != 0 && epoch == _signerEpoch();
    }

    /// Whether (`x`, `y`) is the root key (a wallet created by an earlier implementation keeps it as `rootX`/`rootY`).
    function isRootKey(bytes32 x, bytes32 y) public view returns (bool) {
        bytes32 key = rootKey;
        if (key != bytes32(0)) return key == keyIdOf(x, y);
        return (x != bytes32(0) || y != bytes32(0)) && x == rootX && y == rootY;
    }

    /// The current signer epoch — 1 until the first recovery (a new wallet does not write it).
    function _signerEpoch() internal view returns (uint256) {
        uint256 epoch = signerEpoch;
        return epoch == 0 ? 1 : epoch;
    }

    function isRecoveryKey(bytes32 x, bytes32 y) public view returns (bool) {
        uint256 epoch = recoveryKeyEpoch[keyIdOf(x, y)];
        return recoveryThreshold != 0 && epoch != 0 && epoch == recoveryEpoch;
    }

    /// The mandate leaf of `item` here: the EVM leaf layout with this wallet as both module and account.
    function itemLeaf(MandateItem memory item) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                ITEM_TYPEHASH,
                block.chainid,
                address(this),
                address(this),
                item.token,
                item.recipient,
                item.amount,
                item.feeRecipient,
                item.feeAmount,
                item.validUntil,
                item.itemId
            )
        );
    }

    /// What the root Passkey signs for a root operation (or a leaf of the multi-network Merkle root).
    function rootDigest(uint256 nonce, uint48 validUntil, Call[] calldata calls) public view returns (bytes32) {
        return keccak256(abi.encode(ROOT_TYPEHASH, block.chainid, address(this), nonce, validUntil, keccak256(abi.encode(calls))));
    }

    /// The EVM WelsentRecoveryModule's challenge for the scope's module and account (no scope — this wallet as both). No chain
    /// id: one approval covers the owner's wallets on every network.
    function recoveryChallenge(RecoveryRequest calldata request) public view returns (bytes32) {
        (address module, address account) = _scope();
        return keccak256(
            abi.encode(
                RECOVERY_DOMAIN, module, account, request.requestId, request.newX, request.newY, request.authenticatorIdHash, request.validUntil
            )
        );
    }

    /// The EVM WelsentRecoveryModule's cancel challenge for the scope (any network).
    function cancelChallenge(CancelRequest calldata request) public view returns (bytes32) {
        (address module, address account) = _scope();
        return keccak256(abi.encode(CANCEL_DOMAIN, module, account, request.requestId, request.validUntil));
    }

    /// The EVM WelsentRecoveryModule's resolve challenge for the scope (any network).
    function resolveChallenge(ResolveRequest calldata request) public view returns (bytes32) {
        (address module, address account) = _scope();
        return keccak256(
            abi.encode(
                RESOLVE_DOMAIN,
                module,
                account,
                request.requestId,
                request.newX,
                request.newY,
                request.authenticatorIdHash,
                request.threshold,
                request.keysHash,
                request.validUntil
            )
        );
    }

    /// Whose challenges the recovery keys sign: the scope's EVM module and account, or this wallet as both.
    function _scope() internal view returns (address module, address account) {
        bool scoped = recoveryScopeAccount != address(0);
        return (scoped ? recoveryScopeModule : address(this), scoped ? recoveryScopeAccount : address(this));
    }

    // ------------------------------------------------------------------ internals

    /// A call a signature applies at once: the wallet's own cancellation, `schedule`, a longer delay, an approved newer
    /// version or an exit address proposal — while a recovery is pending (`recovering`) only a signer's removal or a
    /// plan's cancellation.
    function _isImmediate(Call calldata call, bool recovering) internal view returns (bool) {
        if (call.target != address(this) || call.value != 0 || call.data.length < 4) return false;
        bytes4 selector = bytes4(call.data[0:4]);
        if (recovering) return selector == this.removeSigner.selector || selector == this.cancelScheduled.selector;
        if (selector == this.proposeSafeAddress.selector) return true; // in the signing window (`executeRoot`)
        if (selector == this.upgradeTo.selector) {
            if (call.data.length != 36 || registry == address(0)) return false;
            address version = abi.decode(call.data[4:], (address));
            // Only a newer version.
            (bool ok, bytes memory number) = version.staticcall(abi.encodeWithSignature("VERSION()"));
            if (!ok || number.length != 32 || abi.decode(number, (uint256)) <= VERSION()) return false;
            return IWelsentRegistry(registry).isApproved(version);
        }
        if (selector == this.setRootDelay.selector) {
            if (call.data.length != 36) return false;
            uint256 delay = abi.decode(call.data[4:], (uint256));
            return delay <= MAX_ROOT_DELAY && delay >= rootDelay();
        }
        return selector == this.removeSigner.selector || selector == this.cancelScheduled.selector || selector == this.schedule.selector;
    }

    /// The call proposes an exit address.
    function _proposesSafe(Call calldata call) internal view returns (bool) {
        return call.target == address(this) && call.data.length >= 4 && bytes4(call.data[0:4]) == this.proposeSafeAddress.selector;
    }

    /// Every call sends to the exit address — a token's `transfer(safeAddress, amount)` (no TRX), or TRX with no data —
    /// and none targets the wallet itself or the registry.
    function _isExit(Call[] calldata calls) internal view returns (bool) {
        address safe = safeAddress;
        if (safe == address(0) || calls.length == 0) return false;
        for (uint256 i = 0; i < calls.length; i++) {
            Call calldata call = calls[i];
            if (call.target == address(this) || call.target == registry) return false;
            if (call.data.length == 0) {
                if (call.target != safe) return false;
                continue;
            }
            if (call.value != 0 || call.data.length != 68 || bytes4(call.data[0:4]) != bytes4(0xa9059cbb)) return false;
            if (uint256(bytes32(call.data[4:36])) != uint256(uint160(safe))) return false;
        }
        return true;
    }

    /// At least `threshold` distinct current recovery keys signed `challenge` (key ids strictly increasing).
    function _requireApprovals(bytes32 challenge, Approval[] calldata approvals, uint8 threshold) internal view {
        bytes memory signed = abi.encodePacked(challenge);
        uint256 valid;
        bytes32 previous;
        for (uint256 i = 0; i < approvals.length; i++) {
            bytes32 keyId = keyIdOf(approvals[i].x, approvals[i].y);
            if (i > 0 && keyId <= previous) revert DuplicateKey(keyId); // strictly increasing: each key counts once
            previous = keyId;
            if (!isRecoveryKey(approvals[i].x, approvals[i].y)) continue;
            if (WebAuthn.verify(signed, true, approvals[i].webAuthn, approvals[i].x, approvals[i].y)) valid++;
        }
        if (valid < threshold) revert NotEnoughApprovals(valid, threshold);
    }

    function _run(Call[] calldata calls) internal {
        for (uint256 i = 0; i < calls.length; i++) {
            // A token a fee may be reserved in only `transfer`s (checked against the reserve after the operation) — no
            // approval that could move it later, also while its reserve is zero (audit/INTERNAL_REVIEW.md R3-14: one
            // made then took the reserve fees reserved after).
            if (calls[i].target != address(this) && _reservable(calls[i].target)) {
                if (calls[i].data.length < 4 || bytes4(calls[i].data[0:4]) != bytes4(0xa9059cbb)) revert ReservedTokenCall(calls[i].target);
            }
            (bool success, bytes memory result) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!success) revert CallFailed(i, result);
        }
    }

    function _addSigner(bytes32 x, bytes32 y, bool onlyKnown) internal {
        bytes32 signerId = signerIdOf(x, y);
        signerEpochOf[signerId] = _signerEpoch();
        if (onlyKnown || knownOnly[signerId]) knownOnly[signerId] = onlyKnown; // no zero written over zero
        emit SignerAdded(signerId, x, y);
        if (onlyKnown) emit KnownOnlySignerAdded(signerId);
    }

    function _cancelPending() internal {
        if (pendingRecovery.readyAt == 0) return;
        emit RecoveryCancelled(pendingRecovery.requestId);
        delete pendingRecovery;
    }

    /// What `executeMandates` checks each item against — the root the Passkey signed, its signer's rule, and the
    /// signing window, read only when an item to a recipient the wallet has not paid needs it (`window`: 0 — not read
    /// yet, 1 — outside, 2 — in it).
    struct SignedSet {
        bytes32 root;
        bool onlyKnown;
        uint8 window;
        uint256 count;
        uint256 challengeIndex;
        string clientDataJSON;
    }

    /// The header of `executeMandates`' data — the root its first item proves, checked against the Passkey
    /// signature; the signer's rule; where the items begin and how many; also the first item, its leaf and where
    /// the next item begins (read once).
    function _signedSet(bytes calldata data)
        internal
        view
        returns (SignedSet memory set, MandateItem memory first, bytes32 leaf, uint256 cursor)
    {
        bytes32 signerX = bytes32(data[0:32]);
        bytes32 signerY = bytes32(data[32:64]);
        if (!isSigner(signerX, signerY)) revert SignerNotRegistered();
        bytes calldata authenticatorData;
        (authenticatorData, set.clientDataJSON, cursor) = _webAuthnParts(data);
        set.count = _uint(data, cursor, 1);
        cursor += 1;
        if (set.count == 0) revert MalformedMandates();
        bytes32[] memory proof;
        (first, proof, cursor) = _packedItem(data, cursor);
        leaf = itemLeaf(first);
        set.root = _processProofMemory(proof, leaf);
        set.challengeIndex = _uint(data, 128, 2);
        if (!_verifyMandate(data, set.root, authenticatorData, set.clientDataJSON, set.challengeIndex)) revert InvalidSignature();
        set.onlyKnown = knownOnly[signerIdOf(signerX, signerY)];
    }

    function _webAuthnParts(bytes calldata data) internal pure returns (bytes calldata authenticatorData, string memory clientDataJSON, uint256 cursor) {
        cursor = 132;
        uint256 authLength = _uint(data, cursor, 2);
        if (data.length < cursor + 2 + authLength) revert MalformedMandates();
        authenticatorData = data[cursor + 2:cursor + 2 + authLength];
        cursor += 2 + authLength;
        uint256 clientLength = _uint(data, cursor, 2);
        if (data.length < cursor + 2 + clientLength) revert MalformedMandates();
        clientDataJSON = string(data[cursor + 2:cursor + 2 + clientLength]);
        cursor += 2 + clientLength;
    }

    function _verifyMandate(bytes calldata data, bytes32 root, bytes calldata authenticatorData, string memory clientDataJSON, uint256 challengeIndex)
        internal
        view
        returns (bool)
    {
        WebAuthn.WebAuthnAuth memory auth = WebAuthn.WebAuthnAuth({
            authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: challengeIndex,
            typeIndex: _uint(data, 130, 2), r: bytes32(data[64:96]), s: bytes32(data[96:128])
        });
        return WebAuthn.verify(
            abi.encodePacked(keccak256(abi.encode(MANDATE_DOMAIN, root))), true, auth, bytes32(data[0:32]), bytes32(data[32:64])
        );
    }

    /// Why the signed set cannot pay `item` (its `leaf`, proven under the root) now, before any funds (0 — it can).
    /// An amount of zero adds an unknown recipient (window rules as a payout; a known one — `SKIP_ALREADY_KNOWN`);
    /// `FORGET_TOKEN` forgets the recipient (any signer, no window, nothing else in the item).
    function _itemProblem(MandateItem memory item, bytes32 leaf, SignedSet memory set) internal view returns (uint8) {
        if (item.validUntil == 0 || item.recipient == address(0)) return SKIP_INVALID_ITEM;
        if (item.token == FORGET_TOKEN) {
            if (item.amount != 0 || item.feeAmount != 0) return SKIP_INVALID_ITEM;
            if (block.timestamp > item.validUntil) return SKIP_EXPIRED;
            if (itemPaid(item.itemId) || used[leaf]) return SKIP_ALREADY_PAID;
            return 0;
        }
        if (block.timestamp > item.validUntil) return SKIP_EXPIRED;
        // At most a twentieth of the payout plus the token's allowance (`feeAllowance`); its recipient (the treasury) is in the leaf.
        // Only in a token with an allowance — the tokens a reserve can be in.
        if (item.feeAmount != 0) {
            if (treasury == address(0) || !_reservable(item.token)) return SKIP_INVALID_FEE;
            // The allowance (two calls) is read only for a fee above a twentieth.
            uint256 share = item.amount / FEE_CAP_DIVISOR;
            if (item.feeAmount > share && item.feeAmount > share + feeAllowance(item.token)) return SKIP_INVALID_FEE;
        }
        // An item paid by an earlier implementation is marked under its leaf (`used`).
        if (itemPaid(item.itemId) || used[leaf]) return SKIP_ALREADY_PAID;
        if (!knownRecipient[item.recipient]) {
            if (set.onlyKnown) return SKIP_KNOWN_RECIPIENTS_ONLY;
            if (set.window == 0) {
                set.window = isSigningOrigin(WelsentSigningWindow.originHash(set.clientDataJSON, set.challengeIndex)) ? 2 : 1;
            }
            if (set.window != 2) return SKIP_NOT_SIGNED_IN_WINDOW;
        } else if (item.amount == 0) {
            return SKIP_ALREADY_KNOWN;
        }
        return 0;
    }

    /// Pays `item` out of what is not reserved, marks it paid and reserves its fee (0), or skips it. The funds
    /// are checked by the transfer itself (`sendOut`'s `keep`).
    /// A forget clears the recipient; an add (amount zero) sends nothing, only checks the fee is there to reserve.
    function _settleItem(MandateItem memory item) internal returns (uint8) {
        uint256 index = uint64(uint256(item.itemId));
        if (item.token == FORGET_TOKEN) {
            usedBits[index >> 8] |= 1 << (index & 0xff);
            if (knownRecipient[item.recipient]) {
                knownRecipient[item.recipient] = false;
                emit RecipientForgotten(item.recipient);
            }
            return 0;
        }
        uint256 reserve = reserved[item.token];
        if (item.amount == 0) {
            if (item.feeAmount != 0) {
                (bool read, uint256 balance) = _tryBalanceOf(item.token);
                if (!read) return SKIP_TRANSFER_FAILED;
                if (balance < reserve + item.feeAmount) return SKIP_INSUFFICIENT_FUNDS;
            }
        } else {
            // Through a call to itself: a transfer that fails — or moves other than exactly `amount` — leaves nothing behind.
            try this.sendOut(item.token, item.recipient, item.amount, reserve + item.feeAmount) {}
            catch (bytes memory reason) {
                return reason.length == 4 && bytes4(reason) == InsufficientFunds.selector ? SKIP_INSUFFICIENT_FUNDS : SKIP_TRANSFER_FAILED;
            }
        }
        usedBits[index >> 8] |= 1 << (index & 0xff);
        if (!knownRecipient[item.recipient]) {
            knownRecipient[item.recipient] = true;
            emit RecipientKnown(item.recipient);
        }
        // Read again after the transfer: a TRX payee may have run `collectFees` meanwhile (audit/INTERNAL_REVIEW.md
        // R3-12), and writing back the reserve read before would count the collected part twice.
        if (item.feeAmount != 0) reserved[item.token] += item.feeAmount;
        return 0;
    }

    /// Item `cursor` of `executeMandates`' data, its proof and where the next begins.
    function _packedItem(bytes calldata data, uint256 cursor) internal view returns (MandateItem memory item, bytes32[] memory proof, uint256 next) {
        if (data.length < cursor + PACKED_ITEM) revert MalformedMandates();
        uint256 feeAmount = _uint(data, cursor + 56, 16);
        item = MandateItem({
            token: address(bytes20(data[cursor:cursor + 20])),
            recipient: address(bytes20(data[cursor + 20:cursor + 40])),
            amount: _uint(data, cursor + 40, 16),
            feeRecipient: feeAmount == 0 ? address(0) : treasury,
            feeAmount: feeAmount,
            validUntil: uint48(_uint(data, cursor + 72, 6)),
            itemId: bytes32(data[cursor + 78:cursor + 110])
        });
        uint256 depth = _uint(data, cursor + 110, 1);
        next = cursor + PACKED_ITEM + depth * 32;
        if (data.length < next) revert MalformedMandates();
        proof = new bytes32[](depth);
        for (uint256 i = 0; i < depth; i++) {
            proof[i] = bytes32(data[cursor + PACKED_ITEM + i * 32:cursor + PACKED_ITEM + (i + 1) * 32]);
        }
    }

    /// A big-endian unsigned integer of `size` (at most 32) bytes at `offset`, read with one `calldataload`.
    function _uint(bytes calldata data, uint256 offset, uint256 size) internal pure returns (uint256 value) {
        if (data.length < offset + size) revert MalformedMandates();
        assembly ("memory-safe") {
            value := shr(sub(256, shl(3, size)), calldataload(add(data.offset, offset)))
        }
    }

    /// The balances of the reserve tokens (`reserveTokens` order) before a root operation.
    function _reserveBalances() internal view returns (uint256[4] memory balances) {
        address[] memory tokens = reserveTokens();
        for (uint256 i = 0; i < tokens.length; i++) {
            if (reserved[tokens[i]] != 0) balances[i] = _reserveBalanceOf(tokens[i]);
        }
    }

    /// After a root operation every reserved token it took from still holds at least its reserve. A token the operation
    /// did not lower is not checked: a shortfall from outside (USDT's blacklist burning the wallet's balance) never
    /// freezes the root operations of the other tokens — an exit of TRX included (audit/INTERNAL_REVIEW.md R3-14).
    function _requireReserves(uint256[4] memory before) internal view {
        address[] memory tokens = reserveTokens();
        for (uint256 i = 0; i < tokens.length; i++) {
            address token = tokens[i];
            uint256 reserve = reserved[token];
            if (reserve == 0) continue;
            uint256 balance = _reserveBalanceOf(token);
            if (balance < reserve && balance < before[i]) revert BelowReserve(token);
        }
    }

    function _reserveBalanceOf(address token) internal view returns (uint256) {
        return token == address(0) ? address(this).balance : _balanceOf(token);
    }

    /// Every reserve to the current treasury (before a new treasury or new code). A reserve that cannot be sent (the
    /// wallet blacklisted by the token) stays reserved instead of refusing the upgrade or the treasury change (R3-14).
    function _collectAll() internal {
        address to = treasury;
        address[] memory tokens = reserveTokens();
        for (uint256 i = 0; i < tokens.length; i++) {
            address token = tokens[i];
            uint256 amount = reserved[token];
            if (amount == 0) continue;
            reserved[token] = 0;
            try this.sendOut(token, to, amount, 0) {
                emit FeesCollected(token, to, amount);
            } catch {
                reserved[token] = amount;
            }
        }
    }

    function _processProofMemory(bytes32[] memory proof, bytes32 leaf) internal pure returns (bytes32 computed) {
        computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sibling = proof[i];
            computed = computed < sibling
                ? keccak256(abi.encodePacked(computed, sibling))
                : keccak256(abi.encodePacked(sibling, computed));
        }
    }

    /// Native coin, or a token by what its balance says: TRON USDT's `transfer` returns `false` even when it moved the
    /// funds, so the return value is not trusted either way — the wallet's balance must drop by exactly `amount`
    /// (which also refuses a token that takes a fee on transfer).
    /// Refused with `InsufficientFunds` when it would leave less than `keep` (a payout: the reserve and its fee).
    function _send(address token, address to, uint256 amount, uint256 keep) internal {
        if (token == address(0)) {
            if (address(this).balance < amount + keep) revert InsufficientFunds();
            bool sent;
            assembly {
                sent := call(NATIVE_SEND_GAS, to, amount, 0, 0, 0, 0)
            }
            if (!sent) revert TransferFailed(token, to);
            return;
        }
        uint256 before = _balanceOf(token);
        if (before < amount + keep) revert InsufficientFunds();
        // The answer is not read (a false or odd one is caught by the balance check); at most one word is copied.
        bool success;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0xa9059cbb))
            mstore(add(ptr, 4), to)
            mstore(add(ptr, 36), amount)
            success := call(TOKEN_SEND_GAS, token, 0, ptr, 68, ptr, 32)
        }
        if (!success || _balanceOf(token) != before - amount) revert TransferFailed(token, to);
    }

    /// The wallet's balance of `token` (`address(0)` — TRX), and whether it could be read (a gas cap, one word copied).
    function _tryBalanceOf(address token) internal view returns (bool read, uint256 held) {
        if (token == address(0)) return (true, address(this).balance);
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x70a08231))
            mstore(add(ptr, 4), address())
            let success := staticcall(TOKEN_SEND_GAS, token, ptr, 36, ptr, 32)
            read := and(success, gt(returndatasize(), 31))
            held := mul(mload(ptr), read)
        }
    }

    function _balanceOf(address token) internal view returns (uint256 held) {
        bool read;
        (read, held) = _tryBalanceOf(token);
        if (!read) revert TransferFailed(token, address(this));
    }

    /// Sorted-pair Merkle root (OpenZeppelin / merkletreejs `sortPairs` convention).
    function _processProof(bytes32[] calldata proof, bytes32 leaf) internal pure returns (bytes32 computed) {
        computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sibling = proof[i];
            computed = computed < sibling
                ? keccak256(abi.encodePacked(computed, sibling))
                : keccak256(abi.encodePacked(sibling, computed));
        }
    }
}

/// What the proxy asks its creator for: the implementation every new wallet starts with.
interface IWelsentWalletSource {
    function implementation() external view returns (address);
}

/// @title WelsentWalletProxy — the wallet's address: an ERC-1967 proxy whose init code is the same for every wallet
/// @notice It takes its first implementation from the factory creating it, so the CREATE2 address depends on the factory
/// and the salt only; the code changes later only through the wallet's own `upgradeTo` (a root operation).
contract WelsentWalletProxy {
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    /// The implementation the wallet was created with, in the proxy's code (no storage slot written at creation:
    /// 20k energy). The init code stays the same for every wallet — the address commits to the Passkey, not the code.
    /// After an upgrade the ERC-1967 slot holds the new one.
    address internal immutable firstImplementation;

    constructor() {
        firstImplementation = IWelsentWalletSource(msg.sender).implementation();
    }

    /// Deposits of the native coin need no code.
    receive() external payable {}

    fallback() external payable {
        address first = firstImplementation;
        assembly {
            let impl := sload(IMPLEMENTATION_SLOT)
            if iszero(impl) { impl := first }
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

/// @title WelsentWalletFactory — wallets (`WelsentWalletProxy`) at addresses that commit to their first Passkey
/// @notice No owner and no setter: the implementation new wallets start with is fixed at deployment, so nobody can give
/// a wallet that already holds funds (created later at its known address) other code than its owner expects.
contract WelsentWalletFactory is IWelsentWalletSource {
    address public immutable implementation;

    event WalletCreated(address indexed wallet, bytes32 indexed salt, bytes32 x, bytes32 y);

    /// @param signingOrigins the implementation's signing window origins.
    /// @param registry the version registry its wallets may move to at once.
    /// @param delays the implementation's default root delay, recovery delay and shortest root delay.
    /// @param fees the implementation's fee cap allowances: tokens (`address(0)` — TRX), their registry, TRX's maximum.
    /// @param executorRegistries the `WelsentExecutors` of each Welsent environment.
    constructor(string[] memory signingOrigins, address registry, WalletDelays memory delays, FeeConfig memory fees, address[] memory executorRegistries) {
        implementation = address(new WelsentWallet(signingOrigins, registry, delays, fees, executorRegistries));
    }

    /// The wallet of Passkey (x, y) under `index` (one per wallet a Passkey owns) with `executor_`, its executors
    /// registry `executors_` (one the implementation lists) and
    /// `treasury_`; anyone may create it — all are in the address, so nobody can create it with others.
    function createWallet(bytes32 index, address executor_, address executors_, address treasury_, bytes32 x, bytes32 y) external returns (address wallet) {
        bytes32 salt = saltOf(index, executor_, executors_, treasury_, x, y);
        bytes memory code = type(WelsentWalletProxy).creationCode;
        assembly {
            wallet := create2(0, add(code, 0x20), mload(code), salt)
        }
        require(wallet != address(0), "create2 failed");
        WelsentWallet(payable(wallet)).initialize(executor_, executors_, treasury_, x, y);
        emit WalletCreated(wallet, salt, x, y);
    }

    /// The salt: every argument of `createWallet` (the place of `executors_` held a backup executor in v11–v12).
    function saltOf(bytes32 index, address executor_, address executors_, address treasury_, bytes32 x, bytes32 y) public pure returns (bytes32) {
        return keccak256(abi.encode(index, executor_, executors_, treasury_, x, y));
    }

    /// keccak256 of the proxy's init code: the address is CREATE2(this, salt, initCodeHash) — on TRON with the 0x41
    /// prefix. The same for every wallet and every implementation.
    function initCodeHash() external pure returns (bytes32) {
        return keccak256(type(WelsentWalletProxy).creationCode);
    }
}
