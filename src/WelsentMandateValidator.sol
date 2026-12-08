// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ECDSA} from "solady/utils/ECDSA.sol";
import {SignatureCheckerLib} from "solady/utils/SignatureCheckerLib.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentSigningWindow} from "./WelsentSigningWindow.sol";
import {WelsentMandatePayer} from "./WelsentMandatePayer.sol";

/// ERC-4337 v0.7 user operation, as the EntryPoint passes it to the account and the account to its validator.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// The earlier version of this module an account moved from: its state is read on the move.
interface IMandateValidatorBefore {
    function executorOf(address account) external view returns (address);
    /// Not every earlier version has it.
    function backupExecutorOf(address account) external view returns (address);
    function primaryRevokedOf(address account) external view returns (bool);
    function treasuryOf(address account) external view returns (address);
    function signersOf(address account) external view returns (bytes32[2][] memory keys, bool[] memory knownOnlyFlags);
    function isKnownRecipient(address recipient, address account) external view returns (bool);
}

/// Welsent's executors registry (`WelsentExecutors`).
interface IWelsentExecutors {
    function executor() external view returns (address);
}

/// ERC-7579 batch execution entry (Kernel v3.1 `Execution`).
struct Execution {
    address target;
    uint256 value;
    bytes callData;
}

/// @title WelsentMandateValidator — Welsent payout mandates (SECURITY-CRITICAL)
/// @notice ERC-7579 validator module for Kernel v3.1 smart accounts.
///
/// A Welsent executor key submits UserOperations for the account, but it moves funds ONLY as an exact
/// item of a mandate a registered Passkey signed:
///  - a mandate is a Merkle root over items; one WebAuthn (P-256) signature of a registered signer covers
///    every item, on any number of networks;
///  - an item is one payout: token (or native coin), recipient, exact amount, optional fee leg, expiry and a
///    unique id; it binds the chain, this module and the account;
///  - a recipient the account has never paid is accepted only when the Passkey signed in Welsent's signing window — the
///    WebAuthn origin is one of `signingOrigin0..3`, fixed at deployment — and is known from then on
///    (audit/INTERNAL_REVIEW.md X-1); the fee leg goes only to the account's treasury (set at install, changed only by
///    the account, i.e. a timelocked root operation);
///  - a signer added as **known recipients only** (`addKnownOnlySigner` — a company's server key for its API payouts)
///    never pays a recipient the account has not paid, whatever its signature says: a server key writes its own
///    clientDataJSON and could claim the signing window's origin, so for it the window proves nothing;
///  - a move to a newer version keeps everything: the newer module, installed with `abi.encode(MIGRATE, this module)`,
///    copies the executors registry, the executor, the treasury and the signers (it reads `signersOf`), and keeps
///    reading this module's known recipients (`isKnownRecipient`, the chain of earlier versions);
///  - one operation pays a set's items (up to 255, the count byte) under one Passkey signature check: its `callData`
///    must be byte-for-byte the account's DELEGATECALL of `WelsentMandatePayer.payItems(treasury, items)` (the payer
///    fixed at deployment) — any other target, function, mode or extra call is refused; the items are packed there,
///    without ABI padding, and only there (`userOp.signature` carries their proofs); the fee recipient is implied — the
///    treasury; an item the account cannot pay at execution is skipped by the payer, the others are paid;
///  - each item executes at most once (one bit per item, `usedBits`: index = the low 64 bits of its signed `itemId`), in
///    any order, independently of every other set;
///  - the earliest expiry of the operation's items is returned as `validUntil` and enforced by the EntryPoint;
///  - the fee cap: an item's fee leg is at most a twentieth (5%) of its amount plus the token's allowance from
///    `WelsentAllowances`, which the payer caps at ten whole tokens (by the token's `decimals`) / the chain's native
///    maximum, and checks exactly at execution; validation checks only a coarse bound (`_feeBound`). A small payout can
///    so carry its whole network fee, its account's deployment included, with no minimum amount;
///  - the signing window's origin is read only when an item goes to a recipient the account has not paid, and in
///    assembly (`WelsentSigningWindow`): ~14k gas less on every other operation;
///  - the operation must be sponsored by one of the module's paymasters (fixed at deployment: Pimlico's and Welsent's
///    own `WelsentPaymaster`), so the executor can never spend the account's ETH on gas, nor pick a paymaster that
///    charges the account (audit/INTERNAL_REVIEW.md MV-2);
///  - the executor key signs `executorDigest` (chain, module, account, nonce, callData) — not the gas fields, so
///    bundler gas estimation runs with the real signature on exactly the path the operation will take;
///  - a recovery freezes payouts: the `WelsentRecoveryModule` freezes the account (`setFrozen`, called by the account)
///    the moment a recovery starts, and unfreezes it when the recovery keys cancel it (`cancelRecovery`) or the root and
///    recovery keys resolve it (`resolve`); a finished recovery re-installs this module, unfrozen, for the new Passkey.
///    Whoever holds a copy of the old root Passkey cannot pay out meanwhile;
///  - a known recipient added without a transfer, and forgotten. An item with `amount == 0` to a recipient the account
///    does not know only makes it known: nothing goes to the recipient, its fee leg (the gas Welsent sponsors, at most
///    the token's allowance — a twentieth of nothing) is paid to the treasury as usual; like any first payout to it, it
///    needs the signing window and never comes from a known-only signer. To a known recipient it is invalid. An item
///    whose `token` is `FORGET_TOKEN` (`address(1)`), with `amount` and `feeAmount` zero, forgets its recipient: any
///    signer of the account (known-only too), no window, no fee; the next payout to it needs the window again.
///    Forgotten is its own state (`recipientState`), so an earlier version the account moved from never brings the
///    recipient back; adding it again makes it known;
///  - the executor: the owner does not name it. The account's `WelsentExecutors` registry (`executorsOf` — one per
///    Welsent environment, one of the registries fixed at deployment) names it, by an admin's Passkey, at once for every
///    account of the environment. A move from an earlier version whose data names only the predecessor takes the
///    registry whose executor is the account's executor now. The account keeps its own copy (`executorOf` — ERC-7562
///    forbids reading the registry during validation); anyone copies the registry's executor there (`syncExecutor`), and
///    a move to this version takes it. There is no backup executor: `backupExecutorOf` and `primaryRevokedOf` stay,
///    always empty, for a newer version reading them.
/// Without a valid signed item the executor can do nothing. Signers and the treasury are managed only by the
/// account itself (i.e. through its root validator), never through this validator.
///
/// An item is marked used during validation: a failure before the operation executes on chain (network,
/// bundler, paymaster, gas) leaves it usable, an operation that reached execution — reverted, or skipped the item —
/// consumes it.
contract WelsentMandateValidator {
    uint256 internal constant MODULE_TYPE_VALIDATOR = 1;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// WebAuthn challenge = keccak256(abi.encode(MANDATE_DOMAIN, merkleRoot)): a mandate signature can never be
    /// taken for any other signature of the same Passkey (a Kernel UserOperation or enable hash) and vice versa.
    bytes32 public constant MANDATE_DOMAIN = keccak256("Welsent.Mandate.v1");
    bytes32 public constant EXECUTOR_TYPEHASH =
        keccak256("MandateExecution(uint256 chainId,address module,address account,uint256 nonce,bytes32 callDataHash)");
    bytes32 public constant ITEM_TYPEHASH = keccak256(
        "MandateItem(uint256 chainId,address module,address account,address token,address recipient,uint256 amount,address feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)"
    );

    /// Kernel v3.1 `execute(bytes32 mode, bytes executionCalldata)`; DELEGATECALL (call type 0xff), default exec type.
    bytes4 internal constant EXECUTE_SELECTOR = 0xe9ae5c53;
    bytes32 internal constant DELEGATE_CALL = bytes32(uint256(0xff) << 248);
    /// Bytes of an item in `WelsentMandatePayer.payItems`' `items` (after the count byte).
    uint256 internal constant PACKED_ITEM = 110;
    /// The fee leg is at most amount / FEE_CAP_DIVISOR (5%) plus the token's allowance: the Welsent fee plus the
    /// network fee surcharge. Validation checks it with a coarse bound (`_feeBound`); the payer checks the exact one.
    uint256 public constant FEE_CAP_DIVISOR = 20;
    /// Validation's bound on a token's allowance (it cannot read the token's decimals): ten whole 18-decimal tokens.
    uint256 internal constant TOKEN_BOUND = 10 * 10 ** 18;
    /// The `token` of an item that forgets its recipient (with `amount` and `feeAmount` zero) — never a real token.
    address public constant FORGET_TOKEN = address(1);
    /// A recipient's state for an account: unknown (ask the version the account moved from), known, forgotten.
    uint8 internal constant RECIPIENT_UNKNOWN = 0;
    uint8 internal constant RECIPIENT_KNOWN = 1;
    uint8 internal constant RECIPIENT_FORGOTTEN = 2;

    /// One payout. `token == address(0)` is the network's native coin. `feeAmount == 0` means no fee leg. `amount == 0`
    /// — only make the recipient known; `token == FORGET_TOKEN` — forget it.
    struct MandateItem {
        address token;
        address recipient;
        uint256 amount;
        address feeRecipient;
        uint256 feeAmount;
        uint48 validUntil;
        bytes32 itemId;
    }

    /// What `userOp.signature` carries, packed (big-endian, no padding): the executor's ECDSA signature (65) of the
    /// EIP-191 hash of `executorDigest` | signerX 32 | signerY 32 | r 32 | s 32 | challengeIndex 2 | typeIndex 2 |
    /// authenticatorData length 2 + bytes | clientDataJSON length 2 + bytes | then per item of the call: proof length 1 |
    /// proof 32 each. The items themselves are in `callData`.
    struct SignedSet {
        bytes32 signerX;
        bytes32 signerY;
        WebAuthn.WebAuthnAuth webAuthn;
        uint256 proofsAt; // where the first item's proof begins
    }

    /// `_checkItems`' running state.
    struct Checked {
        bool valid;
        bytes32 root;
        uint48 validUntil;
        uint256 cursor;
        address treasury;
        // bit 0: the signer pays known recipients only; bit 1: signed in the signing window; bit 2: the window read —
        // only for an item to a recipient the account has not paid (~14k gas otherwise every operation).
        uint256 rules;
        string clientDataJSON;
        uint256 challengeIndex;
    }

    /// The paymasters that may sponsor mandate operations: Pimlico's (the same address on every network) and Welsent's
    /// own (`WelsentPaymaster`, zero — none) — one company's outage never stops payouts. Another provider means another
    /// version of this module.
    address public immutable paymaster;
    address public immutable welsentPaymaster;
    /// The only code an operation runs (DELEGATECALL), deployed with this module.
    address public immutable payer;

    /// keccak256 of the signing window origins accepted for a payout to a new recipient (zero — unused).
    bytes32 public immutable signingOrigin0;
    bytes32 public immutable signingOrigin1;
    bytes32 public immutable signingOrigin2;
    bytes32 public immutable signingOrigin3;

    // Storage is keyed with the account as the innermost key so ERC-7562 treats it as the sender's storage.
    mapping(address account => address) public executorOf;
    /// The account's executors registry (`WelsentExecutors`) — `syncExecutor` copies its executor.
    mapping(address account => address) public executorsOf;
    /// The executors registries an account may have (one per Welsent environment of the network family; zero — unused).
    address public immutable executorRegistry0;
    address public immutable executorRegistry1;
    address public immutable executorRegistry2;
    address public immutable executorRegistry3;
    /// The backup executor and the primary's revocation of earlier versions — never set here.
    mapping(address account => address) public backupExecutorOf;
    mapping(address account => bool) public primaryRevokedOf;
    /// Bumped on uninstall: signers registered before an uninstall never come back with a reinstall.
    mapping(address account => uint256) public epochOf;
    mapping(bytes32 signerId => mapping(address account => uint256 epoch)) internal signerEpoch;
    /// Paid items, one bit each (index: the low 64 bits of the item's `itemId`), 256 per word.
    mapping(uint256 word => mapping(address account => uint256 bits)) internal usedBits;
    /// Where the account's fee legs go (Welsent's treasury on this network).
    mapping(address account => address) public treasuryOf;
    /// Recipients the account has paid or added (known: they need no signing window any more) and forgotten — never
    /// read from the predecessor then (`RECIPIENT_*`). `knownRecipient` reads it.
    mapping(address recipient => mapping(address account => uint8)) internal recipientState;
    /// Signers that pay known recipients only (set with the signer, cleared when it is added again or removed).
    mapping(bytes32 signerId => mapping(address account => bool)) public knownOnly;
    /// The signers of the current epoch, as (x, y) — what a newer version copies on a move.
    mapping(address account => bytes32[2][]) internal signerList;
    /// The module version the account moved from (zero — none): its known recipients stay known.
    mapping(address account => address) public predecessorOf;
    /// Payouts stopped while a recovery of the account is pending (set by the account, i.e. its WelsentRecoveryModule).
    mapping(address account => bool) public frozenOf;

    /// `onInstall` data of a move from an earlier version: abi.encode(MIGRATE, that module).
    bytes32 public constant MIGRATE = keccak256("Welsent.Migrate.v1");

    event ExecutorSet(address indexed account, address indexed executor);
    event SignerAdded(address indexed account, bytes32 indexed signerId, bytes32 x, bytes32 y);
    event KnownOnlySignerAdded(address indexed account, bytes32 indexed signerId);
    event SignerRemoved(address indexed account, bytes32 indexed signerId);
    event MandateItemUsed(address indexed account, bytes32 indexed itemId);
    event TreasurySet(address indexed account, address indexed treasury);
    event RecipientKnown(address indexed account, address indexed recipient);
    /// A known recipient forgotten by a signed item (the next payout to it needs the signing window again).
    event RecipientForgotten(address indexed account, address indexed recipient);
    event FrozenSet(address indexed account, bool frozen);

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error ZeroExecutor();
    error ZeroPaymaster();
    error ZeroTreasury();
    error SigningOrigins();
    error NothingToMigrate(address predecessor);
    error ZeroExecutors();
    error InstallData();
    /// @param signingOrigins the signing window origins (e.g. "https://sign.welsent.com"), one to four.
    /// @param allowances_ the fee cap's allowances (`WelsentAllowances`); `nativeMaxes` — per chain `chainId << 96 | max`.
    /// @param welsentPaymaster_ Welsent's own paymaster beside `paymaster_` (zero — none).
    /// @param executorRegistries the `WelsentExecutors` of each Welsent environment (one to four).
    constructor(
        address paymaster_,
        address welsentPaymaster_,
        string[] memory signingOrigins,
        address allowances_,
        uint256[] memory nativeMaxes,
        address[] memory executorRegistries
    ) {
        if (paymaster_ == address(0)) revert ZeroPaymaster();
        if (executorRegistries.length == 0 || executorRegistries.length > 4) revert ZeroExecutors();
        address[4] memory registries;
        for (uint256 i = 0; i < executorRegistries.length; i++) {
            if (executorRegistries[i] == address(0)) revert ZeroExecutors();
            registries[i] = executorRegistries[i];
        }
        (executorRegistry0, executorRegistry1, executorRegistry2, executorRegistry3) = (registries[0], registries[1], registries[2], registries[3]);
        if (signingOrigins.length == 0 || signingOrigins.length > 4) revert SigningOrigins();
        (paymaster, welsentPaymaster) = (paymaster_, welsentPaymaster_);
        payer = address(new WelsentMandatePayer(allowances_, nativeMaxes));
        bytes32[4] memory hashes;
        for (uint256 i = 0; i < signingOrigins.length; i++) {
            if (bytes(signingOrigins[i]).length == 0) revert SigningOrigins();
            hashes[i] = keccak256(bytes(signingOrigins[i]));
        }
        (signingOrigin0, signingOrigin1, signingOrigin2, signingOrigin3) = (hashes[0], hashes[1], hashes[2], hashes[3]);
    }

    // ------------------------------------------------------------------ module lifecycle (ERC-7579)

    /// @param data abi.encode(address executors, address executor, address treasury, bytes32 signerX, bytes32 signerY)
    /// — a new account (its executors registry and the registry's executor now: an account is created while an operation
    /// is validated, when the registry cannot be read) or a recovery's re-install; or abi.encode(MIGRATE, address
    /// predecessor, address executors) — a move from an earlier version still installed on the account: the registry's
    /// executor, the predecessor's treasury and signers copied, its known recipients stay known; abi.encode(MIGRATE,
    /// address predecessor) — the same, the registry the one whose executor is the account's (a move whose data names only the
    /// predecessor).
    function onInstall(bytes calldata data) external payable {
        if (executorOf[msg.sender] != address(0)) revert AlreadyInitialized(msg.sender);
        if (epochOf[msg.sender] == 0) epochOf[msg.sender] = 1;
        if ((data.length == 64 || data.length == 96) && bytes32(data[0:32]) == MIGRATE) {
            address previous = abi.decode(data[32:64], (address));
            IMandateValidatorBefore predecessor = IMandateValidatorBefore(previous);
            address current = predecessor.executorOf(msg.sender);
            if (current == address(0)) revert NothingToMigrate(previous);
            _setExecutors(data.length == 96 ? abi.decode(data[64:96], (address)) : _registryOf(current));
            // A move runs as the account's own call, not in validation: the registry is read.
            _setExecutor(IWelsentExecutors(executorsOf[msg.sender]).executor());
            _setTreasury(predecessor.treasuryOf(msg.sender));
            (bytes32[2][] memory keys, bool[] memory flags) = predecessor.signersOf(msg.sender);
            for (uint256 i = 0; i < keys.length; i++) _addSigner(keys[i][0], keys[i][1], flags[i]);
            predecessorOf[msg.sender] = previous;
            return;
        }
        if (data.length != 160) revert InstallData();
        (address registry_, address executor, address treasury, bytes32 x, bytes32 y) = abi.decode(data, (address, address, address, bytes32, bytes32));
        _setExecutors(registry_);
        _setExecutor(executor);
        _setTreasury(treasury);
        _addSigner(x, y, false);
    }

    function onUninstall(bytes calldata) external payable {
        if (executorOf[msg.sender] == address(0)) revert NotInitialized(msg.sender);
        delete executorOf[msg.sender];
        delete executorsOf[msg.sender];
        delete frozenOf[msg.sender];
        delete signerList[msg.sender];
        epochOf[msg.sender] += 1; // every signer of the account is gone
        emit ExecutorSet(msg.sender, address(0));
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address account) external view returns (bool) {
        return executorOf[account] != address(0);
    }

    // ------------------------------------------------------------------ account-only administration
    // Called by the account itself, i.e. by an operation its root validator (the owner's Passkey) signed.
    // This validator never authorizes a call to these: its operations can only be an item's exact transfer.

    /// Anyone copies the registry's executor to `account` (after an admin changed it there). Not the account's
    /// call: it names nobody the registry did not.
    function syncExecutor(address account) external {
        if (executorOf[account] == address(0)) revert NotInitialized(account);
        address executor = IWelsentExecutors(executorsOf[account]).executor();
        if (executor == address(0)) revert ZeroExecutor();
        executorOf[account] = executor;
        emit ExecutorSet(account, executor);
    }

    function setTreasury(address treasury) external {
        if (executorOf[msg.sender] == address(0)) revert NotInitialized(msg.sender);
        _setTreasury(treasury);
    }

    function addSigner(bytes32 x, bytes32 y) external {
        if (executorOf[msg.sender] == address(0)) revert NotInitialized(msg.sender);
        _addSigner(x, y, false);
    }

    /// A signer that pays only recipients the account has already paid (a company's server key). Like every signer
    /// change but its removal, a root operation the owner schedules (the root delay).
    function addKnownOnlySigner(bytes32 x, bytes32 y) external {
        if (executorOf[msg.sender] == address(0)) revert NotInitialized(msg.sender);
        _addSigner(x, y, true);
    }

    /// The account's `WelsentRecoveryModule` freezes payouts when a recovery starts and unfreezes them when the recovery
    /// keys cancel it or the root and recovery keys resolve it (it calls through the account). The root key cannot reach
    /// it while a recovery is pending: the WelsentRootValidator then lets through only a signer's removal, a cancellation
    /// of the root key's own plan and an exit to the account's emergency exit address.
    function setFrozen(bool frozen) external {
        if (executorOf[msg.sender] == address(0)) revert NotInitialized(msg.sender);
        frozenOf[msg.sender] = frozen;
        emit FrozenSet(msg.sender, frozen);
    }

    function removeSigner(bytes32 signerId) external {
        delete signerEpoch[signerId][msg.sender];
        delete knownOnly[signerId][msg.sender];
        bytes32[2][] storage list = signerList[msg.sender];
        for (uint256 i = 0; i < list.length; i++) {
            if (signerIdOf(list[i][0], list[i][1]) == signerId) {
                list[i] = list[list.length - 1];
                list.pop();
                break;
            }
        }
        emit SignerRemoved(msg.sender, signerId);
    }

    /// The account's signers and which of them are known-only (what a newer version copies on a move).
    function signersOf(address account) external view returns (bytes32[2][] memory keys, bool[] memory knownOnlyFlags) {
        keys = signerList[account];
        knownOnlyFlags = new bool[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) knownOnlyFlags[i] = knownOnly[signerIdOf(keys[i][0], keys[i][1])][account];
    }

    /// Known to the account through this module (paid or added, not forgotten since) — the state kept here only.
    function knownRecipient(address recipient, address account) external view returns (bool) {
        return recipientState[recipient][account] == RECIPIENT_KNOWN;
    }

    /// Paid by the account through this module or an earlier version it moved from. Forgotten here — not known,
    /// whatever the earlier version says.
    function isKnownRecipient(address recipient, address account) public view returns (bool) {
        uint8 state = recipientState[recipient][account];
        if (state != RECIPIENT_UNKNOWN) return state == RECIPIENT_KNOWN;
        address predecessor = predecessorOf[account];
        return predecessor != address(0) && IMandateValidatorBefore(predecessor).isKnownRecipient(recipient, account);
    }

    function isSigner(address account, bytes32 x, bytes32 y) public view returns (bool) {
        uint256 epoch = signerEpoch[signerIdOf(x, y)][account];
        return epoch != 0 && epoch == epochOf[account];
    }

    // ------------------------------------------------------------------ validation

    function validateUserOp(PackedUserOperation calldata userOp, bytes32) external payable returns (uint256) {
        // Only the account validates its own operations: nobody else can mark its items used.
        address account = userOp.sender;
        if (msg.sender != account) return SIG_VALIDATION_FAILED;

        // Every check below runs whatever the outcome of the others (no early return): bundlers estimate
        // verification gas with a placeholder executor signature, and the real operation must cost the same.
        (bool operationValid, bytes calldata items) = _checkOperation(userOp, account);
        (bool mandateValid, uint48 validUntil) = _checkMandate(account, items, userOp.signature);

        // A failed validation reverts the whole operation in the EntryPoint, and with it the bits `_checkItems` set.
        if (!operationValid || !mandateValid) return SIG_VALIDATION_FAILED;

        // validUntil in bits 160..207, validAfter 0: the EntryPoint refuses the operation after the earliest expiry.
        return uint256(validUntil) << 160;
    }

    /// `sponsor` is one of the module's two paymasters.
    function isPaymaster(address sponsor) public view returns (bool) {
        return sponsor != address(0) && (sponsor == paymaster || sponsor == welsentPaymaster);
    }

    /// The operation: sponsored by one of this module's paymasters, signed by the account's executor, and its call exactly the
    /// payer's `payItems` of the account's treasury and the items it carries.
    function _checkOperation(PackedUserOperation calldata userOp, address account) internal view returns (bool valid, bytes calldata items) {
        valid = true;
        // Gas is always sponsored, and only by this module's paymasters: an unsponsored operation would pay gas from the
        // account's own ETH, and a paymaster the executor picks could charge the account (e.g. in tokens it may spend).
        if (userOp.paymasterAndData.length < 20 || !isPaymaster(address(bytes20(userOp.paymasterAndData[:20])))) valid = false;
        address executor = executorOf[account];
        bytes32 digest = executorDigest(account, userOp.nonce, keccak256(userOp.callData));
        (bool recovered, address signer) = _tryRecover(SignatureCheckerLib.toEthSignedMessageHash(digest), userOp.signature);
        if (executor == address(0) || !recovered || signer != executor) valid = false;
        if (frozenOf[account]) valid = false; // a recovery is pending
        bool wellFormed;
        (wellFormed, items) = _items(userOp.callData);
        if (!wellFormed || keccak256(userOp.callData) != keccak256(expectedCallData(treasuryOf[account], items))) valid = false;
    }

    /// The mandate: a registered signer's Passkey signed the root the items prove, each item is payable under it.
    function _checkMandate(address account, bytes calldata items, bytes calldata signature) internal returns (bool valid, uint48 validUntil) {
        SignedSet memory set = _signedSet(signature);
        valid = isSigner(account, set.signerX, set.signerY);
        Checked memory checked = Checked({
            valid: set.proofsAt != 0, root: bytes32(0), validUntil: type(uint48).max, cursor: set.proofsAt, treasury: treasuryOf[account],
            rules: knownOnly[signerIdOf(set.signerX, set.signerY)][account] ? 1 : 0,
            clientDataJSON: set.webAuthn.clientDataJSON, challengeIndex: set.webAuthn.challengeIndex
        });
        _checkItems(account, items, signature, checked);
        if (!checked.valid) valid = false;
        validUntil = checked.validUntil;
        bytes32 root = checked.root;
        if (!WebAuthn.verify(abi.encodePacked(mandateChallenge(root)), true, set.webAuthn, set.signerX, set.signerY)) valid = false;
    }

    /// What an item's fee may be above a twentieth of it, in `token` (`address(0)` — the native coin): the allowance set
    /// in `WelsentAllowances`, at most ten whole tokens / this chain's native maximum (the payer's exact check).
    function feeAllowance(address token) public view returns (uint256) {
        return WelsentMandatePayer(payer).allowanceOf(token);
    }

    /// Validation's coarse bound on the allowance (the native maximum of this chain; ten whole 18-decimal tokens).
    function _feeBound(address token) internal view returns (uint256) {
        return token == address(0) ? WelsentMandatePayer(payer).nativeMax() : TOKEN_BOUND;
    }

    /// Whether item `itemId` of `account` was paid (its bit).
    function itemPaid(address account, bytes32 itemId) public view returns (bool) {
        uint256 index = uint64(uint256(itemId));
        return usedBits[index >> 8][account] & (1 << (index & 0xff)) != 0;
    }

    /// Mandates never sign ERC-1271 messages.
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return ERC1271_INVALID;
    }

    // ------------------------------------------------------------------ pure helpers (also used off-chain)

    /// Whether `originHash` (keccak256 of a WebAuthn origin) is one of the signing window's.
    function isSigningOrigin(bytes32 originHash) public view returns (bool) {
        return originHash != bytes32(0)
            && (originHash == signingOrigin0 || originHash == signingOrigin1 || originHash == signingOrigin2 || originHash == signingOrigin3);
    }

    function signerIdOf(bytes32 x, bytes32 y) public pure returns (bytes32) {
        return keccak256(abi.encode(x, y));
    }

    /// Leaf of `item` for `account` on this chain and this module.
    function itemLeaf(address account, MandateItem memory item) public view returns (bytes32) {
        // A static struct encodes as its fields one after another: the same bytes as listing them.
        return keccak256(abi.encode(ITEM_TYPEHASH, block.chainid, address(this), account, item));
    }

    /// What the executor key signs for an operation (EIP-191): everything that decides the payout, no gas fields.
    function executorDigest(address account, uint256 nonce, bytes32 callDataHash) public view returns (bytes32) {
        return keccak256(abi.encode(EXECUTOR_TYPEHASH, block.chainid, address(this), account, nonce, callDataHash));
    }

    /// The WebAuthn challenge a signer's Passkey signs for a mandate with Merkle root `root`.
    function mandateChallenge(bytes32 root) public pure returns (bytes32) {
        return keccak256(abi.encode(MANDATE_DOMAIN, root));
    }

    /// The only `callData` an operation may carry: Kernel `execute` of the payer's `payItems(treasury, items)`,
    /// DELEGATECALL. `items` — a count byte, then each item packed (`PACKED_ITEM`).
    function expectedCallData(address treasury, bytes memory items) public view returns (bytes memory) {
        return abi.encodeWithSelector(
            EXECUTE_SELECTOR, DELEGATE_CALL, abi.encodePacked(payer, abi.encodeCall(WelsentMandatePayer.payItems, (treasury, items)))
        );
    }

    /// `item` packed as in `payItems`' `items`.
    function packedItem(MandateItem memory item) public pure returns (bytes memory) {
        return abi.encodePacked(item.token, item.recipient, uint128(item.amount), uint128(item.feeAmount), item.validUntil, item.itemId);
    }

    // ------------------------------------------------------------------ internals

    /// The `items` of `callData` (`execute(DELEGATE_CALL, payer ‖ payItems(treasury, items))`), and whether it has
    /// that shape at all (its exact bytes are compared with `expectedCallData` after).
    function _items(bytes calldata callData) internal view returns (bool, bytes calldata) {
        bytes calldata none = callData[0:0];
        if (callData.length < 4 + 64 || bytes4(callData[0:4]) != EXECUTE_SELECTOR) return (false, none);
        if (bytes32(callData[4:36]) != DELEGATE_CALL) return (false, none);
        uint256 offset = uint256(bytes32(callData[36:68]));
        if (offset != 64 || callData.length < 4 + 96) return (false, none);
        uint256 length = uint256(bytes32(callData[68:100]));
        if (length < 20 + 4 + 64 || callData.length < 100 + length) return (false, none);
        bytes calldata execution = callData[100:100 + length];
        if (address(bytes20(execution[0:20])) != payer || bytes4(execution[20:24]) != WelsentMandatePayer.payItems.selector) return (false, none);
        bytes calldata args = execution[24:];
        if (args.length < 96) return (false, none);
        uint256 itemsOffset = uint256(bytes32(args[32:64]));
        if (itemsOffset != 64) return (false, none);
        uint256 itemsLength = uint256(bytes32(args[64:96]));
        if (args.length < 96 + itemsLength || itemsLength == 0) return (false, none);
        bytes calldata items = args[96:96 + itemsLength];
        if (items.length != 1 + uint8(items[0]) * PACKED_ITEM || uint8(items[0]) == 0) return (false, none);
        return (true, items);
    }

    /// The header of `userOp.signature` (after the executor's 65 bytes).
    function _signedSet(bytes calldata signature) internal pure returns (SignedSet memory set) {
        if (signature.length < 65 + 132 + 4) return set;
        set.signerX = bytes32(signature[65:97]);
        set.signerY = bytes32(signature[97:129]);
        set.webAuthn.r = bytes32(signature[129:161]);
        set.webAuthn.s = bytes32(signature[161:193]);
        set.webAuthn.challengeIndex = uint16(bytes2(signature[193:195]));
        set.webAuthn.typeIndex = uint16(bytes2(signature[195:197]));
        uint256 cursor = 197;
        uint256 authLength = uint16(bytes2(signature[cursor:cursor + 2]));
        if (signature.length < cursor + 2 + authLength + 2) return set;
        set.webAuthn.authenticatorData = signature[cursor + 2:cursor + 2 + authLength];
        cursor += 2 + authLength;
        uint256 clientLength = uint16(bytes2(signature[cursor:cursor + 2]));
        if (signature.length < cursor + 2 + clientLength) return set;
        set.webAuthn.clientDataJSON = string(signature[cursor + 2:cursor + 2 + clientLength]);
        set.proofsAt = cursor + 2 + clientLength;
    }

    /// Every item of the call — well formed, its fee within the coarse cap (a twentieth plus `_feeBound`; to the
    /// treasury, implied in its leaf), under the root the first one proves, its recipient known or signed for in the
    /// window, not paid before (its bit set here) — the root, and the earliest expiry.
    function _checkItems(address account, bytes calldata items, bytes calldata signature, Checked memory checked) internal {
        uint256 count = items.length == 0 ? 0 : uint8(items[0]);
        for (uint256 i = 0; i < count; i++) {
            MandateItem memory item = _item(items, i, checked.treasury);
            if (!_checkItem(account, item, checked)) checked.valid = false;
            if (item.validUntil < checked.validUntil) checked.validUntil = item.validUntil;
            bytes32 computed;
            (computed, checked.cursor) = _proven(itemLeaf(account, item), signature, checked.cursor);
            if (i == 0) checked.root = computed;
            else if (computed != checked.root) checked.valid = false;
        }
        if (checked.cursor != signature.length) checked.valid = false;
    }

    /// One item: well formed, its fee at most a twentieth plus `_feeBound` (the payer checks the exact allowance), its
    /// recipient known or signed for in the window (then known), not paid before — its bit set here (reverted with the
    /// operation if validation fails). An amount of zero adds an unknown recipient (window rules as a payout; a known
    /// one — invalid); `FORGET_TOKEN` forgets the recipient (any signer, no window, nothing else in the item).
    function _checkItem(address account, MandateItem memory item, Checked memory checked) internal returns (bool valid) {
        valid = item.validUntil != 0 && item.recipient != address(0);
        if (item.token == FORGET_TOKEN) {
            if (item.amount != 0 || item.feeAmount != 0) valid = false;
            if (isKnownRecipient(item.recipient, account)) {
                recipientState[item.recipient][account] = RECIPIENT_FORGOTTEN;
                emit RecipientForgotten(account, item.recipient);
            }
        } else {
            // A coarse bound here (ERC-7562: no reading the allowances or the token); the payer checks the exact cap.
            if (item.feeAmount != 0 && item.feeAmount > item.amount / FEE_CAP_DIVISOR + _feeBound(item.token)) valid = false;
            if (!isKnownRecipient(item.recipient, account)) {
                if (checked.rules & 4 == 0) {
                    checked.rules |= 4 | (isSigningOrigin(WelsentSigningWindow.originHash(checked.clientDataJSON, checked.challengeIndex)) ? 2 : 0);
                }
                if (checked.rules & 1 != 0 || checked.rules & 2 == 0) valid = false;
                recipientState[item.recipient][account] = RECIPIENT_KNOWN;
                emit RecipientKnown(account, item.recipient);
            } else if (item.amount == 0) {
                valid = false; // adding a recipient already known
            }
        }
        uint256 index = uint64(uint256(item.itemId));
        uint256 bit = 1 << (index & 0xff);
        uint256 bits = usedBits[index >> 8][account];
        if (bits & bit != 0) valid = false; // paid before, or twice in this operation
        usedBits[index >> 8][account] = bits | bit;
        emit MandateItemUsed(account, item.itemId);
    }

    function _item(bytes calldata items, uint256 i, address treasury) internal pure returns (MandateItem memory item) {
        uint256 at = 1 + i * PACKED_ITEM;
        uint256 feeAmount = uint128(bytes16(items[at + 56:at + 72]));
        item = MandateItem({
            token: address(bytes20(items[at:at + 20])),
            recipient: address(bytes20(items[at + 20:at + 40])),
            amount: uint128(bytes16(items[at + 40:at + 56])),
            feeRecipient: feeAmount == 0 ? address(0) : treasury,
            feeAmount: feeAmount,
            validUntil: uint48(bytes6(items[at + 72:at + 78])),
            itemId: bytes32(items[at + 78:at + 110])
        });
    }

    /// The root `leaf` proves with the proof at `cursor` of `signature`, and where the next proof begins (a malformed
    /// proof — the zero root, past the end).
    function _proven(bytes32 leaf, bytes calldata signature, uint256 cursor) internal pure returns (bytes32 computed, uint256 next) {
        if (cursor >= signature.length) return (bytes32(0), signature.length + 1);
        uint256 depth = uint8(signature[cursor]);
        next = cursor + 1 + depth * 32;
        if (next > signature.length) return (bytes32(0), signature.length + 1);
        computed = leaf;
        for (uint256 i = 0; i < depth; i++) {
            bytes32 sibling = bytes32(signature[cursor + 1 + i * 32:cursor + 33 + i * 32]);
            computed = computed < sibling
                ? keccak256(abi.encodePacked(computed, sibling))
                : keccak256(abi.encodePacked(sibling, computed));
        }
    }

    function _setExecutor(address executor) internal {
        if (executor == address(0)) revert ZeroExecutor();
        executorOf[msg.sender] = executor;
        emit ExecutorSet(msg.sender, executor);
    }

    function _setExecutors(address registry) internal {
        if (registry == address(0) || !isExecutorRegistry(registry)) revert ZeroExecutors();
        executorsOf[msg.sender] = registry;
    }

    /// One of the registries fixed at deployment.
    function isExecutorRegistry(address registry) public view returns (bool) {
        return registry != address(0)
            && (registry == executorRegistry0 || registry == executorRegistry1 || registry == executorRegistry2 || registry == executorRegistry3);
    }

    /// The registry whose executor is `executor` now (a move from an earlier version); none — `ZeroExecutors`.
    function _registryOf(address executor) internal view returns (address) {
        address[4] memory registries = [executorRegistry0, executorRegistry1, executorRegistry2, executorRegistry3];
        for (uint256 i = 0; i < 4; i++) {
            if (registries[i] != address(0) && IWelsentExecutors(registries[i]).executor() == executor) return registries[i];
        }
        revert ZeroExecutors();
    }

    function _setTreasury(address treasury) internal {
        if (treasury == address(0)) revert ZeroTreasury();
        treasuryOf[msg.sender] = treasury;
        emit TreasurySet(msg.sender, treasury);
    }

    function _addSigner(bytes32 x, bytes32 y, bool onlyKnown) internal {
        bytes32 signerId = signerIdOf(x, y);
        if (!isSigner(msg.sender, x, y)) signerList[msg.sender].push([x, y]);
        signerEpoch[signerId][msg.sender] = epochOf[msg.sender];
        knownOnly[signerId][msg.sender] = onlyKnown;
        emit SignerAdded(msg.sender, signerId, x, y);
        if (onlyKnown) emit KnownOnlySignerAdded(msg.sender, signerId);
    }

    /// The executor's signature: the first 65 bytes of `userOp.signature`.
    function _tryRecover(bytes32 digest, bytes calldata signature) internal view returns (bool, address) {
        if (signature.length < 65) return (false, address(0));
        address signer = ECDSA.tryRecover(digest, signature[0:65]);
        return (signer != address(0), signer);
    }
}
