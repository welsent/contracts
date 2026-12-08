// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ECDSA} from "solady/utils/ECDSA.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {SignatureCheckerLib} from "solady/utils/SignatureCheckerLib.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentMandateValidator, PackedUserOperation} from "./WelsentMandateValidator.sol";
import {WelsentSigningWindow} from "./WelsentSigningWindow.sol";

/// The account's own view of its modules (Kernel v3.1).
interface IKernelModules {
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata additionalContext) external view returns (bool);
}

/// The earlier WelsentRootValidator an account moves from: its root key and delay are copied on the move.
interface IRootValidatorBefore {
    function webAuthnValidatorStorage(address account) external view returns (uint256 pubKeyX, uint256 pubKeyY);
    function delayOf(address account) external view returns (uint48);
}

/// A WelsentRootValidator version names its modules and its version number.
interface IRootValidatorVersion {
    function mandateValidator() external view returns (address);
    function recoveryModule() external view returns (address);
    function VERSION() external view returns (uint256);
}

/// Whether a recovery of the account is pending (`WelsentRecoveryModule.pending`, its `readyAt` non-zero).
interface IRecoveryPending {
    function pending(address account) external view returns (bytes32 requestId, bytes32 newX, bytes32 newY, bytes32 authenticatorIdHash, uint48 readyAt);
    function isRecoveryKey(address account, bytes32 x, bytes32 y) external view returns (bool);
}

/// @title WelsentRootValidator — the owner's Passkey as the root key of a Welsent smart account (SECURITY-CRITICAL)
/// @notice ERC-7579 validator module, the root (sudo) validator of Welsent Kernel v3.1 accounts. Replaces ZeroDev's
/// multi-chain WebAuthn validator (audit/INTERNAL_REVIEW.md RM-1, X-1): a root signature is all-powerful in Kernel,
/// and a front-end that tricks the owner into signing must not be able to plant code in the account.
///
///  - Signatures: the same format as ZeroDev's multi-chain WebAuthn validator v0.0.2 — `abi.encode(merkleData,
///    passkeySignature)`; an empty `merkleData` signs the userOpHash itself, else `merkleData = root ‖ abi.encode(proof)`
///    and the Passkey signs the EIP-191 hash of the sorted-pair Merkle root of several networks' userOpHashes;
///    `passkeySignature = abi.encode(authenticatorData, clientDataJSON, typeIndex, r, s, usePrecompiled)` with the
///    challenge at index 23 of `clientDataJSON`. UP and UV required, low-s.
///  - What a root operation may do: only Kernel `execute` as a single or batch call (no delegatecall, static call or
///    try mode). A call to the account itself may only be `installModule` / `uninstallModule` of the two Welsent
///    modules — `WelsentMandateValidator` (validator) and `WelsentRecoveryModule` (executor) — without a hook. Every other
///    account function (`upgradeTo`, `changeRootValidator`, `installValidations`, `invalidateNonce`, any other module or
///    module type) is refused, so no code but Kernel's and Welsent's ever runs with the account's authority.
///  - No ERC-1271 signatures: `isValidSignatureWithSender` always refuses. This closes Kernel's "enable mode", in which
///    a root signature over an enable digest installs any validator during validation without going through
///    `execute` — the path around a call whitelist.
///  - A timelock (audit/INTERNAL_REVIEW.md X-1): a Passkey-signed root operation takes effect at once only if every call
///    in it is a cancellation — `WelsentMandateValidator.removeSigner` or this validator's `cancel` — `schedule`, a raise
///    of the delay (`setDelay`) or an exit address proposal (`proposeSafeAddress`, see below). Anything else (a transfer,
///    a signer or recovery key added, the root key, the executor, a module) is signed as `schedule(keccak256(callData))`;
///    from `readyAt` = the owner's delay later, for `WINDOW` (7 days), an operation with exactly that callData runs once
///    WITHOUT a signature (anyone may submit it — the executor does), still under the whitelist. The owner `cancel`s it
///    meanwhile; a new root key — the owner's change or a recovery (`onUninstall`, `voidPlans`) — voids every scheduled
///    operation. A front-end that tricked the owner into signing gets a delayed, visible, cancellable plan, never an
///    immediate effect. Payouts (`WelsentMandateValidator`) are not root operations: they never wait.
///  - A due scheduled operation never pays its gas from the account at a stranger's price (audit/INTERNAL_REVIEW.md
///    R2-1), and its gas, time and order are never a stranger's choice (R3-17: the plan is consumed in validation, so an
///    operation sent with too little gas, or before what it depends on, would burn it): it runs with Welsent's gas
///    approval (`_gasFixedByWelsent` — Welsent's own paymaster's signature, or Pimlico's verifying mode with the account's
///    executor's signature over this very userOpHash) or with the root Passkey's signature over its userOpHash (the
///    owner's own path, gas fields signed).
///  - The delay: the owner chooses it with `setDelay`, from `MIN_DELAY` (non-zero, set at deployment) to `MAX_DELAY`
///    (72 hours); an account that never chose waits `DEFAULT_DELAY` (set at deployment, `script/WelsentDeployments.sol`).
///    Raising it applies at once; lowering it is scheduled under the current delay. A non-zero minimum means a stolen
///    root key cannot act before a recovery can start. Recovery keeps its own fixed delay (`WelsentRecoveryModule.DELAY`).
///  - A move to a newer version, with no delay. `upgradeCallData(account, newRoot)` is the one operation that does
///    it, fully determined by the account and the version: `WelsentRegistry.requireApproved(newRoot)` first (a version
///    Welsent's cold key proposed and the registry approved a public delay later — checked at execution, as ERC-7562
///    keeps validation off other contracts' storage), then Kernel's root validator becomes `newRoot` and the account's
///    Welsent modules become `newRoot`'s, each installed with `abi.encode(MIGRATE, earlier module)` so it copies the
///    root key, the delay, the executor, the treasury, the signers and the recovery keys itself; the earlier ones are
///    uninstalled (what they scheduled is void). The owner's signature is the consent; nothing in the operation is
///    anyone's choice but the version, and only an approved version with a higher `VERSION` runs, never while a
///    recovery is pending.
///  - Recovery ranks above root:
///     - while a recovery is pending (`WelsentRecoveryModule.pending`) the root key may only remove a mandate signer,
///       cancel its own plan and exit to the emergency exit address: no schedule, no delay change, no new exit address,
///       no move to a new version, no scheduled operation runs; what it had scheduled was voided when the recovery
///       started (`voidPlans`, called by the module). The root key cannot stop a recovery: only the recovery keys
///       (`WelsentRecoveryModule.cancelRecovery`) or the root and recovery keys together (`WelsentRecoveryModule.resolve`)
///       do;
///     - the emergency exit address (`safeAddressOf`): proposed by a signed root operation made in Welsent's signing window
///       (`proposeSafeAddress`; never through a plan — a tricked owner sees the address in the window), it takes effect
///       the owner's delay later (`applySafeAddress`, anyone), and a recovery voids a pending proposal; a recovery that
///       installs a new root key (`execute`, `resolve` with a new key) also clears the exit address — one a thief
///       planted would outlive him otherwise (audit/INTERNAL_REVIEW.md R3-13). A root-signed
///       operation whose every call is a token's `transfer(safeAddress, amount)` or native coin to it with no data — never
///       to the account, its modules, the registry, the EntryPoint or the paymasters — runs at once, at any time, a
///       pending recovery included: a stolen root key can only send the funds to their owner;
///     - an operation the account pays itself (no paymaster) is signed `0x02 ‖ abi.encode(uint48 at, merkleData,
///       passkey)` and runs only within [at, at + SELF_PAID_WINDOW] (the EntryPoint enforces it: `at` is the time, as
///       validation may not read the clock); all such operations of the account cost together at most this chain's
///       `unsponsoredCap()` per day — (verification + call + pre-verification gas) × maxFeePerGas — and while a
///       recovery is pending only an exit may be one. A stolen root key or one blind signature burns at most a day's cap
///       of the account's native coin as its own bundler's fee (audit/INTERNAL_REVIEW.md R3-8).
///  - Two paymasters — the mandate module's Pimlico's and Welsent's own (`WelsentPaymaster`) — and, for an operation with
///    Welsent's gas approval (as a due plan above), a root signature without gas fields (`sponsoredDigest`: chain,
///    validator, account, nonce, callData, validity — as TRON's root digest; `signature = 0x01 ‖ abi.encode(validUntil,
///    merkleData, passkey)`): the owner signs ahead for a network not running yet, the executor replays it there when it
///    runs. Unsponsored, the owner still signs the userOpHash with its gas (audit/INTERNAL_REVIEW.md R2-1).
///  - The executor's approval through Pimlico, so that a plan or a first operation does not depend on Welsent's
///    paymaster alone: `signature = 0x03 ‖ executor signature (65 bytes, EIP-191 over `executorSponsoredDigest(userOpHash)`)
///    ‖ the rest` — the rest empty for a due plan, else the signature as above. Valid only with Pimlico's paymaster in its
///    verifying mode (never its ERC-20 mode: that takes the account's tokens) and the executor the mandate module holds
///    for the account (`executorOf`); an account without the mandate module has only Welsent's paymaster or its owner.
contract WelsentRootValidator {
    uint256 internal constant MODULE_TYPE_VALIDATOR = 1;
    uint256 internal constant MODULE_TYPE_EXECUTOR = 2;
    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;
    /// Where `"challenge":"` starts in a browser's `clientDataJSON` after `{"type":"webauthn.get",` (as ZeroDev's).
    uint256 internal constant CHALLENGE_INDEX = 23;

    /// Kernel v3.1 `execute(bytes32 mode, bytes executionCalldata)`: single / batch call, default exec type only.
    bytes4 internal constant EXECUTE_SELECTOR = 0xe9ae5c53;
    bytes32 internal constant SINGLE_CALL = bytes32(0);
    bytes32 internal constant BATCH_CALL = bytes32(uint256(1) << 248);
    /// Kernel `installModule(uint256,address,bytes)` / `uninstallModule(uint256,address,bytes)`.
    bytes4 internal constant INSTALL_MODULE_SELECTOR = 0x9517e29f;
    bytes4 internal constant UNINSTALL_MODULE_SELECTOR = 0xa71763a8;
    /// The cancellation a signature applies at once on the mandate module: `WelsentMandateValidator.removeSigner(bytes32)`.
    bytes4 internal constant REMOVE_SIGNER_SELECTOR = 0x8cc6f44c;
    /// An exit's token leg — ERC-20 `transfer(address,uint256)`.
    bytes4 internal constant TRANSFER_SELECTOR = 0xa9059cbb;
    /// EntryPoint v0.7: never an exit's target.
    address internal constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    /// This version's number; a move goes only to a higher one (`_isUpgrade`). Raised with every new set of modules
    /// (`mandateValidator`, `recoveryModule`) so accounts on an earlier version may move here.
    function VERSION() public pure virtual returns (uint256) {
        return 13;
    }

    /// The owner chooses the delay (`setDelay`); an account that never did waits this long. Set at deployment
    /// (`script/WelsentDeployments.sol`), from `MIN_DELAY` to `MAX_DELAY`.
    uint48 public immutable DEFAULT_DELAY;
    /// The longest delay an owner may choose.
    uint48 public constant MAX_DELAY = 72 hours;
    /// How long a scheduled operation stays executable after `readyAt`.
    uint48 public constant WINDOW = 7 days;
    /// The shortest delay an owner may choose (non-zero, at most `DEFAULT_DELAY`; set at deployment).
    uint48 public immutable MIN_DELAY;
    /// What an operation the account pays itself may cost, per chain: two entries a word, each
    /// `chainId (32 bits) ‖ cap in wei (96 bits)` — up to 24 chains, set at deployment; a chain not listed — none.
    uint256 internal immutable caps0;
    uint256 internal immutable caps1;
    uint256 internal immutable caps2;
    uint256 internal immutable caps3;
    uint256 internal immutable caps4;
    uint256 internal immutable caps5;
    uint256 internal immutable caps6;
    uint256 internal immutable caps7;
    uint256 internal immutable caps8;
    uint256 internal immutable caps9;
    uint256 internal immutable caps10;
    uint256 internal immutable caps11;

    struct WebAuthnValidatorData {
        uint256 pubKeyX;
        uint256 pubKeyY;
    }

    /// The modules a root operation may install: Welsent's own, fixed at deployment.
    address public immutable mandateValidator;
    address public immutable recoveryModule;
    /// The mandate module's two paymasters — Pimlico's and Welsent's own. A due scheduled operation without the owner's
    /// signature, or one the owner signed without its gas fields, needs Welsent's gas approval (`_gasFixedByWelsent`):
    /// Welsent's paymaster, or Pimlico's in its verifying mode with the account's executor's approval.
    address public immutable paymaster;
    address public immutable welsentPaymaster;
    /// The versions an account may move to at once (`upgradeCallData`).
    address public immutable registry;

    /// `onInstall` data of a move from an earlier version: abi.encode(MIGRATE, that validator).
    bytes32 public constant MIGRATE = keccak256("Welsent.Migrate.v1");
    /// `onUninstall` data from a recovery that installs a new root key: the exit address and its proposal are cleared too.
    bytes32 public constant RECOVERED = keccak256("Welsent.Recovered.v1");
    /// A root signature without gas fields, for an operation with Welsent's gas approval (`_gasFixedByWelsent`) — what
    /// the owner signs ahead for a network not running yet (its gas then unknown). `signature = 0x01 ‖ abi.encode(uint48
    /// validUntil, bytes merkleData, bytes passkeySignature)`, over `sponsoredDigest` (or a Merkle root of such leaves).
    bytes1 internal constant GAS_FREE = 0x01;
    /// An operation the account pays itself: `signature = 0x02 ‖ abi.encode(uint48 at, bytes merkleData, bytes
    /// passkeySignature)` over the userOpHash; valid from `at` for `SELF_PAID_WINDOW`, counted in the day's budget.
    bytes1 internal constant SELF_PAID = 0x02;
    uint48 public constant SELF_PAID_WINDOW = 1 hours;
    uint48 public constant SELF_PAID_DAY = 1 days;
    /// The executor's approval of an operation through Pimlico: `0x03 ‖ 65-byte signature ‖ the rest of the signature`.
    bytes1 internal constant EXECUTOR_APPROVED = 0x03;
    /// Pimlico's singleton paymaster: `paymasterAndData[52]` — bit 0 allowAllBundlers, bits 1..7 the mode (0: verifying).
    uint256 internal constant PIMLICO_MODE_OFFSET = 52;
    bytes32 public constant EXECUTOR_SPONSORED_TYPEHASH = keccak256("WelsentSponsoredRootOperation(address validator,bytes32 userOpHash)");
    bytes32 public constant SPONSORED_TYPEHASH =
        keccak256("EvmRootOperation(uint256 chainId,address validator,address account,uint256 nonce,bytes32 callDataHash,uint48 validUntil)");
    bytes4 internal constant CHANGE_ROOT_VALIDATOR_SELECTOR = bytes4(keccak256("changeRootValidator(bytes21,address,bytes,bytes)"));
    bytes4 internal constant REQUIRE_APPROVED_SELECTOR = bytes4(keccak256("requireApproved(address)"));

    /// The root key of each account. Name and shape as ZeroDev's validator, so off-chain readers of it work unchanged.
    mapping(address account => WebAuthnValidatorData) public webAuthnValidatorStorage;

    struct Scheduled {
        uint48 readyAt;
        uint64 epoch;
    }

    // Keyed with the account as the innermost key so ERC-7562 treats it as the sender's storage.
    mapping(bytes32 callDataHash => mapping(address account => Scheduled)) internal scheduledOf;
    /// Bumped by `onUninstall` (every root key change and recovery): earlier scheduled operations never run.
    mapping(address account => uint64) public epochOf;
    /// The operations the account paid itself in its current day (from `dayStart`, a signed `at`): their gas limits ×
    /// maxFeePerGas, at most `unsponsoredCap()` together.
    struct SelfPaid {
        uint48 dayStart;
        uint208 spent;
    }
    mapping(address account => SelfPaid) public selfPaidOf;

    struct DelaySetting {
        bool set;
        uint48 delay;
    }

    /// The owner's chosen delay; unset — `DEFAULT_DELAY`. Survives a root key change and a recovery.
    mapping(address account => DelaySetting) internal delaySettingOf;

    /// The account's emergency exit address (zero — none). Survives a root key change and a recovery.
    mapping(address account => address) public safeAddressOf;

    struct SafeProposal {
        address safe;
        uint48 readyAt;
        uint64 epoch;
    }

    /// A proposed emergency exit address, effective from `readyAt` while the account's plans are not voided.
    mapping(address account => SafeProposal) public safeProposalOf;

    event WebAuthnRegistered(address indexed kernel, uint256 pubKeyX, uint256 pubKeyY);
    event OperationScheduled(address indexed account, bytes32 indexed callDataHash, uint48 readyAt);
    event OperationCancelled(address indexed account, bytes32 indexed callDataHash);
    event OperationExecuted(address indexed account, bytes32 indexed callDataHash);
    event DelayChanged(address indexed account, uint48 delay);
    event PlansVoided(address indexed account, uint64 epoch);
    event SafeAddressProposed(address indexed account, address indexed safe, uint48 readyAt);
    event SafeAddressSet(address indexed account, address indexed safe);

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidPublicKey();
    /// The owner's new root key is one of the account's recovery keys (R3-18).
    error KeyIsARecoveryKey();
    error ZeroModule();
    /// A root operation that is not a whitelisted call: its callData's selector, or the offending call's.
    error CallNotAllowed(bytes4 selector);
    error ExecModeNotAllowed(bytes32 mode);
    error ModuleNotAllowed(uint256 moduleType, address module);
    error ModuleHookNotAllowed(address hook);
    /// A signed root operation with a call that only takes effect through `schedule` (the owner's delay).
    error MustBeScheduled(address target, bytes4 selector);
    error AlreadyScheduled(bytes32 callDataHash);
    error NotScheduled(bytes32 callDataHash);
    error DelayTooLong(uint48 delay);
    error DelayTooShort(uint48 delay);
    error RecoveryPending(address account);
    error NotInSigningWindow();
    error InvalidSafeAddress(address safe);
    error NoSafeProposal(address account);
    error SafeProposalNotDue(uint48 readyAt);
    error UnsponsoredGasTooHigh(uint256 cost, uint256 cap);
    error SelfPaidSignatureRequired();
    error Caps();

    /// @param minDelay_ the shortest delay an owner may choose (non-zero, at most the default).
    /// @param unsponsoredCaps per chain `chainId << 96 | cap` (wei), at most 24: what an operation the account pays
    /// itself may cost on that chain.
    constructor(
        address mandateValidator_,
        address recoveryModule_,
        address registry_,
        uint48 defaultDelay_,
        uint48 minDelay_,
        uint256[] memory unsponsoredCaps
    ) {
        if (mandateValidator_ == address(0) || recoveryModule_ == address(0) || registry_ == address(0)) revert ZeroModule();
        if (defaultDelay_ > MAX_DELAY) revert DelayTooLong(defaultDelay_);
        if (minDelay_ == 0 || minDelay_ > defaultDelay_) revert DelayTooShort(minDelay_);
        if (unsponsoredCaps.length > 24) revert Caps();
        uint256[24] memory entries;
        for (uint256 i = 0; i < unsponsoredCaps.length; i++) {
            if (unsponsoredCaps[i] >> 128 != 0) revert Caps();
            entries[i] = unsponsoredCaps[i];
        }
        (caps0, caps1, caps2, caps3) = (entries[0] << 128 | entries[1], entries[2] << 128 | entries[3], entries[4] << 128 | entries[5], entries[6] << 128 | entries[7]);
        (caps4, caps5, caps6, caps7) = (entries[8] << 128 | entries[9], entries[10] << 128 | entries[11], entries[12] << 128 | entries[13], entries[14] << 128 | entries[15]);
        (caps8, caps9, caps10, caps11) = (entries[16] << 128 | entries[17], entries[18] << 128 | entries[19], entries[20] << 128 | entries[21], entries[22] << 128 | entries[23]);
        MIN_DELAY = minDelay_;
        DEFAULT_DELAY = defaultDelay_;
        mandateValidator = mandateValidator_;
        recoveryModule = recoveryModule_;
        registry = registry_;
        paymaster = WelsentMandateValidator(mandateValidator_).paymaster();
        welsentPaymaster = WelsentMandateValidator(mandateValidator_).welsentPaymaster();
    }

    // ------------------------------------------------------------------ module lifecycle (ERC-7579)

    /// @param data abi.encode(uint256 x, uint256 y, bytes32 authenticatorIdHash) — as ZeroDev's validator; or
    /// abi.encode(MIGRATE, address predecessor) — a move from an earlier version: its root key and delay are copied.
    function onInstall(bytes calldata data) external payable {
        if (_isInitialized(msg.sender)) revert AlreadyInitialized(msg.sender);
        WebAuthnValidatorData memory key;
        if (data.length == 64 && bytes32(data[0:32]) == MIGRATE) {
            IRootValidatorBefore predecessor = IRootValidatorBefore(abi.decode(data[32:64], (address)));
            (key.pubKeyX, key.pubKeyY) = predecessor.webAuthnValidatorStorage(msg.sender);
            uint48 delay = predecessor.delayOf(msg.sender);
            if (delay < MIN_DELAY) delay = MIN_DELAY; // a shorter (or zero) delay is raised to the minimum
            if (delay != DEFAULT_DELAY) delaySettingOf[msg.sender] = DelaySetting({set: true, delay: delay});
            // A predecessor that has an emergency exit address hands it over (one without `safeAddressOf` has none).
            (bool ok, bytes memory safe) = address(predecessor).staticcall(abi.encodeWithSignature("safeAddressOf(address)", msg.sender));
            if (ok && safe.length == 32) safeAddressOf[msg.sender] = abi.decode(safe, (address));
        } else {
            (key,) = abi.decode(data, (WebAuthnValidatorData, bytes32));
            // The owner's own key change never names a recovery key (R3-18: one key would hold both roles); a recovery
            // checked its new key already. The module is asked only when the account has it.
            if (IKernelModules(msg.sender).isModuleInstalled(MODULE_TYPE_EXECUTOR, recoveryModule, "")
                && IRecoveryPending(recoveryModule).isRecoveryKey(msg.sender, bytes32(key.pubKeyX), bytes32(key.pubKeyY))) {
                revert KeyIsARecoveryKey();
            }
        }
        if (key.pubKeyX == 0 || key.pubKeyY == 0) revert InvalidPublicKey();
        webAuthnValidatorStorage[msg.sender] = key;
        emit WebAuthnRegistered(msg.sender, key.pubKeyX, key.pubKeyY);
    }

    /// A root key leaves (the owner's key change, a recovery): what it scheduled is void. From a recovery (`RECOVERED`)
    /// the exit address and its proposal go too; the owner's own key change keeps them.
    function onUninstall(bytes calldata data) external payable {
        if (!_isInitialized(msg.sender)) revert NotInitialized(msg.sender);
        delete webAuthnValidatorStorage[msg.sender];
        epochOf[msg.sender] += 1;
        if (data.length == 32 && bytes32(data) == RECOVERED) {
            delete safeAddressOf[msg.sender];
            delete safeProposalOf[msg.sender];
            emit SafeAddressSet(msg.sender, address(0));
        }
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address account) external view returns (bool) {
        return _isInitialized(account);
    }

    // ------------------------------------------------------------------ the timelock (called by the account)

    /// Plans the root operation whose callData hashes to `callDataHash`: it may run from the owner's delay on, for 7 days.
    function schedule(bytes32 callDataHash) external {
        Scheduled storage current = scheduledOf[callDataHash][msg.sender];
        if (current.readyAt != 0 && current.epoch == epochOf[msg.sender]) revert AlreadyScheduled(callDataHash);
        uint48 readyAt = uint48(block.timestamp) + delayOf(msg.sender);
        scheduledOf[callDataHash][msg.sender] = Scheduled({readyAt: readyAt, epoch: epochOf[msg.sender]});
        emit OperationScheduled(msg.sender, callDataHash, readyAt);
    }

    function cancel(bytes32 callDataHash) external {
        Scheduled storage current = scheduledOf[callDataHash][msg.sender];
        if (current.readyAt == 0 || current.epoch != epochOf[msg.sender]) revert NotScheduled(callDataHash);
        delete scheduledOf[callDataHash][msg.sender];
        emit OperationCancelled(msg.sender, callDataHash);
    }

    /// The owner's delay for root operations, from `MIN_DELAY` to `MAX_DELAY`. Raising it applies at once; lowering it
    /// is itself a root operation that waits the current delay (`_checkCall`), so a stolen signature cannot first drop
    /// the delay and then act.
    function setDelay(uint48 delay) external {
        if (delay > MAX_DELAY) revert DelayTooLong(delay);
        if (delay < MIN_DELAY) revert DelayTooShort(delay);
        delaySettingOf[msg.sender] = DelaySetting({set: true, delay: delay});
        emit DelayChanged(msg.sender, delay);
    }

    function delayOf(address account) public view returns (uint48) {
        DelaySetting memory setting = delaySettingOf[account];
        return setting.set ? setting.delay : DEFAULT_DELAY;
    }

    /// When the scheduled operation may run (0 — none: never scheduled, cancelled, run, or voided by a key change).
    function readyAtOf(address account, bytes32 callDataHash) external view returns (uint48) {
        Scheduled memory current = scheduledOf[callDataHash][account];
        return current.epoch == epochOf[account] ? current.readyAt : 0;
    }

    /// Every operation the account's root key scheduled is void, and a proposed exit address too. Called by the
    /// account — its WelsentRecoveryModule when a recovery starts or the root and recovery keys decide together (`resolve`).
    function voidPlans() external {
        uint64 epoch = epochOf[msg.sender] + 1;
        epochOf[msg.sender] = epoch;
        delete safeProposalOf[msg.sender];
        emit PlansVoided(msg.sender, epoch);
    }

    /// Proposes `safe` as the account's emergency exit address; it takes effect the owner's delay later. Only from a
    /// root operation signed in the signing window, never through a plan (`validateUserOp`, `_checkCall`).
    function proposeSafeAddress(address safe) external {
        if (!_isInitialized(msg.sender)) revert NotInitialized(msg.sender);
        if (!_safeAllowed(msg.sender, safe)) revert InvalidSafeAddress(safe);
        uint48 readyAt = uint48(block.timestamp) + delayOf(msg.sender);
        safeProposalOf[msg.sender] = SafeProposal({safe: safe, readyAt: readyAt, epoch: epochOf[msg.sender]});
        emit SafeAddressProposed(msg.sender, safe, readyAt);
    }

    /// The proposed exit address of `account` takes effect once due (anyone may submit).
    function applySafeAddress(address account) external {
        SafeProposal memory proposal = safeProposalOf[account];
        if (proposal.readyAt == 0 || proposal.epoch != epochOf[account]) revert NoSafeProposal(account);
        if (block.timestamp < proposal.readyAt) revert SafeProposalNotDue(proposal.readyAt);
        delete safeProposalOf[account];
        safeAddressOf[account] = proposal.safe;
        emit SafeAddressSet(account, proposal.safe);
    }

    /// What an operation the account pays itself may cost on this chain, in wei (0 — never).
    function unsponsoredCap() public view returns (uint256) {
        uint256[12] memory words = [caps0, caps1, caps2, caps3, caps4, caps5, caps6, caps7, caps8, caps9, caps10, caps11];
        for (uint256 i = 0; i < 12; i++) {
            uint256 word = words[i];
            if (word == 0) break;
            uint256 first = word >> 128;
            if (first >> 96 == block.chainid) return uint96(first);
            uint256 second = uint128(word);
            if (second == 0) break;
            if (second >> 96 == block.chainid) return uint96(second);
        }
        return 0;
    }

    // ------------------------------------------------------------------ validation

    /// A scheduled operation runs from `readyAt` (EntryPoint-enforced validity window), once — with Welsent's gas
    /// approval (`_gasFixedByWelsent`), or signed by the owner's Passkey (its gas fields then are the owner's). Otherwise
    /// the owner's Passkey signed it, and it may only cancel, schedule, propose an exit address (in the signing window),
    /// exit to the exit address or move to a newer version; while a recovery is pending only remove a signer, cancel its
    /// own plan or exit. A call outside the whitelist reverts (whatever the signature): the bundler and the executor see
    /// why.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external payable returns (uint256) {
        address account = msg.sender;
        bool recovering = _recovering(account);
        // The account's own native coin pays only within this chain's daily cap, from a signed time (R3-8).
        if (userOp.paymasterAndData.length == 0) {
            if (recovering && !_isExit(account, userOp.callData)) revert RecoveryPending(account);
            return _validateSelfPaid(account, userOp, userOpHash, recovering);
        }
        bytes32 callDataHash = keccak256(userOp.callData);
        (bool gasFixed, bytes calldata signature) = _gasFixedByWelsent(account, userOp, userOpHash);
        Scheduled memory planned = scheduledOf[callDataHash][account];
        if (planned.readyAt != 0 && planned.epoch == epochOf[account]) {
            if (recovering) revert RecoveryPending(account);
            _checkCallData(account, userOp.callData, false, false);
            // Never the account's gas at a stranger's price (audit/INTERNAL_REVIEW.md R2-1), and never gas, time or order a
            // stranger chose: the plan is consumed here, so an operation too short of gas, or sent before what it depends
            // on, would burn it (R3-17). Welsent's gas approval, or the owner's signature of this very operation.
            if (!gasFixed && (signature.length == 0 || !_verify(account, userOpHash, signature))) return SIG_VALIDATION_FAILED;
            delete scheduledOf[callDataHash][account];
            emit OperationExecuted(account, callDataHash);
            // validAfter (bits 208..255) = readyAt, validUntil (160..207) = readyAt + WINDOW: no clock read here.
            return (uint256(planned.readyAt) << 208) | (uint256(planned.readyAt + WINDOW) << 160);
        }
        if (!_isExit(account, userOp.callData)) {
            if (_isUpgrade(account, userOp.callData)) {
                // A move to a newer version: exactly `upgradeCallData` (only an approved version runs it); never while a
                // recovery is pending — it would leave the recovery behind.
                if (recovering) revert RecoveryPending(account);
            } else if (_checkCallData(account, userOp.callData, true, recovering)) {
                // It proposes an exit address: the signature was made in the signing window.
                if (!_signedInWindow(signature)) revert NotInSigningWindow();
            }
        }
        if (signature.length != 0 && signature[0] == GAS_FREE) {
            // Signed without gas fields — only with Welsent's gas approval (R3-17: through a shared paymaster anyone
            // could send it with too little gas, or out of order, and burn the owner's nonce).
            if (!gasFixed) return SIG_VALIDATION_FAILED;
            (uint48 validUntil, bytes memory merkleData, bytes memory passkeySignature) = abi.decode(signature[1:], (uint48, bytes, bytes));
            bytes32 digest = sponsoredDigest(account, userOp.nonce, callDataHash, validUntil);
            if (validUntil == 0 || !_verifyParts(account, digest, merkleData, passkeySignature)) return SIG_VALIDATION_FAILED;
            return uint256(validUntil) << 160;
        }
        return signature.length != 0 && _verify(account, userOpHash, signature) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    /// What the root key signs for a sponsored operation instead of its userOpHash — no gas fields, no paymaster.
    function sponsoredDigest(address account, uint256 nonce, bytes32 callDataHash, uint48 validUntil) public view returns (bytes32) {
        return keccak256(abi.encode(SPONSORED_TYPEHASH, block.chainid, address(this), account, nonce, callDataHash, validUntil));
    }

    /// What the account's executor signs (EIP-191) to approve an operation Pimlico sponsors: its userOpHash — every gas
    /// field, the paymaster's data, the nonce, the chain — and this validator.
    function executorSponsoredDigest(bytes32 userOpHash) public view returns (bytes32) {
        return keccak256(abi.encode(EXECUTOR_SPONSORED_TYPEHASH, address(this), userOpHash));
    }

    /// Whether Welsent fixed this operation's gas (and with it its time and order): Welsent's own paymaster pays — its
    /// signer approved exactly these gas fields (`sponsorHash`) — or Pimlico's verifying mode pays and the signature
    /// starts with the account's executor's approval of this userOpHash. `signature` — the rest after that approval.
    function _gasFixedByWelsent(address account, PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        returns (bool gasFixed, bytes calldata signature)
    {
        signature = userOp.signature;
        bytes calldata sponsor = userOp.paymasterAndData;
        if (sponsor.length >= 20 && welsentPaymaster != address(0) && address(bytes20(sponsor[:20])) == welsentPaymaster) gasFixed = true;
        if (signature.length < 66 || signature[0] != EXECUTOR_APPROVED) return (gasFixed, signature);
        bytes calldata approval = signature[1:66];
        signature = signature[66:];
        if (gasFixed || paymaster == address(0) || sponsor.length <= PIMLICO_MODE_OFFSET) return (gasFixed, signature);
        if (address(bytes20(sponsor[:20])) != paymaster || uint8(sponsor[PIMLICO_MODE_OFFSET]) >> 1 != 0) return (false, signature);
        address executor = WelsentMandateValidator(mandateValidator).executorOf(account);
        if (executor == address(0)) return (false, signature);
        gasFixed = ECDSA.tryRecoverCalldata(SignatureCheckerLib.toEthSignedMessageHash(executorSponsoredDigest(userOpHash)), approval) == executor;
    }

    /// The root key never signs ERC-1271 messages — this also refuses Kernel's enable mode (see the contract notes).
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return ERC1271_INVALID;
    }

    // ------------------------------------------------------------------ the move to a newer version

    /// The one operation that moves `account` to the WelsentRootValidator `newRoot` and its modules (see the contract
    /// notes).
    function upgradeCallData(address account, address newRoot) public view returns (bytes memory) {
        address newMandate = IRootValidatorVersion(newRoot).mandateValidator();
        address newRecovery = IRootValidatorVersion(newRoot).recoveryModule();
        bool recovery = IKernelModules(account).isModuleInstalled(MODULE_TYPE_EXECUTOR, recoveryModule, "");
        // An account whose owner took the mandate module off moves without it (R3-21: its install would refuse to migrate).
        bool mandate = IKernelModules(account).isModuleInstalled(MODULE_TYPE_VALIDATOR, mandateValidator, "");
        Execution[] memory calls = new Execution[](3 + (mandate ? 2 : 0) + (recovery ? 2 : 0));
        calls[0] = Execution(registry, 0, abi.encodeWithSelector(REQUIRE_APPROVED_SELECTOR, newRoot));
        calls[1] = Execution(account, 0, abi.encodeWithSelector(
            CHANGE_ROOT_VALIDATOR_SELECTOR, bytes21(abi.encodePacked(bytes1(0x01), newRoot)), address(0), abi.encode(MIGRATE, address(this)), bytes("")
        ));
        calls[2] = Execution(account, 0, abi.encodeWithSelector(UNINSTALL_MODULE_SELECTOR, MODULE_TYPE_VALIDATOR, address(this), bytes("")));
        uint256 next = 3;
        if (mandate) {
            // The new mandate module first: it copies the signers from the earlier one before that one is uninstalled.
            bytes memory mandateInit = abi.encodePacked(address(0), abi.encode(abi.encode(MIGRATE, mandateValidator), bytes(""), abi.encodePacked(EXECUTE_SELECTOR)));
            calls[next++] = Execution(account, 0, abi.encodeWithSelector(INSTALL_MODULE_SELECTOR, MODULE_TYPE_VALIDATOR, newMandate, mandateInit));
            calls[next++] = Execution(account, 0, abi.encodeWithSelector(UNINSTALL_MODULE_SELECTOR, MODULE_TYPE_VALIDATOR, mandateValidator, bytes("")));
        }
        if (recovery) {
            bytes memory recoveryInit = abi.encodePacked(address(0), abi.encode(abi.encode(MIGRATE, recoveryModule), bytes("")));
            calls[next++] = Execution(account, 0, abi.encodeWithSelector(INSTALL_MODULE_SELECTOR, MODULE_TYPE_EXECUTOR, newRecovery, recoveryInit));
            calls[next] = Execution(account, 0, abi.encodeWithSelector(UNINSTALL_MODULE_SELECTOR, MODULE_TYPE_EXECUTOR, recoveryModule, bytes("")));
        }
        return abi.encodeWithSelector(EXECUTE_SELECTOR, BATCH_CALL, abi.encode(calls));
    }

    /// `callData` is exactly the move of `account` to the version its root validator change names.
    function _isUpgrade(address account, bytes calldata callData) internal view returns (bool) {
        if (callData.length < 4 || bytes4(callData[0:4]) != EXECUTE_SELECTOR) return false;
        (bytes32 mode, bytes calldata executionCalldata) = _decodeExecute(callData[4:]);
        if (mode != BATCH_CALL) return false;
        Execution[] calldata batch = _decodeBatch(executionCalldata);
        if (batch.length != 3 && batch.length != 5 && batch.length != 7) return false;
        bytes calldata change = batch[1].callData;
        if (batch[1].target != account || change.length < 36 || bytes4(change[0:4]) != CHANGE_ROOT_VALIDATOR_SELECTOR) return false;
        bytes21 id = bytes21(change[4:25]);
        if (id[0] != 0x01) return false;
        address newRoot = address(uint160(uint168(id)));
        if (newRoot.code.length == 0) return false;
        // Only forward (a higher `VERSION`): never back to an earlier version with weaker rules.
        (bool ok, bytes memory version) = newRoot.staticcall(abi.encodeWithSignature("VERSION()"));
        if (!ok || version.length != 32 || abi.decode(version, (uint256)) <= VERSION()) return false;
        return keccak256(callData) == keccak256(upgradeCallData(account, newRoot));
    }

    // ------------------------------------------------------------------ the whitelist (also used off-chain)

    /// Reverts unless `callData` is a root operation `account` may run after its timelock: Kernel `execute` (single or
    /// batch call) whose calls to the account itself are only installs/uninstalls of Welsent's modules.
    function checkCallData(address account, bytes calldata callData) external view {
        _checkCallData(account, callData, false, false);
    }

    /// Reverts unless `callData` takes effect at once under a signature: every call a cancellation, `schedule`, a raise of
    /// the delay or an exit address proposal (then only in the signing window) — while a recovery is pending only a
    /// signer's removal or a plan's cancellation. An exit to the exit address and a move to a newer version are checked
    /// apart (`isExit`, `upgradeCallData`).
    function checkSignedCallData(address account, bytes calldata callData) external view {
        _checkCallData(account, callData, true, _recovering(account));
    }

    /// `callData` is an exit of `account` to its emergency exit address (runs at once under a root signature).
    function isExit(address account, bytes calldata callData) external view returns (bool) {
        return _isExit(account, callData);
    }

    // ------------------------------------------------------------------ internals

    /// Decodes exactly as Kernel does; `immediate` — only what a signature applies at once passes (`recovering` — while a
    /// recovery is pending: less). Whether a call proposes an exit address (its signature must come from the window).
    function _checkCallData(address account, bytes calldata callData, bool immediate, bool recovering) internal view returns (bool proposesSafe) {
        if (callData.length < 4 || bytes4(callData[0:4]) != EXECUTE_SELECTOR) revert CallNotAllowed(_selector(callData));
        (bytes32 mode, bytes calldata executionCalldata) = _decodeExecute(callData[4:]);
        if (mode == SINGLE_CALL) {
            // Kernel ExecLib.decodeSingle: target ‖ value ‖ callData.
            if (executionCalldata.length < 52) revert CallNotAllowed(bytes4(0));
            proposesSafe = _checkCall(account, address(bytes20(executionCalldata[0:20])), executionCalldata[52:], immediate, recovering);
        } else if (mode == BATCH_CALL) {
            Execution[] calldata batch = _decodeBatch(executionCalldata);
            for (uint256 i = 0; i < batch.length; i++) {
                if (_checkCall(account, batch[i].target, batch[i].callData, immediate, recovering)) proposesSafe = true;
            }
        } else {
            revert ExecModeNotAllowed(mode);
        }
    }

    /// ERC-7579 batch entry, as Kernel's `Execution`.
    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    function _isInitialized(address account) internal view returns (bool) {
        return webAuthnValidatorStorage[account].pubKeyX != 0;
    }

    /// After the timelock: a call to another contract passes (never an exit address proposal); a call to the account itself
    /// only installs/uninstalls a Welsent module. At once: only a cancellation, `schedule`, a raise of the delay or an exit
    /// address proposal — while a recovery is pending only a signer's removal or a plan's cancellation.
    function _checkCall(address account, address target, bytes calldata data, bool immediate, bool recovering)
        internal
        view
        returns (bool proposesSafe)
    {
        bytes4 selector = _selector(data);
        proposesSafe = target == address(this) && selector == this.proposeSafeAddress.selector;
        if (immediate) {
            bool removal = (target == address(this) && selector == this.cancel.selector)
                || (target == mandateValidator && selector == REMOVE_SIGNER_SELECTOR);
            if (recovering) {
                if (!removal) revert RecoveryPending(account);
                return false;
            }
            bool allowed = removal || proposesSafe || (target == address(this) && selector == this.schedule.selector)
                || (target == address(this) && selector == this.setDelay.selector && _raisesDelay(account, data));
            if (!allowed) revert MustBeScheduled(target, selector);
            return proposesSafe;
        }
        // An exit address is proposed only by a signature made in the window, never through a plan.
        if (proposesSafe) revert CallNotAllowed(selector);
        if (target != account) return false;
        if (selector != INSTALL_MODULE_SELECTOR && selector != UNINSTALL_MODULE_SELECTOR) revert CallNotAllowed(selector);
        (uint256 moduleType, address module, bytes memory initData) = abi.decode(data[4:], (uint256, address, bytes));
        bool welsent = (moduleType == MODULE_TYPE_VALIDATOR && module == mandateValidator)
            || (moduleType == MODULE_TYPE_EXECUTOR && module == recoveryModule);
        if (!welsent) revert ModuleNotAllowed(moduleType, module);
        if (selector == INSTALL_MODULE_SELECTOR) {
            // Kernel takes the module's hook from the first 20 bytes of initData: none may run with the account.
            address hook = initData.length < 20 ? address(0) : address(bytes20(_first20(initData)));
            if (initData.length < 20 || hook != address(0)) revert ModuleHookNotAllowed(hook);
        }
    }

    /// Every call of `callData` sends to the account's exit address — a token's `transfer(safe, amount)` (no value)
    /// or the native coin with no data — and none targets the account, its modules, the registry, the EntryPoint or the
    /// paymasters.
    function _isExit(address account, bytes calldata callData) internal view returns (bool) {
        address safe = safeAddressOf[account];
        if (safe == address(0) || callData.length < 4 || bytes4(callData[0:4]) != EXECUTE_SELECTOR) return false;
        (bytes32 mode, bytes calldata executionCalldata) = _decodeExecute(callData[4:]);
        if (mode == SINGLE_CALL) {
            if (executionCalldata.length < 52) return false;
            return _isExitCall(
                account, safe, address(bytes20(executionCalldata[0:20])), uint256(bytes32(executionCalldata[20:52])), executionCalldata[52:]
            );
        }
        if (mode != BATCH_CALL) return false;
        Execution[] calldata batch = _decodeBatch(executionCalldata);
        if (batch.length == 0) return false;
        for (uint256 i = 0; i < batch.length; i++) {
            if (!_isExitCall(account, safe, batch[i].target, batch[i].value, batch[i].callData)) return false;
        }
        return true;
    }

    function _isExitCall(address account, address safe, address target, uint256 value, bytes calldata data) internal view returns (bool) {
        if (
            target == account || target == address(this) || target == mandateValidator || target == recoveryModule
                || target == registry || target == ENTRY_POINT || target == paymaster || target == welsentPaymaster
        ) return false;
        if (data.length == 0) return target == safe; // the native coin
        return value == 0 && data.length == 68 && bytes4(data[0:4]) == TRANSFER_SELECTOR && address(uint160(uint256(bytes32(data[4:36])))) == safe
            && uint256(bytes32(data[4:36])) >> 160 == 0;
    }

    /// A recovery of `account` is pending.
    function _recovering(address account) internal view returns (bool) {
        (,,,, uint48 readyAt) = IRecoveryPending(recoveryModule).pending(account);
        return readyAt != 0;
    }

    /// An exit address may not be the account itself, its modules, the registry, the EntryPoint or the paymasters.
    function _safeAllowed(address account, address safe) internal view returns (bool) {
        return safe != address(0) && safe != account && safe != address(this) && safe != mandateValidator && safe != recoveryModule
            && safe != registry && safe != ENTRY_POINT && safe != paymaster && safe != welsentPaymaster;
    }

    /// The root signature was made in Welsent's signing window (the mandate module's origins).
    function _signedInWindow(bytes calldata signature) internal view returns (bool) {
        bytes memory passkeySignature;
        if (signature.length != 0 && (signature[0] == GAS_FREE || signature[0] == SELF_PAID)) (,, passkeySignature) = abi.decode(signature[1:], (uint48, bytes, bytes));
        else (, passkeySignature) = abi.decode(signature, (bytes, bytes));
        (, string memory clientDataJSON,,,,) = abi.decode(passkeySignature, (bytes, string, uint256, uint256, uint256, bool));
        return WelsentMandateValidator(mandateValidator).isSigningOrigin(WelsentSigningWindow.originHash(clientDataJSON, CHALLENGE_INDEX));
    }

    /// An operation the account pays itself (R3-8): signed `SELF_PAID` with its time `at`; its (verification + call +
    /// pre-verification gas) × maxFeePerGas counted in the account's day from `dayStart` (a new day once `at` is a day
    /// past it), at most this chain's cap a day; valid only within [at, at + SELF_PAID_WINDOW] — and a plan's own window.
    /// The rest as `validateUserOp`, but the signature is always the owner's over the userOpHash.
    function _validateSelfPaid(address account, PackedUserOperation calldata userOp, bytes32 userOpHash, bool recovering) internal returns (uint256) {
        if (userOp.signature.length == 0 || userOp.signature[0] != SELF_PAID) revert SelfPaidSignatureRequired();
        (uint48 at, bytes memory merkleData, bytes memory passkeySignature) = abi.decode(userOp.signature[1:], (uint48, bytes, bytes));
        _spendSelfPaid(account, userOp, at);
        (uint48 validAfter, uint48 validUntil) = _selfPaidCall(account, userOp, recovering, at);
        if (!_verifyParts(account, userOpHash, merkleData, passkeySignature)) return SIG_VALIDATION_FAILED;
        return (uint256(validAfter) << 208) | (uint256(validUntil) << 160);
    }

    /// The operation's (verification + call + pre-verification gas) × maxFeePerGas into the account's day.
    function _spendSelfPaid(address account, PackedUserOperation calldata userOp, uint48 at) internal {
        uint256 limits = uint128(uint256(userOp.accountGasLimits) >> 128) + uint128(uint256(userOp.accountGasLimits)) + userOp.preVerificationGas;
        uint256 cost = limits * uint128(uint256(userOp.gasFees));
        uint256 cap = unsponsoredCap();
        SelfPaid memory day = selfPaidOf[account];
        if (at >= uint256(day.dayStart) + SELF_PAID_DAY) (day.dayStart, day.spent) = (at, 0);
        if (uint256(day.spent) + cost > cap) revert UnsponsoredGasTooHigh(uint256(day.spent) + cost, cap);
        day.spent += uint208(cost);
        selfPaidOf[account] = day;
    }

    /// What a self-paid operation may run, and its validity: [at, at + SELF_PAID_WINDOW], within a plan's own window.
    function _selfPaidCall(address account, PackedUserOperation calldata userOp, bool recovering, uint48 at)
        internal
        returns (uint48 validAfter, uint48 validUntil)
    {
        (validAfter, validUntil) = (at, at + SELF_PAID_WINDOW);
        bytes32 callDataHash = keccak256(userOp.callData);
        Scheduled memory planned = scheduledOf[callDataHash][account];
        if (planned.readyAt != 0 && planned.epoch == epochOf[account]) {
            if (recovering) revert RecoveryPending(account);
            _checkCallData(account, userOp.callData, false, false);
            delete scheduledOf[callDataHash][account];
            emit OperationExecuted(account, callDataHash);
            if (planned.readyAt > validAfter) validAfter = planned.readyAt;
            if (planned.readyAt + WINDOW < validUntil) validUntil = planned.readyAt + WINDOW;
        } else if (!_isExit(account, userOp.callData)) {
            if (_isUpgrade(account, userOp.callData)) {
                if (recovering) revert RecoveryPending(account);
            } else if (_checkCallData(account, userOp.callData, true, recovering)) {
                if (!_signedInWindow(userOp.signature)) revert NotInSigningWindow();
            }
        }
    }

    /// `setDelay(delay)` with a delay no shorter than the current one: a raise applies at once.
    function _raisesDelay(address account, bytes calldata data) internal view returns (bool) {
        if (data.length != 36) return false;
        uint256 delay = abi.decode(data[4:], (uint256));
        return delay <= MAX_DELAY && delay >= delayOf(account);
    }

    function _first20(bytes memory data) internal pure returns (bytes20 word) {
        assembly {
            word := mload(add(data, 32))
        }
    }

    function _selector(bytes calldata data) internal pure returns (bytes4) {
        return data.length < 4 ? bytes4(0) : bytes4(data[0:4]);
    }

    /// `execute(bytes32 mode, bytes executionCalldata)` arguments, read the way Solidity's ABI decoder does for
    /// Kernel's external function (head: mode, offset; tail: length, bytes).
    function _decodeExecute(bytes calldata args) internal pure returns (bytes32 mode, bytes calldata executionCalldata) {
        (mode,) = abi.decode(args, (bytes32, uint256));
        uint256 offset = uint256(bytes32(args[32:64]));
        uint256 length = uint256(bytes32(args[offset:offset + 32]));
        executionCalldata = args[offset + 32:offset + 32 + length];
    }

    /// Kernel ExecLib.decodeBatch: an `abi.encode(Execution[])` read in place.
    function _decodeBatch(bytes calldata data) internal pure returns (Execution[] calldata batch) {
        assembly {
            let dataPointer := add(data.offset, calldataload(data.offset))
            batch.offset := add(dataPointer, 32)
            batch.length := calldataload(dataPointer)
        }
    }

    function _verify(address account, bytes32 hash, bytes calldata signature) internal view returns (bool) {
        (bytes memory merkleData, bytes memory passkeySignature) = abi.decode(signature, (bytes, bytes));
        return _verifyParts(account, hash, merkleData, passkeySignature);
    }

    function _verifyParts(address account, bytes32 hash, bytes memory merkleData, bytes memory passkeySignature) internal view returns (bool) {
        WebAuthnValidatorData memory key = webAuthnValidatorStorage[account];
        if (key.pubKeyX == 0) return false;
        bytes32 challenge = hash;
        if (merkleData.length != 0) {
            if (merkleData.length < 32) return false;
            // One Passkey signature over several networks' operations: this userOpHash is a leaf of the signed root.
            (bytes32 root, bytes32[] memory proof) = _merkleData(merkleData);
            if (!MerkleProofLib.verify(proof, root, hash)) return false;
            challenge = SignatureCheckerLib.toEthSignedMessageHash(root);
        }
        (bytes memory authenticatorData, string memory clientDataJSON, uint256 typeIndex, uint256 r, uint256 s,) =
            abi.decode(passkeySignature, (bytes, string, uint256, uint256, uint256, bool));
        return WebAuthn.verify(
            abi.encodePacked(challenge),
            true,
            WebAuthn.WebAuthnAuth({
                authenticatorData: authenticatorData,
                clientDataJSON: clientDataJSON,
                challengeIndex: CHALLENGE_INDEX,
                typeIndex: typeIndex,
                r: bytes32(r),
                s: bytes32(s)
            }),
            bytes32(key.pubKeyX),
            bytes32(key.pubKeyY)
        );
    }

    /// `merkleData = root ‖ abi.encode(bytes32[] proof)`.
    function _merkleData(bytes memory merkleData) internal pure returns (bytes32 root, bytes32[] memory proof) {
        bytes memory encodedProof = new bytes(merkleData.length - 32);
        assembly {
            root := mload(add(merkleData, 32))
        }
        for (uint256 i = 0; i < encodedProof.length; i++) encodedProof[i] = merkleData[i + 32];
        proof = abi.decode(encodedProof, (bytes32[]));
    }
}
