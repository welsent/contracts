// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WelsentSigningWindow} from "./WelsentSigningWindow.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";

/// Kernel v3.1 entry point for installed executor modules.
interface IKernelExecutor {
    function executeFromExecutor(bytes32 mode, bytes calldata executionCalldata) external payable returns (bytes[] memory);
    /// The account's root validator id: type byte (0x01 — a validator) ‖ its address.
    function rootValidator() external view returns (bytes21);
}

interface IMandateValidator {
    function isSigner(address account, bytes32 x, bytes32 y) external view returns (bool);
    function isSigningOrigin(bytes32 originHash) external view returns (bool);
    function executorOf(address account) external view returns (address);
    function treasuryOf(address account) external view returns (address);
    /// The account's executors registry (carried by a recovery's re-install).
    function executorsOf(address account) external view returns (address);
}

/// The account's root validator (Welsent's `WelsentRootValidator`): its root key, and the voiding of its scheduled operations.
interface IRootValidatorKey {
    function webAuthnValidatorStorage(address account) external view returns (uint256 pubKeyX, uint256 pubKeyY);
}

/// The earlier version of this module an account moved from: its recovery keys are copied on the move.
interface IRecoveryModuleBefore {
    function thresholdOf(address account) external view returns (uint8);
    function keysOf(address account) external view returns (bytes32[2][] memory);
}

/// ERC-7579 batch execution entry (Kernel v3.1 `Execution`).
struct RecoveryExecution {
    address target;
    uint256 value;
    bytes callData;
}

/// @title WelsentRecoveryModule — Welsent Wallet recovery under a timelock (SECURITY-CRITICAL)
/// @notice ERC-7579 executor module for Kernel v3.1 smart accounts.
///
/// Recovery Passkeys of an account (its RECOVERY credentials, set by the account itself — i.e. by its root key) can
/// replace the account's Wallet signing authority, never move funds:
///  - a fixed policy: 1 of 1, 2 of 3 or 2 of 2; the delay is fixed at deployment (`DELAY`). 2 of 2 is for two servers that
///    start a recovery only together: either of them alone cancels it;
///  - `initiate` takes a recovery request — the new owner Passkey, a unique id and an expiry — with WebAuthn
///    approvals of at least `threshold` distinct recovery keys and starts the timelock (`DELAY`). The approval challenge
///    binds the module and the account but not the chain, so one approval covers the account on every network;
///  - recovery ranks above root: a contract cannot tell the owner from a thief with a copy of the same Passkey, so
///    every key conflict has a winner in bounded time (2 of 2 excepted: one of its keys, stolen, cancels every recovery
///    until the root key replaces the pair):
///     - starting a recovery voids every operation the root key scheduled and freezes payouts at once (the module calls
///       the account's `WelsentRootValidator.voidPlans` and `WelsentMandateValidator.setFrozen`); while it is pending the
///       WelsentRootValidator lets the root key only remove a signer, cancel its own plan and exit to the emergency exit
///       address;
///     - the root key cannot cancel a recovery: only the recovery keys can, at the same threshold
///       (`cancelRecovery`, any of them; under 2 of 2 — one is enough), and a pending request is never replaced — only cancelled;
///     - the root key and the recovery keys together decide at once (`resolve`): a new root key and/or new recovery keys,
///       the pending recovery cancelled, every scheduled operation void, payouts unfrozen — a thief with one kind of key
///       loses for sure;
///     - the module cannot be uninstalled and its keys cannot change while a recovery is pending;
///  - after the timelock anyone can `execute`: as the account, the module makes the new Passkey the only key of the
///    account's root WebAuthn validator (whichever the account has — read from Kernel's `rootValidator`, so the root
///    validator can whitelist this module without a circular deployment) and, when the account has the
///    `WelsentMandateValidator`, its only signer (every earlier mandate signer is gone). An account whose owner took the
///    mandate module off is still recovered (root key only).
/// A move to a newer version keeps the recovery keys — the newer module, installed with
/// `abi.encode(MIGRATE, this module)`, copies them (`keysOf`); a pending recovery does not move — the WelsentRootValidator
/// refuses a move while one is pending.
/// Anyone may submit `initiate` and `execute` (Welsent pays the gas): only the recovery keys' signatures and the time
/// decide. Welsent alone can neither start nor shorten a recovery.
contract WelsentRecoveryModule {
    uint256 internal constant MODULE_TYPE_EXECUTOR = 2;
    /// How long a recovery waits before it can execute. Set at deployment (`script/WelsentDeployments.sol`).
    uint48 public immutable DELAY;

    /// WebAuthn challenge = keccak256(abi.encode(RECOVERY_DOMAIN, module, account, request fields)): a recovery
    /// approval can never be taken for a mandate or a Kernel operation of the same Passkey and vice versa.
    bytes32 public constant RECOVERY_DOMAIN = keccak256("Welsent.Recovery.v1");
    /// What the recovery keys sign to cancel a pending recovery, and what the root key and the recovery keys sign
    /// together to decide at once — each a domain of its own, so no approval is ever taken for another.
    bytes32 public constant CANCEL_DOMAIN = keccak256("Welsent.RecoveryCancel.v1");
    bytes32 public constant RESOLVE_DOMAIN = keccak256("Welsent.RecoveryResolve.v1");

    /// Kernel v3.1 execution mode: batch call, default exec type (reverts as a whole).
    bytes32 internal constant BATCH_CALL = bytes32(uint256(1) << 248);
    /// Kernel's `WelsentMandateValidator` access: the `execute` selector only.
    bytes4 internal constant KERNEL_EXECUTE_SELECTOR = 0xe9ae5c53;

    address public immutable mandateValidator;

    /// The Passkey that becomes the account's owner. `authenticatorIdHash` = keccak256 of its WebAuthn credential id.
    struct RecoveryRequest {
        bytes32 requestId;
        bytes32 newX;
        bytes32 newY;
        bytes32 authenticatorIdHash;
        uint48 validUntil; // approvals are usable for `initiate` until then
    }

    struct Approval {
        bytes32 x;
        bytes32 y;
        WebAuthn.WebAuthnAuth webAuthn;
    }

    /// The recovery keys cancel the pending recovery `requestId` (approvals usable until `validUntil`).
    struct CancelRequest {
        bytes32 requestId;
        uint48 validUntil;
    }

    /// What the root key and the recovery keys decide together. A zero `newX`/`newY` keeps the root key; a zero
    /// `threshold` keeps the recovery keys, else `keysHash` = keccak256(abi.encode(keys)) of the new ones.
    struct ResolveRequest {
        bytes32 requestId;
        bytes32 newX;
        bytes32 newY;
        bytes32 authenticatorIdHash;
        uint8 threshold;
        bytes32 keysHash;
        uint48 validUntil;
    }

    struct Pending {
        bytes32 requestId;
        bytes32 newX;
        bytes32 newY;
        bytes32 authenticatorIdHash;
        uint48 readyAt;
    }

    mapping(address account => uint8) public thresholdOf; // 0 — not installed
    /// Bumped on every key change and uninstall: earlier recovery keys never come back.
    mapping(address account => uint256) public epochOf;
    mapping(bytes32 keyId => mapping(address account => uint256 epoch)) internal keyEpoch;
    mapping(address account => Pending) internal pendingOf;
    mapping(address account => mapping(bytes32 requestId => bool)) public requestUsed;
    /// The current recovery keys as (x, y) — what a newer version copies on a move.
    mapping(address account => bytes32[2][]) internal keyList;

    /// `onInstall` data of a move from an earlier version: abi.encode(MIGRATE, that module).
    bytes32 public constant MIGRATE = keccak256("Welsent.Migrate.v1");

    event RecoveryKeysSet(address indexed account, uint8 threshold, bytes32[] keyIds);
    event RecoveryInitiated(address indexed account, bytes32 indexed requestId, bytes32 newX, bytes32 newY, uint48 readyAt);
    event RecoveryCancelled(address indexed account, bytes32 indexed requestId);
    event RecoveryExecuted(address indexed account, bytes32 indexed requestId, bytes32 newX, bytes32 newY);
    event RecoveryResolved(address indexed account, bytes32 indexed requestId, bytes32 newX, bytes32 newY, uint8 threshold);

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidPolicy(uint8 threshold, uint256 keyCount);
    error DuplicateKey(bytes32 keyId);
    error InvalidNewOwner();
    error RequestExpired(bytes32 requestId);
    error RequestAlreadyUsed(bytes32 requestId);
    error NotEnoughApprovals(uint256 valid, uint8 threshold);
    error NoPendingRecovery(address account);
    error TimelockNotElapsed(uint48 readyAt);
    error ZeroDelay();
    error RootNotAValidator(bytes21 rootValidator);
    error RecoveryPending(address account);
    error NotTheRootKey();
    error KeysMismatch();
    error NothingToResolve();
    error NotInSigningWindow();
    error KeyHoldsAnotherRole(bytes32 keyId);

    constructor(address mandateValidator_, uint48 delay_) {
        if (delay_ == 0) revert ZeroDelay();
        mandateValidator = mandateValidator_;
        DELAY = delay_;
    }

    // ------------------------------------------------------------------ module lifecycle (ERC-7579)

    /// @param data abi.encode(uint8 threshold, bytes32[2][] keys) — recovery Passkeys as (x, y); or
    /// abi.encode(MIGRATE, address predecessor) — a move from an earlier version still installed: its keys are copied.
    function onInstall(bytes calldata data) external payable {
        if (thresholdOf[msg.sender] != 0) revert AlreadyInitialized(msg.sender);
        if (data.length == 64 && bytes32(data[0:32]) == MIGRATE) {
            IRecoveryModuleBefore predecessor = IRecoveryModuleBefore(abi.decode(data[32:64], (address)));
            _setKeys(msg.sender, predecessor.thresholdOf(msg.sender), predecessor.keysOf(msg.sender), false, 0, 0);
            return;
        }
        (uint8 threshold, bytes32[2][] memory keys) = abi.decode(data, (uint8, bytes32[2][]));
        _setKeys(msg.sender, threshold, keys, true, 0, 0);
    }

    /// The account's recovery keys (none when not installed).
    function keysOf(address account) external view returns (bytes32[2][] memory) {
        if (thresholdOf[account] == 0) return new bytes32[2][](0);
        return keyList[account];
    }

    /// Not while a recovery is pending (the account would stay frozen).
    function onUninstall(bytes calldata) external payable {
        if (thresholdOf[msg.sender] == 0) revert NotInitialized(msg.sender);
        if (pendingOf[msg.sender].readyAt != 0) revert RecoveryPending(msg.sender);
        delete thresholdOf[msg.sender];
        epochOf[msg.sender] += 1;
        emit RecoveryKeysSet(msg.sender, 0, new bytes32[](0));
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_EXECUTOR;
    }

    function isInitialized(address account) external view returns (bool) {
        return thresholdOf[account] != 0;
    }

    // ------------------------------------------------------------------ account-only administration
    // Called by the account itself, i.e. by an operation its root validator (the owner's Passkey) signed.

    /// Replaces the recovery keys and the policy (a root operation under the owner's delay). Never while a recovery is
    /// pending — the root key cannot cancel a recovery this way.
    function setRecoveryKeys(uint8 threshold, bytes32[2][] calldata keys) external {
        if (thresholdOf[msg.sender] == 0) revert NotInitialized(msg.sender);
        if (pendingOf[msg.sender].readyAt != 0) revert RecoveryPending(msg.sender);
        _setKeys(msg.sender, threshold, keys, true, 0, 0);
    }

    // ------------------------------------------------------------------ recovery (anyone may submit)

    function initiate(address account, RecoveryRequest calldata request, Approval[] calldata approvals) external {
        uint8 threshold = thresholdOf[account];
        if (threshold == 0) revert NotInitialized(account);
        if (request.newX == bytes32(0) && request.newY == bytes32(0)) revert InvalidNewOwner();
        if (block.timestamp > request.validUntil) revert RequestExpired(request.requestId);
        if (requestUsed[account][request.requestId]) revert RequestAlreadyUsed(request.requestId);
        // A pending request is never replaced — two holders of the same recovery key would otherwise restart each
        // other's timelock forever. The recovery keys cancel it (`cancelRecovery`), or root and recovery keys decide.
        if (pendingOf[account].readyAt != 0) revert RecoveryPending(account);
        // The new root key is never a recovery key: it would then be both sides of a `resolve` (R3-18).
        if (isRecoveryKey(account, request.newX, request.newY)) revert KeyHoldsAnotherRole(keyIdOf(request.newX, request.newY));
        _requireApprovals(account, recoveryChallenge(account, request), approvals, threshold);

        requestUsed[account][request.requestId] = true;
        uint48 readyAt = uint48(block.timestamp) + DELAY;
        pendingOf[account] = Pending({
            requestId: request.requestId,
            newX: request.newX,
            newY: request.newY,
            authenticatorIdHash: request.authenticatorIdHash,
            readyAt: readyAt
        });
        emit RecoveryInitiated(account, request.requestId, request.newX, request.newY, readyAt);
        // At once, every operation the root key scheduled is void and payouts stop.
        _freeze(account, true, true);
    }

    /// The recovery keys, at the account's threshold (any of them; under 2 of 2 — either one), stop the pending recovery
    /// `request.requestId`.
    /// Payouts resume; what the root key had scheduled stays void. Anyone may submit.
    function cancelRecovery(address account, CancelRequest calldata request, Approval[] calldata approvals) external {
        uint8 threshold = thresholdOf[account];
        if (threshold == 0) revert NotInitialized(account);
        Pending storage current = pendingOf[account];
        if (current.readyAt == 0 || current.requestId != request.requestId) revert NoPendingRecovery(account);
        if (block.timestamp > request.validUntil) revert RequestExpired(request.requestId);
        if (threshold == 2 && keyList[account].length == 2) threshold = 1;
        _requireApprovals(account, cancelChallenge(account, request), approvals, threshold);
        _cancelPending(account);
        _freeze(account, false, false);
    }

    /// The root key and the recovery keys (at the threshold) together decide at once: a new root key (it becomes the
    /// only mandate signer, as after a recovery) and/or new recovery keys; a pending recovery is cancelled, every scheduled
    /// operation is void and payouts resume. One kind of key alone can never do this. Anyone may submit.
    function resolve(
        address account,
        ResolveRequest calldata request,
        bytes32[2][] calldata keys,
        Approval calldata rootApproval,
        Approval[] calldata approvals
    ) external {
        if (block.timestamp > request.validUntil) revert RequestExpired(request.requestId);
        if (requestUsed[account][request.requestId]) revert RequestAlreadyUsed(request.requestId);
        bool newRoot = request.newX != bytes32(0) || request.newY != bytes32(0);
        if (!newRoot && request.threshold == 0) revert NothingToResolve();
        if (request.threshold != 0 && keccak256(abi.encode(keys)) != request.keysHash) revert KeysMismatch();
        // A new root key that stays beside the current recovery keys must not be one of them (R3-18; new recovery keys
        // are checked against it in `_setKeys`).
        if (newRoot && request.threshold == 0 && isRecoveryKey(account, request.newX, request.newY)) {
            revert KeyHoldsAnotherRole(keyIdOf(request.newX, request.newY));
        }
        address rootValidator = _requireRootAndRecoveryKeys(account, resolveChallenge(account, request), rootApproval, approvals);
        // At once, so never blind: the root key's approval was made in Welsent's signing window, which shows the new root
        // key and recovery keys (audit/INTERNAL_REVIEW.md R3-9).
        bytes32 origin = WelsentSigningWindow.originHash(rootApproval.webAuthn.clientDataJSON, rootApproval.webAuthn.challengeIndex);
        if (!IMandateValidator(mandateValidator).isSigningOrigin(origin)) revert NotInSigningWindow();

        requestUsed[account][request.requestId] = true;
        _cancelPending(account);
        if (request.threshold != 0) _setKeys(account, request.threshold, keys, true, request.newX, request.newY);
        if (newRoot) {
            _replaceRoot(account, rootValidator, request.newX, request.newY, request.authenticatorIdHash);
        } else {
            _freeze(account, false, true);
        }
        emit RecoveryResolved(account, request.requestId, request.newX, request.newY, request.threshold);
    }

    /// After the timelock: the new Passkey becomes the only root key of the account and, when the account has the
    /// `WelsentMandateValidator` (an executor set), its only mandate signer. Without the mandate module — the owner took
    /// it off — only the root key changes: recovery never depends on Welsent's payout module (audit/INTERNAL_REVIEW.md
    /// RM-2).
    function execute(address account) external {
        Pending memory recovering = pendingOf[account];
        if (recovering.readyAt == 0) revert NoPendingRecovery(account);
        if (block.timestamp < recovering.readyAt) revert TimelockNotElapsed(recovering.readyAt);
        delete pendingOf[account];
        _replaceRoot(account, _rootValidator(account), recovering.newX, recovering.newY, recovering.authenticatorIdHash);
        emit RecoveryExecuted(account, recovering.requestId, recovering.newX, recovering.newY);
    }

    // ------------------------------------------------------------------ views and pure helpers (also used off-chain)

    function pending(address account) external view returns (Pending memory) {
        return pendingOf[account];
    }

    function isRecoveryKey(address account, bytes32 x, bytes32 y) public view returns (bool) {
        uint256 epoch = keyEpoch[keyIdOf(x, y)][account];
        return epoch != 0 && epoch == epochOf[account] && thresholdOf[account] != 0;
    }

    function keyIdOf(bytes32 x, bytes32 y) public pure returns (bytes32) {
        return keccak256(abi.encode(x, y));
    }

    /// The WebAuthn challenge each recovery Passkey signs to approve `request` for `account` (any network).
    function recoveryChallenge(address account, RecoveryRequest calldata request) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                RECOVERY_DOMAIN,
                address(this),
                account,
                request.requestId,
                request.newX,
                request.newY,
                request.authenticatorIdHash,
                request.validUntil
            )
        );
    }

    /// What each recovery key signs to cancel the pending recovery `request.requestId` of `account` (any network).
    function cancelChallenge(address account, CancelRequest calldata request) public view returns (bytes32) {
        return keccak256(abi.encode(CANCEL_DOMAIN, address(this), account, request.requestId, request.validUntil));
    }

    /// What the root key and each recovery key sign to decide `request` together for `account` (any network).
    function resolveChallenge(address account, ResolveRequest calldata request) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                RESOLVE_DOMAIN,
                address(this),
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

    // ------------------------------------------------------------------ internals

    /// At least `threshold` distinct current recovery keys of `account` signed `challenge` (key ids strictly increasing).
    function _requireApprovals(address account, bytes32 challenge, Approval[] calldata approvals, uint8 threshold) internal view {
        bytes memory signed = abi.encodePacked(challenge);
        uint256 valid;
        bytes32 previous;
        for (uint256 i = 0; i < approvals.length; i++) {
            Approval calldata approval = approvals[i];
            bytes32 keyId = keyIdOf(approval.x, approval.y);
            // Strictly increasing key ids: every key counts once.
            if (i > 0 && keyId <= previous) revert DuplicateKey(keyId);
            previous = keyId;
            if (!isRecoveryKey(account, approval.x, approval.y)) continue;
            if (WebAuthn.verify(signed, true, approval.webAuthn, approval.x, approval.y)) valid++;
        }
        if (valid < threshold) revert NotEnoughApprovals(valid, threshold);
    }

    /// The mandate module's re-install for the new Passkey: its executors registry, the executor and the
    /// treasury stay; the signers are the new Passkey only.
    function _mandateInit(address account, address executor, bytes32 newX, bytes32 newY) internal view returns (bytes memory) {
        IMandateValidator mandate = IMandateValidator(mandateValidator);
        return abi.encode(mandate.executorsOf(account), executor, mandate.treasuryOf(account), newX, newY);
    }

    /// The account's current root key and its recovery keys (at the threshold) both signed `challenge`; the root validator.
    function _requireRootAndRecoveryKeys(address account, bytes32 challenge, Approval calldata rootApproval, Approval[] calldata approvals)
        internal
        view
        returns (address rootValidator)
    {
        uint8 threshold = thresholdOf[account];
        if (threshold == 0) revert NotInitialized(account);
        rootValidator = _rootValidator(account);
        (uint256 rootX, uint256 rootY) = IRootValidatorKey(rootValidator).webAuthnValidatorStorage(account);
        if (rootX == 0 || bytes32(rootX) != rootApproval.x || bytes32(rootY) != rootApproval.y) revert NotTheRootKey();
        // A root key that is also a recovery key (an earlier version allowed it, R3-18) never counts as both sides: refused.
        if (isRecoveryKey(account, rootApproval.x, rootApproval.y)) revert KeyHoldsAnotherRole(keyIdOf(rootApproval.x, rootApproval.y));
        if (!WebAuthn.verify(abi.encodePacked(challenge), true, rootApproval.webAuthn, rootApproval.x, rootApproval.y)) revert NotTheRootKey();
        _requireApprovals(account, challenge, approvals, threshold);
    }

    /// The key is the account's root key, one of its mandate signers, or the root key a `resolve` installs.
    function _holdsAnotherRole(address account, bytes32 x, bytes32 y, bytes32 newX, bytes32 newY) internal view returns (bool) {
        if (x == newX && y == newY) return true;
        if (IMandateValidator(mandateValidator).isSigner(account, x, y)) return true;
        (uint256 rootX, uint256 rootY) = IRootValidatorKey(_rootValidator(account)).webAuthnValidatorStorage(account);
        return bytes32(rootX) == x && bytes32(rootY) == y;
    }

    function _rootValidator(address account) internal view returns (address) {
        bytes21 rootId = IKernelExecutor(account).rootValidator();
        if (bytes1(rootId) != 0x01) revert RootNotAValidator(rootId);
        return address(uint160(uint168(rootId)));
    }

    /// As the account: `voidPlans` voids every operation its root key scheduled; `frozen` sets payouts' freeze (when the
    /// account has the mandate module).
    function _freeze(address account, bool frozen, bool voidPlans) internal {
        bool mandateModule = IMandateValidator(mandateValidator).executorOf(account) != address(0);
        uint256 count = (voidPlans ? 1 : 0) + (mandateModule ? 1 : 0);
        if (count == 0) return;
        RecoveryExecution[] memory calls = new RecoveryExecution[](count);
        uint256 i;
        if (voidPlans) calls[i++] = RecoveryExecution(_rootValidator(account), 0, abi.encodeWithSignature("voidPlans()"));
        if (mandateModule) calls[i++] = RecoveryExecution(mandateValidator, 0, abi.encodeWithSignature("setFrozen(bool)", frozen));
        IKernelExecutor(account).executeFromExecutor(BATCH_CALL, abi.encode(calls));
    }

    /// As the account: the new Passkey becomes the only root key (what the old one scheduled is void) and, when the
    /// account has the mandate module, its only signer — re-installed with the same executor and treasury, unfrozen.
    function _replaceRoot(address account, address rootValidator, bytes32 newX, bytes32 newY, bytes32 authenticatorIdHash) internal {
        address executor = IMandateValidator(mandateValidator).executorOf(account);
        // The account calls the modules directly: Kernel keeps them installed (and the mandate module's access to
        // `execute`), the modules re-initialise their per-account state — uninstall drops every earlier key/signer.
        RecoveryExecution[] memory calls = new RecoveryExecution[](executor == address(0) ? 2 : 4);
        // RECOVERED: the root validator clears the exit address too (R3-13; an earlier one ignores the data).
        calls[0] = RecoveryExecution(rootValidator, 0, abi.encodeWithSignature("onUninstall(bytes)", abi.encode(keccak256("Welsent.Recovered.v1"))));
        calls[1] = RecoveryExecution(
            rootValidator, 0, abi.encodeWithSignature("onInstall(bytes)", abi.encode(uint256(newX), uint256(newY), authenticatorIdHash))
        );
        if (executor != address(0)) {
            calls[2] = RecoveryExecution(mandateValidator, 0, abi.encodeWithSignature("onUninstall(bytes)", bytes("")));
            calls[3] = RecoveryExecution(mandateValidator, 0, abi.encodeWithSignature("onInstall(bytes)", _mandateInit(account, executor, newX, newY)));
        }
        IKernelExecutor(account).executeFromExecutor(BATCH_CALL, abi.encode(calls));
    }

    /// `checkRoles`: no key may be the account's root key, a mandate signer or the new root key (`newX`, `newY`) — a
    /// recovery key that is also the root key would make one signature both sides of `resolve` (R3-9). Keys copied from a
    /// predecessor module are not checked again.
    function _setKeys(address account, uint8 threshold, bytes32[2][] memory keys, bool checkRoles, bytes32 newX, bytes32 newY) internal {
        // The fixed policies: 1 of 1, 2 of 3, 2 of 2.
        if (!((threshold == 1 && keys.length == 1) || (threshold == 2 && (keys.length == 2 || keys.length == 3)))) {
            revert InvalidPolicy(threshold, keys.length);
        }
        uint256 epoch = epochOf[account] + 1;
        epochOf[account] = epoch;
        bytes32[] memory keyIds = new bytes32[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) {
            bytes32 keyId = keyIdOf(keys[i][0], keys[i][1]);
            if (keyEpoch[keyId][account] == epoch) revert DuplicateKey(keyId);
            if (checkRoles && _holdsAnotherRole(account, keys[i][0], keys[i][1], newX, newY)) revert KeyHoldsAnotherRole(keyId);
            keyEpoch[keyId][account] = epoch;
            keyIds[i] = keyId;
        }
        thresholdOf[account] = threshold;
        keyList[account] = keys;
        emit RecoveryKeysSet(account, threshold, keyIds);
    }

    function _cancelPending(address account) internal {
        Pending storage current = pendingOf[account];
        if (current.readyAt == 0) return;
        emit RecoveryCancelled(account, current.requestId);
        delete pendingOf[account];
    }
}
