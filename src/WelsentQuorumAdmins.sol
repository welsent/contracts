// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WebAuthn} from "solady/utils/WebAuthn.sol";

/// @title WelsentQuorumAdmins — a cold owner and admin Passkeys with a threshold (SECURITY-CRITICAL)
/// @notice The admin part of `WelsentEscrow`, which lives behind a proxy: an initializer instead of a constructor.
/// Rare actions are signed by `adminThreshold` different admins — Passkeys (P-256 WebAuthn; a YubiKey on mainnet) — sent
/// by anyone and applied at once. Every signature commits to the chain, the contract, the admins' nonce, a deadline and
/// the action, and is used once. The admin list (1..`MAX_ADMINS` keys and the threshold, replaced whole) changes
/// `ADMIN_DELAY` after the admins announced it, or `_ownerAdminsDelay()` after the owner did: the owner — a cold key — is
/// only the reserve for the day the admin keys are lost, and its list waits as long as an upgrade, so that a stolen owner
/// key cannot replace the admins who would cancel its upgrade. A new owner waits as long: until then the owner still
/// cancels everything a thief with a copy of the key announced.
abstract contract WelsentQuorumAdmins {
    error OnlyOwner();
    error NothingPending();
    error ChangeNotDue(uint256 readyAt);
    error ChangeExpired(uint256 readyAt);
    error OnlyPendingOwner();
    error InvalidAddress();
    error NotAnAdmin();
    error InvalidAdminSignature();
    error AdminSignatureExpired();
    error InvalidAdmins();
    error WrongNumberOfSignatures(uint256 needed);
    error SameAdminTwice();
    error AdminsMismatch();
    error OwnerAdminsPending();

    event OwnerChanged(address owner);
    event OwnerChangeScheduled(address owner, uint256 readyAt);
    event OwnerChangeCancelled(address owner);
    /// An admin key (keccak256 of its P-256 `x ‖ y`) added or removed; an admin-signed action used `nonce`.
    event AdminAdded(bytes32 indexed keyHash, bytes32 x, bytes32 y);
    event AdminRemoved(bytes32 indexed keyHash);
    event AdminsChangeScheduled(bytes32 adminsHash, uint256 readyAt, bool byOwner);
    event AdminsChangeCancelled(bytes32 adminsHash);
    event AdminActionSigned(bytes32 indexed keyHash, uint256 nonce);
    event AdminThresholdChanged(uint256 threshold);

    /// The admins' own list takes over this long after they announced it. Every announced change applies within `ADMIN_WINDOW`.
    uint256 public constant ADMIN_DELAY = 24 hours;
    uint256 public constant ADMIN_WINDOW = 7 days;
    /// At most this many admins (the list is replaced whole).
    uint256 public constant MAX_ADMINS = 8;

    address public owner;
    address public pendingOwner;
    uint256 public ownerReadyAt;
    /// The admins' P-256 keys, by keccak256(x ‖ y); the list (to replace it whole) and the next admin action's nonce.
    mapping(bytes32 keyHash => bool) public isAdmin;
    bytes32[] internal adminKeyHashes;
    uint256 public adminNonce;
    /// How many different admins sign an action.
    uint256 public adminThreshold;
    /// An announced admin list (keccak256 of its keys and threshold) and when it can be applied; 0 — none.
    bytes32 public pendingAdminsHash;
    uint256 public adminsReadyAt;
    /// The announced list is the owner's: no admin may cancel or replace it — a stolen admin key cannot keep itself in
    /// the list by cancelling the owner's (audit/INTERNAL_REVIEW.md R3-7).
    bool public adminsByOwner;
    /// Room for later versions of this base contract.
    uint256[20] private __adminsGap;

    /// One admin's P-256 public key.
    struct AdminKey {
        bytes32 x;
        bytes32 y;
    }

    /// An admin's signature of one action (`adminDigest`): its key, its deadline, the WebAuthn assertion.
    struct AdminSignature {
        bytes32 x;
        bytes32 y;
        uint48 validUntil;
        WebAuthn.WebAuthnAuth webAuthn;
    }

    function _initializeAdmins(address owner_, AdminKey[] memory admins_, uint256 threshold) internal {
        if (owner_ == address(0)) revert InvalidAddress();
        owner = owner_;
        emit OwnerChanged(owner_);
        _setAdmins(admins_, threshold);
    }

    /// How long a new owner and the owner's admin list wait.
    function _ownerAdminsDelay() internal view virtual returns (uint256);

    /// What an admin's WebAuthn challenge commits to first: the contract kind.
    function _adminDomain() internal pure virtual returns (bytes32);

    /// The owner names a new owner; the new owner takes over `_ownerAdminsDelay()` later with `acceptOwnership`.
    function transferOwnership(address owner_) external {
        if (msg.sender != owner) revert OnlyOwner();
        if (owner_ == address(0)) revert InvalidAddress();
        pendingOwner = owner_;
        ownerReadyAt = block.timestamp + _ownerAdminsDelay();
        emit OwnerChangeScheduled(owner_, ownerReadyAt);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert OnlyPendingOwner();
        _due(ownerReadyAt);
        owner = pendingOwner;
        delete pendingOwner;
        delete ownerReadyAt;
        emit OwnerChanged(owner);
    }

    /// The owner stops an announced change of the owner.
    function cancelOwnerChange() external {
        if (msg.sender != owner) revert OnlyOwner();
        if (ownerReadyAt == 0) revert NothingPending();
        emit OwnerChangeCancelled(pendingOwner);
        delete pendingOwner;
        delete ownerReadyAt;
    }

    /// the admins' keys (keccak256(x ‖ y)), in the order they were set.
    function admins() external view returns (bytes32[] memory) {
        return adminKeyHashes;
    }

    /// what an admin's WebAuthn challenge is for `action` with `nonce` and `validUntil` on this contract.
    function adminDigest(uint256 nonce, uint48 validUntil, bytes32 action) public view returns (bytes32) {
        return keccak256(abi.encode(_adminDomain(), block.chainid, address(this), nonce, validUntil, action));
    }

    /// the admins announce a new admin list (replaced whole); it can be applied `ADMIN_DELAY` later.
    function proposeAdmins(AdminKey[] calldata admins_, uint256 threshold, AdminSignature[] calldata signatures) external {
        if (_ownerListPending()) revert OwnerAdminsPending();
        bytes32 adminsHash = _adminsHash(admins_, threshold);
        _useAdminSignatures(keccak256(abi.encode("PROPOSE_ADMINS", adminsHash)), signatures);
        _scheduleAdmins(adminsHash, admins_, threshold, false);
    }

    /// the owner's reserve — the same announcement with the longer delay, for the day the admin keys are lost or stolen.
    function proposeAdminsByOwner(AdminKey[] calldata admins_, uint256 threshold) external {
        if (msg.sender != owner) revert OnlyOwner();
        _scheduleAdmins(_adminsHash(admins_, threshold), admins_, threshold, true);
    }

    /// anyone, once due: the announced list replaces the admins. A new nonce: what was signed under the earlier list and
    /// threshold is void.
    function applyAdmins(AdminKey[] calldata admins_, uint256 threshold) external {
        _due(adminsReadyAt);
        if (_adminsHash(admins_, threshold) != pendingAdminsHash) revert AdminsMismatch();
        delete pendingAdminsHash;
        delete adminsReadyAt;
        delete adminsByOwner;
        for (uint256 i = 0; i < adminKeyHashes.length; i++) {
            delete isAdmin[adminKeyHashes[i]];
            emit AdminRemoved(adminKeyHashes[i]);
        }
        delete adminKeyHashes;
        adminNonce++;
        _setAdmins(admins_, threshold);
    }

    /// the admins (signed) or the owner stop an announced admin list.
    function cancelAdmins(AdminSignature[] calldata signatures) external {
        if (_ownerListPending()) revert OwnerAdminsPending();
        _useAdminSignatures(keccak256(abi.encode("CANCEL_ADMINS", pendingAdminsHash)), signatures);
        _cancelAdmins();
    }

    /// The owner's announced list can still apply: past its window it no longer holds the admins back (R3-21).
    function _ownerListPending() private view returns (bool) {
        return adminsReadyAt != 0 && adminsByOwner && block.timestamp <= adminsReadyAt + ADMIN_WINDOW;
    }

    function cancelAdminsByOwner() external {
        if (msg.sender != owner) revert OnlyOwner();
        _cancelAdmins();
    }

    function _cancelAdmins() private {
        if (adminsReadyAt == 0) revert NothingPending();
        emit AdminsChangeCancelled(pendingAdminsHash);
        delete pendingAdminsHash;
        delete adminsReadyAt;
        delete adminsByOwner;
    }

    function _scheduleAdmins(bytes32 adminsHash, AdminKey[] calldata admins_, uint256 threshold, bool byOwner) private {
        _checkAdmins(admins_, threshold);
        pendingAdminsHash = adminsHash;
        adminsReadyAt = block.timestamp + (byOwner ? _ownerAdminsDelay() : ADMIN_DELAY);
        adminsByOwner = byOwner;
        emit AdminsChangeScheduled(adminsHash, adminsReadyAt, byOwner);
    }

    function _adminsHash(AdminKey[] calldata admins_, uint256 threshold) private pure returns (bytes32) {
        return keccak256(abi.encode(admins_, threshold));
    }

    /// 1..`MAX_ADMINS` keys, none zero, no `x` twice (both keys of one `x` belong to one holder), a threshold of 1..all of them — checked when a list is announced (and again when it is set).
    function _checkAdmins(AdminKey[] memory admins_, uint256 threshold) private pure {
        if (admins_.length == 0 || admins_.length > MAX_ADMINS || threshold == 0 || threshold > admins_.length) revert InvalidAdmins();
        for (uint256 i = 0; i < admins_.length; i++) {
            if (admins_[i].x == 0 && admins_[i].y == 0) revert InvalidAdmins();
            for (uint256 j = 0; j < i; j++) {
                if (admins_[j].x == admins_[i].x) revert InvalidAdmins();
            }
        }
    }

    function _setAdmins(AdminKey[] memory admins_, uint256 threshold) private {
        _checkAdmins(admins_, threshold);
        adminThreshold = threshold;
        emit AdminThresholdChanged(threshold);
        for (uint256 i = 0; i < admins_.length; i++) {
            bytes32 keyHash = keccak256(abi.encodePacked(admins_[i].x, admins_[i].y));
            isAdmin[keyHash] = true;
            adminKeyHashes.push(keyHash);
            emit AdminAdded(keyHash, admins_[i].x, admins_[i].y);
        }
    }

    /// `adminThreshold` different admins' signatures of `action` over one nonce, used once: each an admin's key, not
    /// expired, WebAuthn over `adminDigest` with user verification (the Passkey's PIN or touch).
    function _useAdminSignatures(bytes32 action, AdminSignature[] calldata signatures) internal {
        uint256 count = signatures.length;
        if (count != adminThreshold) revert WrongNumberOfSignatures(adminThreshold);
        uint256 nonce = adminNonce;
        bytes32[] memory used = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            AdminSignature calldata signature = signatures[i];
            bytes32 keyHash = keccak256(abi.encodePacked(signature.x, signature.y));
            if (!isAdmin[keyHash]) revert NotAnAdmin();
            for (uint256 j = 0; j < i; j++) if (used[j] == keyHash) revert SameAdminTwice();
            used[i] = keyHash;
            if (block.timestamp > signature.validUntil) revert AdminSignatureExpired();
            bytes32 digest = adminDigest(nonce, signature.validUntil, action);
            if (!WebAuthn.verify(abi.encodePacked(digest), true, signature.webAuthn, signature.x, signature.y)) revert InvalidAdminSignature();
            emit AdminActionSigned(keyHash, nonce);
        }
        adminNonce = nonce + 1;
    }

    function _due(uint256 readyAt) internal view {
        if (readyAt == 0) revert NothingPending();
        if (block.timestamp < readyAt) revert ChangeNotDue(readyAt);
        if (block.timestamp > readyAt + ADMIN_WINDOW) revert ChangeExpired(readyAt);
    }
}
