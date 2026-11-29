// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WebAuthn} from "solady/utils/WebAuthn.sol";

/// @title WelsentAdmins — a cold owner and admin Passkeys (SECURITY-CRITICAL)
/// @notice What `WelsentAcquiringEscrow` and `WelsentExecutors` share. Rare
/// actions are signed by one of the contract's admins — a Passkey (P-256 WebAuthn, the wallets' own check: a YubiKey on
/// mainnet) — sent by anyone and applied at once; each signature commits to the chain, the contract, the admins' nonce,
/// a deadline and the action (`_adminDomain` keeps contracts apart), and is used once. The admin list (1..`MAX_ADMINS`
/// keys, replaced whole) changes `ADMIN_DELAY` after an admin or the owner announced it, unless an admin or the owner
/// cancels it. The owner — a cold key — is only the reserve for the day every admin key is lost, and hands
/// ownership over `ADMIN_DELAY` after announcing it.
abstract contract WelsentAdmins {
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
    error AdminsMismatch();
    error OwnerAdminsPending();

    event OwnerChanged(address owner);
    event OwnerChangeScheduled(address owner, uint256 readyAt);
    event OwnerChangeCancelled(address owner);
    /// An admin key (keccak256 of its P-256 `x ‖ y`) added or removed; an admin-signed action used `nonce`.
    event AdminAdded(bytes32 indexed keyHash, bytes32 x, bytes32 y);
    event AdminRemoved(bytes32 indexed keyHash);
    event AdminsChangeScheduled(bytes32 adminsHash, uint256 readyAt);
    event AdminsChangeCancelled(bytes32 adminsHash);
    event AdminActionSigned(bytes32 indexed keyHash, uint256 nonce);

    /// A new owner or admin list takes over this long after it was announced, within `ADMIN_WINDOW`.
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
    /// An announced admin list (keccak256 of its keys) and when it can be applied; 0 — none.
    bytes32 public pendingAdminsHash;
    uint256 public adminsReadyAt;
    /// The announced list is the owner's: no admin may cancel or replace it — a stolen admin key cannot keep itself in
    /// the list by cancelling the owner's (audit/INTERNAL_REVIEW.md R3-7).
    bool public adminsByOwner;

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

    constructor(address owner_, AdminKey[] memory admins_) {
        if (owner_ == address(0)) revert InvalidAddress();
        owner = owner_;
        emit OwnerChanged(owner_);
        _setAdmins(admins_);
    }

    /// What an admin's WebAuthn challenge commits to first: the contract kind.
    function _adminDomain() internal pure virtual returns (bytes32);

    /// The owner names a new owner; the new owner takes over `ADMIN_DELAY` later with `acceptOwnership`.
    function transferOwnership(address owner_) external {
        if (msg.sender != owner) revert OnlyOwner();
        if (owner_ == address(0)) revert InvalidAddress();
        pendingOwner = owner_;
        ownerReadyAt = block.timestamp + ADMIN_DELAY;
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

    /// an admin announces a new admin list (replaced whole); it can be applied `ADMIN_DELAY` later.
    function proposeAdmins(AdminKey[] calldata admins_, AdminSignature calldata signature) external {
        if (_ownerListPending()) revert OwnerAdminsPending();
        bytes32 adminsHash = _adminsHash(admins_);
        _useAdminSignature(keccak256(abi.encode("PROPOSE_ADMINS", adminsHash)), signature);
        _scheduleAdmins(adminsHash, admins_, false);
    }

    /// the owner's reserve — the same announcement, for the day every admin key is lost.
    function proposeAdminsByOwner(AdminKey[] calldata admins_) external {
        if (msg.sender != owner) revert OnlyOwner();
        _scheduleAdmins(_adminsHash(admins_), admins_, true);
    }

    /// anyone, once due: the announced list replaces the admins.
    function applyAdmins(AdminKey[] calldata admins_) external {
        _due(adminsReadyAt);
        if (_adminsHash(admins_) != pendingAdminsHash) revert AdminsMismatch();
        delete pendingAdminsHash;
        delete adminsReadyAt;
        delete adminsByOwner;
        for (uint256 i = 0; i < adminKeyHashes.length; i++) {
            delete isAdmin[adminKeyHashes[i]];
            emit AdminRemoved(adminKeyHashes[i]);
        }
        delete adminKeyHashes;
        _setAdmins(admins_);
    }

    /// an admin (signed) or the owner stops an announced admin list.
    function cancelAdmins(AdminSignature calldata signature) external {
        if (_ownerListPending()) revert OwnerAdminsPending();
        _useAdminSignature(keccak256(abi.encode("CANCEL_ADMINS", pendingAdminsHash)), signature);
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

    function _scheduleAdmins(bytes32 adminsHash, AdminKey[] calldata admins_, bool byOwner) private {
        _checkAdmins(admins_);
        pendingAdminsHash = adminsHash;
        adminsReadyAt = block.timestamp + ADMIN_DELAY;
        adminsByOwner = byOwner;
        emit AdminsChangeScheduled(adminsHash, adminsReadyAt);
    }

    function _adminsHash(AdminKey[] calldata admins_) private pure returns (bytes32) {
        return keccak256(abi.encode(admins_));
    }

    /// 1..`MAX_ADMINS` keys, none zero, none twice — checked when a list is announced (and again when it is set).
    function _checkAdmins(AdminKey[] memory admins_) private pure {
        if (admins_.length == 0 || admins_.length > MAX_ADMINS) revert InvalidAdmins();
        for (uint256 i = 0; i < admins_.length; i++) {
            if (admins_[i].x == 0 && admins_[i].y == 0) revert InvalidAdmins();
            for (uint256 j = 0; j < i; j++) {
                if (admins_[j].x == admins_[i].x && admins_[j].y == admins_[i].y) revert InvalidAdmins();
            }
        }
    }

    function _setAdmins(AdminKey[] memory admins_) private {
        _checkAdmins(admins_);
        for (uint256 i = 0; i < admins_.length; i++) {
            bytes32 keyHash = keccak256(abi.encodePacked(admins_[i].x, admins_[i].y));
            if (isAdmin[keyHash] || (admins_[i].x == 0 && admins_[i].y == 0)) revert InvalidAdmins();
            isAdmin[keyHash] = true;
            adminKeyHashes.push(keyHash);
            emit AdminAdded(keyHash, admins_[i].x, admins_[i].y);
        }
    }

    /// An admin's signature of `action`, used once: an admin's key, not expired, WebAuthn over `adminDigest` with user
    /// verification (the Passkey's PIN or touch).
    function _useAdminSignature(bytes32 action, AdminSignature calldata signature) internal {
        bytes32 keyHash = keccak256(abi.encodePacked(signature.x, signature.y));
        if (!isAdmin[keyHash]) revert NotAnAdmin();
        if (block.timestamp > signature.validUntil) revert AdminSignatureExpired();
        uint256 nonce = adminNonce;
        bytes32 digest = adminDigest(nonce, signature.validUntil, action);
        if (!WebAuthn.verify(abi.encodePacked(digest), true, signature.webAuthn, signature.x, signature.y)) revert InvalidAdminSignature();
        adminNonce = nonce + 1;
        emit AdminActionSigned(keyHash, nonce);
    }

    function _due(uint256 readyAt) internal view {
        if (readyAt == 0) revert NothingPending();
        if (block.timestamp < readyAt) revert ChangeNotDue(readyAt);
        if (block.timestamp > readyAt + ADMIN_WINDOW) revert ChangeExpired(readyAt);
    }

}
