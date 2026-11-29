// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title WelsentRegistry — the contract versions a wallet may move to at once (SECURITY-CRITICAL)
/// @notice EVM and TRON. A wallet changes its code only
/// with its owner's signature. Under the owner's delay — or at once when the new code is a version this registry
/// approved: Welsent's cold key proposes it, and it is approved `DELAY` later, in public, so anyone can review the code
/// meanwhile and Welsent can cancel a proposal its key did not make. A version is:
///  - EVM — a `WelsentRootValidator` (it names its own `WelsentMandateValidator` and `WelsentRecoveryModule`);
///  - TRON — a `WelsentWallet` implementation.
/// Revoking a version is at once (it only takes a way out away). The registry's owner changes with the same delay.
contract WelsentRegistry {
    /// How long a proposal (or a new owner) waits, set at deployment: 7 days on mainnet; shorter on test networks.
    uint256 public immutable DELAY;

    address public owner;
    address public pendingOwner;
    uint256 public ownerReadyAt;
    /// When a proposed version is approved (0 — not proposed, cancelled or revoked).
    mapping(address version => uint256) public approvedAt;

    event VersionProposed(address indexed version, uint256 approvedAt);
    event VersionCancelled(address indexed version);
    event OwnerProposed(address indexed owner, uint256 readyAt);
    event OwnerChanged(address indexed owner);

    error OnlyOwner();
    error InvalidAddress();
    error AlreadyProposed(address version);
    error NotApproved(address version);
    error NothingPending();
    error NotDue(uint256 readyAt);

    constructor(address owner_, uint256 delay) {
        if (owner_ == address(0) || delay == 0) revert InvalidAddress();
        owner = owner_;
        DELAY = delay;
        emit OwnerChanged(owner_);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    function propose(address version) external onlyOwner {
        if (version == address(0) || version.code.length == 0) revert InvalidAddress();
        if (approvedAt[version] != 0) revert AlreadyProposed(version);
        uint256 at = block.timestamp + DELAY;
        approvedAt[version] = at;
        emit VersionProposed(version, at);
    }

    /// Cancels a proposal or revokes an approved version: no wallet moves to it from now on.
    function cancel(address version) external onlyOwner {
        if (approvedAt[version] == 0) revert NotApproved(version);
        delete approvedAt[version];
        emit VersionCancelled(version);
    }

    function isApproved(address version) public view returns (bool) {
        uint256 at = approvedAt[version];
        return at != 0 && block.timestamp >= at;
    }

    /// Reverts unless `version` is approved: the first call of an EVM wallet's move to it.
    function requireApproved(address version) external view {
        if (!isApproved(version)) revert NotApproved(version);
    }

    function transferOwnership(address owner_) external onlyOwner {
        if (owner_ == address(0)) revert InvalidAddress();
        pendingOwner = owner_;
        ownerReadyAt = block.timestamp + DELAY;
        emit OwnerProposed(owner_, ownerReadyAt);
    }

    function cancelOwnershipTransfer() external onlyOwner {
        if (ownerReadyAt == 0) revert NothingPending();
        delete pendingOwner;
        delete ownerReadyAt;
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner || ownerReadyAt == 0) revert OnlyOwner();
        if (block.timestamp < ownerReadyAt) revert NotDue(ownerReadyAt);
        owner = msg.sender;
        delete pendingOwner;
        delete ownerReadyAt;
        emit OwnerChanged(msg.sender);
    }
}
