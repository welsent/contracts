// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WelsentAdmins} from "./WelsentAdmins.sol";

/// @title WelsentExecutors — the payout executor of every company wallet on a network (SECURITY-CRITICAL)
/// @notice The executor — Welsent's hot key that
/// sends the operations company Passkeys signed (it moves nothing on its own) — is named here by one of the admins'
/// Passkeys, at once, for every wallet of the network (`WelsentAdmins`: the admin list changes after `ADMIN_DELAY`; the
/// owner, a cold key, is the reserve). TRON wallets read `executor()` on every call; an EVM account keeps its own copy
/// in `WelsentMandateValidator` (ERC-7562 forbids reading this contract while an operation is validated) and anyone copies a
/// change there (`WelsentMandateValidator.syncExecutor`). One per network (CREATE2: the same address on every EVM network).
contract WelsentExecutors is WelsentAdmins {
    error ZeroExecutor();

    event ExecutorChanged(address executor);

    /// What an admin's WebAuthn challenge commits to first: the executors registry's.
    bytes32 public constant ADMIN_DOMAIN = keccak256("WelsentExecutorsAdmin.v1");

    address public executor;
    /// When the executor last changed.
    uint256 public executorSince;

    constructor(address owner_, address executor_, AdminKey[] memory admins_) WelsentAdmins(owner_, admins_) {
        if (executor_ == address(0)) revert ZeroExecutor();
        executor = executor_;
        executorSince = block.timestamp;
        emit ExecutorChanged(executor_);
    }

    /// An admin names the executor — at once, for every wallet of the network. What it signs: `executorAction`.
    function setExecutor(address executor_, AdminSignature calldata signature) external {
        if (executor_ == address(0)) revert ZeroExecutor();
        _useAdminSignature(executorAction(executor_), signature);
        executor = executor_;
        executorSince = block.timestamp;
        emit ExecutorChanged(executor_);
    }

    function executorAction(address executor_) public pure returns (bytes32) {
        return keccak256(abi.encode("SET_EXECUTOR", executor_));
    }

    function _adminDomain() internal pure override returns (bytes32) {
        return ADMIN_DOMAIN;
    }
}
