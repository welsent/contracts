// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {UUPSUpgradeable} from "solady/utils/UUPSUpgradeable.sol";
import {PackedUserOperation} from "./WelsentMandateValidator.sol";

interface IEntryPointStake {
    function depositTo(address account) external payable;
    function withdrawTo(address payable withdrawAddress, uint256 withdrawAmount) external;
    function addStake(uint32 unstakeDelaySec) external payable;
    function unlockStake() external;
    function withdrawStake(address payable withdrawAddress) external;
    function balanceOf(address account) external view returns (uint256);
}

/// @title WelsentPaymaster — Welsent's own verifying paymaster, the second sponsor beside Pimlico's (SECURITY-CRITICAL)
/// @notice `WelsentMandateValidator` and `WelsentRootValidator` accept two paymasters — Pimlico's and this
/// one — so a payout or a root operation never depends on one company. ERC-4337 v0.7 (EntryPoint
/// 0x0000000071727De22E5E9d8BAf0edAc6f37da032), behind `WelsentPaymasterProxy` at a CREATE2 address — the same on every EVM
/// network of the environment family:
///  - it sponsors an operation Welsent's signer key (hot) signed: `paymasterAndData = paymaster 20 ‖
///    verificationGasLimit 16 ‖ postOpGasLimit 16 ‖ validUntil 6 ‖ validAfter 6 ‖ signature 65`, over `sponsorHash` —
///    the operation without its paymaster signature, the chain, this paymaster and the validity window (EIP-191);
///  - it only pays gas from its EntryPoint deposit: no `postOp`, nothing read from or charged to the account. A stolen
///    signer key can only spend the deposit (topped up by anyone, kept small per network); the owner replaces the signer;
///  - the owner — Welsent's cold key of the environment (the version registry's) — sets the signer, withdraws the deposit,
///    stakes (bundlers want a staked paymaster that reads its own storage) and upgrades the code.
contract WelsentPaymaster is Ownable, UUPSUpgradeable {
    address public constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    uint256 internal constant SIGNATURE_OFFSET = 64; // 20 + 16 + 16 + 6 + 6
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    /// The key whose signature sponsors an operation (Welsent's hot key).
    address public signer;

    event SignerChanged(address indexed signer);

    error OnlyEntryPoint();
    error InvalidPaymasterData();
    error ZeroAddress();

    /// The implementation is never a paymaster itself: nobody initializes it.
    constructor() {
        _initializeOwner(address(0xdead));
    }

    /// Run once by the proxy's constructor.
    function initialize(address owner_, address signer_) external {
        if (owner() != address(0)) revert AlreadyInitialized();
        if (owner_ == address(0) || signer_ == address(0)) revert ZeroAddress();
        _initializeOwner(owner_);
        signer = signer_;
        emit SignerChanged(signer_);
    }

    function _guardInitializeOwner() internal pure override returns (bool) {
        return true;
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}

    // ------------------------------------------------------------------ ERC-4337

    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32, uint256)
        external
        view
        returns (bytes memory context, uint256 validationData)
    {
        if (msg.sender != ENTRY_POINT) revert OnlyEntryPoint();
        if (userOp.paymasterAndData.length != SIGNATURE_OFFSET + 65) revert InvalidPaymasterData();
        uint48 validUntil = uint48(bytes6(userOp.paymasterAndData[52:58]));
        uint48 validAfter = uint48(bytes6(userOp.paymasterAndData[58:64]));
        bytes32 hash = ECDSA.toEthSignedMessageHash(sponsorHash(userOp, validUntil, validAfter));
        address recovered = ECDSA.tryRecoverCalldata(hash, userOp.paymasterAndData[SIGNATURE_OFFSET:]);
        uint256 failed = recovered == signer && recovered != address(0) ? 0 : SIG_VALIDATION_FAILED;
        return ("", failed | (uint256(validUntil) << 160) | (uint256(validAfter) << 208));
    }

    /// Never called (no context), kept for the interface.
    function postOp(uint8, bytes calldata, uint256, uint256) external view {
        if (msg.sender != ENTRY_POINT) revert OnlyEntryPoint();
    }

    /// What the signer signs (EIP-191): every field of the operation but the paymaster's signature, the chain, this
    /// paymaster and the window.
    function sponsorHash(PackedUserOperation calldata userOp, uint48 validUntil, uint48 validAfter) public view returns (bytes32) {
        return keccak256(abi.encode(
            userOp.sender, userOp.nonce, keccak256(userOp.initCode), keccak256(userOp.callData), userOp.accountGasLimits,
            uint256(bytes32(userOp.paymasterAndData[20:52])), userOp.preVerificationGas, userOp.gasFees,
            block.chainid, address(this), validUntil, validAfter
        ));
    }

    // ------------------------------------------------------------------ the owner

    function setSigner(address signer_) external onlyOwner {
        if (signer_ == address(0)) revert ZeroAddress();
        signer = signer_;
        emit SignerChanged(signer_);
    }

    /// Anyone tops the deposit up (also EntryPoint.depositTo directly).
    function deposit() external payable {
        IEntryPointStake(ENTRY_POINT).depositTo{value: msg.value}(address(this));
    }

    function depositOf() external view returns (uint256) {
        return IEntryPointStake(ENTRY_POINT).balanceOf(address(this));
    }

    function withdrawTo(address payable to, uint256 amount) external onlyOwner {
        IEntryPointStake(ENTRY_POINT).withdrawTo(to, amount);
    }

    function addStake(uint32 unstakeDelaySec) external payable onlyOwner {
        IEntryPointStake(ENTRY_POINT).addStake{value: msg.value}(unstakeDelaySec);
    }

    function unlockStake() external onlyOwner {
        IEntryPointStake(ENTRY_POINT).unlockStake();
    }

    function withdrawStake(address payable to) external onlyOwner {
        IEntryPointStake(ENTRY_POINT).withdrawStake(to);
    }
}

/// ERC-1967 proxy of `WelsentPaymaster`, initialized in its constructor (nobody can initialize it first): its address
/// commits to the implementation, the owner and the first signer — the same on every network they are the same.
contract WelsentPaymasterProxy {
    /// keccak256("eip1967.proxy.implementation") - 1
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    constructor(address implementation, address owner_, address signer_) {
        assembly {
            sstore(IMPLEMENTATION_SLOT, implementation)
        }
        (bool ok, bytes memory reason) = implementation.delegatecall(abi.encodeCall(WelsentPaymaster.initialize, (owner_, signer_)));
        if (!ok) {
            assembly {
                revert(add(reason, 32), mload(reason))
            }
        }
    }

    fallback() external payable {
        assembly {
            let implementation := sload(IMPLEMENTATION_SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }

    receive() external payable {}
}
