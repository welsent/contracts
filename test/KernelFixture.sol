// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {Base64} from "solady/utils/Base64.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentMandateValidator, PackedUserOperation} from "../src/WelsentMandateValidator.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";
import {WelsentExecutors} from "../src/WelsentExecutors.sol";
import {RecoveryExecution, WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";
import {WelsentRegistry} from "../src/WelsentRegistry.sol";

// Base Sepolia block every fork test runs at: the same chain state on every run (and cached by Foundry), after the
// 2026-11-01 testnet deployments `UpgradeDeployed.t.sol` reads. Move it forward with a deployment the tests must see.
uint256 constant FORK_BLOCK = 53_388_564;

// Fork fixture against the real Kernel v3.1 and EntryPoint v0.7 deployed on Base Sepolia, with Welsent's modules
// deployed fresh: WelsentMandateValidator, WelsentRecoveryModule and the WelsentRootValidator (the root validator of Welsent smart accounts).
// Every owner operation is a UserOperation the owner's Passkey signed through the WelsentRootValidator — exactly the
// production path.

interface IEntryPoint {
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function depositTo(address account) external payable;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

interface IKernelFactory {
    function createAccount(bytes calldata data, bytes32 salt) external payable returns (address);
}

interface IKernel {
    function initialize(bytes21 rootValidator, address hook, bytes calldata validatorData, bytes calldata hookData, bytes[] calldata initConfig) external;
    function installModule(uint256 moduleType, address module, bytes calldata initData) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
    function execute(bytes32 mode, bytes calldata executionCalldata) external payable;
}

contract RecoveryTestToken is ERC20 {
    function name() public pure override returns (string memory) { return "Test USDT"; }
    function symbol() public pure override returns (string memory) { return "tUSDT"; }
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}

contract RecoveryTestPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata, bytes32, uint256) external pure returns (bytes memory, uint256) {
        return ("", 0);
    }
    function postOp(uint8, bytes calldata, uint256, uint256) external {}
}

abstract contract KernelFixture is Test {
    IEntryPoint constant ENTRY_POINT = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    IKernelFactory constant KERNEL_FACTORY = IKernelFactory(0xaac5D4240AF87249B3f71BC8E4A2cae074A3E419);
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    WelsentMandateValidator mandate;
    /// The executors registry (its admin a test Passkey).
    WelsentExecutors executors;
    WelsentRecoveryModule recovery;
    WelsentRootValidator root;
    WelsentRegistry registry;
    RecoveryTestToken token;
    /// The shared sponsor in Pimlico's place (it sponsors anyone's operation), and Welsent's own, whose signature fixes
    /// the gas (`_op` uses it; the timelock's unsigned paths accept only it — R3-17).
    RecoveryTestPaymaster paymaster;
    RecoveryTestPaymaster welsentPaymaster;
    address account;
    address executor;
    uint256 executorKey;

    uint256 ownerKey = 0x0A11CE;
    uint256 newOwnerKey = 0x0B0B;
    uint256 recoveryA = 0x0A;
    uint256 recoveryB = 0x0B;
    uint256 recoveryC = 0x0C;
    uint256 stranger = 0x5;

    address recipient = address(uint160(uint256(keccak256("welsent.recovery-test.recipient.v1"))));
    address treasury = address(uint160(uint256(keccak256("welsent.recovery-test.treasury.v1"))));

    function setUp() public virtual {
        vm.createSelectFork(vm.envString("BASE_SEPOLIA_RPC_URL"), FORK_BLOCK);
        vm.etch(address(0x100), address(0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a).code);
        paymaster = new RecoveryTestPaymaster();
        welsentPaymaster = new RecoveryTestPaymaster();
        // The fixture's own assertions come from https://localhost: its accounts pay through the "signing window".
        string[] memory origins = new string[](1);
        origins[0] = "https://localhost";
        (executor, executorKey) = makeAddrAndKey("executor");
        WelsentAdmins.AdminKey[] memory admins = new WelsentAdmins.AdminKey[](1);
        (bytes32 ax, bytes32 ay) = _key(0xAD111);
        admins[0] = WelsentAdmins.AdminKey(ax, ay);
        executors = new WelsentExecutors(address(this), executor, admins);
        mandate = new WelsentMandateValidator(address(paymaster), address(welsentPaymaster), origins, address(0), new uint256[](0), _registries());
        recovery = new WelsentRecoveryModule(address(mandate), 24 hours);
        registry = new WelsentRegistry(address(this), 1 days);
        root = new WelsentRootValidator(address(mandate), address(recovery), address(registry), 24 hours, 1 hours, _caps());
        token = new RecoveryTestToken();
        ENTRY_POINT.depositTo{value: 10 ether}(address(paymaster));
        ENTRY_POINT.depositTo{value: 10 ether}(address(welsentPaymaster));
        account = _createAccount(ownerKey);
        token.mint(account, 1_000e6);
    }

    // ------------------------------------------------------------------ helpers

    /// Base Sepolia (the fork): an operation the account pays itself may cost up to 10 ETH here.
    function _caps() internal pure returns (uint256[] memory caps) {
        caps = new uint256[](1);
        caps[0] = uint256(84532) << 96 | 10 ether;
    }

    function _registries() internal view returns (address[] memory registries) {
        registries = new address[](1);
        registries[0] = address(executors);
    }

    function _key(uint256 key) internal pure returns (bytes32 x, bytes32 y) {
        (uint256 px, uint256 py) = vm.publicKeyP256(key);
        return (bytes32(px), bytes32(py));
    }

    function _authenticatorIdHash(uint256 key) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("credential-", key));
    }

    function _createAccount(uint256 key) internal returns (address) {
        (bytes32 x, bytes32 y) = _key(key);
        bytes[] memory initConfig = new bytes[](1);
        initConfig[0] = abi.encodeCall(
            IKernel.installModule,
            (1, address(mandate), abi.encodePacked(address(0), abi.encode(abi.encode(address(executors), executor, treasury, x, y), bytes(""), abi.encodePacked(bytes4(0xe9ae5c53)))))
        );
        bytes21 rootId = bytes21(abi.encodePacked(bytes1(0x01), address(root)));
        bytes memory validatorData = abi.encode(uint256(x), uint256(y), _authenticatorIdHash(key));
        bytes memory data = abi.encodeCall(IKernel.initialize, (rootId, address(0), validatorData, bytes(""), initConfig));
        return KERNEL_FACTORY.createAccount(data, bytes32(0));
    }

    /// A browser-style WebAuthn assertion of `key` over `challenge`.
    function _assertion(uint256 key, bytes32 challenge)
        internal
        returns (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s)
    {
        authenticatorData = abi.encodePacked(sha256("localhost"), bytes1(0x05), uint32(1));
        clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true),
            '","origin":"https://localhost","crossOrigin":false}'
        );
        (r, s) = vm.signP256(key, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
    }

    function _op(bytes memory callData) internal view returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: account, nonce: ENTRY_POINT.getNonce(account, 0), initCode: "", callData: callData,
            accountGasLimits: bytes32((uint256(3_000_000) << 128) | 1_000_000), preVerificationGas: 100_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | 1 gwei),
            paymasterAndData: abi.encodePacked(address(welsentPaymaster), uint128(200_000), uint128(50_000)),
            signature: ""
        });
    }

    /// A root operation: `key` signs the userOpHash through the WelsentRootValidator (single network).
    function _rootOp(bytes memory callData, uint256 key) internal returns (PackedUserOperation memory op) {
        op = _op(callData);
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s) =
            _assertion(key, ENTRY_POINT.getUserOpHash(op));
        bytes memory passkeySignature = abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s), false);
        op.signature = abi.encode(bytes(""), passkeySignature);
    }

    /// Kernel `execute` of one call to the account itself (how the owner's root operations install and uninstall modules).
    function _self(bytes memory data) internal view returns (bytes memory) {
        return abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(account, uint256(0), data)));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    /// The validator refuses during validation: the EntryPoint reports the revert reason.
    function _rejected(PackedUserOperation memory op, bytes memory reason) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(abi.encodeWithSignature("FailedOpWithRevert(uint256,string,bytes)", 0, "AA23 reverted", reason));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    function _refused(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA24 signature error"));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    function _keys(uint256[] memory privateKeys) internal pure returns (bytes32[2][] memory keys) {
        keys = new bytes32[2][](privateKeys.length);
        for (uint256 i = 0; i < privateKeys.length; i++) {
            (uint256 px, uint256 py) = vm.publicKeyP256(privateKeys[i]);
            keys[i] = [bytes32(px), bytes32(py)];
        }
    }

    function _one(uint256 a) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = a;
    }

    function _two(uint256 a, uint256 b) internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        (list[0], list[1]) = (a, b);
    }

    function _three(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory list) {
        list = new uint256[](3);
        (list[0], list[1], list[2]) = (a, b, c);
    }

    /// The owner installs the recovery module with `threshold` of `keys` (a root operation, through the timelock).
    function _install(uint8 threshold, uint256[] memory keys) internal {
        bytes memory initData = abi.encodePacked(address(0), abi.encode(abi.encode(threshold, _keys(keys)), bytes("")));
        _runRoot(_self(abi.encodeCall(IKernel.installModule, (2, address(recovery), initData))), ownerKey);
        assertEq(recovery.thresholdOf(account), threshold);
    }

    /// What the owner signs for a root operation that waits: `WelsentRootValidator.schedule(keccak256(callData))`.
    function _scheduleCall(bytes memory callData) internal view returns (bytes memory) {
        return abi.encodeCall(
            IKernel.execute, (bytes32(0), abi.encodePacked(address(root), uint256(0), abi.encodeCall(WelsentRootValidator.schedule, (keccak256(callData)))))
        );
    }

    /// `key` signs the schedule of `callData`; 24 hours later the operation runs without a signature.
    function _runRoot(bytes memory callData, uint256 key) internal {
        _handle(_rootOp(_scheduleCall(callData), key));
        vm.warp(block.timestamp + root.DEFAULT_DELAY());
        _handle(_op(callData));
    }

    /// `key` is not the root key: even the schedule of `callData` is refused.
    function _refusedRoot(bytes memory callData, uint256 key) internal {
        _refused(_rootOp(_scheduleCall(callData), key));
    }

    function _request(bytes32 requestId, uint256 newKey) internal view returns (WelsentRecoveryModule.RecoveryRequest memory) {
        (bytes32 x, bytes32 y) = _key(newKey);
        return WelsentRecoveryModule.RecoveryRequest({
            requestId: requestId, newX: x, newY: y, authenticatorIdHash: _authenticatorIdHash(newKey),
            validUntil: uint48(block.timestamp + 7 days)
        });
    }

    /// Approvals of `keys` for `request`, sorted by key id as the module requires.
    function _approvals(WelsentRecoveryModule.RecoveryRequest memory request, uint256[] memory keys)
        internal
        returns (WelsentRecoveryModule.Approval[] memory approvals)
    {
        return _approvalsOver(recovery.recoveryChallenge(account, request), keys);
    }

    /// One Passkey's WebAuthn approval of `challenge`.
    function _approval(uint256 key, bytes32 challenge) internal returns (WelsentRecoveryModule.Approval memory) {
        (bytes32 x, bytes32 y) = _key(key);
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s) = _assertion(key, challenge);
        return WelsentRecoveryModule.Approval({
            x: x, y: y,
            webAuthn: WebAuthn.WebAuthnAuth({
                authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: s
            })
        });
    }

    /// Approvals of `keys` over `challenge`, sorted by key id as the module requires.
    function _approvalsOver(bytes32 challenge, uint256[] memory keys) internal returns (WelsentRecoveryModule.Approval[] memory approvals) {
        approvals = new WelsentRecoveryModule.Approval[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) approvals[i] = _approval(keys[i], challenge);
        for (uint256 i = 1; i < approvals.length; i++) {
            for (uint256 j = i; j > 0 && recovery.keyIdOf(approvals[j - 1].x, approvals[j - 1].y) > recovery.keyIdOf(approvals[j].x, approvals[j].y); j--) {
                (approvals[j - 1], approvals[j]) = (approvals[j], approvals[j - 1]);
            }
        }
    }

    /// A root operation that moves tokens (the owner's own `execute`): proves who the root key is.
    function _transferCallData(uint256 amount) internal view returns (bytes memory) {
        bytes memory transfer = abi.encodeWithSelector(ERC20.transfer.selector, recipient, amount);
        return abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(token), uint256(0), transfer)));
    }

    function _transfer(uint256 key, uint256 amount) internal {
        _runRoot(_transferCallData(amount), key);
    }

    function _transferRefused(uint256 key, uint256 amount) internal {
        _refusedRoot(_transferCallData(amount), key);
    }
}
