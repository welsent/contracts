// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IKernel, KernelFixture} from "./KernelFixture.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";

interface IKernelRootOf {
    function rootValidator() external view returns (bytes21);
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata additionalContext) external view returns (bool);
}

interface IExecutorOf {
    function executorOf(address account) external view returns (address);
    function isSigner(address account, bytes32 x, bytes32 y) external view returns (bool);
}

/// The move of an account on deployed modules (VERSION 10, Base Sepolia) to deployed newer ones (VERSION 11): the earlier
/// WelsentRootValidator's own `upgradeCallData`, one owner signature, against the real WelsentRegistry approval. It checks
/// what UpgradeTest's stand-in versions cannot: that the deployed newer WelsentRootValidator really has a higher VERSION
/// (otherwise the move is refused with MustBeScheduled).
contract UpgradeDeployedTest is KernelFixture {
    address constant MANDATE_V10 = 0x0b617E9E27a2D75Ff8973A529236dbEAc0681Df0;
    address constant RECOVERY_V12 = 0xc359c5103F1bEcd424c7b92fB5ec720137bD33ef;
    address constant ROOT_V10 = 0xe03023CDe2d4F7Ddb04E2409108Ebd6Af07e7356;
    address constant MANDATE_V11 = 0x9360E6918aa1c29a1DBBACAfB92495B4394955B9;
    address constant RECOVERY_V13 = 0xF62995A3581B46467E3d71c037f4572A0B372715;
    address constant ROOT_V11 = 0x42890E1c6409CBc1ECFBab3c66262fDEEAe526D0;
    address constant FORMER_BACKUP = 0x8ad1Df06918E46a88BFA2F88458Fb4795A40f6B7;
    /// The executor the deployed `WelsentExecutors` names: the new module adopts the registry whose executor the account
    /// has (with another executor: `ZeroExecutors`, the move reverts inside the operation).
    address constant DEV_EXECUTOR = 0x926658E28a4dAFb6234880899ba59a791a869665;

    function setUp() public override {
        super.setUp();
        executor = DEV_EXECUTOR;
        account = _createV10Account(ownerKey);
        vm.deal(account, 1 ether);
    }

    function _createV10Account(uint256 key) internal returns (address) {
        (bytes32 x, bytes32 y) = _key(key);
        bytes[] memory initConfig = new bytes[](1);
        initConfig[0] = abi.encodeCall(
            IKernel.installModule,
            (1, MANDATE_V10, abi.encodePacked(address(0), abi.encode(abi.encode(executor, FORMER_BACKUP, treasury, x, y, false), bytes(""), abi.encodePacked(bytes4(0xe9ae5c53)))))
        );
        bytes21 rootId = bytes21(abi.encodePacked(bytes1(0x01), ROOT_V10));
        bytes memory validatorData = abi.encode(uint256(x), uint256(y), _authenticatorIdHash(key));
        bytes memory data = abi.encodeCall(IKernel.initialize, (rootId, address(0), validatorData, bytes(""), initConfig));
        return KERNEL_FACTORY.createAccount(data, bytes32(uint256(31)));
    }

    function test_aDeployedV10AccountMovesToTheDeployedV11WithOneSignature() public {
        assertEq(WelsentRootValidator(ROOT_V11).VERSION(), 11);
        root = WelsentRootValidator(ROOT_V10);
        _handle(_rootOp(WelsentRootValidator(ROOT_V10).upgradeCallData(account, ROOT_V11), ownerKey));

        assertEq(IKernelRootOf(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), ROOT_V11)));
        assertTrue(IKernelRootOf(account).isModuleInstalled(1, MANDATE_V11, ""));
        assertFalse(IKernelRootOf(account).isModuleInstalled(1, MANDATE_V10, ""));
        (bytes32 x, bytes32 y) = _key(ownerKey);
        assertTrue(IExecutorOf(MANDATE_V11).isSigner(account, x, y));
        // The executor moved with the account: the one it was created with.
        assertEq(IExecutorOf(MANDATE_V11).executorOf(account), executor);
    }
}
