// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WelsentMandateValidator, PackedUserOperation} from "../src/WelsentMandateValidator.sol";
import {WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";
import {WelsentRegistry} from "../src/WelsentRegistry.sol";
import {IKernel, KernelFixture} from "./KernelFixture.sol";

/// The next version of the WelsentRootValidator (a move goes only to a higher `VERSION`): one above the current.
contract RootValidatorNext is WelsentRootValidator {
    constructor(address mandate_, address recovery_, address registry_, uint48 delay_, uint48 minDelay_, uint256[] memory caps_)
        WelsentRootValidator(mandate_, recovery_, registry_, delay_, minDelay_, caps_)
    {}

    function VERSION() public pure override returns (uint256) {
        return super.VERSION() + 1;
    }
}

interface IKernelRoot {
    function rootValidator() external view returns (bytes21);
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata additionalContext) external view returns (bool);
}

// The move to a newer version of Welsent's modules: one owner signature, no delay, only to a
// version the registry approved; Kernel's account keeps its address, the new modules copy the account's state.
contract UpgradeTest is KernelFixture {
    WelsentMandateValidator mandate2;
    WelsentRecoveryModule recovery2;
    WelsentRootValidator root2;
    uint256 server = 0x5E7;

    function setUp() public override {
        super.setUp();
        string[] memory origins = new string[](1);
        origins[0] = "https://localhost";
        mandate2 = new WelsentMandateValidator(address(paymaster), address(welsentPaymaster), origins, address(0), new uint256[](0), _registries());
        recovery2 = new WelsentRecoveryModule(address(mandate2), 24 hours);
        root2 = new RootValidatorNext(address(mandate2), address(recovery2), address(registry), 24 hours, 1 hours, _caps());
    }

    /// The account the way an owner leaves it: a second signer (known-only), recovery keys, a longer delay, a recipient paid.
    function _configure() internal {
        (bytes32 sx, bytes32 sy) = _key(server);
        _runRoot(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(mandate), uint256(0), abi.encodeCall(WelsentMandateValidator.addKnownOnlySigner, (sx, sy))))), ownerKey);
        _install(2, _three(recoveryA, recoveryB, recoveryC));
        _handle(_rootOp(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(root), uint256(0), abi.encodeCall(WelsentRootValidator.setDelay, (48 hours))))), ownerKey));
        // A recipient paid through the earlier module (set as a mandate payout's validation would).
        bytes32 slot = keccak256(abi.encode(account, keccak256(abi.encode(recipient, uint256(_knownRecipientSlot())))));
        vm.store(address(mandate), slot, bytes32(uint256(1)));
        assertTrue(mandate.knownRecipient(recipient, account));
    }

    /// `knownRecipient`'s storage slot in WelsentMandateValidator (found once, by probing).
    function _knownRecipientSlot() internal returns (uint256) {
        for (uint256 slot = 0; slot < 20; slot++) {
            address probe = address(0xBEEF);
            bytes32 at = keccak256(abi.encode(address(0xCAFE), keccak256(abi.encode(probe, slot))));
            vm.store(address(mandate), at, bytes32(uint256(1)));
            bool hit = mandate.knownRecipient(probe, address(0xCAFE));
            vm.store(address(mandate), at, bytes32(0));
            if (hit) return slot;
        }
        revert("knownRecipient slot not found");
    }

    function _approve(address version) internal {
        registry.propose(version);
        vm.warp(block.timestamp + 1 days);
    }

    /// The modules' version number, raised with every new set of modules: a move goes only to a higher one, so a new set
    /// that kept the earlier number would be refused by the accounts it is meant for. The tests above use a stand-in.
    function test_thisRoundsVersionNumber() public view {
        assertEq(root.VERSION(), 14);
    }

    /// A 2 of 2 pair moves as it is: both start a recovery on the newer module, either one cancels.
    function test_aTwoOfTwoPairMoves() public {
        _install(2, _two(recoveryA, recoveryB));
        _approve(address(root2));
        _handle(_rootOp(root.upgradeCallData(account, address(root2)), ownerKey));
        assertEq(recovery2.thresholdOf(account), 2);
        assertEq(recovery2.keysOf(account).length, 2);
        (recovery, root, mandate) = (recovery2, root2, mandate2);
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("after-the-move"), newOwnerKey);
        WelsentRecoveryModule.Approval[] memory one = _approvals(request, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
        recovery.initiate(account, request, one);
        recovery.initiate(account, request, _approvals(request, _two(recoveryA, recoveryB)));
        WelsentRecoveryModule.CancelRequest memory cancel =
            WelsentRecoveryModule.CancelRequest({requestId: request.requestId, validUntil: uint48(block.timestamp + 1 days)});
        recovery.cancelRecovery(account, cancel, _approvalsOver(recovery.cancelChallenge(account, cancel), _one(recoveryB)));
        assertEq(recovery.pending(account).readyAt, 0);
    }

    /// R3-21 (EVM2-4): an account whose owner took the mandate module off still moves to a newer version (without it).
    function test_anAccountWithoutTheMandateModuleMoves() public {
        _runRoot(_self(abi.encodeCall(IKernel.uninstallModule, (1, address(mandate), bytes("")))), ownerKey);
        assertFalse(IKernelRoot(account).isModuleInstalled(1, address(mandate), ""));
        _approve(address(root2));
        _handle(_rootOp(root.upgradeCallData(account, address(root2)), ownerKey));
        assertEq(IKernelRoot(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), address(root2))));
        assertFalse(IKernelRoot(account).isModuleInstalled(1, address(mandate2), ""));
    }

    function test_theOwnerMovesToAnApprovedVersionWithOneSignatureAndNoDelay() public {
        _configure();
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey)); // scheduled under the earlier version
        _approve(address(root2));

        _handle(_rootOp(root.upgradeCallData(account, address(root2)), ownerKey));

        // Kernel's root validator and the Welsent modules are the new version's; the earlier ones are gone.
        assertEq(IKernelRoot(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), address(root2))));
        assertFalse(IKernelRoot(account).isModuleInstalled(1, address(root), ""));
        assertFalse(IKernelRoot(account).isModuleInstalled(1, address(mandate), ""));
        assertFalse(IKernelRoot(account).isModuleInstalled(2, address(recovery), ""));
        assertTrue(IKernelRoot(account).isModuleInstalled(1, address(mandate2), ""));
        assertTrue(IKernelRoot(account).isModuleInstalled(2, address(recovery2), ""));
        assertFalse(root.isInitialized(account));
        // Everything the owner set moved with it.
        (uint256 rx, uint256 ry) = root2.webAuthnValidatorStorage(account);
        (bytes32 ox, bytes32 oy) = _key(ownerKey);
        assertEq(bytes32(rx), ox);
        assertEq(bytes32(ry), oy);
        assertEq(root2.delayOf(account), 48 hours);
        assertEq(mandate2.executorOf(account), executor);
        assertEq(mandate2.treasuryOf(account), treasury);
        assertTrue(mandate2.isSigner(account, ox, oy));
        (bytes32 sx, bytes32 sy) = _key(server);
        assertTrue(mandate2.isSigner(account, sx, sy));
        assertTrue(mandate2.knownOnly(mandate2.signerIdOf(sx, sy), account));
        assertTrue(mandate2.isKnownRecipient(recipient, account));
        assertEq(mandate2.predecessorOf(account), address(mandate));
        assertEq(recovery2.thresholdOf(account), 2);
        assertEq(recovery2.keysOf(account).length, 3);
        assertTrue(recovery2.isRecoveryKey(account, _keyX(recoveryB), _keyY(recoveryB)));

        // The owner works on: a new schedule waits the copied 48 hours; what was scheduled under the earlier version does not run.
        root = root2;
        _rejected(_op(transfer), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER_SELECTOR));
        bytes memory later = _transferCallData(2e6);
        _handle(_rootOp(_scheduleCall(later), ownerKey));
        assertEq(root2.readyAtOf(account, keccak256(later)), block.timestamp + 48 hours);
    }

    function test_aVersionNotApprovedYetOrRevokedNeverRuns() public {
        registry.propose(address(root2)); // proposed, not approved yet
        bytes memory move = root.upgradeCallData(account, address(root2));
        _handle(_rootOp(move, ownerKey)); // validation passes; the registry check reverts the execution
        assertEq(IKernelRoot(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), address(root))));
        assertTrue(mandate.isInitialized(account));

        vm.warp(block.timestamp + 1 days);
        registry.cancel(address(root2)); // revoked once approved
        _handle(_rootOp(move, ownerKey));
        assertEq(IKernelRoot(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), address(root))));
    }

    function test_onlyTheExactMoveSkipsTheDelay() public {
        _approve(address(root2));
        bytes memory move = root.upgradeCallData(account, address(root2));
        // Another key cannot sign it.
        _refused(_rootOp(move, stranger));
        // The same batch with anything changed is an ordinary root operation: refused unless scheduled.
        bytes memory tampered = bytes.concat(move, hex"00");
        _rejected(_rootOp(tampered, ownerKey), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(registry), WelsentRegistry.requireApproved.selector));
        // A move to an unknown "version" (any contract posing as one) passes validation and is stopped by the registry.
        WelsentRootValidator fake = new RootValidatorNext(address(mandate2), address(recovery2), address(registry), 24 hours, 1 hours, _caps());
        _handle(_rootOp(root.upgradeCallData(account, address(fake)), ownerKey));
        assertEq(IKernelRoot(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), address(root))));
    }

    /// Only forward: a version that is not newer (the same `VERSION`) is an ordinary root operation, refused unless
    /// scheduled, however approved.
    function test_aMoveGoesOnlyToANewerVersion() public {
        WelsentRootValidator same = new WelsentRootValidator(address(mandate2), address(recovery2), address(registry), 24 hours, 1 hours, _caps());
        _approve(address(same));
        _rejected(
            _rootOp(root.upgradeCallData(account, address(same)), ownerKey),
            abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(registry), WelsentRegistry.requireApproved.selector)
        );
    }

    /// Never while a recovery is pending: a stolen root key would leave the recovery behind in the earlier module.
    function test_noMoveWhileARecoveryIsPending() public {
        _install(1, _one(recoveryA));
        _approve(address(root2));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("upgrade-race"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        _rejected(_rootOp(root.upgradeCallData(account, address(root2)), ownerKey), abi.encodeWithSelector(WelsentRootValidator.RecoveryPending.selector, account));
        assertEq(IKernelRoot(account).rootValidator(), bytes21(abi.encodePacked(bytes1(0x01), address(root))));
    }

    /// The emergency exit address moves with the account to a newer version.
    function test_theExitAddressMovesToTheNewerVersion() public {
        _handle(_rootOp(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(root), uint256(0), abi.encodeCall(WelsentRootValidator.proposeSafeAddress, (address(0x5AFE)))))), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        root.applySafeAddress(account);
        _approve(address(root2));
        _handle(_rootOp(root.upgradeCallData(account, address(root2)), ownerKey));
        assertEq(root2.safeAddressOf(account), address(0x5AFE));
    }

    /// A move takes the registry whose executor is the account's, and that registry's executor.
    function test_theExecutorsRegistryMovesToTheNewerVersion() public {
        _approve(address(root2));
        _handle(_rootOp(root.upgradeCallData(account, address(root2)), ownerKey));
        assertEq(mandate2.executorsOf(account), address(executors));
        assertEq(mandate2.executorOf(account), executor);
        assertEq(mandate2.backupExecutorOf(account), address(0));
    }

    function test_theRegistryApprovesOnlyAfterItsDelayAndChangesOwnerTheSameWay() public {
        vm.prank(address(0xBAD));
        vm.expectRevert(WelsentRegistry.OnlyOwner.selector);
        registry.propose(address(root2));
        registry.propose(address(root2));
        assertFalse(registry.isApproved(address(root2)));
        vm.warp(block.timestamp + 1 days - 1);
        assertFalse(registry.isApproved(address(root2)));
        vm.warp(block.timestamp + 1);
        assertTrue(registry.isApproved(address(root2)));

        address cold = address(0xC01D);
        registry.transferOwnership(cold);
        vm.prank(cold);
        vm.expectRevert(abi.encodeWithSelector(WelsentRegistry.NotDue.selector, block.timestamp + 1 days));
        registry.acceptOwnership();
        vm.warp(block.timestamp + 1 days);
        vm.prank(cold);
        registry.acceptOwnership();
        assertEq(registry.owner(), cold);
    }

    bytes4 constant ERC20_TRANSFER_SELECTOR = 0xa9059cbb;

    function _keyX(uint256 key) internal pure returns (bytes32 x) {
        (x,) = _key(key);
    }

    function _keyY(uint256 key) internal pure returns (bytes32 y) {
        (, y) = _key(key);
    }
}
