// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WelsentMandateValidator, PackedUserOperation} from "../src/WelsentMandateValidator.sol";
import {RecoveryExecution, WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";
import {IKernel, KernelFixture} from "./KernelFixture.sol";
import {Base64} from "solady/utils/Base64.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";

// Fork tests (test/KernelFixture.sol): BASE_SEPOLIA_RPC_URL=... forge test --match-contract RecoveryModuleTest
contract RecoveryModuleTest is KernelFixture {
    // ------------------------------------------------------------------ happy paths

    function test_simpleRecoveryReplacesRootKeyAndMandateSignersAfter24Hours() public {
        _install(1, _one(recoveryA));
        (bytes32 oldX, bytes32 oldY) = _key(ownerKey);
        (bytes32 newX, bytes32 newY) = _key(newOwnerKey);
        assertTrue(mandate.isSigner(account, oldX, oldY));

        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("request-1"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        assertEq(recovery.pending(account).readyAt, block.timestamp + 24 hours);

        // Not before the timelock.
        vm.warp(block.timestamp + 24 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.TimelockNotElapsed.selector, uint48(block.timestamp + 1)));
        recovery.execute(account);

        vm.warp(block.timestamp + 1);
        vm.prank(address(0xD00D)); // anyone may execute
        recovery.execute(account);
        assertEq(recovery.pending(account).readyAt, 0);

        // The new Passkey is the root key and the only mandate signer; the old one is neither.
        _transfer(newOwnerKey, 1e6);
        assertEq(token.balanceOf(recipient), 1e6);
        _transferRefused(ownerKey, 1e6);
        assertTrue(mandate.isSigner(account, newX, newY));
        assertFalse(mandate.isSigner(account, oldX, oldY));
        assertEq(mandate.executorOf(account), executor);
        assertEq(mandate.treasuryOf(account), treasury); // the treasury stays through recovery
        // Recovery keys stay as they were.
        assertTrue(recovery.isRecoveryKey(account, _keysOf(recoveryA)[0], _keysOf(recoveryA)[1]));
    }

    /// (audit/INTERNAL_REVIEW.md RM-2) The owner took Welsent's mandate module off the account (their right in a
    /// non-custodial wallet — e.g. leaving Welsent), then lost the root Passkey. Recovery must still hand the account to
    /// the new Passkey: it does not depend on the mandate module being there.
    function test_recoveryWorksAfterTheMandateModuleWasUninstalled() public {
        _install(1, _one(recoveryA));
        _runRoot(_self(abi.encodeCall(IKernel.uninstallModule, (1, address(mandate), bytes("")))), ownerKey);
        assertEq(mandate.executorOf(account), address(0));

        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("after-uninstall"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);

        _transfer(newOwnerKey, 1e6);
        assertEq(token.balanceOf(recipient), 1e6);
        _transferRefused(ownerKey, 1e6);
        assertEq(mandate.executorOf(account), address(0)); // the module stays off: recovery does not bring it back
    }

    /// While the owner still has the root key, one root operation (through the root timelock) hands it to a new
    /// Passkey: the new key added as a signer, the root validator re-installed with it, the old signer removed; no
    /// recovery module involved.
    function test_ownerHandsTheRootKeyToANewPasskeyByARootOperation() public {
        (bytes32 oldX, bytes32 oldY) = _key(ownerKey);
        (bytes32 newX, bytes32 newY) = _key(newOwnerKey);
        RecoveryExecution[] memory calls = new RecoveryExecution[](4);
        calls[0] = RecoveryExecution(address(mandate), 0, abi.encodeCall(WelsentMandateValidator.addSigner, (newX, newY)));
        calls[1] = RecoveryExecution(address(root), 0, abi.encodeWithSignature("onUninstall(bytes)", bytes("")));
        calls[2] = RecoveryExecution(
            address(root), 0, abi.encodeWithSignature("onInstall(bytes)", abi.encode(uint256(newX), uint256(newY), _authenticatorIdHash(newOwnerKey)))
        );
        calls[3] = RecoveryExecution(address(mandate), 0, abi.encodeCall(WelsentMandateValidator.removeSigner, (mandate.signerIdOf(oldX, oldY))));
        bytes memory callData = abi.encodeCall(IKernel.execute, (bytes32(uint256(1) << 248), abi.encode(calls)));
        // Only the current root key can do it (through the 24-hour timelock).
        _refusedRoot(callData, newOwnerKey);
        _runRoot(callData, ownerKey);

        // The new Passkey is the root key and a mandate signer; the old one is neither, the executor stays.
        _transfer(newOwnerKey, 1e6);
        assertEq(token.balanceOf(recipient), 1e6);
        _transferRefused(ownerKey, 1e6);
        assertTrue(mandate.isSigner(account, newX, newY));
        assertFalse(mandate.isSigner(account, oldX, oldY));
        assertEq(mandate.executorOf(account), executor);
    }

    function test_twoOfThreeNeedsTwoDistinctRecoveryKeys() public {
        _install(2, _three(recoveryA, recoveryB, recoveryC));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("request-2"), newOwnerKey);

        WelsentRecoveryModule.Approval[] memory onlyB = _approvals(request, _one(recoveryB));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
        recovery.initiate(account, request, onlyB);

        // A non-recovery key does not count.
        uint256[] memory withStranger = new uint256[](2);
        (withStranger[0], withStranger[1]) = (recoveryB, stranger);
        WelsentRecoveryModule.Approval[] memory strangerApprovals = _approvals(request, withStranger);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
        recovery.initiate(account, request, strangerApprovals);

        // The same key twice is refused.
        WelsentRecoveryModule.Approval[] memory one = _approvals(request, _one(recoveryB));
        WelsentRecoveryModule.Approval[] memory twice = new WelsentRecoveryModule.Approval[](2);
        (twice[0], twice[1]) = (one[0], one[0]);
        bytes32 duplicate = recovery.keyIdOf(one[0].x, one[0].y);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.DuplicateKey.selector, duplicate));
        recovery.initiate(account, request, twice);

        uint256[] memory two = new uint256[](2);
        (two[0], two[1]) = (recoveryC, recoveryA);
        recovery.initiate(account, request, _approvals(request, two));
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);
        _transfer(newOwnerKey, 1e6);
    }

    // ------------------------------------------------------------------ recovery ranks above root

    function _cancelRequest(bytes32 requestId) internal view returns (WelsentRecoveryModule.CancelRequest memory) {
        return WelsentRecoveryModule.CancelRequest({requestId: requestId, validUntil: uint48(block.timestamp + 1 days)});
    }

    function _resolveRequest(bytes32 requestId, uint256 newRoot, uint8 threshold, bytes32[2][] memory keys)
        internal
        view
        returns (WelsentRecoveryModule.ResolveRequest memory request)
    {
        request.requestId = requestId;
        if (newRoot != 0) {
            (request.newX, request.newY) = _key(newRoot);
            request.authenticatorIdHash = _authenticatorIdHash(newRoot);
        }
        request.threshold = threshold;
        if (threshold != 0) request.keysHash = keccak256(abi.encode(keys));
        request.validUntil = uint48(block.timestamp + 1 days);
    }

    /// The root key cannot stop a recovery (a thief with a copy of it would veto every recovery); while it is
    /// pending the root key cannot even schedule. The recovery keys cancel it; payouts resume.
    function test_onlyTheRecoveryKeysCancelARecovery() public {
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("request-3"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        assertTrue(mandate.frozenOf(account));

        // The root key: no plan, no change of the recovery keys (refused before anything is scheduled).
        bytes memory setKeys = abi.encodeCall(WelsentRecoveryModule.setRecoveryKeys, (1, _keys(_one(recoveryB))));
        _rejected(
            _rootOp(_scheduleCall(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(recovery), uint256(0), setKeys)))), ownerKey),
            abi.encodeWithSelector(WelsentRootValidator.RecoveryPending.selector, account)
        );

        // Another key's approvals do not cancel it.
        WelsentRecoveryModule.CancelRequest memory cancel = _cancelRequest(request.requestId);
        WelsentRecoveryModule.Approval[] memory wrong = _approvalsOver(recovery.cancelChallenge(account, cancel), _one(recoveryB));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
        recovery.cancelRecovery(account, cancel, wrong);
        // A recovery approval is not a cancellation (its own domain).
        WelsentRecoveryModule.Approval[] memory recoveryApproval = _approvals(request, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
        recovery.cancelRecovery(account, cancel, recoveryApproval);

        vm.prank(address(0xD00D)); // anyone may submit
        recovery.cancelRecovery(account, cancel, _approvalsOver(recovery.cancelChallenge(account, cancel), _one(recoveryA)));
        assertEq(recovery.pending(account).readyAt, 0);
        assertFalse(mandate.frozenOf(account));

        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NoPendingRecovery.selector, account));
        recovery.execute(account);
        // The same approvals can never start it again.
        WelsentRecoveryModule.Approval[] memory again = _approvals(request, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.RequestAlreadyUsed.selector, request.requestId));
        recovery.initiate(account, request, again);
        _transfer(ownerKey, 1e6); // the owner is still the owner
    }

    /// A recovery's re-install keeps the executors registry and the executor.
    function test_aRecoveryKeepsTheExecutorsRegistry() public {
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("executors"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);
        assertEq(mandate.executorOf(account), executor);
        assertEq(mandate.executorsOf(account), address(executors));
    }

    /// The owner changes the recovery keys through the timelock; the old keys stop counting.
    function test_changingRecoveryKeysRetiresTheOldOnes() public {
        _install(1, _one(recoveryA));
        bytes memory setKeys = abi.encodeCall(WelsentRecoveryModule.setRecoveryKeys, (2, _keys(_three(recoveryA, recoveryB, recoveryC))));
        _runRoot(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(recovery), uint256(0), setKeys))), ownerKey);
        assertEq(recovery.thresholdOf(account), 2);

        setKeys = abi.encodeCall(WelsentRecoveryModule.setRecoveryKeys, (1, _keys(_one(recoveryB))));
        _runRoot(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(recovery), uint256(0), setKeys))), ownerKey);
        WelsentRecoveryModule.RecoveryRequest memory next = _request(keccak256("request-5"), newOwnerKey);
        WelsentRecoveryModule.Approval[] memory oldKey = _approvals(next, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
        recovery.initiate(account, next, oldKey);
        recovery.initiate(account, next, _approvals(next, _one(recoveryB)));
    }

    /// 2 of 3: any two of the three cancel (not necessarily those that started it); one alone does not.
    function test_twoOfThreeCancelNeedsAnyTwo() public {
        _install(2, _three(recoveryA, recoveryB, recoveryC));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("two-cancel"), newOwnerKey);
        uint256[] memory starters = new uint256[](2);
        (starters[0], starters[1]) = (recoveryA, recoveryB);
        recovery.initiate(account, request, _approvals(request, starters));

        WelsentRecoveryModule.CancelRequest memory cancel = _cancelRequest(request.requestId);
        bytes32 challenge = recovery.cancelChallenge(account, cancel);
        WelsentRecoveryModule.Approval[] memory one = _approvalsOver(challenge, _one(recoveryC));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
        recovery.cancelRecovery(account, cancel, one);
        uint256[] memory others = new uint256[](2);
        (others[0], others[1]) = (recoveryC, recoveryB);
        recovery.cancelRecovery(account, cancel, _approvalsOver(challenge, others));
        assertEq(recovery.pending(account).readyAt, 0);
    }

    /// 2 of 2 (two servers): both start a recovery — one, one twice, or one with a stranger do not.
    function test_twoOfTwoStartsWithBothKeysOnly() public {
        _install(2, _two(recoveryA, recoveryB));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("both-start"), newOwnerKey);
        for (uint256 i = 0; i < 2; i++) {
            uint256 key = i == 0 ? recoveryA : recoveryB;
            WelsentRecoveryModule.Approval[] memory one = _approvals(request, _one(key));
            vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
            recovery.initiate(account, request, one);
            WelsentRecoveryModule.Approval[] memory withStranger = _approvals(request, _two(key, stranger));
            vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
            recovery.initiate(account, request, withStranger);
            WelsentRecoveryModule.Approval[] memory withRoot = _approvals(request, _two(key, ownerKey));
            vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
            recovery.initiate(account, request, withRoot);
            WelsentRecoveryModule.Approval[] memory twice = new WelsentRecoveryModule.Approval[](2);
            (twice[0], twice[1]) = (one[0], one[0]);
            bytes32 duplicate = recovery.keyIdOf(one[0].x, one[0].y);
            vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.DuplicateKey.selector, duplicate));
            recovery.initiate(account, request, twice);
        }
        recovery.initiate(account, request, _approvals(request, _two(recoveryA, recoveryB)));
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);
        _transfer(newOwnerKey, 1e6);
        _transferRefused(ownerKey, 1e6);
        // The keys stay: the next recovery takes both again.
        assertEq(recovery.thresholdOf(account), 2);
        assertEq(recovery.keysOf(account).length, 2);
    }

    /// 2 of 2: either key alone cancels; a stranger and the root key do not. The root key's plans stay void.
    function test_twoOfTwoEitherKeyCancels() public {
        _install(1, _one(recoveryC));
        // One key twice is no pair.
        bytes32 idA = recovery.keyIdOf(_keysOf(recoveryA)[0], _keysOf(recoveryA)[1]);
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.DuplicateKey.selector, idA));
        recovery.setRecoveryKeys(2, _keys(_two(recoveryA, recoveryA)));
        _runRoot(
            abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(recovery), uint256(0), abi.encodeCall(WelsentRecoveryModule.setRecoveryKeys, (2, _keys(_two(recoveryA, recoveryB))))))),
            ownerKey
        );
        for (uint256 i = 0; i < 2; i++) {
            WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256(abi.encode("either-cancels", i)), newOwnerKey);
            recovery.initiate(account, request, _approvals(request, _two(recoveryA, recoveryB)));
            assertTrue(mandate.frozenOf(account));
            WelsentRecoveryModule.CancelRequest memory cancel = _cancelRequest(request.requestId);
            bytes32 challenge = recovery.cancelChallenge(account, cancel);
            uint256[3] memory others = [stranger, ownerKey, recoveryC];
            for (uint256 j = 0; j < 3; j++) {
                WelsentRecoveryModule.Approval[] memory other = _approvalsOver(challenge, _one(others[j]));
                vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
                recovery.cancelRecovery(account, cancel, other);
            }
            vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
            recovery.cancelRecovery(account, cancel, new WelsentRecoveryModule.Approval[](0));
            recovery.cancelRecovery(account, cancel, _approvalsOver(challenge, _one(i == 0 ? recoveryA : recoveryB)));
            assertEq(recovery.pending(account).readyAt, 0);
            assertFalse(mandate.frozenOf(account));
        }
    }

    /// The keys of two servers set by an operation the owner signed long before (one network — no expiry): run three
    /// years later, then the two recover an owner who lost the Passkey.
    function test_keysSignedLongAgoRecoverTheAccount() public {
        bytes memory install = _self(
            abi.encodeCall(
                IKernel.installModule,
                (2, address(recovery), abi.encodePacked(address(0), abi.encode(abi.encode(uint8(2), _keys(_two(recoveryA, recoveryB))), bytes(""))))
            )
        );
        PackedUserOperation memory saved = _rootOp(_scheduleCall(install), ownerKey);
        vm.warp(block.timestamp + 3 * 365 days);
        _handle(saved);
        vm.warp(block.timestamp + 24 hours);
        _handle(_op(install));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("long-ago"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _two(recoveryA, recoveryB)));
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);
        _transfer(newOwnerKey, 1e6);
        _transferRefused(ownerKey, 1e6);
    }

    /// `resolve` under 2 of 2 takes both keys and the root key, and sets 2 of 2 from another policy.
    function test_resolveWithTwoOfTwo() public {
        _install(1, _one(recoveryC));
        bytes32[2][] memory pair = _keys(_two(recoveryA, recoveryB));
        WelsentRecoveryModule.ResolveRequest memory toPair = _resolveRequest(keccak256("to-pair"), 0, 2, pair);
        bytes32 challenge = recovery.resolveChallenge(account, toPair);
        recovery.resolve(account, toPair, pair, _approval(ownerKey, challenge), _approvalsOver(challenge, _one(recoveryC)));
        assertEq(recovery.keysOf(account).length, 2);

        bytes32[2][] memory own = _keys(_one(recoveryC));
        WelsentRecoveryModule.ResolveRequest memory leave = _resolveRequest(keccak256("leave"), newOwnerKey, 1, own);
        challenge = recovery.resolveChallenge(account, leave);
        WelsentRecoveryModule.Approval memory rootApproval = _approval(ownerKey, challenge);
        for (uint256 i = 0; i < 2; i++) {
            WelsentRecoveryModule.Approval[] memory one = _approvalsOver(challenge, _one(i == 0 ? recoveryA : recoveryB));
            vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 1, 2));
            recovery.resolve(account, leave, own, rootApproval, one);
        }
        recovery.resolve(account, leave, own, rootApproval, _approvalsOver(challenge, _two(recoveryA, recoveryB)));
        _transfer(newOwnerKey, 1e6);
        assertEq(recovery.thresholdOf(account), 1);
        (bytes32 ax, bytes32 ay) = _key(recoveryA);
        assertFalse(recovery.isRecoveryKey(account, ax, ay));
    }

    /// A pending request is never replaced (two holders of one recovery key would restart each other's timelock forever).
    function test_aPendingRequestIsNeverReplaced() public {
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory first = _request(keccak256("request-6"), stranger);
        recovery.initiate(account, first, _approvals(first, _one(recoveryA)));
        vm.warp(block.timestamp + 20 hours);
        WelsentRecoveryModule.RecoveryRequest memory second = _request(keccak256("request-7"), newOwnerKey);
        WelsentRecoveryModule.Approval[] memory approvals = _approvals(second, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.RecoveryPending.selector, account));
        recovery.initiate(account, second, approvals);
        assertEq(recovery.pending(account).requestId, first.requestId);
    }

    /// Starting a recovery voids what the root key scheduled and stops payouts at once — even if it is cancelled later,
    /// the plans stay void.
    function test_startingARecoveryVoidsThePlansAndFreezesPayouts() public {
        _install(1, _one(recoveryA));
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("freeze"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        assertEq(root.readyAtOf(account, keccak256(transfer)), 0);
        assertTrue(mandate.frozenOf(account));

        WelsentRecoveryModule.CancelRequest memory cancel = _cancelRequest(request.requestId);
        recovery.cancelRecovery(account, cancel, _approvalsOver(recovery.cancelChallenge(account, cancel), _one(recoveryA)));
        vm.warp(block.timestamp + 24 hours);
        assertEq(root.readyAtOf(account, keccak256(transfer)), 0);
        _rejected(_op(transfer), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), bytes4(0xa9059cbb)));
        assertEq(token.balanceOf(recipient), 0);
    }

    /// The root key and the recovery keys together decide at once: a stolen root key (a copy) is replaced without the
    /// 24 hours, the pending recovery is cancelled, payouts resume; the old root key and old recovery keys are gone.
    function test_rootAndRecoveryKeysTogetherDecideAtOnce() public {
        _install(1, _one(recoveryA));
        // The thief (a copy of recoveryA) started a recovery to its own key.
        WelsentRecoveryModule.RecoveryRequest memory hostile = _request(keccak256("hostile"), stranger);
        recovery.initiate(account, hostile, _approvals(hostile, _one(recoveryA)));

        bytes32[2][] memory keys = _keys(_one(recoveryB));
        WelsentRecoveryModule.ResolveRequest memory request = _resolveRequest(keccak256("resolve"), newOwnerKey, 1, keys);
        bytes32 challenge = recovery.resolveChallenge(account, request);
        vm.prank(address(0xD00D)); // anyone may submit
        recovery.resolve(account, request, keys, _approval(ownerKey, challenge), _approvalsOver(challenge, _one(recoveryA)));

        assertEq(recovery.pending(account).readyAt, 0);
        assertFalse(mandate.frozenOf(account));
        _transfer(newOwnerKey, 1e6);
        assertEq(token.balanceOf(recipient), 1e6);
        _transferRefused(ownerKey, 1e6);
        (bytes32 ax, bytes32 ay) = _key(recoveryA);
        (bytes32 bx, bytes32 by) = _key(recoveryB);
        assertFalse(recovery.isRecoveryKey(account, ax, ay));
        assertTrue(recovery.isRecoveryKey(account, bx, by));
        // Once.
        WelsentRecoveryModule.Approval memory rootAgain = _approval(newOwnerKey, challenge);
        WelsentRecoveryModule.Approval[] memory keysAgain = _approvalsOver(challenge, _one(recoveryB));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.RequestAlreadyUsed.selector, request.requestId));
        recovery.resolve(account, request, keys, rootAgain, keysAgain);
    }

    /// Only new recovery keys (the root key stays): what the root key scheduled is void too.
    function test_resolveReplacesOnlyTheRecoveryKeys() public {
        _install(1, _one(recoveryA));
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        bytes32[2][] memory keys = _keys(_three(recoveryA, recoveryB, recoveryC));
        WelsentRecoveryModule.ResolveRequest memory request = _resolveRequest(keccak256("keys-only"), 0, 2, keys);
        bytes32 challenge = recovery.resolveChallenge(account, request);
        recovery.resolve(account, request, keys, _approval(ownerKey, challenge), _approvalsOver(challenge, _one(recoveryA)));
        assertEq(recovery.thresholdOf(account), 2);
        assertEq(root.readyAtOf(account, keccak256(transfer)), 0);
        _transfer(ownerKey, 1e6); // the root key stays
    }

    /// `resolve` takes effect at once, so it is never blind (audit/INTERNAL_REVIEW.md R3-9): the root key's approval must come
    /// from Welsent's signing window, and no recovery key may be the root key, a mandate signer or the new root key — a
    /// recovery key that is also the root key made one blind signature both sides of `resolve`.
    function test_resolveIsNeverBlind() public {
        _install(1, _one(recoveryA));
        bytes32[2][] memory keys = _keys(_one(recoveryB));
        WelsentRecoveryModule.ResolveRequest memory request = _resolveRequest(keccak256("blind"), newOwnerKey, 1, keys);
        bytes32 challenge = recovery.resolveChallenge(account, request);
        WelsentRecoveryModule.Approval[] memory approvals = _approvalsOver(challenge, _one(recoveryA));
        WelsentRecoveryModule.Approval memory tampered = _foreignApproval(ownerKey, challenge);
        vm.expectRevert(WelsentRecoveryModule.NotInSigningWindow.selector);
        recovery.resolve(account, request, keys, tampered, approvals);
        // Signed in the window: it applies.
        recovery.resolve(account, request, keys, _approval(ownerKey, challenge), approvals);
        assertEq(recovery.thresholdOf(account), 1);
    }

    /// No recovery key may be the root key, a mandate signer or the root key a `resolve` installs (R3-9).
    function test_aRecoveryKeyHoldsNoOtherRole() public {
        _install(1, _one(recoveryA));
        bytes32[2][] memory rootAsKey = _keys(_one(ownerKey));
        bytes32 rootKeyId = recovery.keyIdOf(rootAsKey[0][0], rootAsKey[0][1]);
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.KeyHoldsAnotherRole.selector, rootKeyId));
        recovery.setRecoveryKeys(1, rootAsKey);
        bytes32[2][] memory heirAsKey = _keys(_one(newOwnerKey));
        WelsentRecoveryModule.ResolveRequest memory toHeir = _resolveRequest(keccak256("heir-as-key"), newOwnerKey, 1, heirAsKey);
        bytes32 heirChallenge = recovery.resolveChallenge(account, toHeir);
        WelsentRecoveryModule.Approval memory ownerRoot = _approval(ownerKey, heirChallenge);
        WelsentRecoveryModule.Approval[] memory heirApprovals = _approvalsOver(heirChallenge, _one(recoveryA));
        bytes32 heirKeyId = recovery.keyIdOf(heirAsKey[0][0], heirAsKey[0][1]);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.KeyHoldsAnotherRole.selector, heirKeyId));
        recovery.resolve(account, toHeir, heirAsKey, ownerRoot, heirApprovals);
    }

    /// R3-18 (EVM2-3): a recovery key never becomes the root key — not by a recovery onto it, not by a resolve that keeps
    /// the recovery keys, not by the owner's own key change — and a root key that is one never counts as both sides.
    function test_aRecoveryKeyNeverBecomesTheRootKey() public {
        _install(1, _one(recoveryA));
        (bytes32 ax, bytes32 ay) = _key(recoveryA);
        bytes32 aId = recovery.keyIdOf(ax, ay);
        WelsentRecoveryModule.RecoveryRequest memory ontoA = _request(keccak256("onto-a"), recoveryA);
        WelsentRecoveryModule.Approval[] memory approvals = _approvals(ontoA, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.KeyHoldsAnotherRole.selector, aId));
        recovery.initiate(account, ontoA, approvals);

        WelsentRecoveryModule.ResolveRequest memory resolveOntoA = _resolveRequest(keccak256("resolve-onto-a"), recoveryA, 0, new bytes32[2][](0));
        bytes32 challenge = recovery.resolveChallenge(account, resolveOntoA);
        WelsentRecoveryModule.Approval memory rootApproval = _approval(ownerKey, challenge);
        WelsentRecoveryModule.Approval[] memory keyApprovals = _approvalsOver(challenge, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.KeyHoldsAnotherRole.selector, aId));
        recovery.resolve(account, resolveOntoA, new bytes32[2][](0), rootApproval, keyApprovals);

        // The owner's own key change (the root validator re-installed with the new key) refuses a recovery key.
        vm.startPrank(account);
        root.onUninstall("");
        vm.expectRevert(WelsentRootValidator.KeyIsARecoveryKey.selector);
        root.onInstall(abi.encode(uint256(ax), uint256(ay), bytes32(0)));
        vm.stopPrank();
    }

    /// An assertion made on a page that is not the signing window.
    function _foreignApproval(uint256 key, bytes32 challenge) internal returns (WelsentRecoveryModule.Approval memory approval) {
        approval = _approval(key, challenge);
        bytes memory authenticatorData = abi.encodePacked(sha256("localhost"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true),
            '","origin":"https://app.tampered.example","crossOrigin":false}'
        );
        (bytes32 r, bytes32 s_) = vm.signP256(key, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(s_) > P256_N / 2) s_ = bytes32(P256_N - uint256(s_));
        approval.webAuthn = WebAuthn.WebAuthnAuth(authenticatorData, clientDataJSON, 23, 1, r, s_);
    }

    /// One kind of key alone never resolves: not the root key with another key's approvals, not the recovery keys with
    /// a stranger as "root", not keys that differ from the signed ones.
    function test_resolveNeedsBothKinds() public {
        _install(1, _one(recoveryA));
        bytes32[2][] memory keys = _keys(_one(recoveryB));
        WelsentRecoveryModule.ResolveRequest memory request = _resolveRequest(keccak256("both"), newOwnerKey, 1, keys);
        bytes32 challenge = recovery.resolveChallenge(account, request);

        WelsentRecoveryModule.Approval memory strangerRoot = _approval(stranger, challenge);
        WelsentRecoveryModule.Approval[] memory approvals = _approvalsOver(challenge, _one(recoveryA));
        vm.expectRevert(WelsentRecoveryModule.NotTheRootKey.selector);
        recovery.resolve(account, request, keys, strangerRoot, approvals);

        WelsentRecoveryModule.Approval memory ownerRoot = _approval(ownerKey, challenge);
        WelsentRecoveryModule.Approval[] memory wrongKeys = _approvalsOver(challenge, _one(recoveryC));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
        recovery.resolve(account, request, keys, ownerRoot, wrongKeys);

        bytes32[2][] memory other = _keys(_one(recoveryC));
        vm.expectRevert(WelsentRecoveryModule.KeysMismatch.selector);
        recovery.resolve(account, request, other, ownerRoot, approvals);

        // The root key's approval over another challenge (e.g. a recovery) does not count.
        WelsentRecoveryModule.Approval memory elsewhere = _approval(ownerKey, keccak256("another challenge"));
        vm.expectRevert(WelsentRecoveryModule.NotTheRootKey.selector);
        recovery.resolve(account, request, keys, elsewhere, approvals);
    }

    // ------------------------------------------------------------------ refusals

    function test_approvalIsBoundToAccountRequestAndExpiry() public {
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("request-8"), newOwnerKey);
        WelsentRecoveryModule.Approval[] memory approvals = _approvals(request, _one(recoveryA));

        WelsentRecoveryModule.RecoveryRequest memory otherOwner = _request(keccak256("request-8"), stranger);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotEnoughApprovals.selector, 0, 1));
        recovery.initiate(account, otherOwner, approvals);

        vm.warp(request.validUntil + 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.RequestExpired.selector, request.requestId));
        recovery.initiate(account, request, approvals);
    }

    function test_onlyTheAccountAdministersAndPoliciesAreFixed() public {
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotInitialized.selector, address(this)));
        recovery.setRecoveryKeys(1, _keys(_one(recoveryA)));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.InvalidPolicy.selector, 1, 3));
        recovery.onInstall(abi.encode(uint8(1), _keys(_three(recoveryA, recoveryB, recoveryC))));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.InvalidPolicy.selector, 1, 2));
        recovery.onInstall(abi.encode(uint8(1), _keys(_two(recoveryA, recoveryB))));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.InvalidPolicy.selector, 2, 1));
        recovery.onInstall(abi.encode(uint8(2), _keys(_one(recoveryA))));
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.InvalidPolicy.selector, 3, 3));
        recovery.onInstall(abi.encode(uint8(3), _keys(_three(recoveryA, recoveryB, recoveryC))));
        uint256[] memory four = new uint256[](4);
        (four[0], four[1], four[2], four[3]) = (recoveryA, recoveryB, recoveryC, stranger);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.InvalidPolicy.selector, 2, 4));
        recovery.onInstall(abi.encode(uint8(2), _keys(four)));

        // Without the module installed nothing can be initiated.
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("request-9"), newOwnerKey);
        vm.expectRevert(abi.encodeWithSelector(WelsentRecoveryModule.NotInitialized.selector, account));
        recovery.initiate(account, request, new WelsentRecoveryModule.Approval[](0));
    }

    /// The challenge's encoding is pinned: the off-chain encoding (signing/src/recovery.ts) must compute the same value.
    function test_challengeEncodingIsPinned() public {
        WelsentRecoveryModule pinned = new WelsentRecoveryModule(address(mandate), 24 hours);
        vm.etch(0xd30aA8185d73Bdf1F6030f7c05E9643e408fB95b, address(pinned).code);
        WelsentRecoveryModule.RecoveryRequest memory request = WelsentRecoveryModule.RecoveryRequest({
            requestId: bytes32(uint256(0xaa) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            newX: bytes32(uint256(0x01) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            newY: bytes32(uint256(0x02) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            authenticatorIdHash: bytes32(uint256(0x03) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            validUntil: 1_800_000_000
        });
        assertEq(
            WelsentRecoveryModule(0xd30aA8185d73Bdf1F6030f7c05E9643e408fB95b).recoveryChallenge(0x1111111111111111111111111111111111111111, request),
            0xfb1e6994cdd3b0002669645f1a24495880ac6c5376f8d59dfc3955922da3bc5d
        );
    }

    function _keysOf(uint256 key) internal view returns (bytes32[2] memory pair) {
        (bytes32 x, bytes32 y) = _key(key);
        pair = [x, y];
    }
}
