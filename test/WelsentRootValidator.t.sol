// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Base64} from "solady/utils/Base64.sol";
import {SignatureCheckerLib} from "solady/utils/SignatureCheckerLib.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";
import {WelsentMandateValidator, PackedUserOperation} from "../src/WelsentMandateValidator.sol";
import {RecoveryExecution, WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";
import {IKernel, KernelFixture, RecoveryTestPaymaster} from "./KernelFixture.sol";

/// A module nobody vetted: as a validator it accepts any signature, as an executor it can run anything as the account.
contract ForeignModule {
    function onInstall(bytes calldata) external payable {}
    function onUninstall(bytes calldata) external payable {}
    function isModuleType(uint256) external pure returns (bool) { return true; }
    function isInitialized(address) external pure returns (bool) { return true; }
    function validateUserOp(PackedUserOperation calldata, bytes32) external payable returns (uint256) { return 0; }
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) { return 0x1626ba7e; }
    function preCheck(address, uint256, bytes calldata) external payable returns (bytes memory) { return ""; }
    function postCheck(bytes calldata) external payable {}
}

interface IKernelAdmin {
    function upgradeTo(address implementation) external payable;
    function changeRootValidator(bytes21 rootValidator, address hook, bytes calldata validatorData, bytes calldata hookData) external payable;
    function invalidateNonce(uint32 nonce) external payable;
    function currentNonce() external view returns (uint32);
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata context) external view returns (bool);
}

// (audit/INTERNAL_REVIEW.md RM-1, X-1) A root signature — even one a compromised front-end tricked the owner into —
// can install only Welsent's modules, never other code (Kernel's enable mode is closed), and takes effect only 24 hours
// later, cancellable, unless it is itself a cancellation.
//   BASE_SEPOLIA_RPC_URL=... forge test --match-contract RootValidatorTest
contract RootValidatorTest is KernelFixture {
    bytes4 constant ERC20_TRANSFER = 0xa9059cbb;
    ForeignModule foreign;

    function setUp() public override {
        super.setUp();
        foreign = new ForeignModule();
    }

    /// Outside the EntryPoint-enforced window of a scheduled operation.
    function _notDue(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA22 expired or not due"));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    /// The owner can schedule anything (only a hash is signed); when it is due, the whitelist refuses it.
    function _refusedWhenDue(bytes memory callData, bytes memory reason) internal {
        // Signed directly it is refused: it is not a cancellation.
        _rejected(_rootOp(callData, ownerKey), _mustBeScheduled(callData));
        _handle(_rootOp(_scheduleCall(callData), ownerKey));
        vm.warp(block.timestamp + root.DEFAULT_DELAY());
        _rejected(_op(callData), reason);
    }

    /// The `MustBeScheduled` reason of a signed `callData` (its first call; a non-`execute` callData is refused before).
    function _mustBeScheduled(bytes memory callData) internal view returns (bytes memory) {
        if (bytes4(callData) != IKernel.execute.selector) {
            return abi.encodeWithSelector(WelsentRootValidator.CallNotAllowed.selector, bytes4(callData));
        }
        (bytes32 mode, bytes memory execution) = abi.decode(_slice(callData, 4), (bytes32, bytes));
        if (mode != bytes32(0) && mode != bytes32(uint256(1) << 248)) return abi.encodeWithSelector(WelsentRootValidator.ExecModeNotAllowed.selector, mode);
        address target;
        bytes memory data;
        if (mode == bytes32(0)) {
            assembly { target := shr(96, mload(add(execution, 32))) }
            data = _slice(execution, 52);
        } else {
            RecoveryExecution[] memory calls = abi.decode(execution, (RecoveryExecution[]));
            (target, data) = (calls[0].target, calls[0].callData);
        }
        return abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, target, bytes4(data));
    }

    function _slice(bytes memory data, uint256 from) internal pure returns (bytes memory out) {
        out = new bytes(data.length - from);
        for (uint256 i = 0; i < out.length; i++) out[i] = data[from + i];
    }

    function _installData(address hook) internal pure returns (bytes memory) {
        return abi.encodePacked(hook, abi.encode(bytes(""), bytes(""), bytes("")));
    }

    function _execute(address target, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(target, uint256(0), data)));
    }

    // ------------------------------------------------------------------ what passes

    function test_ownerTransfersAndManagesWelsentModulesThroughTheTimelock() public {
        _transfer(ownerKey, 1e6);
        assertEq(token.balanceOf(recipient), 1e6);
        _install(1, _one(recoveryA));
        _runRoot(_self(abi.encodeCall(IKernel.uninstallModule, (2, address(recovery), bytes("")))), ownerKey);
        assertEq(recovery.thresholdOf(account), 0);
        _runRoot(_self(abi.encodeCall(IKernel.uninstallModule, (1, address(mandate), bytes("")))), ownerKey);
        assertEq(mandate.executorOf(account), address(0));
        (bytes32 x, bytes32 y) = _key(ownerKey);
        bytes memory reinstall = abi.encodePacked(address(0), abi.encode(abi.encode(address(executors), executor, treasury, x, y), bytes(""), abi.encodePacked(bytes4(0xe9ae5c53))));
        _runRoot(_self(abi.encodeCall(IKernel.installModule, (1, address(mandate), reinstall))), ownerKey);
        assertEq(mandate.executorOf(account), executor);
    }

    /// The owner signs one Passkey assertion over several networks: the EIP-191 hash of the Merkle root of their userOpHashes.
    function test_oneSignatureOverSeveralNetworks() public {
        bytes memory transfer = _transferCallData(2e6);
        PackedUserOperation memory op = _op(_scheduleCall(transfer));
        bytes32 here = ENTRY_POINT.getUserOpHash(op);
        bytes32 elsewhere = keccak256("the same operation on another network");
        bytes32 merkleRoot = here < elsewhere ? keccak256(abi.encodePacked(here, elsewhere)) : keccak256(abi.encodePacked(elsewhere, here));
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = keccak256("not the other leaf");
        op.signature = _signed(SignatureCheckerLib.toEthSignedMessageHash(merkleRoot), abi.encodePacked(merkleRoot, abi.encode(proof)));
        _refused(op);
        proof[0] = elsewhere;
        op.signature = _signed(SignatureCheckerLib.toEthSignedMessageHash(merkleRoot), abi.encodePacked(merkleRoot, abi.encode(proof)));
        _handle(op);
        vm.warp(block.timestamp + root.DEFAULT_DELAY());
        _handle(_op(transfer));
        assertEq(token.balanceOf(recipient), 2e6);
    }

    /// A root signature without gas fields, for an operation one of the mandate module's paymasters sponsors — what the
    /// owner can sign ahead for a network the operation is sent on later; the gas is set by whoever sends it.
    function test_aSponsoredOperationSignedWithoutGas() public {
        bytes memory transfer = _transferCallData(2e6);
        PackedUserOperation memory op = _op(_scheduleCall(transfer));
        uint48 until = uint48(block.timestamp + 1 days);
        bytes32 here = root.sponsoredDigest(account, op.nonce, keccak256(op.callData), until);
        bytes32 elsewhere = keccak256("a reserved network's leaf");
        bytes32 merkleRoot = here < elsewhere ? keccak256(abi.encodePacked(here, elsewhere)) : keccak256(abi.encodePacked(elsewhere, here));
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = elsewhere;
        bytes memory signature = _gasFree(until, SignatureCheckerLib.toEthSignedMessageHash(merkleRoot), abi.encodePacked(merkleRoot, abi.encode(proof)));
        // Unsponsored it is refused: its gas would be the account's, and nobody signed it.
        PackedUserOperation memory unsponsored = _op(_scheduleCall(transfer));
        unsponsored.paymasterAndData = "";
        unsponsored.signature = signature;
        vm.deal(account, 1 ether); // it could prefund: the signature is what refuses it
        _rejected(unsponsored, abi.encodeWithSelector(WelsentRootValidator.SelfPaidSignatureRequired.selector));
        // Another validity than signed is another digest.
        op.signature = _gasFree(until + 1, SignatureCheckerLib.toEthSignedMessageHash(merkleRoot), abi.encodePacked(merkleRoot, abi.encode(proof)));
        _refused(op);
        // Sponsored, with gas fields chosen after the signature, it runs.
        op.gasFees = bytes32((uint256(3 gwei) << 128) | 2 gwei);
        op.signature = signature;
        _handle(op);
        vm.warp(block.timestamp + root.DEFAULT_DELAY());
        _handle(_op(transfer));
        assertEq(token.balanceOf(recipient), 2e6);
        // Its validity is the EntryPoint's to enforce.
        PackedUserOperation memory late = _op(_scheduleCall(_transferCallData(3e6)));
        uint48 soon = uint48(block.timestamp + 60);
        late.signature = _gasFree(soon, root.sponsoredDigest(account, late.nonce, keccak256(late.callData), soon), "");
        vm.warp(block.timestamp + 61);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = late;
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA22 expired or not due"));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    function _gasFree(uint48 validUntil, bytes32 challenge, bytes memory merkleData) internal returns (bytes memory) {
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s) = _assertion(ownerKey, challenge);
        return abi.encodePacked(
            bytes1(0x01), abi.encode(validUntil, merkleData, abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s), false))
        );
    }

    function _signed(bytes32 challenge, bytes memory merkleData) internal returns (bytes memory) {
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s) = _assertion(ownerKey, challenge);
        return abi.encode(merkleData, abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s), false));
    }

    // ------------------------------------------------------------------ the 24-hour timelock (audit/INTERNAL_REVIEW.md X-1)

    function test_aSignatureAloneMovesNothing() public {
        bytes memory transfer = _transferCallData(1e6);
        _rejected(_rootOp(transfer, ownerKey), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));
        (bytes32 x, bytes32 y) = _key(stranger);
        bytes memory addSigner = _execute(address(mandate), abi.encodeCall(WelsentMandateValidator.addSigner, (x, y)));
        _rejected(_rootOp(addSigner, ownerKey), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(mandate), WelsentMandateValidator.addSigner.selector));
        // A cancellation does not carry anything else along.
        RecoveryExecution[] memory calls = new RecoveryExecution[](2);
        calls[0] = RecoveryExecution(address(root), 0, abi.encodeCall(WelsentRootValidator.cancel, (bytes32(uint256(1)))));
        calls[1] = RecoveryExecution(address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", recipient, 1));
        _rejected(
            _rootOp(abi.encodeCall(IKernel.execute, (bytes32(uint256(1) << 248), abi.encode(calls))), ownerKey),
            abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER)
        );
    }

    function test_aScheduledOperationRunsOnceInItsWindowWithoutASignature() public {
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        assertEq(root.readyAtOf(account, keccak256(transfer)), block.timestamp + 24 hours);
        vm.warp(block.timestamp + 24 hours - 1);
        _notDue(_op(transfer));
        vm.warp(block.timestamp + 1);
        vm.prank(address(0xD00D)); // anyone may submit it
        _handle(_op(transfer));
        assertEq(token.balanceOf(recipient), 1e6);
        assertEq(root.readyAtOf(account, keccak256(transfer)), 0);
        // Once: afterwards it is an unsigned operation that would need to be scheduled again.
        _rejected(_op(transfer), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));

        bytes memory late = _transferCallData(2e6);
        _handle(_rootOp(_scheduleCall(late), ownerKey));
        vm.warp(block.timestamp + 24 hours + 7 days + 1);
        _notDue(_op(late));
    }

    /// R3-17 (EVM2-1): through a shared sponsor (Pimlico's paymaster sponsors anyone's operation) a stranger could send a
    /// due plan or a gas-free signature with too little call gas — consumed in validation, reverted in execution. Only
    /// Welsent's gas approval (its own paymaster, or Pimlico's with the executor's signature) or the owner's signature of
    /// the very operation is accepted.
    function test_aStrangerCannotBurnAPlanWithTooLittleGas() public {
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        PackedUserOperation memory starved = _op(transfer);
        starved.paymasterAndData = abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000));
        starved.accountGasLimits = bytes32((uint256(3_000_000) << 128) | 5_000);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = starved;
        vm.expectRevert(); // refused in validation (it carries no signature to check)
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
        assertEq(root.readyAtOf(account, keccak256(transfer)), block.timestamp, "the plan is still there");
        _handle(_op(transfer)); // Welsent's paymaster runs it
        assertEq(token.balanceOf(recipient), 1e6);

        // A gas-free signature through the shared sponsor is refused too.
        PackedUserOperation memory free = _op(_scheduleCall(_transferCallData(2e6)));
        free.paymasterAndData = abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000));
        uint48 until = uint48(block.timestamp + 1 days);
        free.signature = _gasFree(until, root.sponsoredDigest(account, free.nonce, keccak256(free.callData), until), "");
        _refused(free);
    }

    /// Pimlico's singleton paymaster data: gas limits, the mode byte (mode << 1 | allowAllBundlers), validity, signature.
    function _pimlico(uint8 mode) internal view returns (bytes memory) {
        return abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000), bytes1(mode << 1 | 1), uint48(0), uint48(0), new bytes(65));
    }

    /// `0x03 ‖ key's EIP-191 signature of executorSponsoredDigest(userOpHash) ‖ rest`.
    function _approved(PackedUserOperation memory op, uint256 key, bytes memory rest) internal view returns (bytes memory) {
        bytes32 digest = SignatureCheckerLib.toEthSignedMessageHash(root.executorSponsoredDigest(ENTRY_POINT.getUserOpHash(op)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(bytes1(0x03), r, s, v, rest);
    }

    /// v13: through Pimlico (Welsent's paymaster unstaked or down) a due plan and a gas-free signature run with the account's
    /// executor's approval of the very userOpHash — gas, time and order Welsent's, as with its own paymaster (R3-17). Never
    /// in Pimlico's ERC-20 mode, never with another key's approval, never for an account without the mandate module.
    function test_theExecutorApprovesAPlanAndAGasFreeOperationThroughPimlico() public {
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        PackedUserOperation memory op = _op(transfer);
        op.paymasterAndData = _pimlico(0);
        _refused(op); // no approval
        op.signature = _approved(op, uint256(keccak256("not the executor")), "");
        _refused(op);
        // An approval of other gas fields: a stranger lowered the call gas after the executor signed.
        op.signature = _approved(op, executorKey, "");
        op.accountGasLimits = bytes32((uint256(3_000_000) << 128) | 5_000);
        _refused(op);
        // Pimlico's ERC-20 mode takes the account's tokens: refused even with the executor's approval.
        PackedUserOperation memory erc20 = _op(transfer);
        erc20.paymasterAndData = _pimlico(1);
        erc20.signature = _approved(erc20, executorKey, "");
        _refused(erc20);
        assertEq(root.readyAtOf(account, keccak256(transfer)), block.timestamp, "the plan is still there");
        op = _op(transfer);
        op.paymasterAndData = _pimlico(0);
        op.signature = _approved(op, executorKey, "");
        vm.prank(address(0xD00D)); // anyone may submit it
        _handle(op);
        assertEq(token.balanceOf(recipient), 1e6);

        // The owner's signature without gas fields, through Pimlico with the executor's approval.
        bytes memory later = _transferCallData(2e6);
        PackedUserOperation memory free = _op(_scheduleCall(later));
        free.paymasterAndData = _pimlico(0);
        uint48 until = uint48(block.timestamp + 1 days);
        bytes memory gasFree = _gasFree(until, root.sponsoredDigest(account, free.nonce, keccak256(free.callData), until), "");
        free.signature = gasFree;
        _refused(free);
        // Its gas fields changed after the executor's approval: refused.
        free.signature = _approved(free, executorKey, gasFree);
        free.gasFees = bytes32((uint256(3 gwei) << 128) | 2 gwei);
        _refused(free);
        free.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
        // Another paymaster, or a Pimlico mode other than verifying: refused.
        address other = address(new RecoveryTestPaymaster());
        ENTRY_POINT.depositTo{value: 1 ether}(other);
        free.paymasterAndData = abi.encodePacked(other, uint128(200_000), uint128(50_000), bytes1(0x01), new bytes(77));
        free.signature = _approved(free, executorKey, gasFree);
        _refused(free);
        free.paymasterAndData = _pimlico(2);
        free.signature = _approved(free, executorKey, gasFree);
        _refused(free);
        free.paymasterAndData = _pimlico(0);
        free.signature = _approved(free, executorKey, gasFree);
        _handle(free);
        assertEq(root.readyAtOf(account, keccak256(later)), block.timestamp + 24 hours);

        // The executor alone runs nothing unscheduled: an approved operation still needs the owner's signature.
        PackedUserOperation memory unscheduled = _op(_transferCallData(4e6));
        unscheduled.paymasterAndData = _pimlico(0);
        unscheduled.signature = _approved(unscheduled, executorKey, "");
        _rejected(unscheduled, abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));
        PackedUserOperation memory removal = _op(_execute(address(root), abi.encodeCall(WelsentRootValidator.cancel, (keccak256(later)))));
        removal.paymasterAndData = _pimlico(0);
        removal.signature = _approved(removal, executorKey, "");
        _refused(removal);
        assertEq(root.readyAtOf(account, keccak256(later)), block.timestamp + 24 hours, "the executor cannot cancel the owner's plan");

        // Without the mandate module the account has no executor: only Welsent's paymaster or the owner.
        _runRoot(_self(abi.encodeCall(IKernel.uninstallModule, (1, address(mandate), bytes("")))), ownerKey);
        _handle(_rootOp(_scheduleCall(_transferCallData(3e6)), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        PackedUserOperation memory orphan = _op(_transferCallData(3e6));
        orphan.paymasterAndData = _pimlico(0);
        orphan.signature = _approved(orphan, executorKey, "");
        _refused(orphan);
    }

    /// The owner's own root signature of `op` (over its userOpHash, which the signature itself is not part of).
    function _ownerSignature(PackedUserOperation memory op, uint256 key) internal returns (bytes memory) {
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s) = _assertion(key, ENTRY_POINT.getUserOpHash(op));
        return abi.encode(bytes(""), abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s), false));
    }

    function _reverted(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert();
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    /// v13 edges (review 2026-12-08): the approval in front of the owner's own signature; Welsent's paymaster not reading
    /// it; Pimlico's mode byte read exactly; an approval bound to this validator and to the account's current executor.
    function test_theExecutorApprovalEdges() public {
        // The owner's own operation through Pimlico: the approval fixes its gas, the owner's signature still decides.
        bytes memory later = _transferCallData(1e6);
        PackedUserOperation memory owned = _op(_scheduleCall(later));
        owned.paymasterAndData = _pimlico(0);
        owned.signature = _approved(owned, executorKey, _ownerSignature(owned, 0xBAD));
        _refused(owned); // another key's signature behind a valid approval
        owned.signature = _approved(owned, executorKey, _ownerSignature(owned, ownerKey));
        _handle(owned);
        assertEq(root.readyAtOf(account, keccak256(later)), block.timestamp + 24 hours);

        // Welsent's paymaster fixes the gas itself: an approval in front is not read (any key), the rest decides.
        PackedUserOperation memory viaWelsent = _op(_scheduleCall(_transferCallData(2e6)));
        viaWelsent.signature = _approved(viaWelsent, uint256(keccak256("not the executor")), "");
        _refused(viaWelsent); // not a plan, and no owner's signature behind it

        vm.warp(block.timestamp + 24 hours);
        // An approval too short to hold a signature: reverts, never runs the plan.
        PackedUserOperation memory short = _op(later);
        short.paymasterAndData = _pimlico(0);
        short.signature = abi.encodePacked(bytes1(0x03), new bytes(64));
        _reverted(short);
        // Pimlico's data cut before the mode byte (52 bytes), a mode past ERC-20 (0xFE): refused.
        PackedUserOperation memory cut = _op(later);
        cut.paymasterAndData = abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000));
        cut.signature = _approved(cut, executorKey, "");
        _refused(cut);
        PackedUserOperation memory odd = _op(later);
        odd.paymasterAndData = abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000), bytes1(0xFE), new bytes(77));
        odd.signature = _approved(odd, executorKey, "");
        _refused(odd);
        // An approval of the same userOpHash for another validator: refused.
        PackedUserOperation memory elsewhere = _op(later);
        elsewhere.paymasterAndData = _pimlico(0);
        bytes32 otherDigest = keccak256(abi.encode(root.EXECUTOR_SPONSORED_TYPEHASH(), address(0xBEEF), ENTRY_POINT.getUserOpHash(elsewhere)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(executorKey, SignatureCheckerLib.toEthSignedMessageHash(otherDigest));
        elsewhere.signature = abi.encodePacked(bytes1(0x03), r, s, v);
        _refused(elsewhere);

        // A new executor copied to the account: the earlier one's approval no longer runs the plan, the new one's does.
        (address next, uint256 nextKey) = makeAddrAndKey("next-executor");
        executors.setExecutor(next, _adminSignedOn(executors.executorAction(next)));
        PackedUserOperation memory stale = _op(later);
        stale.paymasterAndData = abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000), bytes1(0x00), uint48(0), uint48(0), new bytes(65));
        stale.signature = _approved(stale, executorKey, "");
        mandate.syncExecutor(account);
        _refused(stale);
        // allowAllBundlers off (mode byte 0x00) is verifying mode too.
        stale.signature = _approved(stale, nextKey, "");
        _handle(stale);
        assertEq(token.balanceOf(recipient), 1e6);

        // While a recovery is pending a due plan does not run, approved or not.
        bytes memory frozen = _transferCallData(3e6);
        _handle(_rootOp(_scheduleCall(frozen), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("pending-approved"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        PackedUserOperation memory held = _op(frozen);
        held.paymasterAndData = _pimlico(0);
        held.signature = _approved(held, nextKey, "");
        _rejected(held, abi.encodeWithSelector(WelsentRootValidator.RecoveryPending.selector, account));
    }

    /// An admin's signature of an executors-registry action (the fixture's admin Passkey).
    function _adminSignedOn(bytes32 action) internal view returns (WelsentAdmins.AdminSignature memory signature) {
        uint48 validUntil = uint48(block.timestamp + 1 hours);
        bytes32 challenge = executors.adminDigest(executors.adminNonce(), validUntil, action);
        bytes memory authenticatorData = abi.encodePacked(sha256("admin.welsent.test"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true), '","origin":"https://admin.welsent.test","crossOrigin":false}'
        );
        (bytes32 r, bytes32 sig) = vm.signP256(0xAD111, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(sig) > P256_N / 2) sig = bytes32(P256_N - uint256(sig));
        (uint256 x, uint256 y) = vm.publicKeyP256(0xAD111);
        signature = WelsentAdmins.AdminSignature({
            x: bytes32(x), y: bytes32(y), validUntil: validUntil,
            webAuthn: WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: sig})
        });
    }

    /// `WelsentRootValidator.setDelay(delay)` as the account's own call.
    function _setDelayCall(uint48 delay) internal view returns (bytes memory) {
        return abi.encodeCall(
            IKernel.execute, (bytes32(0), abi.encodePacked(address(root), uint256(0), abi.encodeCall(WelsentRootValidator.setDelay, (delay))))
        );
    }

    /// The owner's delay: raised at once, lowered only through the current delay.
    function test_theOwnerRaisesTheDelayAtOnceAndLowersItThroughTheCurrentOne() public {
        assertEq(root.delayOf(account), 24 hours);
        _handle(_rootOp(_setDelayCall(48 hours), ownerKey));
        assertEq(root.delayOf(account), 48 hours);
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        assertEq(root.readyAtOf(account, keccak256(transfer)), block.timestamp + 48 hours);

        // Lowering it is not a signature away: it waits the current 48 hours.
        bytes memory lower = _setDelayCall(1 hours);
        _rejected(_rootOp(lower, ownerKey), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(root), WelsentRootValidator.setDelay.selector));
        _handle(_rootOp(_scheduleCall(lower), ownerKey));
        vm.warp(block.timestamp + 48 hours - 1);
        _notDue(_op(lower));
        vm.warp(block.timestamp + 1);
        _handle(_op(lower));
        assertEq(root.delayOf(account), 1 hours);
        // What was scheduled before keeps its time; a new plan takes the new delay.
        assertEq(root.readyAtOf(account, keccak256(transfer)), block.timestamp);
        bytes memory later = _transferCallData(2e6);
        _handle(_rootOp(_scheduleCall(later), ownerKey));
        assertEq(root.readyAtOf(account, keccak256(later)), block.timestamp + 1 hours);
    }

    /// The delay is at least `MIN_DELAY`: zero would let a stolen root key drain the wallet before any recovery.
    function test_theDelayIsAtLeastTheMinimum() public {
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.DelayTooShort.selector, uint48(0)));
        root.setDelay(0);
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.DelayTooShort.selector, uint48(1 hours - 1)));
        root.setDelay(1 hours - 1);
        // Scheduled, it runs and reverts: the delay stays.
        bytes memory zero = _setDelayCall(0);
        _handle(_rootOp(_scheduleCall(zero), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        _handle(_op(zero));
        assertEq(root.delayOf(account), 24 hours);
    }

    function test_theDelayIsAtMost72Hours() public {
        _rejected(
            _rootOp(_setDelayCall(72 hours + 1), ownerKey),
            abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(root), WelsentRootValidator.setDelay.selector)
        );
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.DelayTooLong.selector, uint48(72 hours + 1)));
        root.setDelay(72 hours + 1);
        _handle(_rootOp(_setDelayCall(72 hours), ownerKey));
        assertEq(root.delayOf(account), 72 hours);
    }

    /// (audit/INTERNAL_REVIEW.md R2-1) A due scheduled operation never pays its gas from the account at a stranger's price.
    function test_aDueScheduledOperationNeverPaysGasFromTheAccount() public {
        vm.deal(account, 1 ether);
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        vm.warp(block.timestamp + 24 hours);

        // A stranger, unsponsored, at 2000 gwei, as the beneficiary: refused, the account keeps its ETH.
        PackedUserOperation memory stolen = _op(transfer);
        stolen.paymasterAndData = "";
        stolen.accountGasLimits = bytes32((uint256(330_000) << 128) | 60_000);
        stolen.gasFees = bytes32((uint256(2000 gwei) << 128) | 2000 gwei);
        stolen.signature = abi.encode(bytes(""), abi.encode(bytes(""), "", uint256(1), uint256(1), uint256(1), false));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = stolen;
        vm.txGasPrice(1 gwei);
        vm.expectRevert(abi.encodeWithSignature("FailedOpWithRevert(uint256,string,bytes)", 0, "AA23 reverted",
            abi.encodeWithSelector(WelsentRootValidator.SelfPaidSignatureRequired.selector)));
        vm.prank(address(0xA77), address(0xA77));
        ENTRY_POINT.handleOps(ops, payable(address(0xA77)));
        // In the self-paid form, but nobody's signature: refused.
        stolen.signature = abi.encodePacked(bytes1(0x02), abi.encode(uint48(block.timestamp), bytes(""), abi.encode(bytes(""), "", uint256(1), uint256(1), uint256(1), false)));
        ops[0] = stolen;
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA24 signature error"));
        vm.prank(address(0xA77), address(0xA77));
        ENTRY_POINT.handleOps(ops, payable(address(0xA77)));
        // Another paymaster than the module's is no sponsor either.
        PackedUserOperation memory foreignSponsor = _op(transfer);
        foreignSponsor.paymasterAndData = abi.encodePacked(address(0xFEE), uint128(200_000), uint128(50_000));
        foreignSponsor.signature = abi.encode(bytes(""), abi.encode(bytes(""), "", uint256(1), uint256(1), uint256(1), false));
        ops[0] = foreignSponsor;
        vm.expectRevert();
        ENTRY_POINT.handleOps(ops, payable(address(0xA77)));
        assertEq(account.balance, 1 ether);

        // The owner's own path (without Welsent's paymaster): self-paid, its gas fields signed by the root Passkey (R3-8).
        PackedUserOperation memory own = _rootOp(transfer, ownerKey);
        own.paymasterAndData = "";
        own.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s) = _assertion(ownerKey, ENTRY_POINT.getUserOpHash(own));
        own.signature = abi.encodePacked(bytes1(0x02), abi.encode(uint48(block.timestamp), bytes(""),
            abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s), false)));
        _handle(own);
        assertEq(token.balanceOf(recipient), 1e6);
        assertLt(account.balance, 1 ether); // its own gas, at the price the owner signed
        assertGt(account.balance, 0.99 ether);
    }

    function test_theOwnerCancelsAScheduledOperation() public {
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        // A cancellation is signed and applies at once.
        _handle(_rootOp(_execute(address(root), abi.encodeCall(WelsentRootValidator.cancel, (keccak256(transfer)))), ownerKey));
        assertEq(root.readyAtOf(account, keccak256(transfer)), 0);
        vm.warp(block.timestamp + 24 hours);
        _rejected(_op(transfer), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));
        assertEq(token.balanceOf(recipient), 0);
    }

    /// Removing a mandate signer is a cancellation: it applies at once (the owner revokes an employee right away).
    function test_removingASignerAppliesAtOnce() public {
        (bytes32 x, bytes32 y) = _key(ownerKey);
        _handle(_rootOp(_execute(address(mandate), abi.encodeCall(WelsentMandateValidator.removeSigner, (mandate.signerIdOf(x, y)))), ownerKey));
        assertFalse(mandate.isSigner(account, x, y));
    }

    /// A new root key — the owner's change or a recovery — voids whatever the earlier key scheduled.
    function test_aNewRootKeyVoidsTheScheduledOperations() public {
        bytes memory transfer = _transferCallData(1e6);
        _handle(_rootOp(_scheduleCall(transfer), ownerKey));
        _install(1, _one(recoveryA)); // 24 hours pass
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("void"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);
        assertEq(root.readyAtOf(account, keccak256(transfer)), 0);
        _rejected(_op(transfer), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));
        _transfer(newOwnerKey, 1e6);
        assertEq(token.balanceOf(recipient), 1e6);
    }

    // ------------------------------------------------------------------ the emergency exit address

    /// `proposeSafeAddress(safe)` as the account's own call.
    function _proposeSafe(address safe) internal view returns (bytes memory) {
        return _execute(address(root), abi.encodeCall(WelsentRootValidator.proposeSafeAddress, (safe)));
    }

    /// A root operation whose assertion comes from `origin` (not the signing window unless it is https://localhost).
    function _rootOpFrom(bytes memory callData, uint256 key, string memory origin) internal returns (PackedUserOperation memory op) {
        op = _op(callData);
        bytes32 challenge = ENTRY_POINT.getUserOpHash(op);
        bytes memory authenticatorData = abi.encodePacked(sha256("localhost"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', _base64url(challenge), '","origin":"', origin, '","crossOrigin":false}'
        );
        (bytes32 r, bytes32 s_) = vm.signP256(key, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(s_) > P256_N / 2) s_ = bytes32(P256_N - uint256(s_));
        op.signature = abi.encode(bytes(""), abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s_), false));
    }

    function _base64url(bytes32 value) internal pure returns (string memory) {
        return Base64.encode(abi.encodePacked(value), true, true);
    }

    function _setSafe(address safe) internal {
        _handle(_rootOp(_proposeSafe(safe), ownerKey));
        vm.warp(block.timestamp + root.delayOf(account));
        root.applySafeAddress(account);
        assertEq(root.safeAddressOf(account), safe);
    }

    function _tokenExit(address to, uint256 amount) internal view returns (bytes memory) {
        return _execute(address(token), abi.encodeWithSignature("transfer(address,uint256)", to, amount));
    }

    /// Proposed only by a signature made in the signing window, and only the owner's delay later; never through a plan.
    function test_theExitAddressIsSetInTheWindowUnderTheDelay() public {
        address safe = address(0x5AFE);
        _rejected(_rootOpFrom(_proposeSafe(safe), ownerKey, "https://evil.example"), abi.encodeWithSelector(WelsentRootValidator.NotInSigningWindow.selector));
        _handle(_rootOp(_proposeSafe(safe), ownerKey));
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.SafeProposalNotDue.selector, uint48(block.timestamp + 24 hours)));
        root.applySafeAddress(account);
        vm.warp(block.timestamp + 24 hours);
        vm.prank(address(0xD00D)); // anyone may apply it once due
        root.applySafeAddress(account);
        assertEq(root.safeAddressOf(account), safe);

        // Through a plan (a hash the window never showed): refused when due.
        bytes memory other = _proposeSafe(address(0xBAD));
        _handle(_rootOp(_scheduleCall(other), ownerKey));
        vm.warp(block.timestamp + 24 hours);
        _rejected(_op(other), abi.encodeWithSelector(WelsentRootValidator.CallNotAllowed.selector, WelsentRootValidator.proposeSafeAddress.selector));
        // Never the account itself or Welsent's contracts.
        _handle(_rootOp(_proposeSafe(account), ownerKey));
        assertEq(root.safeAddressOf(account), safe);
    }

    /// A transfer to the exit address — tokens or the native coin — runs at once; anything else still waits.
    function test_anExitToTheExitAddressRunsAtOnce() public {
        address safe = address(0x5AFE);
        vm.deal(account, 1 ether);
        // Without an exit address it is an ordinary transfer: it waits.
        _rejected(_rootOp(_tokenExit(safe, 1e6), ownerKey), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));
        _setSafe(safe);

        RecoveryExecution[] memory calls = new RecoveryExecution[](2);
        calls[0] = RecoveryExecution(address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", safe, 1_000e6));
        calls[1] = RecoveryExecution(safe, 0.5 ether, "");
        _handle(_rootOp(abi.encodeCall(IKernel.execute, (bytes32(uint256(1) << 248), abi.encode(calls))), ownerKey));
        assertEq(token.balanceOf(safe), 1_000e6);
        assertEq(safe.balance, 0.5 ether);

        // Anyone else, or anything else in the batch, still waits.
        _rejected(_rootOp(_tokenExit(recipient, 1), ownerKey), abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER));
        calls[1] = RecoveryExecution(recipient, 0.1 ether, "");
        _rejected(
            _rootOp(abi.encodeCall(IKernel.execute, (bytes32(uint256(1) << 248), abi.encode(calls))), ownerKey),
            abi.encodeWithSelector(WelsentRootValidator.MustBeScheduled.selector, address(token), ERC20_TRANSFER)
        );
        // Not a stranger's signature.
        _refused(_rootOp(_tokenExit(safe, 1), stranger));
    }

    /// While a recovery is pending: the root key exits to the exit address or removes a signer — nothing else, not even a
    /// plan or a new exit address; a move to another version is refused.
    function test_whileARecoveryIsPendingTheRootKeyOnlyExitsOrRemovesASigner() public {
        address safe = address(0x5AFE);
        _setSafe(safe);
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("pending"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));

        bytes memory pending = abi.encodeWithSelector(WelsentRootValidator.RecoveryPending.selector, account);
        _rejected(_rootOp(_scheduleCall(_transferCallData(1e6)), ownerKey), pending);
        _rejected(_rootOp(_proposeSafe(address(0xBAD)), ownerKey), pending);
        _rejected(_rootOp(_setDelayCall(48 hours), ownerKey), pending);

        _handle(_rootOp(_tokenExit(safe, 400e6), ownerKey));
        assertEq(token.balanceOf(safe), 400e6);
        (bytes32 x, bytes32 y) = _key(ownerKey);
        _handle(_rootOp(_execute(address(mandate), abi.encodeCall(WelsentMandateValidator.removeSigner, (mandate.signerIdOf(x, y)))), ownerKey));
        assertFalse(mandate.isSigner(account, x, y));
        // The recovery hands the account over and clears the exit address (R3-13: one a thief planted would outlive
        // him); the new owner sets one again under the delay.
        vm.warp(block.timestamp + 24 hours);
        recovery.execute(account);
        assertEq(root.safeAddressOf(account), address(0));
        _transfer(newOwnerKey, 1e6);
    }

    /// R3-13: only a recovery's uninstall clears the exit address — the owner's own key change (plain data) keeps it.
    function test_onlyARecoveryClearsTheExitAddress() public {
        address safe = address(0x5AFE);
        _setSafe(safe);
        vm.prank(account);
        root.onUninstall("");
        assertEq(root.safeAddressOf(account), safe);
    }

    /// A recovery voids a proposed exit address that is not yet in effect (a thief's proposal never lands).
    function test_aRecoveryVoidsAProposedExitAddress() public {
        _install(1, _one(recoveryA));
        _handle(_rootOp(_proposeSafe(address(0xBAD)), ownerKey));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("void-safe"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.NoSafeProposal.selector, account));
        root.applySafeAddress(account);
        assertEq(root.safeAddressOf(account), address(0));
    }

    /// The account's own native coin pays only within a day's cap (audit/INTERNAL_REVIEW.md R3-8): every operation it pays
    /// itself is signed in the self-paid form with its time `at` and counted in the day; the EntryPoint runs it only
    /// within [at, at + 1 hour]; while a recovery is pending only an exit may be one. A stolen root key (or one blind
    /// signature over many operations) burns at most one cap a day as its own bundler's fee.
    function test_selfPaidOperationsShareADailyCap() public {
        vm.deal(account, 100 ether);
        address safe = address(0x5AFE);
        _setSafe(safe);
        // 4.1M gas × 1500 gwei = 6.15 ETH each; the fixture's cap is 10 ETH a day.
        PackedUserOperation memory first = _selfPaid(_tokenExit(safe, 1e6), uint48(block.timestamp), 1500 gwei);
        _handle(first);
        assertEq(token.balanceOf(safe), 1e6);
        PackedUserOperation memory second = _selfPaid(_tokenExit(safe, 1e6), uint48(block.timestamp), 1500 gwei);
        _rejected(second, abi.encodeWithSelector(WelsentRootValidator.UnsponsoredGasTooHigh.selector, uint256(4_100_000) * 3000 gwei, 10 ether));
        // A day later the next day's cap.
        vm.warp(block.timestamp + 1 days);
        _handle(_selfPaid(_tokenExit(safe, 1e6), uint48(block.timestamp), 1500 gwei));
        assertEq(token.balanceOf(safe), 2e6);
        // The old form (no time) refused; a time ahead is not valid yet (the EntryPoint), nor one past its hour.
        PackedUserOperation memory plain = _rootOp(_tokenExit(safe, 1e6), ownerKey);
        plain.paymasterAndData = "";
        _rejected(plain, abi.encodeWithSelector(WelsentRootValidator.SelfPaidSignatureRequired.selector));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _selfPaid(_tokenExit(safe, 1e6), uint48(block.timestamp + 1 hours), 1 gwei);
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA22 expired or not due"));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
        ops[0] = _selfPaid(_tokenExit(safe, 1e6), uint48(block.timestamp - 2 hours), 1 gwei);
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA22 expired or not due"));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
        // A recovery pending: self-paid only an exit — not even removing a signer.
        _install(1, _one(recoveryA));
        WelsentRecoveryModule.RecoveryRequest memory request = _request(keccak256("self-paid"), newOwnerKey);
        recovery.initiate(account, request, _approvals(request, _one(recoveryA)));
        vm.warp(block.timestamp + 1 days);
        (bytes32 x, bytes32 y) = _key(ownerKey);
        _rejected(
            _selfPaid(_execute(address(mandate), abi.encodeCall(WelsentMandateValidator.removeSigner, (mandate.signerIdOf(x, y)))), uint48(block.timestamp), 1 gwei),
            abi.encodeWithSelector(WelsentRootValidator.RecoveryPending.selector, account)
        );
        _handle(_selfPaid(_tokenExit(safe, 1e6), uint48(block.timestamp), 1 gwei));
        assertEq(token.balanceOf(safe), 3e6);
        // On a chain without a cap: never.
        vm.chainId(1);
        assertEq(root.unsponsoredCap(), 0);
    }

    /// A root operation the account pays itself: no paymaster, `maxFeePerGas` = `fee`, signed `0x02 ‖ (at, "", passkey)`.
    function _selfPaid(bytes memory callData, uint48 at, uint256 fee) internal returns (PackedUserOperation memory op) {
        op = _op(callData);
        op.paymasterAndData = "";
        op.gasFees = bytes32((fee << 128) | fee);
        (bytes memory authenticatorData, string memory clientDataJSON, bytes32 r, bytes32 s_) = _assertion(ownerKey, ENTRY_POINT.getUserOpHash(op));
        op.signature = abi.encodePacked(bytes1(0x02), abi.encode(at, bytes(""), abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s_), false)));
    }

    // ------------------------------------------------------------------ what a root operation can never do

    function test_foreignModulesAreRefused() public {
        bytes memory install = abi.encodeCall(IKernel.installModule, (1, address(foreign), _installData(address(0))));
        _refusedWhenDue(_self(install), abi.encodeWithSelector(WelsentRootValidator.ModuleNotAllowed.selector, 1, address(foreign)));
        install = abi.encodeCall(IKernel.installModule, (2, address(foreign), _installData(address(0))));
        _refusedWhenDue(_self(install), abi.encodeWithSelector(WelsentRootValidator.ModuleNotAllowed.selector, 2, address(foreign)));
        install = abi.encodeCall(IKernel.installModule, (3, address(foreign), _installData(address(0))));
        _refusedWhenDue(_self(install), abi.encodeWithSelector(WelsentRootValidator.ModuleNotAllowed.selector, 3, address(foreign)));
        install = abi.encodeCall(IKernel.installModule, (4, address(foreign), ""));
        _refusedWhenDue(_self(install), abi.encodeWithSelector(WelsentRootValidator.ModuleNotAllowed.selector, 4, address(foreign)));
        // A Welsent module under another type is not on the list either.
        install = abi.encodeCall(IKernel.installModule, (2, address(mandate), _installData(address(0))));
        _refusedWhenDue(_self(install), abi.encodeWithSelector(WelsentRootValidator.ModuleNotAllowed.selector, 2, address(mandate)));
    }

    function test_welsentModuleWithAHookIsRefused() public {
        bytes memory initData = abi.encodePacked(address(foreign), abi.encode(abi.encode(uint8(1), _keys(_one(recoveryA))), bytes("")));
        _refusedWhenDue(
            _self(abi.encodeCall(IKernel.installModule, (2, address(recovery), initData))),
            abi.encodeWithSelector(WelsentRootValidator.ModuleHookNotAllowed.selector, address(foreign))
        );
    }

    function test_kernelAdministrationIsRefused() public {
        bytes4[4] memory selectors = [
            IKernelAdmin.upgradeTo.selector, IKernelAdmin.changeRootValidator.selector, IKernelAdmin.invalidateNonce.selector,
            bytes4(keccak256("installValidations(bytes21[],(uint32,address)[],bytes[],bytes[])"))
        ];
        bytes[4] memory calls = [
            abi.encodeCall(IKernelAdmin.upgradeTo, (address(foreign))),
            abi.encodeCall(IKernelAdmin.changeRootValidator, (bytes21(abi.encodePacked(bytes1(0x01), address(foreign))), address(0), "", "")),
            abi.encodeCall(IKernelAdmin.invalidateNonce, (5)),
            abi.encodePacked(selectors[3])
        ];
        for (uint256 i = 0; i < calls.length; i++) {
            _refusedWhenDue(_self(calls[i]), abi.encodeWithSelector(WelsentRootValidator.CallNotAllowed.selector, selectors[i]));
            // Not as the operation's own callData either: only `execute` is accepted there.
            _refusedWhenDue(calls[i], abi.encodeWithSelector(WelsentRootValidator.CallNotAllowed.selector, selectors[i]));
        }
        bytes memory install = abi.encodeCall(IKernel.installModule, (2, address(recovery), _installData(address(0))));
        _refusedWhenDue(install, abi.encodeWithSelector(WelsentRootValidator.CallNotAllowed.selector, IKernel.installModule.selector));
    }

    function test_delegatecallStaticcallAndTryModesAreRefused() public {
        bytes memory transfer = abi.encodePacked(address(token), uint256(0), abi.encodeWithSignature("transfer(address,uint256)", recipient, 1));
        bytes32[3] memory modes = [bytes32(uint256(0xff) << 248), bytes32(uint256(0xfe) << 248), bytes32(uint256(0x0001) << 240)];
        for (uint256 i = 0; i < modes.length; i++) {
            _refusedWhenDue(abi.encodeCall(IKernel.execute, (modes[i], transfer)), abi.encodeWithSelector(WelsentRootValidator.ExecModeNotAllowed.selector, modes[i]));
        }
    }

    function test_aForbiddenCallInsideABatchRefusesTheBatch() public {
        RecoveryExecution[] memory calls = new RecoveryExecution[](2);
        calls[0] = RecoveryExecution(address(token), 0, abi.encodeWithSignature("transfer(address,uint256)", recipient, 1));
        calls[1] = RecoveryExecution(account, 0, abi.encodeCall(IKernel.installModule, (1, address(foreign), _installData(address(0)))));
        bytes memory callData = abi.encodeCall(IKernel.execute, (bytes32(uint256(1) << 248), abi.encode(calls)));
        _refusedWhenDue(callData, abi.encodeWithSelector(WelsentRootValidator.ModuleNotAllowed.selector, 1, address(foreign)));
    }

    /// Kernel's enable mode installs a validator during validation on the root key's ERC-1271 approval of an enable
    /// digest — without any `execute`, so a call whitelist alone never sees it. With ZeroDev's WebAuthn validator as the
    /// root one tricked signature installs any validator; the WelsentRootValidator approves no ERC-1271
    /// signature, so the same operation is refused.
    function test_enableModeIsClosed() public {
        address zeroDevRoot = 0xF98365FAD8403C340b1D5F017b2EBdaE641104ff; // multi-chain WebAuthn v0.0.2
        (bytes32 x, bytes32 y) = _key(ownerKey);
        bytes memory data = abi.encodeCall(
            IKernel.initialize,
            (bytes21(abi.encodePacked(bytes1(0x01), zeroDevRoot)), address(0), abi.encode(uint256(x), uint256(y), _authenticatorIdHash(ownerKey)), bytes(""), new bytes[](0))
        );
        address welsentAccount = account;
        account = KERNEL_FACTORY.createAccount(data, keccak256("zerodev-root"));
        _handle(_enableOp());
        assertTrue(IKernelAdmin(account).isModuleInstalled(1, address(foreign), ""), "ZeroDev root: the foreign validator got in");

        account = welsentAccount;
        _rejected(_enableOp(), abi.encodeWithSignature("EnableNotApproved()"));
        assertFalse(IKernelAdmin(account).isModuleInstalled(1, address(foreign), ""));
        assertEq(root.isValidSignatureWithSender(account, bytes32(uint256(1)), ""), bytes4(0xffffffff));
    }

    /// An operation validated by the foreign validator, enabled on the way by the owner's Passkey over Kernel's real
    /// enable digest (EIP-712, domain Kernel 0.3.1).
    function _enableOp() internal returns (PackedUserOperation memory op) {
        bytes21 vId = bytes21(abi.encodePacked(bytes1(0x01), address(foreign)));
        bytes memory selectorData = abi.encodePacked(bytes4(0xe9ae5c53));
        uint32 nonce = IKernelAdmin(account).currentNonce();
        bytes32 structHash = keccak256(abi.encode(
            bytes32(0xb17ab1224aca0d4255ef8161acaf2ac121b8faa32a4b2258c912cc5f8308c505), vId, nonce, address(0),
            keccak256(""), keccak256(""), keccak256(selectorData)
        ));
        bytes32 domain = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("Kernel"), keccak256("0.3.1"), block.chainid, account
        ));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domain, structHash));
        op = _op(abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(token), uint256(0), abi.encodeWithSignature("transfer(address,uint256)", recipient, 1)))));
        // Nonce key: mode 0x01 (enable) ‖ type 0x01 (validator) ‖ the validator to enable ‖ key 0.
        op.nonce = ENTRY_POINT.getNonce(account, uint192(bytes24(abi.encodePacked(bytes1(0x01), bytes1(0x01), address(foreign), bytes2(0)))));
        op.signature = abi.encodePacked(address(0), abi.encode(bytes(""), bytes(""), selectorData, _signed(digest, ""), bytes("")));
    }

    function test_anotherPasskeyCannotSign() public {
        _transferRefused(stranger, 1e6);
    }
}
