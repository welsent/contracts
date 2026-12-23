// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {WelsentEscrow, Terms} from "../src/WelsentEscrow.sol";
import {WelsentQuorumAdmins} from "../src/WelsentQuorumAdmins.sol";
import {BlockingUsd} from "./WelsentEscrow.t.sol";

/// What the signing package computes (signing/vectors/merchant-escrow.json, written by its own test) given to the contract:
/// addresses, hashes, and whole calls with real P-256 signatures — the precompile of the `osaka` rules, no mock.
contract WelsentEscrowSigningTest is Test {
    using stdJson for string;

    string json;
    WelsentEscrow escrow;
    BlockingUsd usd;
    address operator;

    function setUp() public {
        vm.setEvmVersion("osaka");
        json = vm.readFile("signing/vectors/merchant-escrow.json");
        vm.chainId(json.readUint(".chainId"));
        vm.warp(json.readUint(".now"));
        operator = json.readAddress(".operator");
        escrow = deploy();
        usd = BlockingUsd(json.readAddress(".token"));
        deployCodeTo("WelsentEscrow.t.sol:BlockingUsd", address(usd));
    }

    /// At the address of the vectors: every receiver address and digest depends on it.
    function deploy() internal returns (WelsentEscrow) {
        string[] memory origins = new string[](1);
        origins[0] = "https://sign.welsent.com";
        WelsentEscrow implementation = new WelsentEscrow(0xff, 3 days, 1 hours, 8 days, origins);
        bytes32[] memory x = json.readBytes32Array(".adminX");
        bytes32[] memory y = json.readBytes32Array(".adminY");
        WelsentQuorumAdmins.AdminKey[] memory admins = new WelsentQuorumAdmins.AdminKey[](x.length);
        for (uint256 i = 0; i < x.length; i++) admins[i] = WelsentQuorumAdmins.AdminKey(x[i], y[i]);
        address at = json.readAddress(".escrow");
        // A contract's first CREATE has nonce 1.
        vm.setNonce(at, 1);
        deployCodeTo(
            "WelsentEscrow.sol:WelsentEscrowProxy",
            abi.encode(implementation, abi.encodeCall(WelsentEscrow.initialize, (address(this), operator, admins, 2))),
            at
        );
        return WelsentEscrow(at);
    }

    function send(address from, string memory name) internal {
        vm.prank(from);
        (bool ok, bytes memory reason) = address(escrow).call(json.readBytes(string.concat(".calls.", name)));
        if (!ok) assembly { revert(add(reason, 32), mload(reason)) }
    }

    function test_theHashesAndAddressesAreTheContracts() public {
        assertEq(escrow.receiverImplementation(), json.readAddress(".receiverImplementation"));
        bytes[] memory terms = json.readBytesArray(".terms");
        bytes32[] memory hashes = json.readBytes32Array(".templateHashes");
        bytes32[] memory salts = json.readBytes32Array(".salts");
        address[] memory receivers = json.readAddressArray(".receivers");
        address[] memory tron = json.readAddressArray(".tronReceivers");
        assertEq(terms.length, 42);
        for (uint256 i = 0; i < terms.length; i++) {
            Terms memory t = abi.decode(terms[i], (Terms));
            assertEq(escrow.templateHash(t.template), hashes[i]);
            assertEq(escrow.saltOf(t), salts[i]);
            assertEq(escrow.receiverOf(t), receivers[i]);
        }
        assertEq(escrow.noticeReadyAt(abi.decode(terms[0], (Terms)), block.timestamp / 1 hours), json.readUint(".noticeReadyAt"));

        useTronImplementation();
        for (uint256 i = 0; i < terms.length; i++) assertEq(escrow.receiverOf(abi.decode(terms[i], (Terms))), tron[i]);
    }

    /// The same proxy, an implementation with TRON's prefix and the same receiver implementation.
    function useTronImplementation() internal {
        string[] memory origins = new string[](1);
        origins[0] = "https://sign.welsent.com";
        address implementation = address(new WelsentEscrow(0x41, 3 days, 1 hours, 8 days, origins));
        vm.store(address(escrow), bytes32(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc), bytes32(uint256(uint160(implementation))));
        assertEq(escrow.implementation(), implementation);
    }

    function test_theSameTermsAreRefused() public {
        bytes[] memory terms = json.readBytesArray(".invalid");
        string[] memory problems = json.readStringArray(".problems");
        assertGt(terms.length, 20);
        for (uint256 i = 0; i < terms.length; i++) {
            bytes32 problem = keccak256(bytes(problems[i]));
            bytes4 reason = problem == keccak256("INVALID_TERMS") ? WelsentEscrow.InvalidTerms.selector
                : problem == keccak256("INVALID_SHARES") ? WelsentEscrow.InvalidShares.selector
                : problem == keccak256("INVALID_HOLD") ? WelsentEscrow.InvalidHoldPeriod.selector
                : WelsentEscrow.InvalidRefundAddress.selector;
            vm.expectRevert(reason);
            escrow.receiverOf(abi.decode(terms[i], (Terms)));
        }
    }

    function test_theSignedCallsRun() public {
        Terms memory terms = abi.decode(json.readBytesArray(".terms")[0], (Terms));
        address receiver = escrow.receiverOf(terms);
        usd.mint(receiver, 100_000_019);

        send(operator, "release");
        string[] memory parts = json.readStringArray(".parts");
        assertEq(usd.balanceOf(terms.template.merchant), vm.parseUint(parts[0]));
        assertEq(usd.balanceOf(terms.template.platform), vm.parseUint(parts[1]));
        assertEq(usd.balanceOf(terms.template.treasury), vm.parseUint(parts[2]));

        address buyer = json.readAddress(".buyer");
        uint48 until = uint48(block.timestamp + 1 hours);
        bytes32 digest = json.readBytes32(".refundDigest");
        assertEq(escrow.refundDigest(receiver, address(usd), buyer, 30e6, 2.8e6, keccak256("welsent test word: refund 1"), until), digest);
        assertEq(
            escrow.certificateDigest(escrow.templateHash(terms.template), json.readBytes32(".delegateHash"), uint48(json.readUint(".certifiedUntil"))),
            json.readBytes32(".certificateDigest")
        );
        send(operator, "refundByMerchant");
        assertEq(usd.balanceOf(buyer), 27.2e6);
        assertEq(usd.balanceOf(terms.template.treasury), vm.parseUint(parts[2]) + 2.8e6);
        assertTrue(escrow.refundUsed(digest));
        send(operator, "refundByServer");
        assertEq(usd.balanceOf(buyer), 37.2e6);

        // The admins: 2 of 3, each call with the next nonce; anyone sends.
        send(buyer, "freeze");
        (, uint256 frozen,,,) = escrow.accountOf(receiver, address(usd));
        assertEq(frozen, 5e6);
        send(buyer, "releaseFrozen");
        (, frozen,,,) = escrow.accountOf(receiver, address(usd));
        assertEq(frozen, 3e6);
        send(buyer, "setOperator");
        assertEq(escrow.operator(), json.readAddress(".operator2"));

        // An announced upgrade to the address of the vectors.
        address next = json.readAddress(".upgradeTo");
        vm.etch(next, escrow.implementation().code);
        escrow.proposeUpgrade(next, next.codehash, 0);
        send(buyer, "cancelUpgrade");
        assertEq(escrow.upgradeReadyAt(), 0);

        send(buyer, "proposeAdmins");
        assertGt(escrow.adminsReadyAt(), 0);
        send(buyer, "cancelAdmins");
        assertEq(escrow.adminsReadyAt(), 0);
        assertEq(escrow.adminNonce(), 6);
    }
}
