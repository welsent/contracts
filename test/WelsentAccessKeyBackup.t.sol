// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {WelsentAccessKeyBackup} from "../src/WelsentAccessKeyBackup.sol";

contract AccessKeyBackupTest is Test {
    WelsentAccessKeyBackup registry;
    uint256 ownerKey = 0xA11CE;
    address owner;

    function setUp() public {
        registry = new WelsentAccessKeyBackup();
        owner = vm.addr(ownerKey);
    }

    function sign(uint256 key, address who, uint256 nonce, bytes memory blob) internal view returns (bytes memory) {
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", registry.digestOf(who, nonce, blob)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_anyoneRelaysTheOwnersSignedBackup() public {
        bytes memory blob = hex"0102030405";
        vm.prank(address(0xBEEF)); // Welsent's relayer pays; the owner never holds gas
        registry.store(owner, blob, sign(ownerKey, owner, 0, blob));
        assertEq(registry.backupOf(owner), blob);
        assertEq(registry.nonces(owner), 1);

        bytes memory newer = hex"0a0b";
        registry.store(owner, newer, sign(ownerKey, owner, 1, newer));
        assertEq(registry.backupOf(owner), newer);
    }

    function test_refusesAnotherKeyAnOldWriteAndAnAlteredBlob() public {
        bytes memory blob = hex"01";
        bytes memory stranger = sign(0xB0B, owner, 0, blob);
        vm.expectRevert(WelsentAccessKeyBackup.InvalidSignature.selector);
        registry.store(owner, blob, stranger); // not the owner's key

        bytes memory signed = sign(ownerKey, owner, 0, blob);
        registry.store(owner, blob, signed);
        vm.expectRevert(WelsentAccessKeyBackup.InvalidSignature.selector);
        registry.store(owner, blob, signed); // replay of write 0

        bytes memory forOtherBlob = sign(ownerKey, owner, 1, blob);
        vm.expectRevert(WelsentAccessKeyBackup.InvalidSignature.selector);
        registry.store(owner, hex"02", forOtherBlob); // another blob than signed
        assertEq(registry.backupOf(owner), blob);
    }

    function test_refusesAnOversizedBlob() public {
        bytes memory blob = new bytes(16_385);
        bytes memory signed = sign(ownerKey, owner, 0, blob);
        vm.expectRevert(abi.encodeWithSelector(WelsentAccessKeyBackup.BlobTooLarge.selector, 16_385));
        registry.store(owner, blob, signed);
    }

    /// The signed domain is the one signing/src/access-backup.ts signs: a renamed contract keeps it.
    function test_theDomainIsTheOffChainOne() public view {
        assertEq(registry.DOMAIN(), keccak256("Welsent.AccessKeyBackup.v1"));
    }

    function test_anUnknownOwnerHasNoBackup() public view {
        assertEq(registry.backupOf(address(0x1234)).length, 0);
    }
}
