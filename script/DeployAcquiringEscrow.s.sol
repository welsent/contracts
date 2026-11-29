// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {WelsentAcquiringEscrow} from "../src/WelsentAcquiringEscrow.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";

/// Deterministic (CREATE2 through the canonical deployer): the same escrow address on every EVM network when the
/// owner is the same. A new version changes the salt. EVM networks only (CREATE2 prefix 0xff); TRON is deployed
/// with prefix 0x41 by deploy/tron/deploy-escrow.mjs. Created with its cold owner, its operator and its admins — no owner
/// transaction needed. The admins are the Passkeys (P-256 public keys, `x` and `y` lists in the same
/// order, comma-separated) that sign refunds and operator changes.
///   OWNER=<address> OPERATOR=<address> ADMIN_X=<x1,x2> ADMIN_Y=<y1,y2> forge script script/DeployAcquiringEscrow.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployAcquiringEscrow is Script {
    bytes32 constant SALT = keccak256("welsent.acquiring-escrow.v9");

    function run() external returns (WelsentAcquiringEscrow escrow) {
        address owner = vm.envAddress("OWNER");
        address operator = vm.envAddress("OPERATOR");
        bytes32[] memory xs = vm.envBytes32("ADMIN_X", ",");
        bytes32[] memory ys = vm.envBytes32("ADMIN_Y", ",");
        require(xs.length == ys.length, "ADMIN_X and ADMIN_Y differ in length");
        WelsentAdmins.AdminKey[] memory admins = new WelsentAdmins.AdminKey[](xs.length);
        for (uint256 i = 0; i < xs.length; i++) admins[i] = WelsentAdmins.AdminKey(xs[i], ys[i]);
        bytes memory initCode = abi.encodePacked(type(WelsentAcquiringEscrow).creationCode, abi.encode(owner, operator, bytes1(0xff), admins));
        address expected = vm.computeCreate2Address(SALT, keccak256(initCode));
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentAcquiringEscrow(expected);
        }
        vm.startBroadcast();
        escrow = new WelsentAcquiringEscrow{salt: SALT}(owner, operator, 0xff, admins);
        vm.stopBroadcast();
        require(address(escrow) == expected, "unexpected address");
        console.log("WelsentAcquiringEscrow deployed at", address(escrow));
    }
}
