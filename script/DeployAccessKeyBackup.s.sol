// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {WelsentAccessKeyBackup} from "../src/WelsentAccessKeyBackup.sol";

/// Deterministic (CREATE2 through the canonical deployer): the same address on every EVM network. A new version changes
/// the salt.
///   forge script script/DeployAccessKeyBackup.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployAccessKeyBackup is Script {
    bytes32 constant SALT = keccak256("welsent.access-key-backup.v1");

    function run() external returns (WelsentAccessKeyBackup registry) {
        address expected = vm.computeCreate2Address(SALT, keccak256(type(WelsentAccessKeyBackup).creationCode));
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentAccessKeyBackup(expected);
        }
        vm.startBroadcast();
        registry = new WelsentAccessKeyBackup{salt: SALT}();
        vm.stopBroadcast();
        require(address(registry) == expected, "unexpected address");
        console.log("WelsentAccessKeyBackup deployed at", address(registry));
    }
}
