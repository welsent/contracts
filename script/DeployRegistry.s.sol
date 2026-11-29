// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentRegistry} from "../src/WelsentRegistry.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Deterministic (CREATE2 through the canonical deployer): the same address on every EVM network of the family.
///   WELSENT_REGISTRY_OWNER=<cold key address> forge script script/DeployRegistry.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployRegistry is WelsentDeployments {
    function run() external returns (WelsentRegistry registry) {
        address expected = registryAddress();
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentRegistry(expected);
        }
        address owner = vm.envAddress("WELSENT_REGISTRY_OWNER");
        uint256 delay = mainnet() ? 7 days : 1 hours;
        vm.startBroadcast();
        registry = new WelsentRegistry{salt: REGISTRY_SALT}(owner, delay);
        vm.stopBroadcast();
        require(address(registry) == expected, "unexpected address");
        console.log("WelsentRegistry deployed at", address(registry));
    }
}
