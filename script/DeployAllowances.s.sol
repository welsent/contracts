// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentAllowances} from "../src/WelsentAllowances.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Deterministic (CREATE2 through the canonical deployer): the same address on every EVM network of the family; the
/// owner is the registry's cold key, the delay the registry's.
///   WELSENT_REGISTRY_OWNER=<cold key address> forge script script/DeployAllowances.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployAllowances is WelsentDeployments {
    function run() external returns (WelsentAllowances allowances) {
        address expected = allowancesAddress();
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentAllowances(expected);
        }
        address owner = vm.envAddress("WELSENT_REGISTRY_OWNER");
        uint256 delay = mainnet() ? 7 days : 1 hours;
        vm.startBroadcast();
        allowances = new WelsentAllowances{salt: ALLOWANCES_SALT}(owner, delay);
        vm.stopBroadcast();
        require(address(allowances) == expected, "unexpected address");
        console.log("WelsentAllowances deployed at", address(allowances));
    }
}
