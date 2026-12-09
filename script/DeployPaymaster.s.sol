// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentPaymaster, WelsentPaymasterProxy} from "../src/WelsentPaymaster.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Welsent's own paymaster: its implementation and its proxy, deterministic (CREATE2 through the canonical
/// deployer) — the same address on every EVM network of the family. Its deposit is topped up by anyone (`deposit()`);
/// its stake — the owner (`addStake`, the cold key), after this.
///   WELSENT_REGISTRY_OWNER=<cold key address> WELSENT_PAYMASTER_SIGNER=<hot signer address> \
///     forge script script/DeployPaymaster.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployPaymaster is WelsentDeployments {
    function run() external returns (address paymaster) {
        address implementation = paymasterImplementationAddress();
        paymaster = welsentPaymasterAddress();
        vm.startBroadcast();
        // A deployed paymaster keeps its implementation: the implementation's address follows the source of its
        // imports, so a later edit there must not deploy a second one beside it.
        if (paymaster.code.length == 0) {
            if (implementation.code.length == 0) {
                require(address(new WelsentPaymaster{salt: PAYMASTER_IMPLEMENTATION_SALT}()) == implementation, "unexpected implementation");
            }
            address created = address(new WelsentPaymasterProxy{salt: PAYMASTER_SALT}(
                implementation, vm.envAddress("WELSENT_REGISTRY_OWNER"), vm.envAddress("WELSENT_PAYMASTER_SIGNER")
            ));
            require(created == paymaster, "unexpected address");
        }
        vm.stopBroadcast();
        console.log("WelsentPaymaster at", paymaster);
    }
}
