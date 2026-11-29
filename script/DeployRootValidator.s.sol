// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Deterministic (CREATE2 through the canonical deployer): the same address on every EVM network. Its module
/// whitelist is the WelsentMandateValidator and WelsentRecoveryModule of WelsentDeployments, its registry WelsentRegistry — deployed first.
///   forge script script/DeployRootValidator.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployRootValidator is WelsentDeployments {
    function run() external returns (WelsentRootValidator validator) {
        address mandate = mandateValidatorAddress();
        address recovery = recoveryModuleAddress();
        address registry = registryAddress();
        require(mandate.code.length > 0 && recovery.code.length > 0 && registry.code.length > 0, "WelsentRegistry / WelsentMandateValidator / WelsentRecoveryModule are not deployed here");
        address expected = rootValidatorAddress();
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentRootValidator(expected);
        }
        vm.startBroadcast();
        validator = new WelsentRootValidator{salt: ROOT_VALIDATOR_SALT}(mandate, recovery, registry, rootDelay(), minRootDelay(), unsponsoredCaps());
        vm.stopBroadcast();
        require(address(validator) == expected, "unexpected address");
        console.log("WelsentRootValidator deployed at", address(validator));
    }
}
