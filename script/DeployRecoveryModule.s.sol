// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Deterministic (CREATE2 through the canonical deployer): the same address on every EVM network. Needs the
/// WelsentMandateValidator of WelsentDeployments deployed first; the root validator comes from each account.
///   forge script script/DeployRecoveryModule.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployRecoveryModule is WelsentDeployments {
    function run() external returns (WelsentRecoveryModule module) {
        address mandate = mandateValidatorAddress();
        require(mandate.code.length > 0, "WelsentMandateValidator is not deployed here");
        address expected = recoveryModuleAddress();
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentRecoveryModule(expected);
        }
        vm.startBroadcast();
        module = new WelsentRecoveryModule{salt: RECOVERY_MODULE_SALT}(mandate, recoveryDelay());
        vm.stopBroadcast();
        require(address(module) == expected, "unexpected address");
        console.log("WelsentRecoveryModule deployed at", address(module));
    }
}
