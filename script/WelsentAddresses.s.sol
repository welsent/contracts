// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Prints the addresses the module deploy scripts give on every EVM network (nothing is sent):
///   WELSENT_REGISTRY_OWNER=<cold key address> forge script script/WelsentAddresses.s.sol
contract WelsentAddresses is WelsentDeployments {
    function run() external view {
        console.log("WelsentRegistry ", registryAddress());
        console.log("WelsentMandateValidator", mandateValidatorAddress());
        console.log("WelsentRecoveryModule  ", recoveryModuleAddress());
        console.log("WelsentRootValidator   ", rootValidatorAddress());
    }
}
