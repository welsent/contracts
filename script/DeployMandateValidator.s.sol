// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentMandateValidator} from "../src/WelsentMandateValidator.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// Deterministic (CREATE2 through the canonical deployer) so the module has the same address on every
/// EVM network. Salt and arguments: WelsentDeployments.
///   forge script script/DeployMandateValidator.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployMandateValidator is WelsentDeployments {
    function run() external returns (WelsentMandateValidator validator) {
        address expected = mandateValidatorAddress();
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentMandateValidator(expected);
        }
        vm.startBroadcast();
        validator = new WelsentMandateValidator{salt: MANDATE_VALIDATOR_SALT}(PAYMASTER, welsentPaymasterAddress(), signingOrigins(), allowancesAddress(), nativeMaxes(), executorRegistries());
        vm.stopBroadcast();
        require(address(validator) == expected, "unexpected address");
        console.log("WelsentMandateValidator deployed at", address(validator));
    }
}
