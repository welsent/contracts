// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";
import {WelsentExecutors} from "../src/WelsentExecutors.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// One `WelsentExecutors` per Welsent environment (dev, stg, prd) — its owner the registry's cold key, its
/// executor the environment's hot key, its admins the Passkeys (P-256 `x` and `y` lists in the same order). CREATE2: the
/// same address on every EVM network of the environment; `WelsentMandateValidator` is then deployed with every environment's
/// address (`WELSENT_EXECUTORS`).
///   WELSENT_REGISTRY_OWNER=<cold key> EXECUTOR=<hot key address> ADMIN_X=<x1,x2> ADMIN_Y=<y1,y2> forge script script/DeployExecutors.s.sol --rpc-url <network> --private-key <deployer> --broadcast
contract DeployExecutors is WelsentDeployments {
    bytes32 constant EXECUTORS_SALT = keccak256("welsent.executors.v2");

    function run() external returns (WelsentExecutors executors) {
        bytes32[] memory xs = vm.envBytes32("ADMIN_X", ",");
        bytes32[] memory ys = vm.envBytes32("ADMIN_Y", ",");
        require(xs.length == ys.length, "ADMIN_X and ADMIN_Y differ in length");
        WelsentAdmins.AdminKey[] memory admins = new WelsentAdmins.AdminKey[](xs.length);
        for (uint256 i = 0; i < xs.length; i++) admins[i] = WelsentAdmins.AdminKey(xs[i], ys[i]);
        address owner = vm.envAddress("WELSENT_REGISTRY_OWNER");
        address executor = vm.envAddress("EXECUTOR");
        bytes memory code = abi.encodePacked(type(WelsentExecutors).creationCode, abi.encode(owner, executor, admins));
        address expected = vm.computeCreate2Address(EXECUTORS_SALT, keccak256(code));
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentExecutors(expected);
        }
        vm.startBroadcast();
        executors = new WelsentExecutors{salt: EXECUTORS_SALT}(owner, executor, admins);
        vm.stopBroadcast();
        require(address(executors) == expected, "unexpected address");
        console.log("WelsentExecutors deployed at", address(executors));
    }
}
