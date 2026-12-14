// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/Script.sol";
import {WelsentEscrow, WelsentEscrowProxy} from "../src/WelsentEscrow.sol";
import {WelsentQuorumAdmins} from "../src/WelsentQuorumAdmins.sol";
import {WelsentDeployments} from "./WelsentDeployments.sol";

/// The escrow's constructor arguments per environment (`WELSENT_MAINNET`).
abstract contract WelsentEscrowConfig is WelsentDeployments {
    bytes32 constant ESCROW_IMPLEMENTATION_SALT = keccak256("welsent.escrow-implementation.v10");
    bytes32 constant ESCROW_SALT = keccak256("welsent.escrow.v10");

    /// The shortest hold, the notice bucket, the upgrade delay. On mainnet an upgrade waits longer than the longest hold
    /// and a bucket together.
    function escrowDelays() internal view returns (uint256 minHold, uint256 bucket, uint256 upgradeDelay) {
        return mainnet() ? (uint256(3 days), uint256(1 hours), uint256(8 days)) : (uint256(5 minutes), uint256(1 minutes), uint256(1 hours));
    }

    /// Mainnets whose native coin is not also an ERC-20 token that moves it: elsewhere (Arc, Celo) one balance under two
    /// token addresses would pass the shares and the freeze. The native tokens of Polygon (0x…1010) and of OP
    /// Mainnet (0xdead…0000) only show the balance: their `transfer` refuses. Check a network before adding it.
    function requireSupportedNetwork() internal view {
        if (!mainnet()) return;
        uint256 chain = block.chainid;
        require(
            chain == 8453 || chain == 42161 || chain == 56 || chain == 137 || chain == 1 || chain == 43114 || chain == 10,
            "the escrow is not checked for this network"
        );
    }

    function newImplementation() internal returns (WelsentEscrow) {
        requireSupportedNetwork();
        (uint256 minHold, uint256 bucket, uint256 upgradeDelay) = escrowDelays();
        return new WelsentEscrow{salt: ESCROW_IMPLEMENTATION_SALT}(0xff, minHold, bucket, upgradeDelay, signingOrigins());
    }
}

/// Deterministic (CREATE2 through the canonical deployer): the same address on every EVM network of one environment when
/// the owner, the operator, the admins and the threshold are the same. EVM networks only (CREATE2 prefix 0xff).
///   OWNER=<address> OPERATOR=<address> ADMIN_X=<x1,x2> ADMIN_Y=<y1,y2> ADMIN_THRESHOLD=<n> forge script \
///     script/DeployWelsentEscrow.s.sol:DeployWelsentEscrow --rpc-url <network> --private-key <deployer> --broadcast
contract DeployWelsentEscrow is WelsentEscrowConfig {
    function run() external returns (WelsentEscrow escrow) {
        requireSupportedNetwork();
        bytes32[] memory xs = vm.envBytes32("ADMIN_X", ",");
        bytes32[] memory ys = vm.envBytes32("ADMIN_Y", ",");
        require(xs.length == ys.length, "ADMIN_X and ADMIN_Y differ in length");
        WelsentQuorumAdmins.AdminKey[] memory admins = new WelsentQuorumAdmins.AdminKey[](xs.length);
        for (uint256 i = 0; i < xs.length; i++) admins[i] = WelsentQuorumAdmins.AdminKey(xs[i], ys[i]);
        bytes memory initialization = abi.encodeCall(
            WelsentEscrow.initialize, (vm.envAddress("OWNER"), vm.envAddress("OPERATOR"), admins, vm.envUint("ADMIN_THRESHOLD"))
        );
        (uint256 minHold, uint256 bucket, uint256 upgradeDelay) = escrowDelays();
        address implementation = vm.computeCreate2Address(ESCROW_IMPLEMENTATION_SALT, keccak256(abi.encodePacked(
            type(WelsentEscrow).creationCode, abi.encode(bytes1(0xff), minHold, bucket, upgradeDelay, signingOrigins())
        )));
        address expected = vm.computeCreate2Address(ESCROW_SALT, keccak256(abi.encodePacked(
            type(WelsentEscrowProxy).creationCode, abi.encode(implementation, initialization)
        )));
        if (expected.code.length > 0) {
            console.log("already deployed at", expected);
            return WelsentEscrow(expected);
        }
        vm.startBroadcast();
        if (implementation.code.length == 0) require(address(newImplementation()) == implementation, "unexpected implementation");
        escrow = WelsentEscrow(address(new WelsentEscrowProxy{salt: ESCROW_SALT}(implementation, initialization)));
        vm.stopBroadcast();
        require(address(escrow) == expected, "unexpected address");
        console.log("WelsentEscrow deployed at", expected);
        console.log("  implementation", implementation);
    }
}
