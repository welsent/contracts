// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {WelsentDeployments} from "../script/WelsentDeployments.sol";
import {WelsentMandateValidator} from "../src/WelsentMandateValidator.sol";
import {WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";

/// The deployment's delays: with WELSENT_MAINNET=true 24 hours (the root delay's minimum 1 hour), otherwise 5 minutes.
contract DeploymentDelaysTest is Test, WelsentDeployments {
    function test_mainnetDelaysAreTwentyFourHours() public {
        vm.setEnv("WELSENT_MAINNET", "true");
        vm.chainId(8453);
        assertEq(rootDelay(), 24 hours);
        assertEq(recoveryDelay(), 24 hours);
        assertEq(minRootDelay(), 1 hours);
    }

    function test_testnetDelaysAreFiveMinutes() public {
        vm.setEnv("WELSENT_MAINNET", "false");
        assertEq(rootDelay(), 5 minutes);
        assertEq(recoveryDelay(), 5 minutes);
        assertEq(minRootDelay(), 5 minutes);
    }

    /// The self-paid cap per chain: mainnet lists the live and the reserved networks, an unlisted chain gets none.
    function _oneRegistry() internal pure returns (address[] memory registries) {
        registries = new address[](1);
        registries[0] = address(0xE0);
    }

    function test_unsponsoredCapsPerChain() public {
        vm.setEnv("WELSENT_MAINNET", "true");
        vm.chainId(8453);
        string[] memory origins = new string[](1);
        origins[0] = "https://localhost";
        WelsentMandateValidator mandate = new WelsentMandateValidator(PAYMASTER, address(0), origins, address(0), new uint256[](0), _oneRegistry());
        WelsentRecoveryModule recovery = new WelsentRecoveryModule(address(mandate), 24 hours);
        WelsentRootValidator root = new WelsentRootValidator(address(mandate), address(recovery), address(this), 24 hours, 1 hours, unsponsoredCaps());
        vm.chainId(8453);
        assertEq(root.unsponsoredCap(), 0.005 ether);
        vm.chainId(137);
        assertEq(root.unsponsoredCap(), 20 ether);
        vm.chainId(534352);
        assertEq(root.unsponsoredCap(), 0.005 ether);
        vm.chainId(999999);
        assertEq(root.unsponsoredCap(), 0);
    }

    /// `mainnet()` from outside, for `expectRevert`.
    function profile() external view returns (bool) {
        return mainnet();
    }

    /// R3-13: the profile must match the chain — the testnet one only on a test network, the mainnet one never there.
    function test_theProfileMatchesTheChain() public {
        vm.setEnv("WELSENT_MAINNET", "false");
        vm.chainId(84532);
        assertFalse(this.profile());
        vm.chainId(8453);
        vm.expectRevert(bytes("the testnet profile on a network that is not a test network: set WELSENT_MAINNET=true"));
        this.profile();
        vm.setEnv("WELSENT_MAINNET", "true");
        assertTrue(this.profile());
        vm.chainId(80002);
        vm.expectRevert(bytes("WELSENT_MAINNET=true on a test network"));
        this.profile();
    }

    function test_contractsTakeTheirDelays() public {
        string[] memory origins = new string[](1);
        origins[0] = "https://localhost";
        WelsentMandateValidator mandate = new WelsentMandateValidator(PAYMASTER, address(0), origins, address(0), new uint256[](0), _oneRegistry());
        WelsentRecoveryModule recovery = new WelsentRecoveryModule(address(mandate), 5 minutes);
        WelsentRootValidator root = new WelsentRootValidator(address(mandate), address(recovery), address(this), 5 minutes, 5 minutes, new uint256[](0));
        assertEq(recovery.DELAY(), 5 minutes);
        assertEq(root.DEFAULT_DELAY(), 5 minutes);
        assertEq(root.delayOf(address(0xBEEF)), 5 minutes);
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.DelayTooLong.selector, uint48(73 hours)));
        new WelsentRootValidator(address(mandate), address(recovery), address(this), 73 hours, 1 hours, new uint256[](0));
        // A minimum delay, never zero and never above the default.
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.DelayTooShort.selector, uint48(0)));
        new WelsentRootValidator(address(mandate), address(recovery), address(this), 24 hours, 0, new uint256[](0));
        vm.expectRevert(abi.encodeWithSelector(WelsentRootValidator.DelayTooShort.selector, uint48(25 hours)));
        new WelsentRootValidator(address(mandate), address(recovery), address(this), 24 hours, 25 hours, new uint256[](0));
        vm.expectRevert(WelsentRecoveryModule.ZeroDelay.selector);
        new WelsentRecoveryModule(address(mandate), 0);
    }
}
