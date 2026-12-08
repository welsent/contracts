// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {WelsentMandateValidator} from "../src/WelsentMandateValidator.sol";
import {WelsentRecoveryModule} from "../src/WelsentRecoveryModule.sol";
import {WelsentRootValidator} from "../src/WelsentRootValidator.sol";
import {WelsentRegistry} from "../src/WelsentRegistry.sol";
import {WelsentAllowances} from "../src/WelsentAllowances.sol";
import {WelsentPaymaster, WelsentPaymasterProxy} from "../src/WelsentPaymaster.sol";

/// The CREATE2 salts and constructor arguments of Welsent's smart-account modules: each has the same address on every
/// EVM network (deployed through the canonical CREATE2 deployer). A new version of a contract changes its salt — and
/// the addresses of the contracts built on it. Deploy order: WelsentRegistry and WelsentAllowances (once per environment
/// family — testnets, mainnet), WelsentPaymaster (its implementation, then its proxy — once per family, then on every
/// network), WelsentMandateValidator, WelsentRecoveryModule, WelsentRootValidator.
abstract contract WelsentDeployments is Script {
    /// A new `WelsentMandateValidator` salt gives it a new address, so `WelsentRecoveryModule` (its constructor names it)
    /// and `WelsentRootValidator` (its whitelist) need new salts too.
    bytes32 constant MANDATE_VALIDATOR_SALT = keccak256("welsent.mandate-validator.v13");
    bytes32 constant RECOVERY_MODULE_SALT = keccak256("welsent.recovery-module.v15");
    bytes32 constant ROOT_VALIDATOR_SALT = keccak256("welsent.root-validator.v13");
    bytes32 constant REGISTRY_SALT = keccak256("welsent.registry.v1");
    /// Pimlico's paymaster (v0.7), the same address on every EVM network — one of the two sponsors of mandate operations.
    address constant PAYMASTER = 0x777777777777AeC03fd955926DbF81597e66834C;
    /// Welsent's own paymaster, the other sponsor — its code (the same everywhere) and its proxy, whose
    /// address commits to the owner (the registry's cold key, `WELSENT_REGISTRY_OWNER`) and the first signer
    /// (`WELSENT_PAYMASTER_SIGNER`, Welsent's hot key): one address per environment family on every network.
    bytes32 constant PAYMASTER_IMPLEMENTATION_SALT = keccak256("welsent.paymaster-implementation.v1");
    bytes32 constant PAYMASTER_SALT = keccak256("welsent.paymaster.v1");

    function paymasterImplementationAddress() internal pure returns (address) {
        return vm.computeCreate2Address(PAYMASTER_IMPLEMENTATION_SALT, keccak256(type(WelsentPaymaster).creationCode));
    }

    function paymasterCode() internal view returns (bytes memory) {
        return abi.encodePacked(
            type(WelsentPaymasterProxy).creationCode,
            abi.encode(paymasterImplementationAddress(), vm.envAddress("WELSENT_REGISTRY_OWNER"), vm.envAddress("WELSENT_PAYMASTER_SIGNER"))
        );
    }

    /// The test networks' deployed paymaster proxy. Its implementation imports `WelsentMandateValidator.sol`, so every
    /// change of WelsentMandateValidator changes the implementation's bytecode metadata and the address computed from the
    /// current source: once a family's paymaster is deployed, its address is pinned here.
    address constant TESTNET_WELSENT_PAYMASTER = 0x787c65F2132dE48221acE67ccD4af7Bb38E7416F;
    /// The main networks' paymaster proxy (deployed 2026-11-28, artifacts/deployments/mainnet.json), pinned the same way.
    address constant MAINNET_WELSENT_PAYMASTER = 0xA422e35e9Bd7341DD14A31a3df6BB505E7cF3A82;

    function welsentPaymasterAddress() internal view returns (address) {
        return mainnet() ? MAINNET_WELSENT_PAYMASTER : TESTNET_WELSENT_PAYMASTER;
    }

    /// The signing window origins WelsentMandateValidator accepts for a payout to a new recipient (audit/INTERNAL_REVIEW.md X-1):
    /// mainnet (`WELSENT_MAINNET=true`) only production's; the test networks also staging's and the local one.
    function signingOrigins() internal view returns (string[] memory origins) {
        if (mainnet()) {
            origins = new string[](1);
            origins[0] = "https://sign.welsent.com";
        } else {
            origins = new string[](3);
            (origins[0], origins[1], origins[2]) = ("https://sign.welsent.com", "https://sign.welsent.dev", "http://localhost:5190");
        }
    }

    /// The registry's owner — Welsent's cold key of the environment family (`WELSENT_REGISTRY_OWNER`) — and its delay:
    /// 7 days on mainnet, 1 hour on the test networks (to test moves).
    function registryCode() internal view returns (bytes memory) {
        address owner = vm.envAddress("WELSENT_REGISTRY_OWNER");
        uint256 delay = mainnet() ? 7 days : 1 hours;
        return abi.encodePacked(type(WelsentRegistry).creationCode, abi.encode(owner, delay));
    }

    /// The root operations' default delay and the recovery delay: 24 hours on mainnet — fixed here, never
    /// configurable; 5 minutes on the test networks, so a test does not wait a day.
    function rootDelay() internal view returns (uint48) {
        return mainnet() ? 24 hours : 5 minutes;
    }

    /// The shortest root delay an owner may choose: 1 hour on mainnet; 5 minutes on the test networks.
    function minRootDelay() internal view returns (uint48) {
        return mainnet() ? 1 hours : 5 minutes;
    }

    /// What an operation the account pays itself (no paymaster) may cost per chain, in its native coin:
    /// mainnet — the networks Welsent runs on and the reserved ones; estimates, not yet checked against real gas prices.
    /// A chain not listed: never.
    function unsponsoredCaps() internal view returns (uint256[] memory caps) {
        if (mainnet()) {
            caps = new uint256[](18);
            caps[0] = _cap(8453, 0.005 ether); // Base
            caps[1] = _cap(42161, 0.005 ether); // Arbitrum One
            caps[2] = _cap(56, 0.02 ether); // BNB Chain
            caps[3] = _cap(137, 20 ether); // Polygon (POL)
            caps[4] = _cap(1, 0.05 ether); // Ethereum
            caps[5] = _cap(43114, 1 ether); // Avalanche C (AVAX)
            caps[6] = _cap(10, 0.005 ether); // OP Mainnet
            caps[7] = _cap(5042, 5 ether); // Arc (USDC as the native coin, 18 decimals — verify)
            caps[8] = _cap(4217, 5 ether); // Tempo (stablecoin gas — verify)
            caps[9] = _cap(130, 0.005 ether); // Unichain
            caps[10] = _cap(42220, 20 ether); // Celo
            caps[11] = _cap(59144, 0.005 ether); // Linea
            caps[12] = _cap(480, 0.005 ether); // World Chain
            caps[13] = _cap(57073, 0.005 ether); // Ink
            caps[14] = _cap(146, 20 ether); // Sonic (S)
            caps[15] = _cap(5000, 20 ether); // Mantle (MNT)
            caps[16] = _cap(100, 2 ether); // Gnosis (xDAI)
            caps[17] = _cap(534352, 0.005 ether); // Scroll
        } else {
            caps = new uint256[](4);
            caps[0] = _cap(84532, 0.05 ether); // Base Sepolia
            caps[1] = _cap(421614, 0.05 ether); // Arbitrum Sepolia
            caps[2] = _cap(97, 0.1 ether); // BNB testnet
            caps[3] = _cap(80002, 50 ether); // Polygon Amoy
        }
    }

    /// The mainnet profile (`WELSENT_MAINNET=true`) or the test networks' — and the chain must be one of that profile:
    /// the testnet profile only on the test networks Welsent uses (and a local chain, 31337), the mainnet profile never
    /// on them. A testnet profile deployed on a mainnet would keep 5-minute delays and testnet signing origins for good
    /// (audit/INTERNAL_REVIEW.md R3-13).
    function mainnet() internal view returns (bool isMainnet) {
        isMainnet = vm.envOr("WELSENT_MAINNET", false);
        uint256 chain = block.chainid;
        bool testChain = chain == 84532 || chain == 421614 || chain == 97 || chain == 80002 || chain == 11155111 || chain == 31337;
        require(isMainnet != testChain, isMainnet ? "WELSENT_MAINNET=true on a test network" : "the testnet profile on a network that is not a test network: set WELSENT_MAINNET=true");
    }

    function _cap(uint256 chainId, uint256 wei_) internal pure returns (uint256) {
        return chainId << 96 | wei_;
    }

    function recoveryDelay() internal view returns (uint48) {
        return mainnet() ? 24 hours : 5 minutes;
    }

    /// The test networks' deployed registry and allowances: a source change (a rename, a comment) changes their bytecode
    /// metadata and the address computed from the current source, as with the paymaster — so they are pinned here.
    address constant TESTNET_REGISTRY = 0x53c31640500F894361df6d083eb2bCaD7F95eEf5;
    address constant TESTNET_ALLOWANCES = 0x264C4239961313D50474CF04FBd833231c362684;

    function registryAddress() internal view returns (address) {
        if (!mainnet()) return TESTNET_REGISTRY;
        return vm.computeCreate2Address(REGISTRY_SALT, keccak256(registryCode()));
    }

    /// The fee cap's allowances live in `WelsentAllowances` (one per environment family, the registry's
    /// cold key and delay); the values per token (e.g. 1 USDC on Base, 1e18 for BNB chain's 18-decimal stablecoins) are
    /// proposed there by the owner tool. Its address is the same on every EVM network.
    bytes32 constant ALLOWANCES_SALT = keccak256("welsent.allowances.v1");

    function allowancesCode() internal view returns (bytes memory) {
        address owner = vm.envAddress("WELSENT_REGISTRY_OWNER");
        uint256 delay = mainnet() ? 7 days : 1 hours;
        return abi.encodePacked(type(WelsentAllowances).creationCode, abi.encode(owner, delay));
    }

    function allowancesAddress() internal view returns (address) {
        if (!mainnet()) return TESTNET_ALLOWANCES;
        return vm.computeCreate2Address(ALLOWANCES_SALT, keccak256(allowancesCode()));
    }

    /// The native coin's maximum allowance per chain (what `WelsentAllowances` can never exceed): a network's first
    /// payout with its wallet's creation, with room. Estimates, not yet checked against real gas prices.
    function nativeMaxes() internal view returns (uint256[] memory maxes) {
        if (mainnet()) {
            maxes = new uint256[](18);
            maxes[0] = _cap(8453, 0.005 ether); // Base
            maxes[1] = _cap(42161, 0.005 ether); // Arbitrum One
            maxes[2] = _cap(56, 0.02 ether); // BNB Chain
            maxes[3] = _cap(137, 20 ether); // Polygon (POL)
            maxes[4] = _cap(1, 0.02 ether); // Ethereum
            maxes[5] = _cap(43114, 0.5 ether); // Avalanche C
            maxes[6] = _cap(10, 0.005 ether); // OP Mainnet
            maxes[7] = _cap(5042, 10 ether); // Arc (USDC as the native coin — verify its decimals)
            maxes[8] = _cap(4217, 10 ether); // Tempo (verify)
            maxes[9] = _cap(130, 0.005 ether); // Unichain
            maxes[10] = _cap(42220, 20 ether); // Celo
            maxes[11] = _cap(59144, 0.005 ether); // Linea
            maxes[12] = _cap(480, 0.005 ether); // World Chain
            maxes[13] = _cap(57073, 0.005 ether); // Ink
            maxes[14] = _cap(146, 20 ether); // Sonic
            maxes[15] = _cap(5000, 20 ether); // Mantle
            maxes[16] = _cap(100, 2 ether); // Gnosis
            maxes[17] = _cap(534352, 0.005 ether); // Scroll
        } else {
            maxes = new uint256[](4);
            maxes[0] = _cap(84532, 0.005 ether); // Base Sepolia
            maxes[1] = _cap(421614, 0.005 ether); // Arbitrum Sepolia
            maxes[2] = _cap(97, 0.02 ether); // BNB testnet
            maxes[3] = _cap(80002, 20 ether); // Polygon Amoy
        }
    }

    /// The `WelsentExecutors` of each environment of the family (comma-separated; mainnet — one), deployed first
    /// (`DeployExecutors.s.sol`, once per environment).
    function executorRegistries() internal view returns (address[] memory) {
        return vm.envAddress("WELSENT_EXECUTORS", ",");
    }

    function mandateValidatorCode() internal view returns (bytes memory) {
        return abi.encodePacked(
            type(WelsentMandateValidator).creationCode,
            abi.encode(PAYMASTER, welsentPaymasterAddress(), signingOrigins(), allowancesAddress(), nativeMaxes(), executorRegistries())
        );
    }

    function mandateValidatorAddress() internal view returns (address) {
        return vm.computeCreate2Address(MANDATE_VALIDATOR_SALT, keccak256(mandateValidatorCode()));
    }

    function recoveryModuleCode() internal view returns (bytes memory) {
        return abi.encodePacked(type(WelsentRecoveryModule).creationCode, abi.encode(mandateValidatorAddress(), recoveryDelay()));
    }

    function recoveryModuleAddress() internal view returns (address) {
        return vm.computeCreate2Address(RECOVERY_MODULE_SALT, keccak256(recoveryModuleCode()));
    }

    function rootValidatorCode() internal view returns (bytes memory) {
        return abi.encodePacked(type(WelsentRootValidator).creationCode, abi.encode(mandateValidatorAddress(), recoveryModuleAddress(), registryAddress(), rootDelay(), minRootDelay(), unsponsoredCaps()));
    }

    function rootValidatorAddress() internal view returns (address) {
        return vm.computeCreate2Address(ROOT_VALIDATOR_SALT, keccak256(rootValidatorCode()));
    }
}
