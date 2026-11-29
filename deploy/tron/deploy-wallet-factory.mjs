// Deploys WelsentWalletFactory (src/WelsentWallet.sol, built by Foundry into out/) to TRON Nile (mainnet with WELSENT_MAINNET=true, deploy/tron/network.mjs); the deployer
// DEPLOYER_PRIVATE_KEY_BASE (hex) pays; TronGrid's API key is WALLET__TRONGRID_API_KEY. The constructor takes:
//  - the implementation's signing window origins (audit/INTERNAL_REVIEW.md X-1) — the testnet set, as MandateValidator's
//    on EVM (script/WelsentDeployments.sol); with WELSENT_MAINNET=true production's only;
//  - WELSENT_REGISTRY=<T…> — the version registry (deploy-registry.mjs) its wallets may move to at once;
//  - the delays as one tuple (root, recovery, shortest root delay an owner may choose): 24 hours, 24 hours and 1 hour
//    with WELSENT_MAINNET=true, 5 minutes each on Nile;
//  - the fee cap (a fee may be a twentieth of the item plus the token's allowance): the tokens below, WELSENT_ALLOWANCES and
//    TRX's maximum allowance;
//  - WELSENT_EXECUTORS=<T…,T…> — the WelsentExecutors registries (deploy-executors.mjs) its wallets take their executor
//    from.
// Prints the factory, its implementation, the init code hash, the arguments and the cost in TRX:
//   forge build && WELSENT_REGISTRY=<T…> WELSENT_ALLOWANCES=<T…> WELSENT_EXECUTORS=<T…,T…> DEPLOYER_PRIVATE_KEY_BASE=<hex> \
//     WALLET__TRONGRID_API_KEY=… node deploy/tron/deploy-wallet-factory.mjs
import { readFileSync } from 'node:fs';
import { MAINNET, deployOnce, tronOnProfile } from './network.mjs';
import { encodeAbiParameters } from 'viem';

const tron = tronOnProfile(process.env.DEPLOYER_PRIVATE_KEY_BASE);
const artifact = JSON.parse(readFileSync(new URL('../../out/WelsentWallet.sol/WelsentWalletFactory.json', import.meta.url), 'utf8'));
const signingOrigins = MAINNET
  ? ['https://sign.welsent.com']
  : ['https://sign.welsent.com', 'https://sign.welsent.dev', 'http://localhost:5190'];
const delay = MAINNET ? 24 * 60 * 60 : 5 * 60;
const minRootDelay = MAINNET ? 60 * 60 : 5 * 60;
// The tokens a fee may be in are fixed here (USDT, TRX); their allowances live in WelsentAllowances
// (WELSENT_ALLOWANCES=<T…>, deploy-allowances.mjs: its owner, a public delay), bounded in the code by ten whole tokens
// and TRX's maximum — 50 TRX, a first payout's network fee with the wallet's creation, with room.
const feeTokens = MAINNET
  ? ['TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', null]
  : ['TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf', null];
const nativeMax = 50_000_000;
const fees = [
  feeTokens.map((token) => (token ? tron.address.toHex(token) : '410000000000000000000000000000000000000000')),
  tron.address.toHex(process.env.WELSENT_ALLOWANCES.trim()), nativeMax,
];
const executorRegistries = process.env.WELSENT_EXECUTORS.split(',').map((value) => value.trim());
// The factory and its implementation take several million energy, burnt when the deployer has none of its own; a
// deployment short of it burns its fee limit for nothing — deployOnce sends nothing without the energy the node's
// simulation of this deployment takes, and limits the fee to it.
// TronWeb does not encode a tuple constructor argument — the arguments are ABI-encoded here (the same encoding, with
// 20-byte addresses) and appended to the bytecode, the constructor's inputs left out of the ABI given to TronWeb.
const evm = (hex41) => `0x${hex41.slice(2)}`;
const constructorInputs = artifact.abi.find((entry) => entry.type === 'constructor').inputs;
const encoded = encodeAbiParameters(constructorInputs, [
  signingOrigins, evm(tron.address.toHex(process.env.WELSENT_REGISTRY.trim())),
  { root: delay, recovery: delay, minRoot: minRootDelay },
  { tokens: fees[0].map(evm), allowances: evm(fees[1]), nativeMax: BigInt(fees[2]) },
  executorRegistries.map((registry) => evm(tron.address.toHex(registry))),
]);
const factory = await deployOnce(tron, {
  label: 'wallet factory', abi: artifact.abi.filter((entry) => entry.type !== 'constructor'), bytecode: artifact.bytecode.object.replace(/^0x/, '') + encoded.slice(2),
});
if (!factory) process.exit(0);
const address = factory.address;
const deployed = await tron.contract(artifact.abi, address);
const implementation = tron.address.fromHex(await deployed.implementation().call());
const initCodeHash = await deployed.initCodeHash().call();
console.log(JSON.stringify({ factory: address, implementation, initCodeHash, signingOrigins, delaySeconds: delay, minRootDelaySeconds: minRootDelay, feeTokens, allowances: process.env.WELSENT_ALLOWANCES.trim(), nativeMax, executorRegistries, costTrx: factory.costTrx, energy: factory.energy }, null, 2));
