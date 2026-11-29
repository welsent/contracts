// Deploys WelsentExecutors (src/WelsentExecutors.sol, built by Foundry into out/) to TRON Nile (mainnet with WELSENT_MAINNET=true, deploy/tron/network.mjs): its owner REGISTRY_OWNER,
// its executor EXECUTOR, its admins the Passkeys (ADMIN_X / ADMIN_Y: P-256 `x` and `y`, comma-separated, the same
// order). The factory (deploy-wallet-factory.mjs, WELSENT_EXECUTORS) then lists the addresses of these registries. A
// second run of the same deployment does not deploy again (deployOnce, network.mjs: ESTIMATE=1 only prices it); the deployer DEPLOYER_PRIVATE_KEY_BASE (hex) pays; TronGrid's API key is WALLET__TRONGRID_API_KEY.
// Prints the address, the owner and the executor read back, and the cost in TRX:
//   forge build && REGISTRY_OWNER=<T…> EXECUTOR=<T…> ADMIN_X=<x1,…> ADMIN_Y=<y1,…> DEPLOYER_PRIVATE_KEY_BASE=<hex> \
//     WALLET__TRONGRID_API_KEY=… node deploy/tron/deploy-executors.mjs
import { readFileSync } from 'node:fs';
import { deployOnce, tronOnProfile } from './network.mjs';
import { encodeAbiParameters } from 'viem';

const tron = tronOnProfile(process.env.DEPLOYER_PRIVATE_KEY_BASE);
const owner = process.env.REGISTRY_OWNER.trim();
const executor = process.env.EXECUTOR.trim();
const xs = process.env.ADMIN_X.split(',').map((value) => value.trim());
const ys = process.env.ADMIN_Y.split(',').map((value) => value.trim());
if (xs.length !== ys.length || xs.length === 0) throw new Error('ADMIN_X and ADMIN_Y must list the same number of keys');
const artifact = JSON.parse(readFileSync(new URL('../../out/WelsentExecutors.sol/WelsentExecutors.json', import.meta.url), 'utf8'));
const evm = (base58) => `0x${tron.address.toHex(base58).slice(2)}`;
const encoded = encodeAbiParameters(artifact.abi.find((entry) => entry.type === 'constructor').inputs, [
  evm(owner), evm(executor), xs.map((x, index) => ({ x, y: ys[index] })),
]);
const created = await deployOnce(tron, {
  label: `executors ${executor}`, abi: artifact.abi.filter((entry) => entry.type !== 'constructor'), bytecode: artifact.bytecode.object.replace(/^0x/, '') + encoded.slice(2),
});
if (created) {
  const registry = await tron.contract(artifact.abi, created.address);
  console.log(JSON.stringify({
    executors: created.address, ownerOnChain: tron.address.fromHex(await registry.owner().call()),
    executorOnChain: tron.address.fromHex(await registry.executor().call()), costTrx: created.costTrx, energy: created.energy,
  }, null, 2));
}
