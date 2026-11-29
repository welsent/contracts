// Deploys WelsentRegistry (src/WelsentRegistry.sol, built by Foundry into out/) to TRON Nile (mainnet with WELSENT_MAINNET=true, deploy/tron/network.mjs) — the versions TRON wallets
// may move to at once. Its owner is REGISTRY_OWNER (T…); the delay is 1 hour, 7 days with WELSENT_MAINNET=true. The
// deployer DEPLOYER_PRIVATE_KEY_BASE (hex) pays; TronGrid's API key is WALLET__TRONGRID_API_KEY. Prints the address, the
// owner and the delay read back, and the cost in TRX. Deployed once (deployOnce, network.mjs: a second run prints the
// first one's result; ESTIMATE=1 only prices it; 2026-11-28 — it had a flat 2 000 TRX fee limit and no such record):
//   forge build && REGISTRY_OWNER=<T…> DEPLOYER_PRIVATE_KEY_BASE=<hex> WALLET__TRONGRID_API_KEY=… node deploy/tron/deploy-registry.mjs
import { readFileSync } from 'node:fs';
import { encodeAbiParameters } from 'viem';
import { deployOnce, MAINNET, tronOnProfile } from './network.mjs';

const tron = tronOnProfile(process.env.DEPLOYER_PRIVATE_KEY_BASE);
const artifact = JSON.parse(readFileSync(new URL('../../out/WelsentRegistry.sol/WelsentRegistry.json', import.meta.url), 'utf8'));
const owner = process.env.REGISTRY_OWNER.trim();
const delay = MAINNET ? 7 * 86400 : 3600;
const encoded = encodeAbiParameters(artifact.abi.find((entry) => entry.type === 'constructor').inputs, [`0x${tron.address.toHex(owner).slice(2)}`, BigInt(delay)]);
const created = await deployOnce(tron, {
  label: `registry ${owner}`, abi: artifact.abi.filter((entry) => entry.type !== 'constructor'), bytecode: artifact.bytecode.object.replace(/^0x/, '') + encoded.slice(2),
});
if (created) {
  const contract = await tron.contract(artifact.abi, created.address);
  console.log(JSON.stringify({
    registry: created.address, owner: tron.address.fromHex(await contract.owner().call()), delay: Number(await contract.DELAY().call()), costTrx: created.costTrx, energy: created.energy,
  }, null, 2));
}
