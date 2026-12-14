// Deploys WelsentAllowances (src/WelsentAllowances.sol, built by deploy/tron/build.mjs) to TRON Nile (mainnet with WELSENT_MAINNET=true, deploy/tron/network.mjs) — the fee cap's allowance
// per token for TRON wallets; the same owner and delay as WelsentRegistry. Its owner is REGISTRY_OWNER (T…); the delay is
// 1 hour, 7 days with WELSENT_MAINNET=true. The deployer DEPLOYER_PRIVATE_KEY_BASE (hex) pays; TronGrid's API key is
// WALLET__TRONGRID_API_KEY. Prints the address, the owner and the delay read back, and the cost in TRX. Deployed once
// (deployOnce, network.mjs: a second run prints the first one's result; ESTIMATE=1 only prices it; 2026-11-28 — it had
// a flat 2 000 TRX fee limit and no such record):
//   TRON_SOLC=<path> node deploy/tron/build.mjs && REGISTRY_OWNER=<T…> DEPLOYER_PRIVATE_KEY_BASE=<hex> WALLET__TRONGRID_API_KEY=… node deploy/tron/deploy-allowances.mjs
import { encodeAbiParameters } from 'viem';
import { deployOnce, MAINNET, tronOnProfile, tronArtifact } from './network.mjs';

const tron = tronOnProfile(process.env.DEPLOYER_PRIVATE_KEY_BASE);
const artifact = tronArtifact('WelsentAllowances');
const owner = process.env.REGISTRY_OWNER.trim();
const delay = MAINNET ? 7 * 86400 : 3600;
const encoded = encodeAbiParameters(artifact.abi.find((entry) => entry.type === 'constructor').inputs, [`0x${tron.address.toHex(owner).slice(2)}`, BigInt(delay)]);
const created = await deployOnce(tron, {
  label: `allowances ${owner}`, abi: artifact.abi.filter((entry) => entry.type !== 'constructor'), bytecode: artifact.bytecode + encoded.slice(2),
});
if (created) {
  const contract = await tron.contract(artifact.abi, created.address);
  console.log(JSON.stringify({
    allowances: created.address, owner: tron.address.fromHex(await contract.owner().call()), delay: Number(await contract.DELAY().call()), costTrx: created.costTrx, energy: created.energy,
  }, null, 2));
}
