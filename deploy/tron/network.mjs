// The network a TRON deploy script runs on and the profile it deploys, from one switch (audit/INTERNAL_REVIEW.md
// R3-13): WELSENT_MAINNET=true — TRON mainnet (api.trongrid.io) with production's origins and delays, otherwise Nile
// with the testnets'. The host is never set apart from the profile, so a testnet profile cannot reach mainnet.
import { readFileSync } from 'node:fs';
import { TronWeb } from 'tronweb';

export const MAINNET = process.env.WELSENT_MAINNET === 'true';
export const FULL_HOST = MAINNET ? 'https://api.trongrid.io' : 'https://nile.trongrid.io';

/** TronGrid's API key: WALLET__TRONGRID_API_KEY, or TRONGRID_API_KEY (Wallet's environment under scripts/env/run.mjs WALLET). */
export const TRONGRID_API_KEY = process.env.WALLET__TRONGRID_API_KEY || process.env.TRONGRID_API_KEY || '';

/** A contract built by TRON's solc (deploy/tron/build.mjs): its ABI and creation code, hex without 0x. */
export function tronArtifact(name) {
  try {
    return JSON.parse(readFileSync(new URL(`../../out-tron/${name}.json`, import.meta.url), 'utf8'));
  } catch {
    throw new Error(`out-tron/${name}.json is missing: run deploy/tron/build.mjs first`);
  }
}

/** TronWeb on the profile's network: TronGrid's API key (above), `privateKey` (hex) signing. */
export function tronOnProfile(privateKey) {
  console.log(`TRON ${MAINNET ? 'mainnet' : 'Nile'} (${FULL_HOST}), the ${MAINNET ? 'mainnet' : 'testnet'} profile`);
  // ESTIMATE=1 with DEPLOYER_ADDRESS and no key: priced as that address, nothing can be signed (2026-11-28).
  if (!privateKey && process.env.ESTIMATE === '1' && process.env.DEPLOYER_ADDRESS) {
    const viewer = new TronWeb({ fullHost: FULL_HOST, headers: TRONGRID_API_KEY ? { 'TRON-PRO-API-KEY': TRONGRID_API_KEY } : {} });
    viewer.setAddress(process.env.DEPLOYER_ADDRESS.trim());
    return viewer;
  }
  return new TronWeb({ fullHost: FULL_HOST, headers: TRONGRID_API_KEY ? { 'TRON-PRO-API-KEY': TRONGRID_API_KEY } : {}, privateKey: privateKey.trim().replace(/^0x/, '') });
}

/**
 * Deploys a contract once. The node simulates the deployment first (the energy it takes with these constructor
 * arguments). The fee limit is that energy plus 15% at the network's energy price — TRON counts every unit of energy
 * against it, the deployer's own (staked or rented) too, so a limit covering only the part to burn would stop the
 * deployment short of energy (2026-11-28, found before mainnet: with rented energy the limit was near zero). Nothing is
 * sent unless the deployer holds the TRX of the part its own energy does not cover plus the bandwidth; on mainnet
 * nothing is sent either unless its own energy covers the whole estimate (ALLOW_BURN=1 accepts burning TRX instead;
 * NO_BURN=1 applies the same rule on Nile).
 * The transaction id is written to deployed-<network>.json before it is broadcast, keyed by the label and the code with
 * its arguments: a second run of the same deployment prints the first one's result (or says it is still pending, or
 * that it failed) instead of deploying again. ESTIMATE=1 prints the estimate and sends nothing.
 */
export async function deployOnce(tron, { label, abi, bytecode }) {
  const { existsSync, writeFileSync } = await import('node:fs');
  const { keccak256 } = await import('viem');
  const stateFile = new URL(`./deployed-${MAINNET ? 'mainnet' : 'nile'}.json`, import.meta.url);
  const state = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};
  const save = () => writeFileSync(stateFile, `${JSON.stringify(state, null, 2)}\n`);
  const key = `${label}:${keccak256(`0x${bytecode}`)}`;
  const from = tron.defaultAddress.base58;
  if (state[key]) {
    const info = await tron.trx.getTransactionInfo(state[key].txid);
    if (!info.id) throw new Error(`${label}: ${state[key].txid} is not confirmed yet — run again later, nothing was sent`);
    if (info.receipt?.result !== 'SUCCESS') throw new Error(`${label}: ${state[key].txid} failed (${info.receipt?.result}, ${(info.fee ?? 0) / 1e6} TRX burnt); remove its entry from ${stateFile.pathname} to try again`);
    const address = tron.address.fromHex(info.contract_address);
    console.log(`${label}: already deployed at ${address} (${state[key].txid})`);
    return { address, txid: state[key].txid, costTrx: (info.fee ?? 0) / 1e6, already: true };
  }
  const simulated = await fetch(`${FULL_HOST}/wallet/triggerconstantcontract`, {
    method: 'POST', headers: TRONGRID_API_KEY ? { 'TRON-PRO-API-KEY': TRONGRID_API_KEY } : {},
    body: JSON.stringify({ owner_address: from, data: bytecode, visible: true }),
  }).then((response) => response.json());
  const message = simulated.result?.message ? Buffer.from(simulated.result.message, 'hex').toString() || simulated.result.message : '';
  if (!simulated.result?.result || /REVERT|error/i.test(message) || !simulated.energy_used) throw new Error(`${label}: the node's simulation failed (${message || JSON.stringify(simulated).slice(0, 200)})`);
  const parameters = await tron.trx.getChainParameters();
  const energyFee = parameters.find((entry) => entry.key === 'getEnergyFee').value;
  const bandwidthFee = parameters.find((entry) => entry.key === 'getTransactionFee').value;
  const resource = await tron.trx.getAccountResources(from);
  const ownEnergy = Math.max(0, (resource.EnergyLimit ?? 0) - (resource.EnergyUsed ?? 0));
  const energy = simulated.energy_used + (simulated.energy_penalty ?? 0);
  const feeLimit = Math.ceil(energy * 1.15) * energyFee;
  // What burns if the node's estimate holds: the energy the deployer's own does not cover. The fee limit keeps the 15%
  // headroom; the balance only has to carry the expected burn and the bandwidth (2026-11-28 on mainnet: the factory was
  // refused with 6.51M own energy for a 6.19M deployment, the check having counted the headroom as burnt).
  const burnSun = Math.ceil(Math.max(0, energy - ownEnergy)) * energyFee;
  // The transaction carries the ABI too, encoded at about a fifth of its JSON (2026-11-28 on Nile: the bytecode alone
  // priced registry, allowances and executors 19–28% short; a quarter of the JSON covers them).
  const bandwidthSun = Math.ceil(bytecode.length / 2 + JSON.stringify(abi).length / 4 + 400) * bandwidthFee;
  const balance = await tron.trx.getBalance(from);
  const estimate = { label, energy, ownEnergy, energyFeeSun: energyFee, feeLimitTrx: feeLimit / 1e6, burnAtMostTrx: burnSun / 1e6, bandwidthTrx: bandwidthSun / 1e6, balanceTrx: balance / 1e6 };
  console.log(JSON.stringify(estimate));
  if (process.env.ESTIMATE === '1') return null;
  if ((MAINNET || process.env.NO_BURN === '1') && ownEnergy < energy && process.env.ALLOW_BURN !== '1') {
    throw new Error(`${label}: the deployer has ${ownEnergy} energy, the deployment takes ${energy} — rent ${energy - ownEnergy} more (or ALLOW_BURN=1 to burn ${Math.ceil((energy - ownEnergy) * energyFee / 1e6)} TRX); nothing was sent`);
  }
  if (balance < burnSun + bandwidthSun) throw new Error(`${label}: the deployer holds ${balance / 1e6} TRX, the deployment may take ${(burnSun + bandwidthSun) / 1e6}`);
  const transaction = await tron.transactionBuilder.createSmartContract({ abi, bytecode, feeLimit, callValue: 0, userFeePercentage: 100, originEnergyLimit: 10_000_000 }, from);
  const signed = await tron.trx.sign(transaction);
  state[key] = { txid: signed.txID, sentAt: new Date().toISOString() };
  save();
  const broadcast = await tron.trx.sendRawTransaction(signed);
  if (!broadcast.result) { delete state[key]; save(); throw new Error(`${label}: broadcast refused ${JSON.stringify(broadcast)}`); }
  let info = {};
  for (let attempt = 0; attempt < 40 && !info.id; attempt += 1) { await new Promise((resolve) => setTimeout(resolve, 3_000)); info = await tron.trx.getTransactionInfo(signed.txID); }
  if (!info.id) throw new Error(`${label}: ${signed.txID} not confirmed after two minutes — run again later, nothing more is sent`);
  if (info.receipt?.result !== 'SUCCESS') throw new Error(`${label}: ${signed.txID} failed (${info.receipt?.result}, ${(info.fee ?? 0) / 1e6} TRX burnt)`);
  const address = tron.address.fromHex(info.contract_address);
  state[key].address = address;
  save();
  return { address, txid: signed.txID, energy: info.receipt.energy_usage_total, costTrx: (info.fee ?? 0) / 1e6 };
}
