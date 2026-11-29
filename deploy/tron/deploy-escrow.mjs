// Deploys WelsentAcquiringEscrow (src/WelsentAcquiringEscrow.sol, built by Foundry into out/; CREATE2 prefix 0x41) to
// TRON Nile (mainnet with WELSENT_MAINNET=true, deploy/tron/network.mjs) with its owner (ESCROW_OWNER), its operator (ESCROW_OPERATOR) and its admins — the Passkeys (ADMIN_X /
// ADMIN_Y: P-256 `x` and `y`, comma-separated, the same order) that sign refunds and operator changes — all in the
// constructor, so nothing is changed after the deploy (a later owner change waits `ADMIN_DELAY`, an operator change
// needs an admin's signature). The constructor's tuple list is ABI-encoded here, as in deploy-wallet-factory.mjs. Gives
// the operator 200 TRX for release/refund energy when it has less than 100. A second run of the same deployment does not deploy again (deployOnce, network.mjs: ESTIMATE=1 only prices it); the deployer
// DEPLOYER_PRIVATE_KEY_BASE (hex) pays; TronGrid's API key is WALLET__TRONGRID_API_KEY. Prints the escrow, its
// implementation, the owner and the operator read back, the funding transaction and the cost in TRX:
//   forge build && ESCROW_OWNER=<T…> ESCROW_OPERATOR=<T…> ADMIN_X=<x1,…> ADMIN_Y=<y1,…> DEPLOYER_PRIVATE_KEY_BASE=<hex> \
//     WALLET__TRONGRID_API_KEY=… node deploy/tron/deploy-escrow.mjs
import { readFileSync } from 'node:fs';
import { deployOnce, MAINNET, tronOnProfile } from './network.mjs';
import { encodeAbiParameters } from 'viem';

const tron = tronOnProfile(process.env.DEPLOYER_PRIVATE_KEY_BASE);
const owner = process.env.ESCROW_OWNER.trim();
const operator = process.env.ESCROW_OPERATOR.trim();
const artifact = JSON.parse(readFileSync(new URL('../../out/WelsentAcquiringEscrow.sol/WelsentAcquiringEscrow.json', import.meta.url), 'utf8'));
const xs = process.env.ADMIN_X.split(',').map((value) => value.trim());
const ys = process.env.ADMIN_Y.split(',').map((value) => value.trim());
if (xs.length !== ys.length || xs.length === 0) throw new Error('ADMIN_X and ADMIN_Y must list the same number of keys');
const evm = (base58) => `0x${tron.address.toHex(base58).slice(2)}`;
const encoded = encodeAbiParameters(artifact.abi.find((entry) => entry.type === 'constructor').inputs, [
  evm(owner), evm(operator), '0x41', xs.map((x, index) => ({ x, y: ys[index] })),
]);
const created = await deployOnce(tron, {
  label: `escrow ${operator}`, abi: artifact.abi.filter((entry) => entry.type !== 'constructor'), bytecode: artifact.bytecode.object.replace(/^0x/, '') + encoded.slice(2),
});
if (!created) process.exit(0);
const address = created.address;
const escrow = await tron.contract(artifact.abi, address);
const implementation = tron.address.fromHex(await escrow.implementation().call());
// Nile: the operator gets test TRX for its fees. Mainnet: never from here (2026-11-28) — the deployer holds only the
// deploy's TRX; the operator is funded from what is left after every deployment.
const funding = !MAINNET && (await tron.trx.getBalance(operator)) < 100_000_000 ? 200_000_000 : 0;
const funded = funding > 0 ? await tron.trx.sendTransaction(operator, funding) : null;
console.log(JSON.stringify({
  escrow: address, implementation, ownerOnChain: tron.address.fromHex(await escrow.owner().call()),
  operatorOnChain: tron.address.fromHex(await escrow.operator().call()), funded: funded?.txid ?? null, costTrx: created.costTrx, energy: created.energy,
}, null, 2));
