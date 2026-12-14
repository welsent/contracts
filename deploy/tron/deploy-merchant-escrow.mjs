// Deploys WelsentEscrow and its proxy (src/WelsentEscrow.sol, built by deploy/tron/build.mjs) to TRON Nile (mainnet
// with WELSENT_MAINNET=true, deploy/tron/network.mjs). The implementation takes the environment's delays and signing
// window origins, the same as on EVM (script/DeployWelsentEscrow.s.sol), and TRON's CREATE2 prefix 0x41; the proxy's
// constructor initializes the escrow with its owner (ESCROW_OWNER), its operator (ESCROW_OPERATOR) and its admins — the
// Passkeys ADMIN_X / ADMIN_Y (P-256 `x` and `y`, comma-separated, the same order) and how many of them sign an action
// (ADMIN_THRESHOLD). The implementation depends on none of them: another escrow of the same environment reuses it.
// The deployer DEPLOYER_PRIVATE_KEY_BASE (hex) pays; a second run of the same deployment sends nothing (deployOnce);
// ESTIMATE=1 only prices it — the proxy too, once its implementation is deployed.
// Prints the escrow (the proxy — the address receivers derive from), the implementation, what its receivers are clones
// of (on TRON it depends on the transaction: keep it in the configuration), what was read back and the cost in TRX:
//   TRON_SOLC=<path> node deploy/tron/build.mjs && ESCROW_OWNER=<T…> ESCROW_OPERATOR=<T…> ADMIN_X=<x1,…> ADMIN_Y=<y1,…> \
//     ADMIN_THRESHOLD=<n> DEPLOYER_PRIVATE_KEY_BASE=<hex> WALLET__TRONGRID_API_KEY=… node deploy/tron/deploy-merchant-escrow.mjs
import { encodeAbiParameters, encodeFunctionData } from 'viem';
import { deployOnce, MAINNET, tronArtifact, tronOnProfile } from './network.mjs';

const required = (name) => {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
};
const list = (name) => required(name).split(',').map((value) => value.trim());

const owner = required('ESCROW_OWNER');
const operator = required('ESCROW_OPERATOR');
const [xs, ys] = [list('ADMIN_X'), list('ADMIN_Y')];
const threshold = Number(required('ADMIN_THRESHOLD'));
if (xs.length !== ys.length) throw new Error('ADMIN_X and ADMIN_Y must list the same number of keys');
if (!Number.isInteger(threshold) || threshold < 1 || threshold > xs.length) throw new Error('ADMIN_THRESHOLD must be between 1 and the number of admins');

// The shortest hold, the notice bucket, the upgrade delay — in seconds.
const [minHold, bucket, upgradeDelay] = MAINNET ? [259_200n, 3_600n, 691_200n] : [300n, 60n, 3_600n];
const signingOrigins = MAINNET ? ['https://sign.welsent.com'] : ['https://sign.welsent.com', 'https://sign.welsent.dev', 'http://localhost:5190'];

const tron = tronOnProfile(process.env.DEPLOYER_PRIVATE_KEY_BASE);
const evm = (base58) => `0x${tron.address.toHex(base58).slice(2)}`;
const withArguments = ({ abi, bytecode }, values) => ({
  abi: abi.filter((entry) => entry.type !== 'constructor'),
  bytecode: bytecode + encodeAbiParameters(abi.find((entry) => entry.type === 'constructor').inputs, values).slice(2),
});

const escrowArtifact = tronArtifact('WelsentEscrow');
const implementation = await deployOnce(tron, {
  label: 'merchant escrow implementation', ...withArguments(escrowArtifact, ['0x41', minHold, bucket, upgradeDelay, signingOrigins]),
});
if (!implementation) process.exit(0);

const initialization = encodeFunctionData({
  abi: escrowArtifact.abi, functionName: 'initialize', args: [evm(owner), evm(operator), xs.map((x, index) => ({ x, y: ys[index] })), BigInt(threshold)],
});
const proxy = await deployOnce(tron, {
  label: `merchant escrow ${operator}`, ...withArguments(tronArtifact('WelsentEscrowProxy'), [evm(implementation.address), initialization]),
});
if (!proxy) process.exit(0);

const escrow = await tron.contract(escrowArtifact.abi, proxy.address);
// TronWeb gives a named return value as a list.
const read = async (name) => tron.address.fromHex([await escrow[name]().call()].flat()[0]);
const onChain = {
  implementation: await read('implementation'), owner: await read('owner'), operator: await read('operator'),
  admins: (await escrow.admins().call()).length, threshold: Number(await escrow.adminThreshold().call()),
};
if (onChain.implementation !== implementation.address || onChain.owner !== owner || onChain.operator !== operator || onChain.admins !== xs.length || onChain.threshold !== threshold) {
  throw new Error(`${proxy.address} does not hold what it was given: ${JSON.stringify(onChain)}`);
}
console.log(JSON.stringify({
  escrow: proxy.address, receiverImplementation: await read('receiverImplementation'), ...onChain,
  costTrx: { implementation: implementation.costTrx, escrow: proxy.costTrx }, energy: { implementation: implementation.energy, escrow: proxy.energy },
}, null, 2));
