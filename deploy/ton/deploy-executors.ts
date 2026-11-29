// Deploys a TON executors registry (ton/welsent_executors.tolk) on the testnet, mainnet with WELSENT_MAINNET=true (deploy/ton/network.ts; toncenter, WALLET__TONCENTER_API_KEY): its
// owner REGISTRY_OWNER, its executor EXECUTOR (an address) or the wallet of WALLET__TON_EXECUTOR_MNEMONIC, its admins the Passkeys (ADMIN_X /
// ADMIN_Y: P-256 `x` and `y`, comma-separated, the same order). TON_DEPLOYER_MNEMONIC pays (on the testnet without it
// the wallet of keys/spike.json); the address follows from the state, nothing is saved. Prints the registry's address, state, owner and
// executor:
//   REGISTRY_OWNER=<address> ADMIN_X=<x1,…> ADMIN_Y=<y1,…> WALLET__TON_EXECUTOR_MNEMONIC=… WALLET__TONCENTER_API_KEY=… \
//     npx tsx deploy/ton/deploy-executors.ts
import { Address, Cell, contractAddress, internal, SendMode, toNano } from '@ton/core';
import { mnemonicToPrivateKey } from '@ton/crypto';
import { WalletContractV5R1 } from '@ton/ton';
import { compile } from './compile.ts';
import { deployerMnemonic, MAINNET, NETWORK_GLOBAL_ID, tonClient } from './network.ts';
import { executorsRegistryData } from '@welsent/signing/ton-executors';

const client = tonClient();
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const wallet = async (mnemonic: string[]) => WalletContractV5R1.create({ workchain: 0, publicKey: (await mnemonicToPrivateKey(mnemonic)).publicKey, walletId: { networkGlobalId: NETWORK_GLOBAL_ID } });
const spikeMnemonic = deployerMnemonic();
const spikeKey = await mnemonicToPrivateKey(spikeMnemonic);
const spike = client.open(await wallet(spikeMnemonic));
// EXECUTOR — the executor's address (an address alone: the deployer never needs its key), else the wallet
// of WALLET__TON_EXECUTOR_MNEMONIC.
const executor = process.env.EXECUTOR?.trim()
  ? Address.parse(process.env.EXECUTOR.trim())
  : (await wallet(process.env.WALLET__TON_EXECUTOR_MNEMONIC!.trim().split(/\s+/))).address;
const owner = Address.parse(process.env.REGISTRY_OWNER!.trim());
const xs = process.env.ADMIN_X!.split(',').map((value) => BigInt(value.trim()));
const ys = process.env.ADMIN_Y!.split(',').map((value) => BigInt(value.trim()));
if (xs.length !== ys.length || xs.length === 0) throw new Error('ADMIN_X and ADMIN_Y must list the same number of keys');
const friendly = (address: Address) => address.toString({ testOnly: !MAINNET, bounceable: false });

const code = Cell.fromBase64((await compile('welsent_executors.tolk')).codeBoc64);
const data = executorsRegistryData(owner, executor, 3, xs.map((x, index) => ({ x, y: ys[index]! })));
const registry = contractAddress(0, { code, data });
console.log('registry code', code.hash().toString('hex'), '— spike', friendly(spike.address), Number(await spike.getBalance()) / 1e9, 'TON');
if ((await client.getContractState(registry)).state !== 'active') {
  const seqno = await spike.getSeqno();
  // 2026-11-28: short of the value and its fees the transfer fails on chain unnoticed — refuse here instead.
  if ((await spike.getBalance()) < toNano('0.15')) throw new Error(`the paying wallet holds ${Number(await spike.getBalance()) / 1e9} TON, the deployment sends 0.1 TON plus fees`);
  await spike.sendTransfer({ seqno, secretKey: spikeKey.secretKey, sendMode: SendMode.PAY_GAS_SEPARATELY, messages: [internal({ to: registry, value: toNano('0.1'), bounce: false, init: { code, data } })] });
  for (let attempt = 0; attempt < 30 && (await spike.getSeqno()) === seqno; attempt += 1) await sleep(2_000);
  await sleep(10_000);
  if ((await client.getContractState(registry)).state !== 'active') throw new Error(`${registry.toString({ testOnly: !MAINNET })} is not active after the deployment — check the paying wallet's transactions`);
}
console.log(JSON.stringify({ registry: registry.toString({ testOnly: !MAINNET }), state: (await client.getContractState(registry)).state, owner: friendly(owner), executor: friendly(executor) }, null, 2));
