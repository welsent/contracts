// Deploys the TON version registry (ton/welsent_registry.tolk) on the testnet, mainnet with WELSENT_MAINNET=true (deploy/ton/network.ts; toncenter, WALLET__TONCENTER_API_KEY), paid by
// TON_DEPLOYER_MNEMONIC (on the testnet without it: keys/spike.json). Its owner is REGISTRY_OWNER (a TON address); the
// delay is 1 hour, 7 days with WELSENT_MAINNET=true. The address follows from the code, the owner and the delay; wallets
// carry it in their settings (walletData({ registry })). Prints the registry's address, state, code hash, owner and delay:
//   REGISTRY_OWNER=<0Q…> WALLET__TONCENTER_API_KEY=… npx tsx deploy/ton/deploy-registry.ts
import { Address, Cell, contractAddress, internal, SendMode, toNano } from '@ton/core';
import { mnemonicToPrivateKey } from '@ton/crypto';
import { WalletContractV5R1 } from '@ton/ton';
import { registryData } from '@welsent/signing/ton';
import { compile } from './compile.ts';
import { deployerMnemonic, MAINNET, NETWORK_GLOBAL_ID, tonClient } from './network.ts';

const client = tonClient();
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const mnemonic = deployerMnemonic();
const key = await mnemonicToPrivateKey(mnemonic);
const spike = client.open(WalletContractV5R1.create({ workchain: 0, publicKey: key.publicKey, walletId: { networkGlobalId: NETWORK_GLOBAL_ID } }));
const owner = Address.parse(process.env.REGISTRY_OWNER!.trim());
const delay = MAINNET ? 7 * 86400 : 3600;
const code = Cell.fromBase64((await compile('welsent_registry.tolk')).codeBoc64);
const data = registryData(owner, delay);
const registry = contractAddress(0, { code, data });
if ((await client.getContractState(registry)).state !== 'active') {
  const seqno = await spike.getSeqno();
  // 2026-11-28: short of the value and its fees the transfer fails on chain unnoticed — refuse here instead.
  if ((await spike.getBalance()) < toNano('0.15')) throw new Error(`the paying wallet holds ${Number(await spike.getBalance()) / 1e9} TON, the deployment sends 0.1 TON plus fees`);
  await spike.sendTransfer({ seqno, secretKey: key.secretKey, sendMode: SendMode.PAY_GAS_SEPARATELY, messages: [internal({ to: registry, value: toNano('0.1'), bounce: false, init: { code, data } })] });
  for (let attempt = 0; attempt < 30 && (await spike.getSeqno()) === seqno; attempt += 1) await sleep(2_000);
  await sleep(10_000);
  if ((await client.getContractState(registry)).state !== 'active') throw new Error(`${registry.toString({ testOnly: !MAINNET })} is not active after the deployment — check the paying wallet's transactions`);
}
console.log(JSON.stringify({
  registry: registry.toString({ testOnly: !MAINNET }), state: (await client.getContractState(registry)).state, code: code.hash().toString('hex'),
  owner: (await client.runMethod(registry, 'registryOwner')).stack.readAddress().toString({ testOnly: !MAINNET, bounceable: false }), delay,
}, null, 2));
