// Deploys the merchant escrow (ton/merchant_escrow.tolk, with the codes of its receivers) on the testnet, mainnet with
// WELSENT_MAINNET=true (deploy/ton/network.ts; toncenter, WALLET__TONCENTER_API_KEY). Its state holds the owner
// (ESCROW_OWNER), the operator (ESCROW_OPERATOR) and the admins — the Passkeys ADMIN_X / ADMIN_Y (P-256 `x` and `y`,
// comma-separated, the same order) and how many of them sign an action (ADMIN_THRESHOLD): the address follows from them
// and the codes. The delays and origins are in the code, which reads the network's id. The paying wallet
// (TON_DEPLOYER_MNEMONIC; on the testnet keys/spike.json without it) only pays; DEPLOY_VALUE — the TON the escrow starts
// with, for its storage (default 0.2). A second run sends nothing. ESTIMATE=1 prints the address and the codes only.
//   ESCROW_OWNER=<address> ESCROW_OPERATOR=<address> ADMIN_X=<x1,…> ADMIN_Y=<y1,…> ADMIN_THRESHOLD=<n> \
//     WALLET__TONCENTER_API_KEY=… npx tsx deploy/ton/deploy-merchant-escrow.ts
import { Address, Cell, contractAddress, internal, SendMode, toNano } from '@ton/core';
import { mnemonicToPrivateKey } from '@ton/crypto';
import { WalletContractV5R1 } from '@ton/ton';
import { tonEscrowData } from '@welsent/signing/ton-merchant-escrow';
import type { Hex } from 'viem';
import { compile } from './compile.ts';
import { deployerMnemonic, friendly, MAINNET, NETWORK_GLOBAL_ID, tonClient } from './network.ts';

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}
const list = (name: string) => required(name).split(',').map((value) => value.trim() as Hex);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const owner = Address.parse(required('ESCROW_OWNER'));
const operator = Address.parse(required('ESCROW_OPERATOR'));
const [xs, ys] = [list('ADMIN_X'), list('ADMIN_Y')];
if (xs.length !== ys.length) throw new Error('ADMIN_X and ADMIN_Y differ in length');
const threshold = Number(required('ADMIN_THRESHOLD'));

const codeOf = async (file: string) => Cell.fromBase64((await compile(file)).codeBoc64);
const code = await codeOf('merchant_escrow.tolk');
const receiverCode = await codeOf('merchant_escrow_receiver.tolk');
const startCode = await codeOf('merchant_receiver_start.tolk');
const data = tonEscrowData({
  owner, operator, startCode, receiverCode, chainId: Math.abs(NETWORK_GLOBAL_ID), admins: { keys: xs.map((x, index) => ({ x, y: ys[index]! })), threshold },
});
const escrow = contractAddress(0, { code, data });
const hash = (cell: Cell) => cell.hash().toString('hex');
const client = tonClient();
console.log(JSON.stringify({ escrow: friendly(escrow, true), codeHash: hash(code), receiverCodeHash: hash(receiverCode), startCodeHash: hash(startCode) }, null, 2));
if (process.env.ESTIMATE === '1') process.exit(0);

const stateOf = async () => (await client.getContractState(escrow)).state;
if (await stateOf() === 'active') {
  console.log('already deployed');
} else {
  const { publicKey, secretKey } = await mnemonicToPrivateKey(deployerMnemonic());
  const deployer = client.open(WalletContractV5R1.create({ workchain: 0, publicKey, walletId: { networkGlobalId: NETWORK_GLOBAL_ID } }));
  const value = toNano(process.env.DEPLOY_VALUE ?? '0.2');
  // Short of the value and its fees the transfer fails on chain unnoticed: refuse here instead.
  const balance = await deployer.getBalance();
  if (balance < value + toNano('0.1')) throw new Error(`the paying wallet ${friendly(deployer.address)} holds ${Number(balance) / 1e9} TON, the deployment sends ${Number(value) / 1e9} TON plus fees`);
  const seqno = await deployer.getSeqno();
  await deployer.sendTransfer({
    seqno, secretKey, sendMode: SendMode.PAY_GAS_SEPARATELY, messages: [internal({ to: escrow, value, bounce: false, init: { code, data } })],
  });
  for (let attempt = 0; attempt < 40 && await stateOf() !== 'active'; attempt += 1) await sleep(3_000);
  if (await stateOf() !== 'active') throw new Error(`${friendly(escrow)} is not active after the deployment — check the paying wallet's transactions`);
  console.log('deployed, paid', Number(balance - await deployer.getBalance()) / 1e9, 'TON (the starting balance included)');
}
const read = async (method: string) => (await client.runMethod(escrow, method)).stack.readAddress();
const [ownerOnChain, operatorOnChain] = [await read('escrowOwner'), await read('escrowOperator')];
if (!ownerOnChain.equals(owner) || !operatorOnChain.equals(operator)) throw new Error('the escrow does not hold the owner and the operator it was given');
console.log('owner', friendly(ownerOnChain), 'operator', friendly(operatorOnChain));
