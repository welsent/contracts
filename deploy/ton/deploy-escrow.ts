// Deploys the TON acquiring escrow (ton/welsent_escrow.tolk) on the testnet, mainnet with WELSENT_MAINNET=true (deploy/ton/network.ts; toncenter, WALLET__TONCENTER_API_KEY); when it
// exists, says whether its operator is the configured one (an admin's signature names another). The paying wallet
// (WalletContractV5R1, testnet) and the operator:
//  - ESCROW__TON_OWNER_MNEMONIC (the owner, which also pays) and ESCROW__TON_OPERATOR_MNEMONIC (the operator), when set:
//    the escrow's address follows from them, nothing is saved;
//  - else the owner is the wallet of keys/spike.json (a mnemonic, a JSON array of words), the operator the wallet of
//    WALLET__TON_ESCROW_OPERATOR_MNEMONIC, else of WALLET__TON_EXECUTOR_MNEMONIC; the address is saved in keys/escrow.json.
// ESCROW_OWNER=<address> (audit/INTERNAL_REVIEW.md AE-2): a new escrow whose owner is that address and whose operator is
// the one above (or ESCROW_OPERATOR, an address), both in its initial state; the paying wallet (TON_DEPLOYER_MNEMONIC)
// only pays the deployment. Nothing is saved. Mainnet: ESCROW_OWNER and the admins are required.
// ADMIN_X / ADMIN_Y (P-256 `x` and `y` of the admins' Passkeys, comma-separated, the same order): the escrow's state
// carries these admins (escrowDataV8), who sign refunds and operator changes.
// The escrow's state is built by this package's encoders (signing/src/ton-escrow.ts).
// FROM_SOURCE=1: the escrow and receiver code compiled from ton/ instead of read from artifacts/ton/ — a new escrow
// version deployed before build-wallet-code.ts writes its artifacts (it then writes the same code).
// Prints the owner, the operator, the code hashes and the escrow's address, state, operator and owner:
//   [ESCROW__TON_OWNER_MNEMONIC=… ESCROW__TON_OPERATOR_MNEMONIC=…] [ESCROW_OWNER=<address>] [ADMIN_X=<x1,…> ADMIN_Y=<y1,…>] \
//     [FROM_SOURCE=1] WALLET__TONCENTER_API_KEY=… npx tsx deploy/ton/deploy-escrow.ts
import { readFileSync, writeFileSync } from 'node:fs';
import { Address, Cell, contractAddress, internal, SendMode, toNano } from '@ton/core';
import { mnemonicToPrivateKey } from '@ton/crypto';
import { WalletContractV5R1 } from '@ton/ton';
// The escrow and receiver code of the contracts package (deploy/ton/build-wallet-code.ts writes it).
const WELSENT_ESCROW_CODE_BOC = (JSON.parse(readFileSync(new URL('../../artifacts/ton/welsent_escrow.json', import.meta.url), 'utf8')) as { codeBoc64: string }).codeBoc64;
const WELSENT_ESCROW_RECEIVER_CODE_BOC = (JSON.parse(readFileSync(new URL('../../artifacts/ton/welsent_escrow_receiver.json', import.meta.url), 'utf8')) as { codeBoc64: string }).codeBoc64;
import { compile } from './compile.ts';
import { deployerMnemonic, MAINNET, NETWORK_GLOBAL_ID, tonClient } from './network.ts';
import { escrowData, escrowDataV8 } from '@welsent/signing/ton-escrow';

const client = tonClient();
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const wallet = async (mnemonic: string[]) => WalletContractV5R1.create({ workchain: 0, publicKey: (await mnemonicToPrivateKey(mnemonic)).publicKey, walletId: { networkGlobalId: NETWORK_GLOBAL_ID } });
// Mainnet (2026-11-28): the owner is always the cold ESCROW_OWNER, the deployer pays, the admins are required — an
// environment's owner mnemonic is never used there.
if (MAINNET && (!process.env.ESCROW_OWNER?.trim() || !process.env.ADMIN_X?.trim())) throw new Error('mainnet: ESCROW_OWNER (the cold owner) and ADMIN_X / ADMIN_Y are required');
const environmentKeys = !MAINNET && Boolean(process.env.ESCROW__TON_OWNER_MNEMONIC);
const spikeMnemonic = environmentKeys
  ? process.env.ESCROW__TON_OWNER_MNEMONIC!.trim().split(/\s+/)
  : deployerMnemonic();
const spikeKey = await mnemonicToPrivateKey(spikeMnemonic);
const spike = client.open(await wallet(spikeMnemonic));
// ESCROW_OPERATOR — the operator's address (an address alone: the deployer never needs its key), else the
// wallet of the mnemonic below.
const operator = process.env.ESCROW_OPERATOR?.trim()
  ? Address.parse(process.env.ESCROW_OPERATOR.trim())
  : (await wallet((environmentKeys
    ? process.env.ESCROW__TON_OPERATOR_MNEMONIC!
    : process.env.WALLET__TON_ESCROW_OPERATOR_MNEMONIC || process.env.WALLET__TON_EXECUTOR_MNEMONIC)!.trim().split(/\s+/))).address;
const friendly = (address: Address) => address.toString({ testOnly: !MAINNET, bounceable: false });
console.log(environmentKeys ? 'owner' : 'owner (spike)', friendly(spike.address), Number(await spike.getBalance()) / 1e9, 'TON; operator', friendly(operator));

async function send(to: Address, value: bigint, body?: Cell, init?: { code: Cell; data: Cell }) {
  const seqno = await spike.getSeqno();
  await spike.sendTransfer({ seqno, secretKey: spikeKey.secretKey, sendMode: SendMode.PAY_GAS_SEPARATELY, messages: [internal({ to, value, bounce: !init, ...(body ? { body } : {}), ...(init ? { init } : {}) })] });
  for (let attempt = 0; attempt < 30 && (await spike.getSeqno()) === seqno; attempt += 1) await sleep(2_000);
  await sleep(10_000);
}

const saved = new URL('./keys/escrow.json', import.meta.url);
const coldOwner = process.env.ESCROW_OWNER ? Address.parse(process.env.ESCROW_OWNER.trim()) : null;
let escrow: Address;
try {
  if (environmentKeys || coldOwner) throw new Error('derived, not saved');
  escrow = Address.parse((JSON.parse(readFileSync(saved, 'utf8')) as { escrow: string }).escrow);
} catch {
  const fromSource = process.env.FROM_SOURCE === '1';
  const code = Cell.fromBase64(fromSource ? (await compile('welsent_escrow.tolk')).codeBoc64 : WELSENT_ESCROW_CODE_BOC);
  const receiverCode = Cell.fromBase64(fromSource ? (await compile('welsent_escrow_receiver.tolk')).codeBoc64 : WELSENT_ESCROW_RECEIVER_CODE_BOC);
  console.log('escrow code', code.hash().toString('hex'), 'receiver code', receiverCode.hash().toString('hex'));
  const xs = process.env.ADMIN_X ? process.env.ADMIN_X.split(',').map((value) => BigInt(value.trim())) : [];
  const ys = process.env.ADMIN_Y ? process.env.ADMIN_Y.split(',').map((value) => BigInt(value.trim())) : [];
  if (xs.length !== ys.length) throw new Error('ADMIN_X and ADMIN_Y differ in length');
  const data = xs.length > 0
    ? escrowDataV8(coldOwner ?? spike.address, operator, receiverCode, 3, xs.map((x, index) => ({ x, y: ys[index]! })))
    : escrowData(coldOwner ?? spike.address, operator, receiverCode);
  escrow = contractAddress(0, { code, data });
  if ((await client.getContractState(escrow)).state !== 'active') {
    // 2026-11-28: short of the value and its fees the transfer fails on chain unnoticed — refuse here instead.
    if ((await spike.getBalance()) < toNano('0.1')) throw new Error(`the paying wallet holds ${Number(await spike.getBalance()) / 1e9} TON, the deployment sends 0.05 TON plus fees`);
    await send(escrow, toNano('0.05'), undefined, { code, data });
    if ((await client.getContractState(escrow)).state !== 'active') throw new Error(`${escrow.toString({ testOnly: !MAINNET })} is not active after the deployment — check the paying wallet's transactions`);
  }
  if (!environmentKeys && !coldOwner) writeFileSync(saved, JSON.stringify({ escrow: escrow.toString({ testOnly: !MAINNET }) }));
}
const operatorOf = async () => (await client.runMethod(escrow, 'escrowOperator')).stack.readAddress();
console.log('escrow', escrow.toString({ testOnly: !MAINNET }), (await client.getContractState(escrow)).state, '— operator', friendly(await operatorOf()),
  '— owner', friendly((await client.runMethod(escrow, 'escrowOwner')).stack.readAddress()));
if (!(await operatorOf()).equals(operator)) {
  // The operator of an existing escrow is named by an admin's Passkey signature (SetOperatorSigned), not by this script.
  console.log('❗ the operator is another key; an admin names', friendly(operator), 'with a signed SetOperatorSigned');
}
