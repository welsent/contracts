// SendMessage of WelsentWallet on TON in the sandbox emulator:  npx tsx send-message.test.ts
// A wallet on the v2 code (ton/legacy/) takes the v3 code by SetCode; the root Passkey then sends TON and a jetton
// transfer from the wallet itself — no executor involved (the owner's own withdrawal); a message that could destroy the
// wallet is refused, so is another Passkey's. Then the wallet moves to the current code, where a SendMessage must be
// scheduled. Encodings: `signing/` (@welsent/signing/ton).
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, beginCell, Cell, contractAddress, toNano, TupleBuilder } from '@ton/core';
import { Address as WalletAddress, Cell as WalletCell } from '@ton/core';
const toWallet = { cell: (cell: Cell) => WalletCell.fromBoc(cell.toBoc())[0]!, address: (address: Address) => WalletAddress.parse(address.toRawString()) };
const toSandbox = { cell: (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!, address: (address: { toRawString(): string }) => Address.parse(address.toRawString()) };
import { Blockchain } from '@ton/sandbox';
import type { Hex } from 'viem';
import { compile } from './compile.ts';
import {
  executeRootBody, executeScheduledBody, jettonTransferMessage, sha256, tonActionsHash, tonRootDigest, tonTransferMessage, TON_SEND_PAY_FEES_SEPARATELY,
  walletAddress, walletData,
  type P256Point, type TonRootAction, type TonWebAuthn,
} from '@welsent/signing/ton';

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const CHAIN_ID = 3;

const v2Code = Cell.fromBase64((await compile('v2_welsent_wallet.tolk')).codeBoc64);
const v3Code = Cell.fromBase64((await compile('v3_welsent_wallet.tolk')).codeBoc64);
const latestCode = Cell.fromBase64((await compile('welsent_wallet.tolk')).codeBoc64);
const jettonWalletCode = Cell.fromBase64((await compile('jetton/JettonWallet.tolk')).codeBoc64);
const minterCode = Cell.fromBase64((await compile('jetton/JettonMinter.tolk')).codeBoc64);
const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const executor = await blockchain.treasury('executor');
const relayer = await blockchain.treasury('relayer'); // the owner's own TON wallet sending the operation
const recipient = await blockchain.treasury('recipient');
const admin = await blockchain.treasury('admin');

function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
  return { privateKey, point };
}
function assert(privateKey: KeyObject, challenge: Hex): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin: 'https://wallet.welsent.com', crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

const owner = passkey();
const walletSide = walletData({ index: 21n, chainId: CHAIN_ID, executor: toWallet.address(executor.address), root: owner.point });
const walletSideAddress = walletAddress(toWallet.cell(v2Code), walletSide);
const address = toSandbox.address(walletSideAddress);
const init = { code: v2Code, data: toSandbox.cell(walletSide) };
let nonce = 0n;
async function root(key: { privateKey: KeyObject }, actions: TonRootAction[], deploy = false) {
  const validUntil = blockchain.now! + 600;
  const digest = tonRootDigest(CHAIN_ID, walletSideAddress, nonce, validUntil, actions);
  const result = await relayer.send({ to: address, value: toNano('0.1'), body: toSandbox.cell(executeRootBody({ actions, validUntil, proof: [], webAuthn: assert(key.privateKey, digest) })), ...(deploy ? { init } : {}) });
  const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString());
  const phase = (tx?.description as { computePhase?: { type: string; exitCode?: number } }).computePhase;
  const exit = phase?.type === 'vm' ? phase.exitCode : -1;
  if (exit === 0) nonce += 1n;
  return exit;
}
const version = async () => (await blockchain.provider(address).get('version', new TupleBuilder().build())).stack.readNumber();

// The jetton: minter with `admin`; 10 tokens minted to the wallet before it exists, and 2 TON.
const minterData = beginCell().storeCoins(0).storeAddress(admin.address).storeRef(beginCell().endCell()).storeRef(jettonWalletCode).endCell();
const minterAddress = contractAddress(0, { code: minterCode, data: minterData });
await admin.send({ to: minterAddress, value: toNano('0.1'), init: { code: minterCode, data: minterData } });
const jettonWalletOf = async (holder: Address) => {
  const args = new TupleBuilder();
  args.writeAddress(holder);
  return (await blockchain.provider(minterAddress).get('get_wallet_address', args.build())).stack.readAddress();
};
const jettonBalance = async (holder: Address) => {
  const jw = await jettonWalletOf(holder);
  if ((await blockchain.getContract(jw)).accountState?.type !== 'active') return 0n;
  return (await blockchain.provider(jw).get('get_wallet_data', new TupleBuilder().build())).stack.readBigNumber();
};
const internal = beginCell().storeUint(0x178d4519, 32).storeUint(0, 64).storeCoins(10_000_000n).storeAddress(null).storeAddress(admin.address).storeCoins(0).storeBit(false).endCell();
await admin.send({ to: minterAddress, value: toNano('0.2'), body: beginCell().storeUint(0x15, 32).storeUint(0, 64).storeAddress(address).storeCoins(toNano('0.1')).storeRef(internal).endCell() });
await admin.send({ to: address, value: toNano('2'), bounce: false });
ok(`10 tokens and 2 TON at the v2 address before it exists`, (await jettonBalance(address)) === 10_000_000n);

// 1. v2 → v3 code by SetCode (the deploying root operation); version 3.
ok(`SetCode → v3 (exit ${await root(owner, [{ kind: 'SetCode', code: toWallet.cell(v3Code) }], true)})`, (await version()) === 3);

// 2. TON out by the root Passkey, sent by the owner's own wallet: the executor is not involved.
const before = (await blockchain.getContract(recipient.address)).balance;
const sendTon: TonRootAction = { kind: 'SendMessage', mode: TON_SEND_PAY_FEES_SEPARATELY, message: tonTransferMessage(toWallet.address(recipient.address), toNano('0.5')) };
ok(`0.5 TON sent (exit ${await root(owner, [sendTon])})`, (await blockchain.getContract(recipient.address)).balance - before > toNano('0.49'));

// 3. A jetton transfer through the wallet's own jetton wallet.
const jettonWallet = toWallet.address(await jettonWalletOf(address));
const sendJetton: TonRootAction = {
  kind: 'SendMessage', mode: TON_SEND_PAY_FEES_SEPARATELY,
  message: jettonTransferMessage(jettonWallet, toWallet.address(recipient.address), 4_000_000n, walletSideAddress, toNano('0.05')),
};
ok(`4 tokens sent (exit ${await root(owner, [sendJetton])})`, (await jettonBalance(recipient.address)) === 4_000_000n && (await jettonBalance(address)) === 6_000_000n);

// 4. Refusals: a mode that could destroy the wallet, another Passkey.
const destroy: TonRootAction = { kind: 'SendMessage', mode: 128 + 32, message: tonTransferMessage(toWallet.address(recipient.address), 0n) };
ok(`mode +32 refused (exit ${await root(owner, [destroy])} = 418)`, (await blockchain.getContract(address)).accountState?.type === 'active');
const stranger = passkey();
const strangerExit = await root(stranger, [sendTon]);
ok(`another Passkey refused (exit ${strangerExit} = 403)`, strangerExit === 403);

// 5. v3 → the current code by SetCode; the address and state stay. The v3 code applies a SetCode at once.
ok(`SetCode → the latest (exit ${await root(owner, [{ kind: 'SetCode', code: toWallet.cell(latestCode) }])})`, (await version()) === 14);

// 6. The root timelock (audit/INTERNAL_REVIEW.md X-1): a SendMessage under a signature alone is refused; scheduled,
//    anyone sends it 24 hours later without a signature, once.
async function runScheduled(actions: TonRootAction[]) {
  const result = await relayer.send({ to: address, value: toNano('0.1'), body: toSandbox.cell(executeScheduledBody(actions)) });
  const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString());
  const phase = (tx?.description as { computePhase?: { type: string; exitCode?: number } }).computePhase;
  return phase?.type === 'vm' ? phase.exitCode : -1;
}
const scheduledReadyAt = async (actions: TonRootAction[]) => {
  const args = new TupleBuilder(); args.writeNumber(BigInt(tonActionsHash(actions)));
  return (await blockchain.provider(address).get('scheduledReadyAt', args.build())).stack.readNumber();
};
const alone = await root(owner, [sendTon]);
ok(`a SendMessage signed alone refused (exit ${alone} = 420)`, alone === 420);
ok(`scheduled (exit ${await root(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash([sendTon]) }])}), ready in 24 hours`, (await scheduledReadyAt([sendTon])) === blockchain.now! + 86400);
const early = await runScheduled([sendTon]);
ok(`not before 24 hours (exit ${early} = 424)`, early === 424);
blockchain.now! += 86400;
const beforeScheduled = (await blockchain.getContract(recipient.address)).balance;
const ran = await runScheduled([sendTon]);
ok(`after 24 hours anyone sends it, no signature (exit ${ran})`, ran === 0 && (await blockchain.getContract(recipient.address)).balance - beforeScheduled > toNano('0.49'));
const again = await runScheduled([sendTon]);
ok(`once (exit ${again} = 422)`, again === 422);

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
