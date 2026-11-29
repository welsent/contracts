// Known recipients managed by mandate items, on the v12 wallet code (ton/legacy/), in the sandbox emulator: a wallet on
// the v11 code takes the v12 code by SetCode (scheduled) and keeps its settings; amount 0 to a recipient not yet known
// adds it (signing window only, never a known-only signer; its fee leg paid within the fixed allowance), amount 0 to a
// known one is refused (442); the token 0x00…01 with amount 0, fee 0 forgets the recipient — any signer, no window,
// nothing sent; a recipient not known is a no-op; a forget item with an amount, a fee or a memo is refused (443).
// Encodings: ./ton-wallet.ts and `signing/` (the leaf format is the same as for other items).
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, Cell, toNano, TupleBuilder } from '@ton/core';
import { Blockchain, type SandboxContract, type TreasuryContract } from '@ton/sandbox';
import { keccak256, toHex, type Hex } from 'viem';
import { compile } from './compile.ts';
import { executeMandateBody, sha256, tonItemLeaf, walletAddress, walletData, type P256Point, type TonMandateItem, type TonWebAuthn } from './ton-wallet.ts';
import { executeRootBody, executeScheduledBody, tonActionsHash, tonRootDigest, type TonRootAction } from '@welsent/signing/ton';
import { Address as WalletAddress, Cell as WalletCell } from '@ton/core';
import { mandateChallenge, merkleTree } from '@welsent/signing/mandate';

const toWalletAddress = (address: Address) => WalletAddress.parse(address.toRawString());
const toWalletCell = (cell: Cell) => WalletCell.fromBoc(cell.toBoc())[0]!;
const toSandbox = (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!;

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const CHAIN_ID = 3;
const DAY = 86400;

const v11Code = Cell.fromBase64((await compile('v11_welsent_wallet.tolk')).codeBoc64);
const v12Code = Cell.fromBase64((await compile('v12_welsent_wallet.tolk')).codeBoc64);
const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const executor = await blockchain.treasury('executor');
const payer = await blockchain.treasury('payer');
const treasury = (await blockchain.treasury('treasury')).address;

function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
  return { privateKey, point };
}
type Key = ReturnType<typeof passkey>;
function assert(privateKey: KeyObject, challenge: Hex, origin = 'https://sign.welsent.com'): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin, crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('app.welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

const owner = passkey();
const server = passkey();
const data = walletData({ index: 0x1200n, chainId: CHAIN_ID, executor: executor.address, root: owner.point, treasury });
const wallet = walletAddress(v11Code, data);
await payer.send({ to: wallet, value: toNano('5'), bounce: false });

async function sendBody(from: SandboxContract<TreasuryContract>, body: Cell, withInit = false, value = toNano('0.2')) {
  const result = await from.send({ to: wallet, value, body, ...(withInit ? { init: { code: v11Code, data } } : {}) });
  const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === wallet.toString());
  const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
  const sent = (tx?.outMessages.values() ?? []).map((message) => ({ to: message.info.dest?.toString(), value: message.info.type === 'internal' ? message.info.value.coins : 0n }));
  return { exitCode: description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1, sent };
}

const validUntil = blockchain.now + 30 * DAY;
let counter = 0;
const FORGET = new Address(0, Buffer.from(`${'00'.repeat(31)}01`, 'hex'));
let deployed = false;
/** One item (a single-leaf mandate) signed by `signer` — in the signing window unless `origin` says otherwise. */
async function item(signer: Key, fields: Partial<TonMandateItem> & { recipient: Address }, origin = 'https://sign.welsent.com') {
  counter += 1;
  const full: TonMandateItem = { jettonWallet: null, amount: toNano('0.1'), feeRecipient: treasury, feeAmount: 0n, validUntil, itemId: keccak256(toHex(`v12-${counter}`)), ...fields };
  const tree = merkleTree([tonItemLeaf(CHAIN_ID, wallet, full)]);
  const body = executeMandateBody({ item: full, proof: [], signer: signer.point, webAuthn: assert(signer.privateKey, mandateChallenge(tree.root), origin) });
  const run = await sendBody(executor, body, !deployed);
  deployed = true;
  return { ...run, body };
}
let nonce = 0n;
async function signed(actions: TonRootAction[]) {
  const until = blockchain.now! + 600;
  const run = await sendBody(payer, toSandbox(executeRootBody({ actions, validUntil: until, proof: [], webAuthn: assert(owner.privateKey, tonRootDigest(CHAIN_ID, toWalletAddress(wallet), nonce, until, actions)) })));
  if (run.exitCode === 0) nonce += 1n;
  return run.exitCode;
}
async function scheduled(actions: TonRootAction[]) {
  const exit = await signed([{ kind: 'Schedule', actionsHash: tonActionsHash(actions) }]);
  if (exit !== 0) return exit;
  blockchain.now! += DAY;
  return (await sendBody(payer, toSandbox(executeScheduledBody(actions)))).exitCode;
}
const get = async (method: string, args: bigint[] = []) => {
  const tuple = new TupleBuilder();
  for (const arg of args) tuple.writeNumber(arg);
  return (await blockchain.provider(wallet).get(method, tuple.build())).stack;
};
const accountId = (address: Address) => BigInt(`0x${address.hash.toString('hex')}`);
const isKnown = async (address: Address) => (await get('isKnownRecipient', [accountId(address)])).readBoolean();

// 1. A wallet on the v11 code: pays alice from the signing window (alice known), takes a known-only signer.
const alice = (await blockchain.treasury('alice')).address;
const bob = (await blockchain.treasury('bob')).address;
const carol = (await blockchain.treasury('carol')).address;
ok('v11: the first payout to alice (deploys the wallet)', (await item(owner, { recipient: alice })).exitCode === 0 && (await get('version')).readNumber() === 11 && await isKnown(alice));
ok('v11: a known-only signer added (scheduled)', (await scheduled([{ kind: 'AddKnownOnlySigner', key: server.point }])) === 0);

// 2. v11 → v12 code by a scheduled SetCode: the address, the treasury, the known recipients and the known-only signer stay.
ok('v11 → v12 by SetCode (scheduled)', (await scheduled([{ kind: 'SetCode', code: toWalletCell(v12Code) }])) === 0 && (await get('version')).readNumber() === 12);
ok('… the treasury, alice and the known-only flag kept',
  (await get('treasury')).readAddress().equals(treasury) && await isKnown(alice) && (await get('isKnownOnlySigner', [server.point.x, server.point.y])).readBoolean());

// 3. Add a known recipient without a transfer: amount 0 to bob.
const tonFee = toNano('0.01');
ok('amount 0 to a new recipient outside the signing window refused (427)', (await item(owner, { recipient: bob, amount: 0n, feeAmount: tonFee }, 'https://app.welsent.com')).exitCode === 427);
ok('… by a known-only signer refused, even claiming the window (429)', (await item(server, { recipient: bob, amount: 0n, feeAmount: tonFee })).exitCode === 429);
ok('… a fee above the fixed allowance refused (428)', (await item(owner, { recipient: bob, amount: 0n, feeAmount: toNano('1') + 1n })).exitCode === 428);
const added = await item(owner, { recipient: bob, amount: 0n, feeAmount: tonFee });
ok(`… signed in the window: bob known, nothing to bob, the fee to the treasury (${added.sent.map((leg) => `${leg.value}`).join(', ')})`,
  added.exitCode === 0 && await isKnown(bob) && !added.sent.some((leg) => leg.to === bob.toString())
  && added.sent.some((leg) => leg.to === treasury.toString() && leg.value === tonFee));
ok('… the same message again refused (442: bob is known now; the item is used too)', (await sendBody(executor, added.body)).exitCode === 442);
ok('… then the known-only signer pays bob', (await item(server, { recipient: bob }, 'https://api.example.com')).exitCode === 0);
ok('amount 0 to a known recipient refused (442)', (await item(owner, { recipient: alice, amount: 0n })).exitCode === 442);
// A jetton item of amount 0: only its fee leg (≤ 1 unit, the fixed allowance) goes — one transfer, to the treasury.
const someJettonWallet = (await blockchain.treasury('a jetton wallet')).address;
ok('jetton amount 0: a fee above 1 unit refused (428)', (await item(owner, { recipient: carol, jettonWallet: someJettonWallet, amount: 0n, feeAmount: 1_000_001n })).exitCode === 428);
const jettonAdd = await item(owner, { recipient: carol, jettonWallet: someJettonWallet, amount: 0n, feeAmount: 1_000_000n });
ok('jetton amount 0 with its fee: carol known, one transfer (the fee leg)',
  jettonAdd.exitCode === 0 && await isKnown(carol) && jettonAdd.sent.filter((leg) => leg.to === someJettonWallet.toString()).length === 1);
const dave = (await blockchain.treasury('dave')).address;
const free = await item(owner, { recipient: dave, amount: 0n });
ok('amount 0 with fee 0: dave known, only the call\'s rest back to the executor',
  free.exitCode === 0 && await isKnown(dave) && free.sent.length === 1 && free.sent[0]!.to === executor.address.toString());

// 4. Forget a known recipient: the token 0x00…01, amount 0, fee 0 — any signer, no window, nothing sent.
const before = (await blockchain.getContract(wallet)).balance;
const forgot = await item(server, { recipient: alice, jettonWallet: FORGET, amount: 0n }, 'https://api.example.com');
ok('a known-only signer forgets alice outside the window', forgot.exitCode === 0 && !(await isKnown(alice)));
ok('… nothing sent but the call\'s rest to the executor, the wallet\'s TON kept',
  forgot.sent.length === 1 && forgot.sent[0]!.to === executor.address.toString() && (await blockchain.getContract(wallet)).balance >= before - toNano('0.001'));
ok('… the item used (404)', (await sendBody(executor, forgot.body)).exitCode === 404);
ok('… alice is new again: the known-only signer cannot pay her (429)', (await item(server, { recipient: alice }, 'https://api.example.com')).exitCode === 429);
ok('… the owner forgets bob outside the window too', (await item(owner, { recipient: bob, jettonWallet: FORGET, amount: 0n }, 'https://app.welsent.com')).exitCode === 0 && !(await isKnown(bob)));
const eve = (await blockchain.treasury('eve')).address;
ok('forgetting a recipient not known: a no-op, still used', (await item(owner, { recipient: eve, jettonWallet: FORGET, amount: 0n }, 'https://app.welsent.com')).exitCode === 0 && !(await isKnown(eve)));
ok('a forget item with an amount refused (443)', (await item(owner, { recipient: carol, jettonWallet: FORGET, amount: 1n })).exitCode === 443 && await isKnown(carol));
ok('a forget item with a fee refused (443)', (await item(owner, { recipient: carol, jettonWallet: FORGET, amount: 0n, feeAmount: 1n })).exitCode === 443 && await isKnown(carol));
ok('a stranger\'s forget refused (402)', (await item(passkey(), { recipient: carol, jettonWallet: FORGET, amount: 0n })).exitCode === 402 && await isKnown(carol));
ok('a forgotten recipient is added again in the window', (await item(owner, { recipient: alice, amount: 0n })).exitCode === 0 && await isKnown(alice));

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
