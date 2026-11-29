// A memo item cannot be paid once without its memo and once with it (audit/INTERNAL_REVIEW.md R3-6): the memo leaf
// keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo)) is never a Merkle node, so the item without its memo and the memo's hash
// as a proof sibling do not reach the signed root. An item whose leaf sorts below the memo's hash (where the old leaf
// keccak256(leaf ‖ keccak256(memo)) was exactly such a node) is the case tested.
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, Cell, toNano } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { concatHex, keccak256, toHex, type Hex } from 'viem';
import { compile } from './compile.ts';
import { sha256, walletAddress, walletData, type P256Point, type TonWebAuthn } from './ton-wallet.ts';
import * as sig from '@welsent/signing/ton';
import { mandateChallenge, merkleTree } from '@welsent/signing/mandate';
import * as core from '@ton/core';

const CHAIN_ID = 3;
let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const toCore = (a: Address) => core.Address.parse(a.toRawString());
const toSandbox = (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!;
const walletCode = Cell.fromBase64((await compile('welsent_wallet.tolk')).codeBoc64);
const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const executor = await blockchain.treasury('executor');
const payer = await blockchain.treasury('payer');
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwk = publicKey.export({ format: 'jwk' });
const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
function assert(pk: KeyObject, challenge: Hex): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin: 'https://sign.welsent.com', crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('app.welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), pk) };
}
const treasury = (await blockchain.treasury('treasury')).address;
const data = walletData({ index: 1n, chainId: CHAIN_ID, executor: executor.address, root: point, treasury });
const wallet = walletAddress(walletCode, data);
await payer.send({ to: wallet, value: toNano('10'), bounce: false });
const recipient = (await blockchain.treasury('exchange')).address;
const validUntil = blockchain.now + 3600;
const memo = 'deposit 42';
const hm = keccak256(toHex(Buffer.from(memo)));
let item!: sig.TonMandateItem; let base!: Hex;
for (let i = 0; ; i++) {
  item = { jettonWallet: null, recipient: toCore(recipient), amount: toNano('1'), feeRecipient: toCore(treasury), feeAmount: toNano('0.05'), validUntil, itemId: keccak256(toHex(`i${i}`)), memo };
  base = sig.tonItemLeaf(CHAIN_ID, toCore(wallet), { ...item, memo: null });
  if (BigInt(base) <= BigInt(hm)) break;
}
const memoLeaf = sig.tonItemLeaf(CHAIN_ID, toCore(wallet), item);
const tree = merkleTree([memoLeaf, keccak256(toHex('an EVM leaf'))]);
const webAuthn = assert(privateKey, mandateChallenge(tree.root));
const send = async (body: Cell, init = false) => {
  const r = await executor.send({ to: wallet, value: toNano('0.2'), body, ...(init ? { init: { code: walletCode, data } } : {}) });
  const tx = r.transactions.find((t) => t.inMessage?.info.dest?.toString() === wallet.toString())!;
  const d = tx.description as { computePhase?: { exitCode?: number }; aborted?: boolean };
  const toRecipient = tx.outMessages.values().filter((m) => m.info.dest?.toString() === recipient.toString()).map((m) => (m.info as { value: { coins: bigint } }).value.coins);
  return { exit: d.computePhase?.exitCode, aborted: d.aborted, toRecipient };
};
// The executor strips the memo: the item without it, the memo's hash as the first proof sibling — refused (bad proof).
const stripped = await send(toSandbox(sig.executeMandateBody({ item: { ...item, memo: null }, proof: [hm, ...tree.proofs[0]!], signer: point, webAuthn })), true);
ok(`the item without its memo refused (exit ${stripped.exit})`, stripped.exit !== 0 && stripped.toRecipient.length === 0);
// The item as signed: paid once, with its memo.
const asSigned = await send(toSandbox(sig.executeMandateBody({ item, proof: tree.proofs[0]!, signer: point, webAuthn })));
ok('the item as signed is paid', asSigned.exit === 0 && asSigned.toRecipient.length === 1);
const again = await send(toSandbox(sig.executeMandateBody({ item, proof: tree.proofs[0]!, signer: point, webAuthn })));
ok('… once', again.exit !== 0);
console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
