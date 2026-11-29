// The wallet's `used` marks (audit/INTERNAL_REVIEW.md R3-12): an ExecuteMandate's gas does not grow with the number of
// live marks — the whole-map scan ran out of gas near 1 100 and froze payouts — and expired marks are still dropped.
//   npx tsx used.test.ts
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, beginCell, Cell, Dictionary, toNano } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { keccak256, toHex, type Hex } from 'viem';
import { compile } from './compile.ts';
import { keyId, sha256, walletAddress, type P256Point, type TonWebAuthn } from './ton-wallet.ts';
import * as sig from '@welsent/signing/ton';
import { mandateChallenge, merkleTree } from '@welsent/signing/mandate';
import * as core from '@ton/core';

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };

const CHAIN_ID = 3;
const toCore = (a: Address) => core.Address.parse(a.toRawString());
const toSandbox = (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!;
const walletCode = Cell.fromBase64((await compile('welsent_wallet.tolk')).codeBoc64);
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwk = publicKey.export({ format: 'jwk' });
const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
function assert(pk: KeyObject, challenge: Hex): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin: 'https://sign.welsent.com', crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('app.welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), pk) };
}

/** A wallet whose `used` holds `live` marks valid for 30 days and `expired` ones past; it pays `items` items, one each call. */
async function run(live: number, expired: number, items = 1) {
  const blockchain = await Blockchain.create();
  blockchain.now = Math.floor(Date.now() / 1000);
  const executor = await blockchain.treasury('executor');
  const payer = await blockchain.treasury('payer');
  const treasury = (await blockchain.treasury('treasury')).address;
  const signers = Dictionary.empty(Dictionary.Keys.BigUint(256), { serialize: (k: P256Point, b) => { b.storeUint(k.x, 256).storeUint(k.y, 256); }, parse: (s) => ({ x: s.loadUintBig(256), y: s.loadUintBig(256) }) });
  signers.set(keyId(point), point);
  const used = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Uint(48));
  for (let i = 0; i < live; i++) used.set(BigInt(keccak256(toHex(`live${i}`))), blockchain.now + 30 * 86400);
  for (let i = 0; i < expired; i++) used.set(BigInt(keccak256(toHex(`expired${i}`))), blockchain.now - 60);
  const settings = beginCell().storeAddress(treasury).storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool())).endCell();
  const root = beginCell().storeUint(point.x, 256).storeUint(point.y, 256).storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Uint(48))).storeMaybeRef(settings);
  const data = beginCell().storeUint(1n, 256).storeUint(CHAIN_ID, 32).storeAddress(executor.address).storeUint(0, 64).storeRef(root).storeDict(signers).storeDict(used).endCell();
  const wallet = walletAddress(walletCode, data);
  await payer.send({ to: wallet, value: toNano('50'), bounce: false });
  const recipient = (await blockchain.treasury('r')).address;
  let gas = 0n;
  let exit = 0;
  for (let n = 0; n < items; n++) {
    const item: sig.TonMandateItem = { jettonWallet: null, recipient: toCore(recipient), amount: toNano('0.01'), feeRecipient: toCore(treasury), feeAmount: 0n, validUntil: blockchain.now + 3600, itemId: keccak256(toHex(`item${n}`)) };
    const tree = merkleTree([sig.tonItemLeaf(CHAIN_ID, toCore(wallet), item)]);
    const body = toSandbox(sig.executeMandateBody({ item, proof: [], signer: point, webAuthn: assert(privateKey, mandateChallenge(tree.root)) }));
    const result = await executor.send({ to: wallet, value: toNano('0.5'), body, ...(n === 0 ? { init: { code: walletCode, data } } : {}) });
    const description = result.transactions.find((t) => t.inMessage?.info.dest?.toString() === wallet.toString())!.description as { computePhase: { exitCode: number; gasUsed: bigint } };
    exit ||= description.computePhase.exitCode;
    gas = description.computePhase.gasUsed;
  }
  // The expired marks still there (`isUsed`).
  let marks = 0;
  for (let i = 0; i < expired; i++) {
    const leaf = BigInt(keccak256(toHex(`expired${i}`)));
    if ((await blockchain.provider(wallet).get('isUsed', [{ type: 'int', value: leaf }])).stack.readBoolean()) marks += 1;
  }
  return { exit, gas, marks };
}

const empty = await run(0, 0);
const many = await run(3000, 0);
ok(`3 000 live marks: paid (exit ${many.exit}), gas ${many.gas} against ${empty.gas} with none`, many.exit === 0 && empty.exit === 0 && many.gas - empty.gas < 30_000n);
const pruning = await run(0, 40, 30);
ok(`expired marks are dropped as items are paid: of 40 expired, ${pruning.marks} left after 30 payouts`, pruning.exit === 0 && pruning.marks < 20);

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
