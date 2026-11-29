// ton/welsent_escrow.tolk + welsent_escrow_receiver.tolk in the sandbox emulator with the official Tolk jetton:
//   npx tsx escrow.test.ts
// The payer pays the receiver before it exists; the operator releases (fee to the treasury, the rest to the company —
// deploying the receiver); the same operation again, a fee above the cap, a stranger, other terms are refused; a refund
// to the bound payer only by the operator; an unbound payment refunds where an admin decided, with that admin's Passkey
// signature, at once; a refund's network fee goes to the treasury in the same call, within the payment's fee cap; an
// admin moves the operator at once and the admin list changes after 24 hours; with the optional close bit the receiver
// sends out its whole balance and stays with zero balance, its fee count kept for what reaches it later.
import { createHash, generateKeyPairSync, type KeyObject, sign } from 'node:crypto';
import { Address, beginCell, Cell, contractAddress, toNano, TupleBuilder } from '@ton/core';
import { Blockchain, type SandboxContract, type TreasuryContract } from '@ton/sandbox';
import { compile } from './compile.ts';
import * as app from '@ton/core';
import * as escrowLib from '@welsent/signing/ton-escrow';

// The `signing/` encodings may run on their own copy of @ton/core (same version): values cross by their serialized form.
const toApp = (address: Address) => app.Address.parse(address.toRawString());
const fromApp = (address: app.Address) => Address.parse(address.toRawString());
const cellToApp = (cell: Cell) => app.Cell.fromBoc(cell.toBoc())[0]!;
const cellFromApp = (cell: app.Cell) => Cell.fromBoc(cell.toBoc())[0]!;
interface TonPaymentTerms { paymentId: bigint; minter: Address; company: Address; treasury: Address; maxFee: bigint; refundTo: Address | null }
const termsToApp = (terms: TonPaymentTerms): escrowLib.TonPaymentTerms => ({
  ...terms, minter: toApp(terms.minter), company: toApp(terms.company), treasury: toApp(terms.treasury), refundTo: terms.refundTo ? toApp(terms.refundTo) : null,
});
const CHAIN_ID = 3;
type AdminKey = escrowLib.TonAdminKey;
const escrowData = (owner: Address, operator: Address, code: Cell, admins: AdminKey[]) =>
  cellFromApp(escrowLib.escrowDataV8(toApp(owner), toApp(operator), cellToApp(code), CHAIN_ID, admins));
const receiverAddress = (escrowAddress: Address, code: Cell, terms: TonPaymentTerms) => fromApp(escrowLib.receiverAddress(toApp(escrowAddress), cellToApp(code), termsToApp(terms)));
const termsHash = (terms: TonPaymentTerms) => BigInt(`0x${escrowLib.termsCell(termsToApp(terms)).hash().toString('hex')}`);
const releaseBody = (input: { opId: bigint; terms: TonPaymentTerms; jettonWallet: Address; amount: bigint; fee: bigint; close?: boolean }) =>
  cellFromApp(escrowLib.releaseBody({ ...input, terms: termsToApp(input.terms), jettonWallet: toApp(input.jettonWallet) }));
// The refund messages end with their `fee` (and the optional close bit): the `signing/` encodings, as the escrow reads them.
const refundBody = (input: { opId: bigint; terms: TonPaymentTerms; jettonWallet: Address; to: Address; amount: bigint; fee?: bigint; close?: boolean }) =>
  cellFromApp(escrowLib.refundBody({ ...input, terms: termsToApp(input.terms), jettonWallet: toApp(input.jettonWallet), to: toApp(input.to), fee: input.fee ?? 0n }));
const refundTonBody = (input: { opId: bigint; terms: TonPaymentTerms; to: Address; amount: bigint; fee?: bigint; close?: boolean }) =>
  cellFromApp(escrowLib.refundTonBody({ ...input, terms: termsToApp(input.terms), to: toApp(input.to), fee: input.fee ?? 0n }));
const setOwnerBody = (owner: Address) => cellFromApp(escrowLib.setOwnerBody(toApp(owner)));
const acceptOwnerBody = () => cellFromApp(escrowLib.acceptOwnerBody());
const cancelChangeBody = (operator: boolean) => cellFromApp(escrowLib.cancelChangeBody(operator));
const disableOperatorBody = () => cellFromApp(escrowLib.disableOperatorBody());
const releaseTonBody = (input: { opId: bigint; terms: TonPaymentTerms; amount: bigint; fee: bigint; close?: boolean }) =>
  cellFromApp(escrowLib.releaseTonBody({ ...input, terms: termsToApp(input.terms) }));

// Admins: a Passkey signs `adminDigest` of an action with the escrow's current nonce, as a browser does.
function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const key: AdminKey = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
  return { privateKey, key };
}
const sha256 = (data: Buffer) => createHash('sha256').update(data).digest();
function assertion(privateKey: KeyObject, challenge: bigint) {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.toString(16).padStart(64, '0'), 'hex').toString('base64url'), origin: 'https://admin.welsent.test', crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('admin.welsent.test')), Buffer.from([0x05, 0, 0, 0, 1])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };

const escrowCode = Cell.fromBase64((await compile('welsent_escrow.tolk')).codeBoc64);
const receiverCode = Cell.fromBase64((await compile('welsent_escrow_receiver.tolk')).codeBoc64);
const jettonWalletCode = Cell.fromBase64((await compile('jetton/JettonWallet.tolk')).codeBoc64);
const minterCode = Cell.fromBase64((await compile('jetton/JettonMinter.tolk')).codeBoc64);

const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const DAY = 86400;
const owner = await blockchain.treasury('owner');
const operator = await blockchain.treasury('operator');
const stranger = await blockchain.treasury('stranger');
const payer = await blockchain.treasury('payer');
const company = (await blockchain.treasury('company')).address;
const treasury = (await blockchain.treasury('treasury')).address;

// The jetton (admin — the owner).
const minterData = beginCell().storeCoins(0).storeAddress(owner.address).storeRef(beginCell().endCell()).storeRef(jettonWalletCode).endCell();
const minter = contractAddress(0, { code: minterCode, data: minterData });
await owner.send({ to: minter, value: toNano('0.1'), init: { code: minterCode, data: minterData } });
const jettonWalletOf = async (holder: Address) => {
  const args = new TupleBuilder(); args.writeAddress(holder);
  return (await blockchain.provider(minter).get('get_wallet_address', args.build())).stack.readAddress();
};
const balance = async (holder: Address) => {
  const wallet = await jettonWalletOf(holder);
  if ((await blockchain.getContract(wallet)).accountState?.type !== 'active') return 0n;
  return (await blockchain.provider(wallet).get('get_wallet_data', [])).stack.readBigNumber();
};
async function mint(to: Address, amount: bigint) {
  const internal = beginCell().storeUint(0x178d4519, 32).storeUint(0, 64).storeCoins(amount).storeAddress(null).storeAddress(owner.address).storeCoins(0).storeBit(false).endCell();
  await owner.send({ to: minter, value: toNano('0.2'), body: beginCell().storeUint(0x15, 32).storeUint(0, 64).storeAddress(to).storeCoins(toNano('0.1')).storeRef(internal).endCell() });
}

// The escrow, with its first admin.
const admin = passkey();
const data = escrowData(owner.address, operator.address, receiverCode, [admin.key]);
const escrow = contractAddress(0, { code: escrowCode, data });
await owner.send({ to: escrow, value: toNano('0.1'), init: { code: escrowCode, data } });
const adminState = async () => {
  const stack = (await blockchain.provider(escrow).get('adminState', [])).stack;
  return { chainId: stack.readNumber(), nonce: stack.readBigNumber(), pendingHash: stack.readBigNumber(), pendingReadyAt: stack.readNumber() };
};
/** `signer` signs `action` with the escrow's next nonce (or `nonce`), valid for an hour. */
async function adminSign(signer: ReturnType<typeof passkey>, action: bigint, nonce?: bigint): Promise<escrowLib.TonAdminSignature> {
  const validUntil = blockchain.now! + 3600;
  const digest = escrowLib.adminDigest({ escrow: toApp(escrow), chainId: CHAIN_ID, nonce: nonce ?? (await adminState()).nonce, validUntil, action });
  return { key: signer.key, validUntil, webAuthn: assertion(signer.privateKey, digest) };
}
type SignedRefund = { opId: bigint; terms: TonPaymentTerms; jettonWallet: Address | null; to: Address; amount: bigint; fee?: bigint };
const refundActionOf = (input: SignedRefund) => escrowLib.refundAction({
  opId: input.opId, terms: termsToApp(input.terms), jettonWallet: input.jettonWallet ? toApp(input.jettonWallet) : null, to: toApp(input.to), amount: input.amount, fee: input.fee ?? 0n,
});
const refundSignedBody = (input: SignedRefund & { signature: escrowLib.TonAdminSignature; close?: boolean }) => cellFromApp(escrowLib.refundSignedBody({
  ...input, terms: termsToApp(input.terms), jettonWallet: input.jettonWallet ? toApp(input.jettonWallet) : null, to: toApp(input.to), fee: input.fee ?? 0n,
}));
const setOperatorSignedBody = async (operatorAddress: Address, signer = admin) =>
  cellFromApp(escrowLib.setOperatorSignedBody(toApp(operatorAddress), await adminSign(signer, escrowLib.setOperatorAction(toApp(operatorAddress)))));

const terms: TonPaymentTerms = { paymentId: 7n, minter, company, treasury, maxFee: 150_000n, refundTo: payer.address };
const receiver = receiverAddress(escrow, receiverCode, terms);
const hashArgs = new TupleBuilder(); hashArgs.writeNumber(termsHash(terms));
const onChain = await blockchain.provider(escrow).get('receiverAddress', hashArgs.build());
ok(`receiver address matches the escrow's getter (${receiver.toString()})`, onChain.stack.readAddress().equals(receiver));

await mint(receiver, 10_000_000n);
ok('10 tokens at the receiver before it exists', (await balance(receiver)) === 10_000_000n);
const receiverJetton = await jettonWalletOf(receiver);

async function call(from: SandboxContract<TreasuryContract>, body: Cell) {
  const result = await from.send({ to: escrow, value: toNano('0.2'), body });
  const exit = (address: Address) => {
    const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString()
      && candidate.inMessage.info.type === 'internal' && !candidate.inMessage.info.bounced);
    const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
    return description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1;
  };
  return { escrow: exit(escrow), receiver: exit(receiver) };
}
const exitAt = (result: Awaited<ReturnType<typeof stranger.send>>, address: Address) => {
  const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString()
    && candidate.inMessage.info.type === 'internal' && !candidate.inMessage.info.bounced);
  const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
  return description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1;
};
const isUsed = async (opId: bigint) => {
  const args = new TupleBuilder(); args.writeNumber(opId);
  return (await blockchain.provider(receiver).get('isUsed', args.build())).stack.readBoolean();
};

const release = await call(operator, releaseBody({ opId: 1n, terms, jettonWallet: receiverJetton, amount: 10_000_000n, fee: 100_000n }));
ok(`release (deploys the receiver): escrow exit ${release.escrow}, receiver exit ${release.receiver}`, release.escrow === 0 && release.receiver === 0);
ok(`company 9.9, treasury 0.1, receiver 0 (${await balance(company)}, ${await balance(treasury)}, ${await balance(receiver)})`,
  (await balance(company)) === 9_900_000n && (await balance(treasury)) === 100_000n && (await balance(receiver)) === 0n);
ok('the operation is marked used', await isUsed(1n));
const receiverBalance = (await blockchain.getContract(receiver)).balance;
ok(`the receiver keeps only its storage reserve (${Number(receiverBalance) / 1e9} TON)`, receiverBalance <= toNano('0.01'));

await mint(receiver, 5_000_000n); // the payer topped the payment up
const replay = await call(operator, releaseBody({ opId: 1n, terms, jettonWallet: receiverJetton, amount: 5_000_000n, fee: 0n }));
ok(`the same operation again refused (receiver exit ${replay.receiver} = OPERATION_USED 502)`, replay.receiver === 502);
const aboveCap = await call(operator, releaseBody({ opId: 2n, terms, jettonWallet: receiverJetton, amount: 5_000_000n, fee: 60_000n }));
ok(`fees above the payment's cap refused (receiver exit ${aboveCap.receiver} = FEE_ABOVE_CAP 503)`, aboveCap.receiver === 503);
const notOperator = await call(stranger, releaseBody({ opId: 3n, terms, jettonWallet: receiverJetton, amount: 5_000_000n, fee: 0n }));
ok(`a stranger refused (escrow exit ${notOperator.escrow} = ONLY_OPERATOR 510)`, notOperator.escrow === 510);
const otherTerms = { ...terms, company: stranger.address };
const other = await operator.send({ to: escrow, value: toNano('0.2'), body: releaseBody({ opId: 4n, terms: otherTerms, jettonWallet: receiverJetton, amount: 5_000_000n, fee: 0n }) });
ok(`other terms reach another receiver, nothing moves here (receiver still ${await balance(receiver)})`, (await balance(receiver)) === 5_000_000n && other.transactions.length > 0);

const refundElsewhere = await call(operator, refundBody({ opId: 5n, terms, jettonWallet: receiverJetton, to: stranger.address, amount: 5_000_000n }));
ok(`refund elsewhere than the bound payer refused (escrow exit ${refundElsewhere.escrow} = REFUND_DESTINATION_BOUND 504)`, refundElsewhere.escrow === 504);
const refund = await call(operator, refundBody({ opId: 6n, terms, jettonWallet: receiverJetton, to: payer.address, amount: 5_000_000n }));
ok(`refund to the payer: exit ${refund.receiver}, payer ${await balance(payer.address)}`, refund.receiver === 0 && (await balance(payer.address)) === 5_000_000n);

// An unbound payment refunds where an admin decided — with that admin's Passkey signature, at once.
const unbound: TonPaymentTerms = { ...terms, paymentId: 8n, refundTo: null };
const unboundReceiver = receiverAddress(escrow, receiverCode, unbound);
await mint(unboundReceiver, 1_000_000n);
const unboundJetton = await jettonWalletOf(unboundReceiver);
const toEscrow = (from: SandboxContract<TreasuryContract>, body: Cell, value = toNano('0.2')) => from.send({ to: escrow, value, body });
const unboundRefund = (opId: bigint, to: Address, amount: bigint, value = toNano('0.2'), fee = 0n) =>
  toEscrow(operator, refundBody({ opId, terms: unbound, jettonWallet: unboundJetton, to, amount, fee }), value);
const signedRefund = async (opId: bigint, to: Address, amount: bigint, options: { fee?: bigint; value?: bigint; signer?: ReturnType<typeof passkey>; signedTo?: Address; signedOpId?: bigint; jettonWallet?: Address | null; refundTerms?: TonPaymentTerms; from?: SandboxContract<TreasuryContract> } = {}) => {
  const refundTerms = options.refundTerms ?? unbound;
  const jettonWallet = options.jettonWallet === undefined ? unboundJetton : options.jettonWallet;
  const action = refundActionOf({ opId: options.signedOpId ?? opId, terms: refundTerms, jettonWallet, to: options.signedTo ?? to, amount, fee: options.fee });
  const signature = await adminSign(options.signer ?? admin, action);
  return toEscrow(options.from ?? operator, refundSignedBody({ opId, terms: refundTerms, jettonWallet, to, amount, fee: options.fee, signature }), options.value ?? toNano('0.2'));
};
{
  ok('the operator alone cannot refund an unbound payment (504)', exitAt(await unboundRefund(9n, stranger.address, 1_000_000n), escrow) === 504 && (await balance(stranger.address)) === 0n);
  ok('a signature for another destination refused (523)', exitAt(await signedRefund(10n, stranger.address, 1_000_000n, { signedTo: payer.address }), escrow) === 523);
  ok('a key that is not an admin\'s refused (522)', exitAt(await signedRefund(11n, stranger.address, 1_000_000n, { signer: passkey() }), escrow) === 522);
  ok('nothing is not refunded (505)', exitAt(await signedRefund(12n, stranger.address, 0n), escrow) === 505);
  ok('a call without the value the receiver needs refused (506)', exitAt(await signedRefund(13n, stranger.address, 1_000_000n, { value: toNano('0.09') }), escrow) === 506);
  const nonceBefore = (await adminState()).nonce;
  const run = await signedRefund(14n, stranger.address, 1_000_000n, { from: payer });
  ok(`an admin's refund runs at once, sent by anyone (receiver exit ${exitAt(run, unboundReceiver)}, stranger ${await balance(stranger.address)})`,
    exitAt(run, unboundReceiver) === 0 && (await balance(stranger.address)) === 1_000_000n && (await adminState()).nonce === nonceBefore + 1n);
  await mint(unboundReceiver, 1_000_000n);
  const used = await adminSign(admin, refundActionOf({ opId: 15n, terms: unbound, jettonWallet: unboundJetton, to: stranger.address, amount: 1_000_000n }), nonceBefore);
  ok('the same signature again refused (523: the nonce moved on)',
    exitAt(await toEscrow(operator, refundSignedBody({ opId: 15n, terms: unbound, jettonWallet: unboundJetton, to: stranger.address, amount: 1_000_000n, signature: used })), escrow) === 523);
  const late = await adminSign(admin, refundActionOf({ opId: 16n, terms: unbound, jettonWallet: unboundJetton, to: stranger.address, amount: 1_000_000n }));
  blockchain.now! += 3601;
  ok('an expired signature refused (524)',
    exitAt(await toEscrow(operator, refundSignedBody({ opId: 16n, terms: unbound, jettonWallet: unboundJetton, to: stranger.address, amount: 1_000_000n, signature: late })), escrow) === 524);
  // TON-6 (R3-15): the operation id is signed — a relayer cannot send the signature with one the receiver already used
  // (it would fail there after the nonce was spent).
  const nonceNow = (await adminState()).nonce;
  ok('a signature sent with another operation id refused (523), the nonce not spent',
    exitAt(await signedRefund(14n, stranger.address, 1_000_000n, { signedOpId: 17n }), escrow) === 523 && (await adminState()).nonce === nonceNow);
  // With its network fee: the destination and the treasury in one call.
  const [strangerBefore, treasuryBefore] = [await balance(stranger.address), await balance(treasury)];
  const ran = await signedRefund(43n, stranger.address, 990_000n, { fee: 10_000n });
  ok(`with its fee: the destination and the Treasury in one call (receiver exit ${exitAt(ran, unboundReceiver)})`, exitAt(ran, unboundReceiver) === 0
    && (await balance(stranger.address)) === strangerBefore + 990_000n && (await balance(treasury)) === treasuryBefore + 10_000n && (await balance(unboundReceiver)) === 0n);
}
{
  // A refund pays its network fee: to a bound payer at once, the fee to the treasury in the same call, within the
  // payment's cap together with its releases (0.1 of 0.15 taken by the release above). Nobody else, ever.
  await mint(receiver, 3_000_000n);
  const bound = (opId: bigint, to: Address, amount: bigint, fee = 0n, value = toNano('0.2')) =>
    toEscrow(operator, refundBody({ opId, terms, jettonWallet: receiverJetton, to, amount, fee }), value);
  const feeTaken = async () => (await blockchain.provider(receiver).get('feeTaken', [])).stack.readBigNumber();
  ok('bound: the Treasury is not a refund destination (504)', exitAt(await bound(20n, treasury, 20_000n), escrow) === 504);
  ok('bound: not even an admin sends it elsewhere (504)',
    exitAt(await signedRefund(19n, stranger.address, 20_000n, { refundTerms: terms, jettonWallet: receiverJetton }), escrow) === 504);
  ok('bound: a refund with a fee needs value for both transfers (506)', exitAt(await bound(21n, payer.address, 1_980_000n, 20_000n, toNano('0.12')), receiver) === 506);
  const [payerBefore, treasuryBefore] = [await balance(payer.address), await balance(treasury)];
  const both = await bound(22n, payer.address, 1_980_000n, 20_000n);
  ok(`bound: the payer and the Treasury at once (receiver exit ${exitAt(both, receiver)}, fee taken ${await feeTaken()})`, exitAt(both, receiver) === 0
    && (await balance(payer.address)) === payerBefore + 1_980_000n && (await balance(treasury)) === treasuryBefore + 20_000n && (await feeTaken()) === 120_000n);
  ok('bound: a fee beyond the cap left after the release refused (503)', exitAt(await bound(23n, payer.address, 960_000n, 40_000n), receiver) === 503
    && (await balance(receiver)) === 1_000_000n);
  ok('the payer refunded without a fee', exitAt(await bound(24n, payer.address, 1_000_000n), receiver) === 0 && (await balance(receiver)) === 0n);
}
{
  await payer.send({ to: unboundReceiver, value: toNano('1'), bounce: false });
  const tonRefund = (opId: bigint) => toEscrow(operator, refundTonBody({ opId, terms: unbound, to: payer.address, amount: toNano('0.5') }));
  ok('an unbound TON refund by the operator alone refused (504)', exitAt(await tonRefund(17n), escrow) === 504);
  ok('an admin\'s TON refund (no jetton wallet) goes back at once',
    exitAt(await signedRefund(18n, payer.address, toNano('0.5'), { jettonWallet: null, value: toNano('0.05') }), unboundReceiver) === 0);
}

// An admin moves the operator at once; the old one is refused.
const operatorOf = async () => (await blockchain.provider(escrow).get('escrowOperator', [])).stack.readAddress();
const changeOperator = async (to: Address) => exitAt(await toEscrow(payer, await setOperatorSignedBody(to), toNano('0.05')), escrow);
ok('a key that is not an admin\'s cannot move the operator (522)', exitAt(await toEscrow(operator, await setOperatorSignedBody(stranger.address, passkey()), toNano('0.05')), escrow) === 522);
ok('an admin moves the operator at once', (await changeOperator(stranger.address)) === 0 && (await operatorOf()).equals(stranger.address));
await mint(receiver, 1_000_000n);
const oldOperator = await call(operator, releaseBody({ opId: 10n, terms, jettonWallet: receiverJetton, amount: 1_000_000n, fee: 0n }));
const newOperator = await call(stranger, releaseBody({ opId: 10n, terms, jettonWallet: receiverJetton, amount: 1_000_000n, fee: 0n }));
ok(`old operator refused (${oldOperator.escrow}), the new one releases (${newOperator.receiver}; company ${await balance(company)})`,
  oldOperator.escrow === 510 && newOperator.receiver === 0 && (await balance(company)) === 10_900_000n);
{
  // The owner or the operator itself stops the operator at once; an admin names the next one.
  const current = stranger;
  ok('a stranger cannot disable it (512)', exitAt(await toEscrow(payer, disableOperatorBody()), escrow) === 512);
  ok('the operator disables itself at once', exitAt(await toEscrow(current, disableOperatorBody()), escrow) === 0 && (await operatorOf()).equals(escrow));
  ok('… again refused (517)', exitAt(await toEscrow(owner, disableOperatorBody()), escrow) === 517);
  const refused = await call(current, releaseBody({ opId: 30n, terms, jettonWallet: receiverJetton, amount: 1n, fee: 0n }));
  ok(`… it releases nothing (${refused.escrow} = ONLY_OPERATOR 510)`, refused.escrow === 510);
  ok('an admin puts it back at once', (await changeOperator(current.address)) === 0 && (await operatorOf()).equals(current.address));
  ok('the owner disables it too', exitAt(await toEscrow(owner, disableOperatorBody()), escrow) === 0 && (await operatorOf()).equals(escrow));
  ok('… and an admin puts it back', (await changeOperator(current.address)) === 0);
}
{
  // The admin list: announced by an admin or the owner, applied by anyone 24 hours later, cancelled meanwhile by the owner
  // or — only a list an admin announced — by an admin.
  const second = passkey();
  const both = [admin.key, second.key];
  const propose = async (keys: AdminKey[], signer: ReturnType<typeof passkey> | null, from = payer) =>
    exitAt(await toEscrow(from, cellFromApp(escrowLib.proposeAdminsBody(keys, signer ? await adminSign(signer, escrowLib.proposeAdminsAction(keys)) : null)), toNano('0.05')), escrow);
  const apply = async (keys: AdminKey[]) => exitAt(await toEscrow(payer, cellFromApp(escrowLib.applyAdminsBody(keys)), toNano('0.05')), escrow);
  const isAdmin = async (key: AdminKey) => {
    const args = new TupleBuilder(); args.writeNumber(escrowLib.adminKeyHash(key));
    return (await blockchain.provider(escrow).get('isAdmin', args.build())).stack.readBoolean();
  };
  ok('nobody but an admin or the owner announces a list (511)', (await propose(both, null)) === 511);
  ok('an admin announces both', (await propose(both, admin)) === 0 && (await adminState()).pendingReadyAt === blockchain.now! + DAY);
  ok('… not applied before 24 hours (518)', (await apply(both)) === 518);
  blockchain.now! += DAY;
  ok('… another list is not the announced one (526)', (await apply([second.key])) === 526);
  ok('… anyone applies it', (await apply(both)) === 0 && (await isAdmin(second.key)));
  ok('the second admin moves the operator', exitAt(await toEscrow(payer, await setOperatorSignedBody(stranger.address, second), toNano('0.05')), escrow) === 0);
  ok('the owner\'s reserve: it announces a list', (await propose([second.key], null, owner)) === 0);
  // The admin it removes (stolen) neither cancels nor replaces the owner's list (R3-7).
  const cancel = await toEscrow(payer, cellFromApp(escrowLib.cancelAdminsBody(await adminSign(admin, escrowLib.cancelAdminsAction((await adminState()).pendingHash)))), toNano('0.05'));
  ok('… the admin it removes cannot cancel it (527)', exitAt(cancel, escrow) === 527 && (await adminState()).pendingReadyAt !== 0);
  ok('… nor replace it (527)', (await propose(both, admin)) === 527);
  ok('… it applies after 24 hours', (blockchain.now! += DAY, (await apply([second.key])) === 0) && !(await isAdmin(admin.key)));
  ok('the removed admin is refused (522)', exitAt(await toEscrow(payer, await setOperatorSignedBody(operator.address), toNano('0.05')), escrow) === 522);
  ok('an empty list refused (525)', (await propose([], second)) === 525);
  ok('the same key twice refused (525)', (await propose([second.key, second.key], second)) === 525);
  ok('the remaining admin hands the operator back', exitAt(await toEscrow(payer, await setOperatorSignedBody(stranger.address, second), toNano('0.05')), escrow) === 0);
  ok('the owner puts the first admin back (24 hours)', (await propose([admin.key], null, owner)) === 0 && (blockchain.now! += DAY, (await apply([admin.key])) === 0) && (await isAdmin(admin.key)));
}

// More than the receiver holds: the jetton wallet refuses the transfer, the operation stays used, nothing moves.
await mint(receiver, 1_000_000n);
const companyBefore = await balance(company);
const over = await call(stranger, releaseBody({ opId: 11n, terms, jettonWallet: receiverJetton, amount: 2_000_000n, fee: 0n }));
ok(`release above the balance: receiver exit ${over.receiver}, company unchanged, receiver keeps ${await balance(receiver)}`,
  over.receiver === 0 && (await balance(company)) === companyBefore && (await balance(receiver)) === 1_000_000n);

// audit/INTERNAL_REVIEW.md TE-2: TON a payer sends to a jetton invoice's receiver by mistake stays there — a release
// returns only the rest of the call's own value to the operator — and can be refunded to the payer.
const tonTerms: TonPaymentTerms = { ...terms, paymentId: 12n, refundTo: payer.address };
const tonReceiver = receiverAddress(escrow, receiverCode, tonTerms);
await mint(tonReceiver, 2_000_000n);
await payer.send({ to: tonReceiver, value: toNano('1'), bounce: false });
const tonRelease = await stranger.send({ to: escrow, value: toNano('0.2'), body: releaseBody({ opId: 13n, terms: tonTerms, jettonWallet: await jettonWalletOf(tonReceiver), amount: 2_000_000n, fee: 0n }) });
const keptTon = (await blockchain.getContract(tonReceiver)).balance;
ok(`a release keeps the payer's mistaken 1 TON at the receiver (exit ${exitAt(tonRelease, tonReceiver)}, receiver ${Number(keptTon) / 1e9} TON)`,
  exitAt(tonRelease, tonReceiver) === 0 && keptTon >= toNano('0.99'));
const refundTonCall = (opId: bigint, to: Address, amount: bigint, value = toNano('0.2'), fee = 0n) =>
  stranger.send({ to: escrow, value, body: refundTonBody({ opId, terms: tonTerms, to, amount, fee }) });
const refundTon = async (opId: bigint, to: Address, amount: bigint, value = toNano('0.2'), fee = 0n) =>
  exitAt(await refundTonCall(opId, to, amount, value, fee), tonReceiver);
ok('a TON refund elsewhere than the bound payer refused (504)', exitAt(await refundTonCall(15n, stranger.address, toNano('1')), escrow) === 504);
ok(`a TON refund above what the receiver held refused (exit = 505)`, (await refundTon(16n, payer.address, toNano('1.5'))) === 505);
ok(`a call without enough value for its own transfer refused (exit = 506)`, (await refundTon(17n, payer.address, toNano('1'), toNano('0.02'))) === 506);
ok('a fee in TON on a jetton invoice refused (528: its maxFee is in jetton units — R3-10)', (await refundTon(25n, payer.address, toNano('0.9'), toNano('0.2'), 1n)) === 528);
const payerBefore = (await blockchain.getContract(payer.address)).balance;
const refunded = await refundTon(18n, payer.address, toNano('0.99'));
const payerAfter = (await blockchain.getContract(payer.address)).balance;
ok(`the payer's TON refunded to the payer whole (exit ${refunded}, +${Number(payerAfter - payerBefore) / 1e9} TON)`,
  refunded === 0 && payerAfter - payerBefore > toNano('0.989')); // less only the payer wallet's own fee for receiving it
ok(`the receiver keeps only its storage reserve afterwards (${Number((await blockchain.getContract(tonReceiver)).balance) / 1e9} TON)`,
  (await blockchain.getContract(tonReceiver)).balance <= toNano('0.02'));
const lowRelease = await stranger.send({ to: escrow, value: toNano('0.05'), body: releaseBody({ opId: 19n, terms: tonTerms, jettonWallet: await jettonWalletOf(tonReceiver), amount: 1n, fee: 0n }) });
ok(`a release without value for its two transfers refused (exit ${exitAt(lowRelease, tonReceiver)} = 506)`, exitAt(lowRelease, tonReceiver) === 506);

ok('an admin gives the operator role back to the operator key', (await changeOperator(operator.address)) === 0);

// The owner hands the escrow over: SetOwner announces, the new owner accepts 24 hours later, the owner may cancel.
{
  const ownerOf = async () => (await blockchain.provider(escrow).get('escrowOwner', [])).stack.readAddress();
  const setOwner = (sender: typeof owner, to: Address) => sender.send({ to: escrow, value: toNano('0.05'), body: setOwnerBody(to) });
  ok('only the owner hands the escrow over (511)', exitAt(await setOwner(operator, stranger.address), escrow) === 511);
  const accept = async (sender: typeof owner) => exitAt(await sender.send({ to: escrow, value: toNano('0.05'), body: acceptOwnerBody() }), escrow);
  ok('the owner names a new owner', exitAt(await setOwner(owner, stranger.address), escrow) === 0 && (await ownerOf()).equals(owner.address));
  ok('… who cannot accept before 24 hours (518)', (await accept(stranger)) === 518);
  blockchain.now! += DAY;
  ok('… nobody else accepts (520)', (await accept(operator)) === 520);
  ok('… the new owner accepts', (await accept(stranger)) === 0 && (await ownerOf()).equals(stranger.address));
  ok('the old owner no longer announces admin lists (511)',
    exitAt(await owner.send({ to: escrow, value: toNano('0.05'), body: cellFromApp(escrowLib.proposeAdminsBody([admin.key], null)) }), escrow) === 511);
  ok('the new owner hands it back', exitAt(await setOwner(stranger, owner.address), escrow) === 0
    && (blockchain.now! += DAY, (await accept(owner)) === 0) && (await ownerOf()).equals(owner.address));
}

// An invoice in TON: its minter is the zero address; the payer's TON is released from the receiver.
{
  const tonInvoice: TonPaymentTerms = { ...terms, paymentId: 30n, minter: new Address(0, Buffer.alloc(32)), maxFee: toNano('0.1'), refundTo: null };
  const tonInvoiceReceiver = receiverAddress(escrow, receiverCode, tonInvoice);
  await payer.send({ to: tonInvoiceReceiver, value: toNano('3'), bounce: false });
  const [companyTon, treasuryTon] = [(await blockchain.getContract(company)).balance, (await blockchain.getContract(treasury)).balance];
  const releaseTon = async (opId: bigint, amount: bigint, fee: bigint, by = operator, value = toNano('0.1'), t = tonInvoice) =>
    by.send({ to: escrow, value, body: releaseTonBody({ opId, terms: t, amount, fee }) });
  ok('only the operator releases TON (510)', exitAt(await releaseTon(31n, toNano('2.9'), 0n, stranger), escrow) === 510);
  ok('a fee above the cap refused (503)', exitAt(await releaseTon(32n, toNano('2.9'), toNano('0.2')), tonInvoiceReceiver) === 503);
  ok('more than the receiver held refused (505)', exitAt(await releaseTon(33n, toNano('3.1'), 0n), tonInvoiceReceiver) === 505);
  ok('a call that cannot pay its way refused (506)', exitAt(await releaseTon(34n, toNano('2.9'), 0n, operator, toNano('0.03')), tonInvoiceReceiver) === 506);
  const released = await releaseTon(35n, toNano('2.99'), toNano('0.05'));
  const [companyGot, treasuryGot] = [(await blockchain.getContract(company)).balance - companyTon, (await blockchain.getContract(treasury)).balance - treasuryTon];
  ok(`TON released: fee to the treasury, the rest to the company (exit ${exitAt(released, tonInvoiceReceiver)}, +${Number(treasuryGot) / 1e9} / +${Number(companyGot) / 1e9})`,
    exitAt(released, tonInvoiceReceiver) === 0 // less only each recipient wallet's own fee for receiving it
    && toNano('0.05') - treasuryGot < toNano('0.0001') && toNano('2.94') - companyGot < toNano('0.0001') && treasuryGot <= toNano('0.05') && companyGot <= toNano('2.94'));
  ok('the same operation again refused (502)', exitAt(await releaseTon(35n, toNano('0.001'), 0n), tonInvoiceReceiver) === 502);
  ok(`the receiver keeps its storage reserve (${Number((await blockchain.getContract(tonInvoiceReceiver)).balance) / 1e9} TON)`,
    (await blockchain.getContract(tonInvoiceReceiver)).balance <= toNano('0.02'));
  const jettonInvoice = { ...terms, paymentId: 36n };
  await payer.send({ to: receiverAddress(escrow, receiverCode, jettonInvoice), value: toNano('1'), bounce: false });
  ok('a jetton invoice is not released as TON (521)',
    exitAt(await releaseTon(37n, toNano('0.5'), 0n, operator, toNano('0.1'), jettonInvoice), receiverAddress(escrow, receiverCode, jettonInvoice)) === 521);

  // A fee only in the invoice's own asset (R3-10): `maxFee` is in its units — 0.1 TON would let 100 USDT through.
  const jettonInvoiceReceiver = receiverAddress(escrow, receiverCode, jettonInvoice);
  const refundTon = (opId: bigint, t: TonPaymentTerms, amount: bigint, fee: bigint) =>
    operator.send({ to: escrow, value: toNano('0.1'), body: refundTonBody({ opId, terms: t, to: payer.address, amount, fee }) });
  ok('a jetton invoice\'s TON refund takes no fee in TON (528)', exitAt(await refundTon(38n, jettonInvoice, toNano('0.5'), 1n), jettonInvoiceReceiver) === 528);
  ok('… without a fee it goes back', exitAt(await refundTon(39n, jettonInvoice, toNano('0.5'), 0n), jettonInvoiceReceiver) === 0);
  const boundTon: TonPaymentTerms = { ...tonInvoice, paymentId: 60n, refundTo: payer.address };
  const boundTonReceiver = receiverAddress(escrow, receiverCode, boundTon);
  await mint(boundTonReceiver, 1_000_000n);
  const boundTonJetton = await jettonWalletOf(boundTonReceiver);
  const jettonRefund = (opId: bigint, fee: bigint) => operator.send({ to: escrow, value: toNano('0.2'),
    body: refundBody({ opId, terms: boundTon, jettonWallet: boundTonJetton, to: payer.address, amount: 900_000n, fee }) });
  ok('jettons sent to an invoice in TON: no fee in that jetton (528)', exitAt(await jettonRefund(61n, 10_000n), boundTonReceiver) === 528);
  ok('… without a fee they go back', exitAt(await jettonRefund(62n, 0n), boundTonReceiver) === 0);
  // An invoice in TON refunds its TON with the fee in TON, within the cap.
  await payer.send({ to: boundTonReceiver, value: toNano('1'), bounce: false });
  ok('a TON refund whose amount and fee exceed what the receiver held refused (505)', exitAt(await refundTon(63n, boundTon, toNano('0.99'), toNano('0.02')), boundTonReceiver) === 505);
  ok('a TON refund fee above the cap refused (503)', exitAt(await refundTon(64n, boundTon, toNano('0.5'), toNano('0.1') + 1n), boundTonReceiver) === 503);
  const payerTonBefore = (await blockchain.getContract(payer.address)).balance;
  const treasuryTonBefore = (await blockchain.getContract(treasury)).balance;
  const tonFee = toNano('0.01');
  ok('the payer\'s TON refunded, its fee to the Treasury in the same call',
    exitAt(await refundTon(65n, boundTon, toNano('0.98') - tonFee, tonFee), boundTonReceiver) === 0
    && (await blockchain.getContract(payer.address)).balance - payerTonBefore > toNano('0.969')
    && tonFee - ((await blockchain.getContract(treasury)).balance - treasuryTonBefore) < toNano('0.0001'));
  ok(`the receiver keeps only its storage reserve afterwards (${Number((await blockchain.getContract(boundTonReceiver)).balance) / 1e9} TON)`,
    (await blockchain.getContract(boundTonReceiver)).balance <= toNano('0.03'));
}

// The receiver closes itself: Release, Refund, ReleaseTon and RefundTon end with an optional `close` bit (absent — no
// close: every call above omits it, and the receiver kept its reserve). With it the receiver sends its whole balance to
// the operator and stays with zero balance, not destroyed: anything that reaches its address later is refunded through
// the escrow under the same `used` and `feeTaken` (audit R3-10 — a destroyed receiver came back with `feeTaken` 0).
{
  // The `signing/` encoding of the bit (`close: true`, ton-escrow.ts), as the escrow reads it.
  const closed = async (address: Address) => {
    const state = await blockchain.getContract(address);
    return state.accountState?.type === 'active' && state.balance === 0n;
  };
  const feeTakenAt = async (address: Address) => (await blockchain.provider(address).get('feeTaken', [])).stack.readBigNumber();
  const send = (body: Cell, value = toNano('0.2')) => operator.send({ to: escrow, value, body });
  const operatorGot = (result: Awaited<ReturnType<typeof send>>, from: Address) => result.transactions
    .filter((tx) => tx.inMessage?.info.type === 'internal' && tx.inMessage.info.src.equals(from) && tx.inMessage.info.dest.equals(operator.address))
    .reduce((sum, tx) => sum + (tx.inMessage?.info.type === 'internal' ? tx.inMessage.info.value.coins : 0n), 0n);

  // (a) A jetton release with `close`: the company and the treasury paid, the receiver left with zero balance.
  const closing: TonPaymentTerms = { ...terms, paymentId: 40n, refundTo: payer.address };
  const closingReceiver = receiverAddress(escrow, receiverCode, closing);
  const closingJetton = await jettonWalletOf(closingReceiver);
  await mint(closingReceiver, 4_000_000n);
  const companyBefore = await balance(company);
  const released = await send(releaseBody({ opId: 41n, terms: closing, jettonWallet: closingJetton, amount: 4_000_000n, fee: 40_000n, close: true }));
  ok(`a release with close: paid, the receiver closed with zero balance (exit ${exitAt(released, closingReceiver)}, operator +${Number(operatorGot(released, closingReceiver)) / 1e9} TON)`,
    exitAt(released, closingReceiver) === 0 && (await balance(company)) - companyBefore === 3_960_000n && await closed(closingReceiver));
  ok('… its fee count kept', (await feeTakenAt(closingReceiver)) === 40_000n);

  // (b) Jettons re-sent later sit in its jetton wallet; a refund through the escrow runs on the same receiver.
  await mint(closingReceiver, 3_000_000n);
  ok('jettons re-sent to the closed receiver wait in its jetton wallet', (await balance(closingReceiver)) === 3_000_000n && await closed(closingReceiver));
  // TON-3 (R3-10): closing no longer starts the fee cap over — the whole cap again is refused, the same operation too.
  ok('after close the fee cap still counts what was taken: the whole cap again refused',
    exitAt(await send(refundBody({ opId: 141n, terms: closing, jettonWallet: closingJetton, to: payer.address, amount: 1n, fee: 150_000n, close: true })), closingReceiver) === 503);
  ok('… and an operation that ran before the close does not run again',
    exitAt(await send(releaseBody({ opId: 41n, terms: closing, jettonWallet: closingJetton, amount: 3_000_000n, fee: 0n, close: true })), closingReceiver) === 502);
  const payerTokens = await balance(payer.address);
  const refunded = await send(refundBody({ opId: 42n, terms: closing, jettonWallet: closingJetton, to: payer.address, amount: 2_990_000n, fee: 10_000n, close: true }));
  ok(`… refunded to the bound payer with close: the same receiver, closed again (exit ${exitAt(refunded, closingReceiver)})`,
    exitAt(refunded, closingReceiver) === 0 && (await balance(payer.address)) - payerTokens === 2_990_000n && (await balance(closingReceiver)) === 0n && await closed(closingReceiver)
    && (await feeTakenAt(closingReceiver)) === 50_000n);

  // (c) TON re-sent to the closed receiver is refunded the same way.
  await payer.send({ to: closingReceiver, value: toNano('1'), bounce: false });
  const payerTon = (await blockchain.getContract(payer.address)).balance;
  const tonBack = await send(refundTonBody({ opId: 43n, terms: closing, to: payer.address, amount: toNano('0.995'), fee: 0n, close: true }));
  ok(`TON re-sent to the closed address refunded with close (exit ${exitAt(tonBack, closingReceiver)}, payer +${Number((await blockchain.getContract(payer.address)).balance - payerTon) / 1e9}, the rest to the operator)`,
    exitAt(tonBack, closingReceiver) === 0 && (await blockchain.getContract(payer.address)).balance - payerTon > toNano('0.994')
    && await closed(closingReceiver));

  // The payer's TON is never swept to the operator: with more than MIN_STORAGE of it staying, close is ignored (the
  // call still runs); a RefundTon of that TON with close then empties the receiver.
  const holding: TonPaymentTerms = { ...terms, paymentId: 48n, refundTo: payer.address };
  const holdingReceiver = receiverAddress(escrow, receiverCode, holding);
  await mint(holdingReceiver, 1_000_000n);
  await payer.send({ to: holdingReceiver, value: toNano('0.5'), bounce: false });
  const heldRelease = await send(releaseBody({ opId: 49n, terms: holding, jettonWallet: await jettonWalletOf(holdingReceiver), amount: 1_000_000n, fee: 0n, close: true }));
  const heldState = await blockchain.getContract(holdingReceiver);
  ok(`a release with close while the payer's 0.5 TON is held: released, close ignored, the TON kept (exit ${exitAt(heldRelease, holdingReceiver)}, ${Number(heldState.balance) / 1e9} TON)`,
    exitAt(heldRelease, holdingReceiver) === 0 && (await balance(holdingReceiver)) === 0n && heldState.accountState?.type === 'active' && heldState.balance >= toNano('0.49'));
  const partial = await send(refundTonBody({ opId: 50n, terms: holding, to: payer.address, amount: toNano('0.2'), fee: 0n, close: true }));
  const partialState = await blockchain.getContract(holdingReceiver);
  ok(`a RefundTon with close leaving 0.3 TON of it: refunded, close ignored (exit ${exitAt(partial, holdingReceiver)}, ${Number(partialState.balance) / 1e9} TON)`,
    exitAt(partial, holdingReceiver) === 0 && partialState.accountState?.type === 'active' && partialState.balance >= toNano('0.29'));
  const payerHeld = (await blockchain.getContract(payer.address)).balance;
  const rest = partialState.balance - toNano('0.005');
  const emptied = await send(refundTonBody({ opId: 51n, terms: holding, to: payer.address, amount: rest, fee: 0n, close: true }));
  ok(`… a RefundTon of the rest with close: the payer refunded, the receiver left with zero balance (exit ${exitAt(emptied, holdingReceiver)})`,
    exitAt(emptied, holdingReceiver) === 0 && (await blockchain.getContract(payer.address)).balance - payerHeld > rest - toNano('0.001') && await closed(holdingReceiver));

  // A TON invoice released with close.
  const tonClosing: TonPaymentTerms = { ...terms, paymentId: 44n, minter: new Address(0, Buffer.alloc(32)), maxFee: toNano('0.1'), refundTo: null };
  const tonClosingReceiver = receiverAddress(escrow, receiverCode, tonClosing);
  await payer.send({ to: tonClosingReceiver, value: toNano('2'), bounce: false });
  const companyTon = (await blockchain.getContract(company)).balance;
  const tonReleased = await send(releaseTonBody({ opId: 45n, terms: tonClosing, amount: toNano('1.99'), fee: toNano('0.02'), close: true }), toNano('0.1'));
  ok(`a TON release with close: the company paid, the receiver left with zero balance (exit ${exitAt(tonReleased, tonClosingReceiver)})`,
    exitAt(tonReleased, tonClosingReceiver) === 0 && (await blockchain.getContract(company)).balance - companyTon > toNano('1.969') && await closed(tonClosingReceiver));

  // (d) The bit cleared, or absent: the receiver stays with its reserve.
  const keeping: TonPaymentTerms = { ...terms, paymentId: 46n };
  const keepingReceiver = receiverAddress(escrow, receiverCode, keeping);
  await mint(keepingReceiver, 1_000_000n);
  const cleared = beginCell().storeSlice(releaseBody({ opId: 47n, terms: keeping, jettonWallet: await jettonWalletOf(keepingReceiver), amount: 1_000_000n, fee: 0n }).beginParse()).storeBit(false).endCell();
  const kept = await send(cleared);
  const keptState = await blockchain.getContract(keepingReceiver);
  ok(`close = 0: the receiver stays active with its reserve (exit ${exitAt(kept, keepingReceiver)}, ${Number(keptState.balance) / 1e9} TON)`,
    exitAt(kept, keepingReceiver) === 0 && keptState.accountState?.type === 'active' && keptState.balance > 0n && keptState.balance <= toNano('0.01'));
}
// Property (docs/THREAT_MODEL.md E2): a TON invoice arrives in random parts and the operator asks random fees — the
// receiver takes fees only while their sum stays within maxFee (503 above it) and the treasury never gets more. Fixed seed.
{
  let seed = 0x5eed2026n;
  const random = (bound: bigint) => {
    seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 64n);
    return seed % bound;
  };
  const broken: string[] = [];
  for (let run = 0; run < 6; run += 1) {
    const t: TonPaymentTerms = { ...terms, paymentId: 100n + BigInt(run), minter: new Address(0, Buffer.alloc(32)), maxFee: toNano('0.1'), refundTo: null };
    const receiver = receiverAddress(escrow, receiverCode, t);
    const treasuryBefore = (await blockchain.getContract(treasury)).balance;
    let taken = 0n;
    for (let part = 0; part < 3; part += 1) {
      const amount = toNano('0.5') + random(toNano('1'));
      await payer.send({ to: receiver, value: amount + toNano('0.02'), bounce: false });
      const fee = random(toNano('0.08'));
      const exit = exitAt(await operator.send({ to: escrow, value: toNano('0.1'), body: releaseTonBody({ opId: 1000n + BigInt(run * 10 + part), terms: t, amount, fee }) }), receiver);
      const allowed = taken + fee <= t.maxFee;
      if (exit !== (allowed ? 0 : 503)) broken.push(`run ${run}, part ${part}: fee ${fee} after ${taken}, exit ${exit}`);
      if (exit === 0) taken += fee;
    }
    const toTreasury = (await blockchain.getContract(treasury)).balance - treasuryBefore;
    if (toTreasury > t.maxFee) broken.push(`run ${run}: the treasury got ${toTreasury}`);
  }
  ok(`property: 6 TON invoices in random parts with random fees — fees taken only within maxFee${broken.length ? ` — ${broken.join('; ')}` : ''}`, broken.length === 0);
}

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
