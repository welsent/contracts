// ton/welsent_wallet.tolk in the sandbox emulator (@ton/sandbox ≥ 0.45, the network's TVM) with the official Tolk
// jetton (ton/jetton, ton-blockchain/tolk-bench, MIT):  pnpm test
// Deposits before the wallet exists; the executor's first message deploys it and pays a jetton item with its fee leg;
// a replay, a stranger and another challenge are refused; a TON item; a memo; the root key adds a signer (scheduled)
// whose mandate pays; a multi-network root operation; the root timelock, the owner's delay, call values, the signing
// window, the fee cap, the treasury, known-only signers; a wallet on the v7 code moves to the current code.
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, beginCell, Cell, Dictionary, toNano, TupleBuilder } from '@ton/core';
import { Blockchain, type SandboxContract, type TreasuryContract } from '@ton/sandbox';
import { keccak256, toHex, type Hex } from 'viem';
import { compile } from './compile.ts';
import { generateServerSignerKey, signServerAssertion } from '@welsent/signing/server-signer';
import {
  executeMandateBody, sha256, tonItemLeaf, walletAddress, walletData, type P256Point, type TonMandateItem, type TonWebAuthn,
} from './ton-wallet.ts';
import {
  executeRootBody, executeScheduledBody, tonActionsHash, tonRootDigest, type TonRootAction,
} from '@welsent/signing/ton';
import { Address as WalletAddress, Cell as WalletCell } from '@ton/core';
const toWalletAddress = (address: Address) => WalletAddress.parse(address.toRawString());
const toSandbox = (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!;
const toWalletCell = (cell: Cell) => WalletCell.fromBoc(cell.toBoc())[0]!;
import { mandateChallenge, merkleTree } from '@welsent/signing/mandate';

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const CHAIN_ID = 3; // TON testnet (global id -3)

const walletCode = Cell.fromBase64((await compile('welsent_wallet.tolk')).codeBoc64);
const jettonWalletCode = Cell.fromBase64((await compile('jetton/JettonWallet.tolk')).codeBoc64);
const minterCode = Cell.fromBase64((await compile('jetton/JettonMinter.tolk')).codeBoc64);

const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const executor = await blockchain.treasury('executor');
const payer = await blockchain.treasury('payer');

function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
  return { privateKey, point };
}
/** A browser-style assertion, made in the signing window unless `origin` says otherwise (audit/INTERNAL_REVIEW.md X-1). */
function assert(privateKey: KeyObject, challenge: Hex, origin = 'https://sign.welsent.com', tail: Record<string, unknown> = { crossOrigin: false }): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin, ...tail }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('app.welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

// The test jetton: minter with the payer as admin.
const minterData = beginCell().storeCoins(0).storeAddress(payer.address).storeRef(beginCell().endCell()).storeRef(jettonWalletCode).endCell();
const minter = blockchain.openContract({ address: (await import('@ton/core')).contractAddress(0, { code: minterCode, data: minterData }), init: { code: minterCode, data: minterData } } as never) as SandboxContract<never>;
const minterAddress = (minter as unknown as { address: Address }).address;
await payer.send({ to: minterAddress, value: toNano('0.1'), init: { code: minterCode, data: minterData } });
const jettonWalletOf = async (owner: Address) => {
  const args = new TupleBuilder(); args.writeAddress(owner);
  return (await blockchain.provider(minterAddress).get('get_wallet_address', args.build())).stack.readAddress();
};
const jettonBalance = async (owner: Address) => {
  const state = await blockchain.getContract(await jettonWalletOf(owner));
  if (state.accountState?.type !== 'active') return 0n;
  return (await blockchain.provider(await jettonWalletOf(owner)).get('get_wallet_data', [])).stack.readBigNumber();
};
async function mint(to: Address, amount: bigint) {
  const internal = beginCell().storeUint(0x178d4519, 32).storeUint(0, 64).storeCoins(amount).storeAddress(null).storeAddress(payer.address).storeCoins(0).storeBit(false).endCell();
  await payer.send({ to: minterAddress, value: toNano('0.2'), body: beginCell().storeUint(0x15, 32).storeUint(0, 64).storeAddress(to).storeCoins(toNano('0.1')).storeRef(internal).endCell() });
}

// The wallet: address from its initial state; jettons and TON arrive before it exists.
const owner = passkey();
const treasury = (await blockchain.treasury('treasury')).address;
const data = walletData({ index: 7n, chainId: CHAIN_ID, executor: executor.address, root: owner.point, treasury });
const wallet = walletAddress(walletCode, data);
await mint(wallet, 10_000_000n);
await payer.send({ to: wallet, value: toNano('1'), bounce: false });
ok(`10 tUSDT and 1 TON at ${wallet.toString()} before it exists`, (await jettonBalance(wallet)) === 10_000_000n && (await blockchain.getContract(wallet)).balance > 0n);

const recipient = (await blockchain.treasury('recipient')).address;
const validUntil = Math.floor(Date.now() / 1000) + 60 * 86400; // past the timelock tests' clock moves
const jettonItem: TonMandateItem = { jettonWallet: await jettonWalletOf(wallet), recipient, amount: 2_000_000n, feeRecipient: treasury, feeAmount: 100_000n, validUntil, itemId: keccak256(toHex('jetton')) };
const tonItem: TonMandateItem = { jettonWallet: null, recipient, amount: toNano('0.3'), feeRecipient: treasury, feeAmount: toNano('0.01'), validUntil, itemId: keccak256(toHex('ton')) };
const tree = merkleTree([tonItemLeaf(CHAIN_ID, wallet, jettonItem), tonItemLeaf(CHAIN_ID, wallet, tonItem), keccak256(toHex('an EVM leaf'))]);
const webAuthn = assert(owner.privateKey, mandateChallenge(tree.root));

async function sendBody(from: SandboxContract<TreasuryContract>, body: Cell, withInit = false, value = toNano('0.2'), to = wallet, init = { code: walletCode, data }) {
  const result = await from.send({ to, value, body, ...(withInit ? { init } : {}) });
  const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === to.toString());
  const description = tx?.description as { computePhase?: { type: string; exitCode?: number; gasUsed?: bigint }; aborted?: boolean } | undefined;
  return { exitCode: description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1, gas: description?.computePhase?.gasUsed, aborted: description?.aborted, result };
}

const first = await sendBody(executor, executeMandateBody({ item: jettonItem, proof: tree.proofs[0]!, signer: owner.point, webAuthn }), true);
ok(`deploy + jetton item: exit ${first.exitCode}, ${first.gas} gas`, first.exitCode === 0 && !first.aborted);
ok(`recipient 2 tUSDT, treasury 0.1 (${await jettonBalance(recipient)}, ${await jettonBalance(treasury)})`, (await jettonBalance(recipient)) === 2_000_000n && (await jettonBalance(treasury)) === 100_000n);
const replay = await sendBody(executor, executeMandateBody({ item: jettonItem, proof: tree.proofs[0]!, signer: owner.point, webAuthn }));
ok(`replay refused (exit ${replay.exitCode} = ERR_ITEM_USED 404)`, replay.exitCode === 404);
const notExecutor = await sendBody(payer, executeMandateBody({ item: tonItem, proof: tree.proofs[1]!, signer: owner.point, webAuthn }));
ok(`another sender refused (exit ${notExecutor.exitCode} = ERR_ONLY_EXECUTOR 400)`, notExecutor.exitCode === 400);

const before = (await blockchain.getContract(recipient)).balance;
const tonPaid = await sendBody(executor, executeMandateBody({ item: tonItem, proof: tree.proofs[1]!, signer: owner.point, webAuthn }));
void before;
// What the wallet sent (the recipient's own balance also pays its receiving fees).
const sent = tonPaid.result.transactions.find((tx) => tx.inMessage?.info.dest?.toString() === wallet.toString())!.outMessages.values()
  .map((message) => [message.info.dest?.toString(), message.info.type === 'internal' ? message.info.value.coins : 0n] as const);
ok(`TON item: exit ${tonPaid.exitCode}, ${tonPaid.gas} gas, sent ${sent.map(([to, value]) => `${value} → ${to === recipient.toString() ? 'recipient' : 'treasury'}`).join(', ')}`,
  tonPaid.exitCode === 0 && sent.some(([to, value]) => to === recipient.toString() && value === toNano('0.3'))
  && sent.some(([to, value]) => to === treasury.toString() && value === toNano('0.01')));

const stranger = passkey();
const other = { ...tonItem, itemId: keccak256(toHex('other')) };
const single = merkleTree([tonItemLeaf(CHAIN_ID, wallet, other)]);
const strangerRun = await sendBody(executor, executeMandateBody({ item: other, proof: [], signer: stranger.point, webAuthn: assert(stranger.privateKey, mandateChallenge(single.root)) }));
ok(`stranger's Passkey refused (exit ${strangerRun.exitCode} = ERR_UNKNOWN_SIGNER 402)`, strangerRun.exitCode === 402);
const wrongRoot = await sendBody(executor, executeMandateBody({ item: other, proof: [], signer: owner.point, webAuthn: assert(owner.privateKey, mandateChallenge(keccak256(toHex('x')))) }));
ok(`a signature of another root refused (exit ${wrongRoot.exitCode} = ERR_SIGNATURE 403)`, wrongRoot.exitCode === 403);

// An item signed with a memo — the recipient's leg carries it as a comment (jetton: the forward payload with 1 nanoton
// forwarded, so the recipient is notified with it; TON: the body). Another memo than signed is refused.
{
  const { executeMandateBody: withMemoBody, tonItemLeaf: memoItemLeaf } = await import('@welsent/signing/ton');
  const { Address: CoreAddress } = await import('@ton/core');
  const core = (address: Address) => CoreAddress.parse(address.toRawString());
  const asCore = (item: TonMandateItem, memo: string) => ({
    ...item, jettonWallet: item.jettonWallet ? core(item.jettonWallet) : null, recipient: core(item.recipient), feeRecipient: core(item.feeRecipient), memo,
  });
  const comment = (cell: Cell | null | undefined) => {
    if (!cell) return null;
    const slice = cell.beginParse();
    return slice.remainingBits >= 32 && slice.loadUint(32) === 0 ? slice.loadBuffer(slice.remainingBits / 8).toString('utf8') : null;
  };
  const jettonMemo = { ...jettonItem, itemId: keccak256(toHex('jetton-memo')) };
  const tonMemo = { ...tonItem, amount: toNano('0.05'), feeAmount: 0n, itemId: keccak256(toHex('ton-memo')) };
  const memoTree = merkleTree([memoItemLeaf(CHAIN_ID, core(wallet), asCore(jettonMemo, '104857')), memoItemLeaf(CHAIN_ID, core(wallet), asCore(tonMemo, 'deposit 42'))]);
  const memoWebAuthn = assert(owner.privateKey, mandateChallenge(memoTree.root));
  const body = (item: TonMandateItem, memo: string, index: number) => toSandbox(withMemoBody({ item: asCore(item, memo), proof: memoTree.proofs[index]!, signer: owner.point, webAuthn: memoWebAuthn }));
  ok('another memo than the signed one refused (403)', (await sendBody(executor, body(jettonMemo, '999999', 0))).exitCode === 403);
  const jettonRun = await sendBody(executor, body(jettonMemo, '104857', 0));
  const notified = jettonRun.result.transactions.flatMap((tx) => tx.outMessages.values())
    .find((message) => message.info.dest?.toString() === recipient.toString() && message.body.beginParse().loadUint(32) === 0x7362d09c);
  const forward = notified?.body.beginParse();
  if (forward) { forward.skip(32 + 64); forward.loadCoins(); forward.loadAddress(); }
  const forwarded = forward ? (forward.loadBit() ? forward.loadRef() : forward.asCell()) : null;
  ok(`jetton item with a memo: exit ${jettonRun.exitCode}, the recipient notified with «${comment(forwarded)}»`, jettonRun.exitCode === 0 && comment(forwarded) === '104857');
  const tonRun = await sendBody(executor, body(tonMemo, 'deposit 42', 1));
  const toRecipient = tonRun.result.transactions.find((tx) => tx.inMessage?.info.dest?.toString() === wallet.toString())!.outMessages.values()
    .find((message) => message.info.dest?.toString() === recipient.toString());
  const tonBody = toRecipient?.body.beginParse();
  ok(`TON item with a memo: exit ${tonRun.exitCode}, comment «${comment(tonBody?.remainingRefs ? tonBody.loadRef() : toRecipient?.body)}»`,
    tonRun.exitCode === 0 && comment(tonBody && toRecipient!.body.beginParse().remainingRefs ? toRecipient!.body.beginParse().loadRef() : toRecipient?.body) === 'deposit 42');
}

// TON2-4 (R3-21): a signed TON item sent in the jetton form with the jetton wallet 0:000…0 (the same leaf) is refused,
// and the TON item still pays.
{
  const { executeMandateBody: mandateBody, tonItemLeaf: leafOf } = await import('@welsent/signing/ton');
  const { Address: CoreAddress } = await import('@ton/core');
  const core = (address: Address) => CoreAddress.parse(address.toRawString());
  const item = { ...tonItem, amount: toNano('0.05'), feeAmount: 0n, itemId: keccak256(toHex('zero-jetton')) };
  const asCore = (jettonWallet: Address | null) => ({ ...item, jettonWallet: jettonWallet ? core(jettonWallet) : null, recipient: core(item.recipient), feeRecipient: core(item.feeRecipient), memo: null });
  const zero = new Address(0, Buffer.alloc(32));
  const leaf = leafOf(CHAIN_ID, core(wallet), asCore(null));
  const webAuthn = assert(owner.privateKey, mandateChallenge(leaf));
  const as = (jettonWallet: Address | null) => toSandbox(mandateBody({ item: asCore(jettonWallet), proof: [], signer: owner.point, webAuthn }));
  ok('the same leaf in the jetton form with jetton wallet 0:000…0 refused (443)', (await sendBody(executor, as(zero))).exitCode === 443);
  ok('… the TON item still pays', (await sendBody(executor, as(null))).exitCode === 0);
}

// Root operation under the 24-hour timelock: the owner schedules adding a signer; 24 hours later anyone runs it without
// a signature; the signer's own mandate pays.
const employee = passkey();
const scheduledActions: TonRootAction[] = [{ kind: 'AddSigner', key: employee.point }];
const actions: TonRootAction[] = [{ kind: 'Schedule', actionsHash: tonActionsHash(scheduledActions) }];
const digest = tonRootDigest(CHAIN_ID, toWalletAddress(wallet), 0n, validUntil, actions);
const rootRun = await sendBody(payer, toSandbox(executeRootBody({ actions, validUntil, proof: [], webAuthn: assert(owner.privateKey, digest) })));
ok(`root operation (anyone may submit) schedules: exit ${rootRun.exitCode}, ${rootRun.gas} gas`, rootRun.exitCode === 0);
blockchain.now += 86400;
const scheduledRun = await sendBody(payer, toSandbox(executeScheduledBody(scheduledActions)));
ok(`24 hours later anyone runs it without a signature: exit ${scheduledRun.exitCode}`, scheduledRun.exitCode === 0);
const isSigner = new TupleBuilder(); isSigner.writeNumber(employee.point.x); isSigner.writeNumber(employee.point.y);
ok('the employee is a signer', (await blockchain.provider(wallet).get('isSigner', isSigner.build())).stack.readBoolean());
const employeeTree = merkleTree([tonItemLeaf(CHAIN_ID, wallet, other)]);
const employeeRun = await sendBody(executor, executeMandateBody({ item: other, proof: [], signer: employee.point, webAuthn: assert(employee.privateKey, mandateChallenge(employeeTree.root)) }));
ok(`the new signer's mandate paid: exit ${employeeRun.exitCode}`, employeeRun.exitCode === 0);
const replayedRoot = await sendBody(payer, toSandbox(executeRootBody({ actions, validUntil: validUntil, proof: [], webAuthn: assert(owner.privateKey, digest) })));
ok(`the same root operation again refused (nonce moved; exit ${replayedRoot.exitCode} = ERR_SIGNATURE 403)`, replayedRoot.exitCode === 403);

// Several networks at once: EIP-191 of the Merkle root of the digests; the root key (scheduled) adds a signer.
const moveActions: TonRootAction[] = [{ kind: 'AddSigner', key: passkey().point }];
const moveSchedule: TonRootAction[] = [{ kind: 'Schedule', actionsHash: tonActionsHash(moveActions) }];
const moveUntil = blockchain.now + 600;
const moveDigest = tonRootDigest(CHAIN_ID, toWalletAddress(wallet), 1n, moveUntil, moveSchedule);
const multi = merkleTree([moveDigest, keccak256(toHex('an EVM user operation hash'))]);
const { hashMessage } = await import('viem');
const moveRun = await sendBody(executor, toSandbox(executeRootBody({ actions: moveSchedule, validUntil: moveUntil, proof: multi.proofs[0]!, webAuthn: assert(owner.privateKey, hashMessage({ raw: multi.root })) })));
blockchain.now += 86400;
const moveRan = await sendBody(executor, toSandbox(executeScheduledBody(moveActions)));
ok(`multi-network root operation added a signer: exit ${moveRun.exitCode}/${moveRan.exitCode}`, moveRun.exitCode === 0 && moveRan.exitCode === 0);

// The 24-hour root timelock (audit/INTERNAL_REVIEW.md X-1) on its own.
{
  let nonce = 2n;
  const signed = async (key: { privateKey: KeyObject }, rootActions: TonRootAction[]) => {
    const until = blockchain.now! + 600;
    const run = await sendBody(payer, toSandbox(executeRootBody({ actions: rootActions, validUntil: until, proof: [], webAuthn: assert(key.privateKey, tonRootDigest(CHAIN_ID, toWalletAddress(wallet), nonce, until, rootActions)) })));
    if (run.exitCode === 0) nonce += 1n;
    return run.exitCode;
  };
  const run = async (rootActions: TonRootAction[]) => (await sendBody(payer, toSandbox(executeScheduledBody(rootActions)))).exitCode;
  const signer = passkey();
  const add: TonRootAction[] = [{ kind: 'AddSigner', key: signer.point }];
  ok(`a signature alone adds no signer (exit ${await signed(owner, add)} = 420)`, (await signed(owner, add)) === 420);
  const carried: TonRootAction[] = [{ kind: 'RemoveSigner', key: signer.point }, { kind: 'AddSigner', key: passkey().point }];
  ok('a cancellation does not carry anything along (420)', (await signed(owner, carried)) === 420);
  ok('v11: the root key cannot cancel a recovery (434)', (await signed(owner, [{ kind: 'CancelRecovery' }])) === 434);
  ok('scheduled', (await signed(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(add) }])) === 0);
  ok('the same plan twice refused (421)', (await signed(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(add) }])) === 421);
  blockchain.now += 86400 - 60;
  ok('not before 24 hours (424)', (await run(add)) === 424);
  ok('other actions than the scheduled ones never run (422)', (await run([{ kind: 'AddSigner', key: passkey().point }])) === 422);
  blockchain.now += 60;
  ok('after 24 hours it runs', (await run(add)) === 0);
  ok('once (422)', (await run(add)) === 422);

  const later: TonRootAction[] = [{ kind: 'SetExecutor', executor: toWalletAddress(executor.address) }];
  await signed(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(later) }]);
  blockchain.now += 86400 + 7 * 86400 + 1;
  ok('not after its 7-day window (425)', (await run(later)) === 425);

  const cancelled: TonRootAction[] = [{ kind: 'RemoveSigner', key: signer.point }, { kind: 'AddSigner', key: passkey().point }];
  await signed(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(cancelled) }]);
  ok('the owner cancels it at once', (await signed(owner, [{ kind: 'CancelScheduled', actionsHash: tonActionsHash(cancelled) }])) === 0);
  blockchain.now += 86400;
  ok('a cancelled operation never runs (422)', (await run(cancelled)) === 422);
  ok('a signer removal alone applies at once', (await signed(owner, [{ kind: 'RemoveSigner', key: signer.point }])) === 0);

  // A new root key voids what the earlier key scheduled.
  const planned: TonRootAction[] = [{ kind: 'SetExecutor', executor: toWalletAddress(executor.address) }];
  await signed(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(planned) }]);
  const heir = passkey();
  const handOver: TonRootAction[] = [{ kind: 'SetRootKey', key: heir.point }];
  await signed(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(handOver) }]);
  blockchain.now += 86400;
  ok('the new root key (itself scheduled) takes over', (await run(handOver)) === 0);
  ok('what the earlier key scheduled is void (422)', (await run(planned)) === 422);
  ok('a schedule inside a scheduled operation refused (the new key schedules it; 426)', await (async () => {
    const nested: TonRootAction[] = [{ kind: 'Schedule', actionsHash: tonActionsHash(add) }];
    await signed(heir, [{ kind: 'Schedule', actionsHash: tonActionsHash(nested) }]);
    blockchain.now += 86400;
    return (await run(nested)) === 426;
  })());
}

// The owner's root delay — raised at once, lowered only by a plan under the current one, never below an hour.
{
  const fresh = passkey();
  const dataF = walletData({ index: 0x0de1a7n, chainId: CHAIN_ID, executor: executor.address, root: fresh.point, treasury });
  const address = walletAddress(walletCode, dataF);
  const initF = { code: walletCode, data: dataF };
  await payer.send({ to: address, value: toNano('1'), bounce: false, init: initF }); // deployed by a plain top-up
  let nonce = 0n;
  const signed = async (rootActions: TonRootAction[], key = fresh) => {
    const until = blockchain.now! + 600;
    const run = await sendBody(payer, toSandbox(executeRootBody({ actions: rootActions, validUntil: until, proof: [], webAuthn: assert(key.privateKey, tonRootDigest(CHAIN_ID, toWalletAddress(address), nonce, until, rootActions)) })), false, toNano('0.2'), address, initF);
    if (run.exitCode === 0) nonce += 1n;
    return run.exitCode;
  };
  const run = async (rootActions: TonRootAction[]) => (await sendBody(payer, toSandbox(executeScheduledBody(rootActions)), false, toNano('0.2'), address, initF)).exitCode;
  const delay = async () => Number((await blockchain.provider(address).get('rootDelay', [])).stack.readBigNumber());
  const readyAt = async (rootActions: TonRootAction[]) => {
    const args = new TupleBuilder();
    args.writeNumber(BigInt(tonActionsHash(rootActions)));
    return Number((await blockchain.provider(address).get('scheduledReadyAt', args.build())).stack.readBigNumber());
  };
  ok(`a v8 wallet: 24 hours by default (${await delay()})`, (await delay()) === 86400);
  // The testnet (config param 19 — the global id — is -3) waits 5 minutes instead.
  const mainnetConfig = blockchain.config;
  const config = Dictionary.loadDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell(), mainnetConfig);
  config.set(19, beginCell().storeInt(-3, 32).endCell());
  blockchain.setConfig(beginCell().storeDictDirect(config).endCell());
  ok(`… the testnet: 5 minutes (${await delay()})`, (await delay()) === 300);
  blockchain.setConfig(mainnetConfig);
  ok('a raise applies at once', (await signed([{ kind: 'SetRootDelay', delay: 2 * 86400 }])) === 0 && (await delay()) === 2 * 86400);
  ok('never above 72 hours (420)', (await signed([{ kind: 'SetRootDelay', delay: 3 * 86400 + 1 }])) === 420);
  const executorChange: TonRootAction[] = [{ kind: 'SetExecutor', executor: toWalletAddress(payer.address) }];
  ok('a plan takes the new delay', (await signed([{ kind: 'Schedule', actionsHash: tonActionsHash(executorChange) }])) === 0
    && (await readyAt(executorChange)) === blockchain.now! + 2 * 86400);
  const hour: TonRootAction[] = [{ kind: 'SetRootDelay', delay: 3600 }];
  ok('a shorter delay is not a signature away (420)', (await signed(hour)) === 420);
  ok('… it is scheduled under the current 48 hours', (await signed([{ kind: 'Schedule', actionsHash: tonActionsHash(hour) }])) === 0
    && (await readyAt(hour)) === blockchain.now! + 2 * 86400);
  blockchain.now! += 2 * 86400;
  ok('… then anyone runs it', (await run(hour)) === 0 && (await delay()) === 3600);
  // Never below an hour — zero refused when it runs; at the minimum a signed operation still waits.
  const zero: TonRootAction[] = [{ kind: 'SetRootDelay', delay: 0 }];
  ok('zero is refused when it runs (435)', (await signed([{ kind: 'Schedule', actionsHash: tonActionsHash(zero) }])) === 0
    && (blockchain.now! += 3600, (await run(zero)) === 435));
  ok('… signatures still wait (420)', (await signed([{ kind: 'AddSigner', key: passkey().point }])) === 420);
  ok('raising it back applies at once', (await signed([{ kind: 'SetRootDelay', delay: 86400 }])) === 0 && (await delay()) === 86400);
}

// audit/INTERNAL_REVIEW.md TW-2: a mandate call pays its own transfers — the wallet's TON is never spent on them, and
// what the executor attached beyond them returns to it. Values as the executor attaches them.
{
  const ownerB = passkey();
  const dataB = walletData({ index: 8n, chainId: CHAIN_ID, executor: executor.address, root: ownerB.point, treasury });
  const walletB = walletAddress(walletCode, dataB);
  await mint(walletB, 10_000_000n);
  await payer.send({ to: walletB, value: toNano('1'), bounce: false });
  const jetton = { ...jettonItem, jettonWallet: await jettonWalletOf(walletB), itemId: keccak256(toHex('tw2-jetton')) };
  const lowJetton = { ...jetton, itemId: keccak256(toHex('tw2-low')) };
  const ton = { ...tonItem, itemId: keccak256(toHex('tw2-ton')) };
  const lowTon = { ...tonItem, itemId: keccak256(toHex('tw2-low-ton')) };
  const treeB = merkleTree([jetton, lowJetton, ton, lowTon].map((item) => tonItemLeaf(CHAIN_ID, walletB, item)));
  const webAuthnB = assert(ownerB.privateKey, mandateChallenge(treeB.root));
  const balanceB = async () => (await blockchain.getContract(walletB)).balance;
  const run = (item: TonMandateItem, index: number, value: bigint, withInit = false) =>
    sendBody(executor, executeMandateBody({ item, proof: treeB.proofs[index]!, signer: ownerB.point, webAuthn: webAuthnB }), withInit, value, walletB, { code: walletCode, data: dataB });

  const deployRun = await run(jetton, 0, toNano('0.15'), true); // deploying: 0.05 gas + 2 legs × 0.05
  const held = await balanceB();
  ok(`deploy + jetton item with Wallet's value: exit ${deployRun.exitCode}; the customer's TON untouched (${Number(held) / 1e9} TON of 1)`,
    deployRun.exitCode === 0 && held >= toNano('0.999'));
  const low = await run(lowJetton, 1, toNano('0.03'));
  ok(`a jetton item with too little TON for its legs refused (exit ${low.exitCode} = 419)`, low.exitCode === 419 && (await balanceB()) === held);
  const tonRun = await run(ton, 2, toNano('0.015'));
  const afterTon = await balanceB();
  ok(`a TON item takes exactly its amounts from the wallet (exit ${tonRun.exitCode}, −${Number(held - afterTon) / 1e9} TON)`,
    tonRun.exitCode === 0 && held - afterTon === toNano('0.31'));
  const lowTonRun = await run(lowTon, 3, toNano('0.005'));
  ok(`a TON item with too little TON for its own fees refused, nothing moves (exit ${lowTonRun.exitCode} = 419)`, lowTonRun.exitCode === 419 && (await balanceB()) === afterTon);
  const starved = await run(lowTon, 3, toNano('0.0005'));
  ok(`a call that cannot even pay its gas fails, the customer's TON not reduced (exit ${starved.exitCode}, ${Number((await balanceB()) - afterTon) / 1e9} TON)`, starved.exitCode !== 0 && (await balanceB()) >= afterTon);
}
// audit/INTERNAL_REVIEW.md X-1: an unknown recipient only from a mandate signed in the signing window; the fee leg only
// to the treasury and at most a twentieth plus the allowance; the treasury changes by a scheduled root action; a wallet
// without a treasury pays no fee leg.
{
  const ownerC = passkey();
  const dataC = walletData({ index: 9n, chainId: CHAIN_ID, executor: executor.address, root: ownerC.point, treasury });
  const walletC = walletAddress(walletCode, dataC);
  await payer.send({ to: walletC, value: toNano('5'), bounce: false });
  let deployed = false;
  let counter = 0;
  const pay = async (to: Address, origin: string, extra: { tail?: Record<string, unknown>; feeRecipient?: Address; feeAmount?: bigint; amount?: bigint } = {}) => {
    counter += 1;
    const item: TonMandateItem = {
      jettonWallet: null, recipient: to, amount: extra.amount ?? toNano('0.1'), feeRecipient: extra.feeRecipient ?? treasury, feeAmount: extra.feeAmount ?? 0n,
      validUntil, itemId: keccak256(toHex(`v6-${counter}`)),
    };
    const single = merkleTree([tonItemLeaf(CHAIN_ID, walletC, item)]);
    const run = await sendBody(executor, executeMandateBody({ item, proof: [], signer: ownerC.point, webAuthn: assert(ownerC.privateKey, mandateChallenge(single.root), origin, extra.tail) }),
      !deployed, toNano('0.2'), walletC, { code: walletCode, data: dataC });
    deployed = true;
    return run.exitCode;
  };
  const known = async (to: Address) => {
    const args = new TupleBuilder(); args.writeNumber(BigInt(`0x${to.hash.toString('hex')}`));
    return (await blockchain.provider(walletC).get('isKnownRecipient', args.build())).stack.readBoolean();
  };
  const dave = (await blockchain.treasury('dave')).address;
  ok('a new recipient from the cabinet\'s signature refused (427)', (await pay(dave, 'https://app.welsent.com')) === 427);
  ok('… from the signing window pays, and is known', (await pay(dave, 'https://sign.welsent.com')) === 0 && await known(dave));
  ok('… then the cabinet\'s signature pays it', (await pay(dave, 'https://app.welsent.com')) === 0);
  let fresh = 0;
  const someone = async () => (await blockchain.treasury(`v6-fresh-${fresh++}`)).address;
  for (const origin of ['https://sign.welsent.com.evil.com', 'https://sign.welsent.co', 'http://sign.welsent.com', 'https://evil.sign.welsent.com']) {
    ok(`not the signing window: ${origin} (427)`, (await pay(await someone(), origin)) === 427);
  }
  ok('a framed signing window refused (427)', (await pay(await someone(), 'https://sign.welsent.com', { tail: { crossOrigin: true, topOrigin: 'https://evil.test' } })) === 427);
  ok('the signing window without crossOrigin (Safari) pays', (await pay(await someone(), 'https://sign.welsent.com', { tail: {} })) === 0);
  // R3-13 (TON-8): the staging and local windows only on the testnet (config param 19), whatever the wallet's chain id.
  ok('on mainnet the staging window is not the signing window, even with a testnet chain id (427)', (await pay(await someone(), 'https://sign.welsent.dev')) === 427);
  const mainnetConfig = blockchain.config;
  const testnetConfig = Dictionary.loadDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell(), mainnetConfig);
  testnetConfig.set(19, beginCell().storeInt(-3, 32).endCell());
  blockchain.setConfig(beginCell().storeDictDirect(testnetConfig).endCell());
  ok('the staging and local windows of the testnet pay', (await pay(await someone(), 'https://sign.welsent.dev')) === 0
    && (await pay(await someone(), 'http://localhost:5190', { tail: { crossOrigin: false, other_keys_can_be_added_here: 'do not compare clientDataJSON against a template' } })) === 0);
  blockchain.setConfig(mainnetConfig);

  // audit/INTERNAL_REVIEW.md R2-3: the signature hashes clientDataRest's bits, the window check reads its bytes — they
  // must be the same bytes.
  const payRestAs = async (layout: (rest: Buffer) => Cell) => {
    counter += 1;
    const to = await someone();
    const item: TonMandateItem = { jettonWallet: null, recipient: to, amount: toNano('0.1'), feeRecipient: treasury, feeAmount: 0n, validUntil, itemId: keccak256(toHex(`v6-${counter}`)) };
    const single = merkleTree([tonItemLeaf(CHAIN_ID, walletC, item)]);
    const webAuthn = assert(ownerC.privateKey, mandateChallenge(single.root));
    const body = executeMandateBody({ item, proof: [], signer: ownerC.point, webAuthn }).beginParse();
    const head = beginCell().storeUint(body.loadUint(32), 32).storeUint(body.loadUintBig(64), 64).storeRef(body.loadRef()).storeMaybeRef(body.loadMaybeRef()).storeRef(body.loadRef());
    const original = body.loadRef().beginParse();
    const json = webAuthn.clientDataJSON.toString('utf8');
    const rest = Buffer.from(json.slice(json.indexOf('"challenge":"') + 13 + 43), 'utf8');
    const cell = beginCell().storeBits(original.loadBits(512)).storeRef(original.loadRef()).storeRef(layout(rest)).endCell();
    return (await sendBody(executor, head.storeRef(cell).endCell(), false, toNano('0.2'), walletC)).exitCode;
  };
  ok('the same signed bytes split off a byte boundary refused (403)', (await payRestAs((rest) => beginCell()
    .storeBuffer(rest.subarray(0, 10)).storeUint(rest[10]! >> 4, 4)
    .storeRef(beginCell().storeUint(rest[10]! & 15, 4).storeBuffer(rest.subarray(11))).endCell())) === 403);
  ok('… a continuation with a further reference refused (403)', (await payRestAs((rest) => beginCell()
    .storeBuffer(rest.subarray(0, 10)).storeRef(beginCell().storeBuffer(rest.subarray(10)).storeRef(beginCell().endCell())).endCell())) === 403);
  ok('… whole bytes in two cells pay', (await payRestAs((rest) => beginCell()
    .storeBuffer(rest.subarray(0, 10)).storeRef(beginCell().storeBuffer(rest.subarray(10))).endCell())) === 0);

  ok('a fee leg to anyone but the treasury refused (428)', (await pay(dave, 'https://sign.welsent.com', { feeRecipient: dave, feeAmount: toNano('0.001') })) === 428);
  // The cap of a 0.1 TON item: a twentieth (0.005 TON) plus the TON allowance (1 TON).
  ok('a fee leg above a twentieth plus the allowance refused (428)', (await pay(dave, 'https://sign.welsent.com', { feeAmount: toNano('1.005') + 1n })) === 428);
  ok('a fee leg of a twentieth plus the allowance to the treasury pays', (await pay(dave, 'https://sign.welsent.com', { feeAmount: toNano('1.005') })) === 0);

  // Property (docs/THREAT_MODEL.md W4, W3): random amounts and fees — up to a twentieth plus the TON allowance (1 TON)
  // the item pays, above it the wallet refuses it (428), and the same item never pays twice. A fixed seed.
  await payer.send({ to: walletC, value: toNano('60'), bounce: false });
  let seed = 0x5eed2026n;
  const random = (bound: bigint) => {
    seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 64n);
    return seed % bound;
  };
  const broken: string[] = [];
  for (let i = 0; i < 32; i += 1) {
    const amount = toNano('0.001') + random(toNano('0.2'));
    const feeAmount = random(toNano('1.2'));
    const exit = await pay(dave, 'https://sign.welsent.com', { amount, feeAmount });
    const within = feeAmount <= amount / 20n + toNano('1');
    if (exit !== (within ? 0 : 428)) broken.push(`amount ${amount}, fee ${feeAmount}: exit ${exit}`);
  }
  counter += 1;
  const once: TonMandateItem = { jettonWallet: null, recipient: dave, amount: toNano('0.01'), feeRecipient: treasury, feeAmount: 0n, validUntil, itemId: keccak256(toHex(`v6-once-${counter}`)) };
  const onceTree = merkleTree([tonItemLeaf(CHAIN_ID, walletC, once)]);
  const onceBody = executeMandateBody({ item: once, proof: [], signer: ownerC.point, webAuthn: assert(ownerC.privateKey, mandateChallenge(onceTree.root)) });
  const first = (await sendBody(executor, onceBody, false, toNano('0.2'), walletC, { code: walletCode, data: dataC })).exitCode;
  const second = (await sendBody(executor, onceBody, false, toNano('0.2'), walletC, { code: walletCode, data: dataC })).exitCode;
  if (first !== 0 || second === 0) broken.push(`once: first ${first}, second ${second}`);
  ok(`property: 32 random fee legs paid up to the cap and refused above it, an item never twice${broken.length ? ` — ${broken.join('; ')}` : ''}`, broken.length === 0);

  let nonceC = 0n;
  const rootC = async (rootActions: TonRootAction[]) => {
    const until = blockchain.now! + 600;
    const run = await sendBody(payer, toSandbox(executeRootBody({ actions: rootActions, validUntil: until, proof: [], webAuthn: assert(ownerC.privateKey, tonRootDigest(CHAIN_ID, toWalletAddress(walletC), nonceC, until, rootActions)) })), false, toNano('0.2'), walletC);
    if (run.exitCode === 0) nonceC += 1n;
    return run.exitCode;
  };
  const next = (await blockchain.treasury('treasury-next')).address;
  const change: TonRootAction[] = [{ kind: 'SetTreasury', treasury: toWalletAddress(next) }];
  ok('a new treasury at once refused (420)', (await rootC(change)) === 420);
  ok('… scheduled', (await rootC([{ kind: 'Schedule', actionsHash: tonActionsHash(change) }])) === 0);
  blockchain.now! += 86400;
  const changed = await sendBody(payer, toSandbox(executeScheduledBody(change)), false, toNano('0.2'), walletC);
  ok(`… runs 24 hours later: exit ${changed.exitCode}`, changed.exitCode === 0
    && (await blockchain.provider(walletC).get('treasury', [])).stack.readAddress().equals(next));
  ok('fee legs go to the new treasury only', (await pay(dave, 'https://sign.welsent.com', { feeRecipient: next, feeAmount: toNano('0.001') })) === 0
    && (await pay(dave, 'https://sign.welsent.com', { feeAmount: toNano('0.001') })) === 428);
  ok('the known recipients stay', await known(dave));

  // A wallet without a treasury (none in its initial data, or data written by earlier code): no fee leg until SetTreasury.
  const ownerD = passkey();
  const dataD = walletData({ index: 10n, chainId: CHAIN_ID, executor: executor.address, root: ownerD.point });
  const walletD = walletAddress(walletCode, dataD);
  await payer.send({ to: walletD, value: toNano('2'), bounce: false });
  const itemD: TonMandateItem = { jettonWallet: null, recipient: dave, amount: toNano('0.1'), feeRecipient: treasury, feeAmount: toNano('0.001'), validUntil, itemId: keccak256(toHex('v6-d')) };
  const treeD = merkleTree([tonItemLeaf(CHAIN_ID, walletD, itemD)]);
  const runD = await sendBody(executor, executeMandateBody({ item: itemD, proof: [], signer: ownerD.point, webAuthn: assert(ownerD.privateKey, mandateChallenge(treeD.root)) }), true, toNano('0.2'), walletD, { code: walletCode, data: dataD });
  ok(`no treasury, no fee leg (exit ${runD.exitCode} = 428)`, runD.exitCode === 428);
}

// Known-only signers: a company's server key writes its own clientDataJSON — it can claim the signing window's origin.
// Added as known-only it pays only recipients the wallet knows; RemoveSigner and AddSigner clear the flag.
{
  const ownerE = passkey();
  const server = passkey();
  const dataE = walletData({ index: 11n, chainId: CHAIN_ID, executor: executor.address, root: ownerE.point, treasury });
  const walletE = walletAddress(walletCode, dataE);
  await payer.send({ to: walletE, value: toNano('5'), bounce: false });
  let deployed = false;
  let counter = 0;
  const pay = async (signer: ReturnType<typeof passkey>, to: Address, origin = 'https://sign.welsent.com') => {
    counter += 1;
    const item: TonMandateItem = { jettonWallet: null, recipient: to, amount: toNano('0.1'), feeRecipient: treasury, feeAmount: 0n, validUntil, itemId: keccak256(toHex(`v7-${counter}`)) };
    const single = merkleTree([tonItemLeaf(CHAIN_ID, walletE, item)]);
    const run = await sendBody(executor, executeMandateBody({ item, proof: [], signer: signer.point, webAuthn: assert(signer.privateKey, mandateChallenge(single.root), origin) }),
      !deployed, toNano('0.2'), walletE, { code: walletCode, data: dataE });
    deployed = true;
    return run.exitCode;
  };
  let nonceE = 0n;
  const signedE = async (rootActions: TonRootAction[]) => {
    const until = blockchain.now! + 600;
    const run = await sendBody(payer, toSandbox(executeRootBody({ actions: rootActions, validUntil: until, proof: [], webAuthn: assert(ownerE.privateKey, tonRootDigest(CHAIN_ID, toWalletAddress(walletE), nonceE, until, rootActions)) })), false, toNano('0.2'), walletE);
    if (run.exitCode === 0) nonceE += 1n;
    return run.exitCode;
  };
  const scheduledE = async (rootActions: TonRootAction[]) => {
    const scheduled = await signedE([{ kind: 'Schedule', actionsHash: tonActionsHash(rootActions) }]);
    if (scheduled !== 0) return scheduled;
    blockchain.now! += 86400;
    return (await sendBody(payer, toSandbox(executeScheduledBody(rootActions)), false, toNano('0.2'), walletE)).exitCode;
  };
  const knownOnly = async () => {
    const args = new TupleBuilder(); args.writeNumber(server.point.x); args.writeNumber(server.point.y);
    return (await blockchain.provider(walletE).get('isKnownOnlySigner', args.build())).stack.readBoolean();
  };
  const erin = (await blockchain.treasury('erin')).address;
  ok('the wallet pays first (deployed, v6-layout settings read)', (await pay(ownerE, (await blockchain.treasury('v7-first')).address)) === 0);
  const add: TonRootAction[] = [{ kind: 'AddKnownOnlySigner', key: server.point }];
  ok('a known-only signer at once refused (420)', (await signedE(add)) === 420);
  ok('… only scheduled, 24 hours later', (await scheduledE(add)) === 0 && await knownOnly());
  ok('it never pays a new recipient, even claiming the signing window (429)', (await pay(server, erin)) === 429);
  ok('the owner pays the recipient in the signing window', (await pay(ownerE, erin)) === 0);
  ok('… then the known-only signer pays it', (await pay(server, erin, 'https://api.example.com')) === 0);
  // A server signer's key and assertion (`signing/` server-signer): accepted as a signer, still known-only.
  const sdk = generateServerSignerKey();
  const sdkPay = async (to: Address) => {
    counter += 1;
    const item: TonMandateItem = { jettonWallet: null, recipient: to, amount: toNano('0.1'), feeRecipient: treasury, feeAmount: 0n, validUntil, itemId: keccak256(toHex(`v7-sdk-${counter}`)) };
    const single = merkleTree([tonItemLeaf(CHAIN_ID, walletE, item)]);
    const point = { x: BigInt(sdk.publicKey.x), y: BigInt(sdk.publicKey.y) };
    return (await sendBody(executor, executeMandateBody({ item, proof: [], signer: point, webAuthn: signServerAssertion(sdk.privateKey, mandateChallenge(single.root)) }), false, toNano('0.2'), walletE)).exitCode;
  };
  ok('the SDK\'s key added as known-only', (await scheduledE([{ kind: 'AddKnownOnlySigner', key: { x: BigInt(sdk.publicKey.x), y: BigInt(sdk.publicKey.y) } }])) === 0);
  ok('… its assertion pays a known recipient', (await sdkPay(erin)) === 0);
  ok('… and never a new one (429)', (await sdkPay((await blockchain.treasury('v7-sdk-new')).address)) === 429);
  ok('removed at once, it pays nothing (402) and loses the flag',
    (await signedE([{ kind: 'RemoveSigner', key: server.point }])) === 0 && (await pay(server, erin)) === 402 && !(await knownOnly()));
  ok('added again as an ordinary signer, it pays a new recipient from the signing window',
    (await scheduledE([{ kind: 'AddSigner', key: server.point }])) === 0 && (await pay(server, (await blockchain.treasury('v7-new')).address)) === 0);
}

// A wallet on the v7 code (ton/legacy/) takes the current code by a scheduled SetCode; its settings read on with the
// default 24-hour delay.
{
  const v7Code = Cell.fromBase64((await compile('v7_welsent_wallet.tolk')).codeBoc64);
  const ownerG = passkey();
  const dataG = walletData({ index: 0x07n, chainId: CHAIN_ID, executor: executor.address, root: ownerG.point, treasury });
  const walletG = walletAddress(v7Code, dataG);
  await payer.send({ to: walletG, value: toNano('1'), bounce: false, init: { code: v7Code, data: dataG } });
  let nonce = 0n;
  const signedG = async (rootActions: TonRootAction[]) => {
    const until = blockchain.now! + 600;
    const run = await sendBody(payer, toSandbox(executeRootBody({ actions: rootActions, validUntil: until, proof: [], webAuthn: assert(ownerG.privateKey, tonRootDigest(CHAIN_ID, toWalletAddress(walletG), nonce, until, rootActions)) })), false, toNano('0.2'), walletG);
    if (run.exitCode === 0) nonce += 1n;
    return run.exitCode;
  };
  const get = async (method: string) => (await blockchain.provider(walletG).get(method, [])).stack;
  const upgrade: TonRootAction[] = [{ kind: 'SetCode', code: toWalletCell(walletCode) }];
  ok('a v7 wallet schedules the v8 code', (await get('version')).readNumber() === 7 && (await signedG([{ kind: 'Schedule', actionsHash: tonActionsHash(upgrade) }])) === 0);
  blockchain.now! += 86400;
  ok('… and runs it 24 hours later', (await sendBody(payer, toSandbox(executeScheduledBody(upgrade)), false, toNano('0.2'), walletG)).exitCode === 0);
  ok(`the latest code at the same address: the treasury kept, the delay 24 hours (${(await get('rootDelay')).readNumber()})`,
    (await get('version')).readNumber() === 14 && (await get('treasury')).readAddress().equals(treasury) && (await get('rootDelay')).readNumber() === 86400);
  ok('… and the owner may now raise it at once', (await signedG([{ kind: 'SetRootDelay', delay: 2 * 86400 }])) === 0 && (await get('rootDelay')).readNumber() === 2 * 86400);
}

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
