// Recovery ranks above root, on the current WelsentWallet code in the sandbox emulator: a started recovery clears the
// root key's plans and stops payouts; the root key cannot cancel it — the recovery keys can (any two of three); a
// pending request is never replaced; the root key and the recovery keys together decide at once; the exit address
// (signed in the signing window, in effect after the delay) and an exit to it at once, also during a recovery; the
// executor from the executors registry. Encodings: `signing/` (@welsent/signing/ton, ton-executors).
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, beginCell, Cell, Dictionary, toNano, TupleBuilder, type DictionaryValue } from '@ton/core';
import { Address as WalletAddress, Cell as WalletCell } from '@ton/core';
import { Blockchain, type SandboxContract, type TreasuryContract } from '@ton/sandbox';
import { concat, keccak256, toHex, type Hex } from 'viem';
import { compile } from './compile.ts';
import {
  applySafeAddressBody, executeRecoveryBody, linkRegistryBody, cancelRecoveryByKeysBody, executeMandateBody, executeRootBody, executeScheduledBody, initiateRecoveryBody, resolveBody, sha256,
  sortedRecoveryKeys, tonActionsHash, tonCancelChallenge, tonItemLeaf, tonRecoveryChallenge, tonRecoveryKeysHash, tonResolveChallenge, tonRootDigest,
  walletAddress, walletData, type P256Point, type TonCancelRequest, type TonRecoveryRequest, type TonResolveRequest, type TonRootAction, type TonWebAuthn,
} from '@welsent/signing/ton';
import * as executorsLib from '@welsent/signing/ton-executors';
import { mandateChallenge, merkleTree } from '@welsent/signing/mandate';

const toWallet = { cell: (cell: Cell) => WalletCell.fromBoc(cell.toBoc())[0]!, address: (address: Address) => WalletAddress.parse(address.toRawString()) };
const toSandbox = { cell: (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!, address: (address: { toRawString(): string }) => Address.parse(address.toRawString()) };

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const CHAIN_ID = 3;
const DAY = 86400;
const word = (value: bigint) => `0x${value.toString(16).padStart(64, '0')}` as Hex;

const code = Cell.fromBase64((await compile('welsent_wallet.tolk')).codeBoc64);
const v14Code = Cell.fromBase64((await compile('v14_welsent_wallet.tolk')).codeBoc64);
const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const executor = await blockchain.treasury('executor');
const anyone = await blockchain.treasury('anyone');
const treasury = await blockchain.treasury('treasury');

function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
  return { privateKey, point };
}
type Key = ReturnType<typeof passkey>;
function assert(privateKey: KeyObject, challenge: Hex, origin = 'https://sign.welsent.com'): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin, crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

let index = 0x1100n;
async function newWallet(owner: Key, recovery: Key[], threshold: 1 | 2, startCode = code) {
  index += 1n;
  const walletSide = walletData({ index, chainId: CHAIN_ID, executor: toWallet.address(executor.address), root: owner.point, treasury: toWallet.address(treasury.address) });
  const self = walletAddress(toWallet.cell(startCode), walletSide);
  const data = toSandbox.cell(walletSide);
  const address = toSandbox.address(self);
  await anyone.send({ to: address, value: toNano('5'), bounce: false, init: { code: startCode, data } });
  const get = async (method: string, args: Array<bigint> = []) => {
    const tuple = new TupleBuilder();
    for (const arg of args) tuple.writeNumber(arg);
    return (await blockchain.provider(address).get(method, tuple.build())).stack;
  };
  async function send(from: SandboxContract<TreasuryContract>, body: { toBoc(): Buffer }, value = toNano('0.2')) {
    const result = await from.send({ to: address, value, body: toSandbox.cell(body) });
    const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString());
    const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
    return { exit: description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1, result };
  }
  let nonce = 0n;
  async function root(key: Key, actions: TonRootAction[], origin?: string, value?: bigint) {
    const validUntil = blockchain.now! + 600;
    const digest = tonRootDigest(CHAIN_ID, self, nonce, validUntil, actions);
    const { exit } = await send(anyone, executeRootBody({ actions, validUntil, proof: [], webAuthn: assert(key.privateKey, digest, origin) }), value);
    if (exit === 0) nonce += 1n;
    return exit;
  }
  /** A root action as the owner gets it done under the timelock: scheduled, run the delay later. */
  async function planned(key: Key, actions: TonRootAction[]) {
    const scheduled = await root(key, [{ kind: 'Schedule', actionsHash: tonActionsHash(actions) }]);
    if (scheduled !== 0) return scheduled;
    blockchain.now! += DAY;
    return (await send(anyone, executeScheduledBody(actions))).exit;
  }
  const wallet = { self, address, get, send, root, planned };
  ok(`recovery keys set (${threshold} of ${recovery.length})`, (await planned(owner, [{
    kind: 'SetRecoveryKeys', threshold, keys: recovery.map((key) => key.point), scopeModule: 0n, scopeAccount: 0n,
  }])) === 0);
  return wallet;
}
type Wallet = Awaited<ReturnType<typeof newWallet>>;

let requestCounter = 0;
const recoveryRequest = (newOwner: P256Point): TonRecoveryRequest => ({
  requestId: keccak256(toHex(`v11-${(requestCounter += 1)}`)), newX: word(newOwner.x), newY: word(newOwner.y),
  authenticatorIdHash: keccak256(toHex('credential')), validUntil: blockchain.now! + 7 * DAY,
});
const start = (wallet: Wallet, keys: Key[], newOwner: P256Point = passkey().point) => {
  const req = recoveryRequest(newOwner);
  return wallet.send(anyone, initiateRecoveryBody(req, keys.map((key) => ({ key: key.point, webAuthn: assert(key.privateKey, tonRecoveryChallenge(null, wallet.self, req)) })))).then((sent) => ({ req, exit: sent.exit }));
};
const cancelBy = (wallet: Wallet, requestId: Hex, keys: Key[]) => {
  const req: TonCancelRequest = { requestId, validUntil: blockchain.now! + DAY };
  return wallet.send(anyone, cancelRecoveryByKeysBody(req, keys.map((key) => ({ key: key.point, webAuthn: assert(key.privateKey, tonCancelChallenge(null, wallet.self, req)) })))).then((sent) => sent.exit);
};
const pending = async (wallet: Wallet) => {
  const stack = await wallet.get('recoveryState');
  stack.readNumber(); stack.readBigNumber(); stack.readBigNumber();
  return stack.readBigNumber() !== 0n;
};
let itemCounter = 0;
const pay = async (wallet: Wallet, signer: Key) => {
  const item = {
    jettonWallet: null, recipient: toWallet.address((await blockchain.treasury(`r-${(itemCounter += 1)}`)).address), amount: toNano('0.1'),
    feeRecipient: toWallet.address(treasury.address), feeAmount: 0n, validUntil: blockchain.now! + 30 * DAY, itemId: keccak256(toHex(`item-${itemCounter}`)),
  };
  const tree = merkleTree([tonItemLeaf(CHAIN_ID, wallet.self, item)]);
  return (await wallet.send(executor, executeMandateBody({ item, proof: [], signer: signer.point, webAuthn: assert(signer.privateKey, mandateChallenge(tree.root)) }))).exit;
};

// R3-18 (TON2-1): a recovery key never takes another role — not the new key of a recovery, not the owner's key change,
// not a new signer.
{
  const owner = passkey();
  const guard = passkey();
  const wallet = await newWallet(owner, [guard], 1);
  ok('a recovery onto the recovery key refused (448)', (await start(wallet, [guard], guard.point)).exit === 448);
  ok('the owner\'s key change to it refused (448)', (await wallet.planned(owner, [{ kind: 'SetRootKey', key: guard.point }])) === 448);
  ok('… and it as a new signer (448)', (await wallet.planned(owner, [{ kind: 'AddSigner', key: guard.point }])) === 448
    && (await wallet.planned(owner, [{ kind: 'AddKnownOnlySigner', key: guard.point }])) === 448);
}

// A started recovery clears the plans and stops payouts; the root key cannot cancel it — any two recovery keys do.
{
  const owner = passkey();
  const keys = [passkey(), passkey(), passkey()];
  const wallet = await newWallet(owner, keys, 2);
  const plan: TonRootAction[] = [{ kind: 'SetExecutor', executor: toWallet.address(anyone.address) }];
  ok('a plan before the recovery', (await wallet.root(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(plan) }])) === 0);
  ok('one recovery key does not start it (414)', (await start(wallet, [keys[0]!])).exit === 414);
  const { req, exit } = await start(wallet, [keys[0]!, keys[1]!]);
  ok('two start it', exit === 0 && await pending(wallet));
  blockchain.now! += DAY;
  const voided = (await wallet.send(anyone, executeScheduledBody(plan))).exit;
  ok(`… the plan is void (${voided}: 433 — refused while pending; afterwards 422)`, voided === 433);
  ok('… payouts stop (433)', (await pay(wallet, owner)) === 433);
  ok('… no new plan (433)', (await wallet.root(owner, [{ kind: 'Schedule', actionsHash: tonActionsHash(plan) }])) === 433);
  ok('… the root key cannot cancel it (434)', (await wallet.root(owner, [{ kind: 'CancelRecovery' }])) === 434);
  ok('… a pending request is never replaced (433)', (await start(wallet, [keys[1]!, keys[2]!])).exit === 433);
  ok('one recovery key does not cancel (414)', (await cancelBy(wallet, req.requestId, [keys[2]!])) === 414);
  ok('two (not those that started it) cancel', (await cancelBy(wallet, req.requestId, [keys[1]!, keys[2]!])) === 0 && !(await pending(wallet)));
  ok('payouts resume', (await pay(wallet, owner)) === 0);
}

// 2 of 2 (two servers): both start a recovery — one, one twice or one with a stranger do not; either one cancels, a
// stranger and the root key do not; `Resolve` takes both and the root key.
{
  const owner = passkey();
  const [a, b, stranger] = [passkey(), passkey(), passkey()];
  const wallet = await newWallet(owner, [a, b], 2);
  for (const key of [a, b]) {
    ok('one of the two does not start it (414)', (await start(wallet, [key])).exit === 414);
    const twice = (await start(wallet, [key, key])).exit;
    ok(`… nor the same one twice (${twice})`, twice !== 0 && !(await pending(wallet)));
    ok('… nor with a stranger (414)', (await start(wallet, [key, stranger])).exit === 414);
    ok('… nor with the root key (414)', (await start(wallet, [key, owner])).exit === 414);
    const { req, exit } = await start(wallet, [b, a]);
    ok('both start it', exit === 0 && await pending(wallet));
    ok('a stranger does not cancel (414)', (await cancelBy(wallet, req.requestId, [stranger])) === 414);
    ok('… nor the root key (414)', (await cancelBy(wallet, req.requestId, [owner])) === 414);
    ok('… nor nobody (414)', (await cancelBy(wallet, req.requestId, [])) === 414);
    ok('either of the two cancels', (await cancelBy(wallet, req.requestId, [key])) === 0 && !(await pending(wallet)));
  }
  ok('payouts resume', (await pay(wallet, owner)) === 0);

  const decide = (requestId: string, next: Key[], threshold: 1 | 2, approvals: Key[]) => {
    const request: TonResolveRequest = {
      requestId: keccak256(toHex(requestId)), newX: word(0n), newY: word(0n), authenticatorIdHash: keccak256(toHex('none')),
      threshold, keysHash: tonRecoveryKeysHash(next.map((key) => key.point)), validUntil: blockchain.now! + DAY,
    };
    const challenge = tonResolveChallenge(null, wallet.self, request);
    const approval = (key: Key) => ({ key: key.point, webAuthn: assert(key.privateKey, challenge) });
    return wallet.send(anyone, resolveBody(request, next.map((key) => key.point), approval(owner), approvals.map(approval))).then((sent) => sent.exit);
  };
  const own = passkey();
  ok('the root key and one of the two do not resolve (414)', (await decide('pair-1', [own], 1, [a])) === 414 && (await decide('pair-1', [own], 1, [b])) === 414);
  ok('… with both they do', (await decide('pair-1', [own], 1, [a, b])) === 0 && !(await wallet.get('isRecoveryKey', [a.point.x, a.point.y])).readBoolean());
  const [c, d] = [passkey(), passkey()];
  ok('a Resolve to 2 of 2', (await decide('pair-2', [c, d], 2, [own])) === 0);
  ok('… both count', (await start(wallet, [c])).exit === 414 && (await start(wallet, [c, d])).exit === 0);
  blockchain.now! += DAY;
  ok('… and their recovery runs', (await wallet.send(anyone, executeRecoveryBody())).exit === 0);
}

// The policies are fixed (410).
{
  const keys = [passkey(), passkey(), passkey(), passkey()];
  const owner = passkey();
  const wallet = await newWallet(owner, [keys[0]!], 1);
  const set = (threshold: number, count: number) => wallet.planned(owner, [{
    kind: 'SetRecoveryKeys', threshold: threshold as 1 | 2, keys: keys.slice(0, count).map((key) => key.point), scopeModule: 0n, scopeAccount: 0n,
  }]);
  for (const [threshold, count] of [[1, 2], [1, 3], [2, 1], [2, 4], [2, 0], [3, 3], [0, 2]] as const) {
    ok(`${threshold} of ${count} refused (410)`, (await set(threshold, count)) === 410);
  }
}

// A move from v14 keeps the recovery keys and their rule: 2 of 3 still needs two to cancel; then 2 of 2 may be set.
{
  const owner = passkey();
  const keys = [passkey(), passkey(), passkey()];
  const wallet = await newWallet(owner, keys, 2, v14Code);
  const setPair: TonRootAction[] = [{ kind: 'SetRecoveryKeys', threshold: 2, keys: [keys[0]!.point, keys[1]!.point], scopeModule: 0n, scopeAccount: 0n }];
  ok('v14 refuses 2 of 2 (410)', (await wallet.planned(owner, setPair)) === 410);
  ok('v14 → v15 by SetCode', (await wallet.get('version')).readNumber() === 14
    && (await wallet.planned(owner, [{ kind: 'SetCode', code: toWallet.cell(code) }])) === 0 && (await wallet.get('version')).readNumber() === 15);
  const { req, exit } = await start(wallet, [keys[0]!, keys[2]!]);
  ok('the keys kept: two start', exit === 0);
  ok('… one does not cancel (414), two do', (await cancelBy(wallet, req.requestId, [keys[1]!])) === 414 && (await cancelBy(wallet, req.requestId, [keys[1]!, keys[0]!])) === 0);
  ok('then 2 of 2', (await wallet.planned(owner, setPair)) === 0);
  const again = await start(wallet, [keys[0]!, keys[1]!]);
  ok('… one cancels', again.exit === 0 && (await cancelBy(wallet, again.req.requestId, [keys[1]!])) === 0);
}

// A wallet that does not exist yet: its owner signs the two servers' keys for its future address; three years later the
// signed message creates the wallet, and the two servers recover an owner who lost the Passkey.
{
  const owner = passkey();
  const [a, b, next] = [passkey(), passkey(), passkey()];
  const walletSide = walletData({ index: 0x3300n, chainId: CHAIN_ID, executor: toWallet.address(executor.address), root: owner.point, treasury: toWallet.address(treasury.address) });
  const self = walletAddress(toWallet.cell(code), walletSide);
  const address = toSandbox.address(self);
  const keys: TonRootAction[] = [{ kind: 'SetRecoveryKeys', threshold: 2, keys: [a.point, b.point], scopeModule: 0n, scopeAccount: 0n }];
  const plan: TonRootAction[] = [{ kind: 'Schedule', actionsHash: tonActionsHash(keys) }];
  const validUntil = blockchain.now! + 10 * 365 * DAY;
  const saved = executeRootBody({ actions: plan, validUntil, proof: [], webAuthn: assert(owner.privateKey, tonRootDigest(CHAIN_ID, self, 0n, validUntil, plan)) });
  blockchain.now! += 3 * 365 * DAY;
  const send = async (body: { toBoc(): Buffer }, init?: { code: Cell; data: Cell }) => {
    const result = await anyone.send({ to: address, value: toNano('1'), bounce: false, body: toSandbox.cell(body), ...(init ? { init } : {}) });
    const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString());
    const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
    return description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1;
  };
  ok('settings signed three years ago create the wallet', (await send(saved, { code, data: toSandbox.cell(walletSide) })) === 0);
  blockchain.now! += DAY;
  ok('… and set 2 of 2', (await send(executeScheduledBody(keys))) === 0);
  const req = recoveryRequest(next.point);
  const approvals = [a, b].map((key) => ({ key: key.point, webAuthn: assert(key.privateKey, tonRecoveryChallenge(null, self, req)) }));
  ok('the two servers start the recovery', (await send(initiateRecoveryBody(req, approvals))) === 0);
  blockchain.now! += DAY;
  ok('… and the new Passkey is the root key', (await send(executeRecoveryBody())) === 0
    && (await blockchain.provider(address).get('rootKey', [])).stack.readBigNumber() === next.point.x);
}

// The root key and the recovery keys together decide at once: a new root key and new recovery keys, the pending
// recovery cancelled. One kind of key alone never.
{
  const owner = passkey();
  const recoveryKey = passkey();
  const wallet = await newWallet(owner, [recoveryKey], 1);
  await start(wallet, [recoveryKey]); // a thief with a copy of the recovery key
  const next = [passkey(), passkey(), passkey()];
  const heir = passkey();
  const request: TonResolveRequest = {
    requestId: keccak256(toHex('v11-resolve')), newX: word(heir.point.x), newY: word(heir.point.y), authenticatorIdHash: keccak256(toHex('heir')),
    threshold: 2, keysHash: tonRecoveryKeysHash(next.map((key) => key.point)), validUntil: blockchain.now! + DAY,
  };
  const challenge = tonResolveChallenge(null, wallet.self, request);
  const approval = (key: Key) => ({ key: key.point, webAuthn: assert(key.privateKey, challenge) });
  const nextPoints = sortedRecoveryKeys(next.map((key) => key.point));
  const resolve = (rootKey: Key, approvals: Key[], points = nextPoints) => wallet.send(anyone, resolveBody(request, points, approval(rootKey), approvals.map(approval))).then((sent) => sent.exit);
  ok('a stranger as the root key refused (437)', (await resolve(passkey(), [recoveryKey])) === 437);
  // Never blind (audit/INTERNAL_REVIEW.md R3-9): the root key's approval comes from the signing window.
  const tamperedRoot = { key: owner.point, webAuthn: assert(owner.privateKey, challenge, 'https://app.tampered.example') };
  ok('the root key\'s approval outside the signing window refused (427)',
    (await wallet.send(anyone, resolveBody(request, nextPoints, tamperedRoot, [approval(recoveryKey)]))).exit === 427);
  // No recovery key may be the new root key (or the root key, or a signer).
  const heirRequest: TonResolveRequest = { ...request, requestId: keccak256(toHex('v11-heir-as-key')), threshold: 1, keysHash: tonRecoveryKeysHash([heir.point]) };
  const heirChallenge = tonResolveChallenge(null, wallet.self, heirRequest);
  const heirApproval = (key: Key) => ({ key: key.point, webAuthn: assert(key.privateKey, heirChallenge) });
  ok('the new root key as a recovery key refused (448)',
    (await wallet.send(anyone, resolveBody(heirRequest, [heir.point], heirApproval(owner), [heirApproval(recoveryKey)]))).exit === 448);
  ok('the root key without the recovery key refused (414)', (await resolve(owner, [])) === 414);
  ok('other keys than signed refused (438)', (await resolve(owner, [recoveryKey], [passkey().point, passkey().point, passkey().point])) === 438);
  ok('the root key and the recovery key decide at once', (await resolve(owner, [recoveryKey])) === 0 && !(await pending(wallet)));
  const rootKey = await wallet.get('rootKey');
  ok('… the heir is the root key and the only signer', rootKey.readBigNumber() === heir.point.x && (await pay(wallet, owner)) === 402 && (await pay(wallet, heir)) === 0);
  ok('… the new recovery keys count, the old one not',
    (await wallet.get('isRecoveryKey', [next[0]!.point.x, next[0]!.point.y])).readBoolean() && !(await wallet.get('isRecoveryKey', [recoveryKey.point.x, recoveryKey.point.y])).readBoolean());
  ok('… once (413)', (await resolve(heir, [next[0]!, next[1]!])) === 413);
}

// A relayed Resolve with its keys map re-keyed (audit/INTERNAL_REVIEW.md R3-1): the signed key values under the relayer's
// own key ids. The keys hash covers only the values, so the map passes it; the wallet must refuse an id that is not its
// key's, or the relayer's key would count as a recovery key.
{
  const owner = passkey();
  const recoveryKey = passkey();
  const wallet = await newWallet(owner, [recoveryKey], 1);
  const next = passkey();
  const thief = passkey();
  const request: TonResolveRequest = {
    requestId: keccak256(toHex('resolve-rekeyed')), newX: word(0n), newY: word(0n), authenticatorIdHash: keccak256(toHex('none')),
    threshold: 1, keysHash: tonRecoveryKeysHash([next.point]), validUntil: blockchain.now! + DAY,
  };
  const challenge = tonResolveChallenge(null, wallet.self, request);
  const approval = (key: Key) => ({ key: key.point, webAuthn: assert(key.privateKey, challenge) });
  const signed = resolveBody(request, [next.point], approval(owner), [approval(recoveryKey)]);
  // The relayer rebuilds the message: the same request and approvals, the key value under its own key's id.
  const point: DictionaryValue<P256Point> = {
    serialize: (value, builder) => { builder.storeUint(value.x, 256).storeUint(value.y, 256); },
    parse: (slice) => ({ x: slice.loadUintBig(256), y: slice.loadUintBig(256) }),
  };
  const body = signed.beginParse();
  const op = body.loadUint(32);
  const queryId = body.loadUintBig(64);
  const requestCell = body.loadRef();
  body.loadDict(Dictionary.Keys.BigUint(256), point);
  const rootApproval = body.loadRef();
  const approvals = body.loadMaybeRef();
  const rekeyed = Dictionary.empty(Dictionary.Keys.BigUint(256), point);
  rekeyed.set(BigInt(keccak256(concat([word(thief.point.x), word(thief.point.y)]))), next.point);
  const forged = beginCell().storeUint(op, 32).storeUint(queryId, 64).storeRef(requestCell).storeDict(rekeyed).storeRef(rootApproval)
    .storeMaybeRef(approvals).endCell();
  ok('a re-keyed Resolve refused (447)', (await wallet.send(anyone, forged)).exit === 447);
  ok('… the relayer\'s key is no recovery key', (await start(wallet, [thief])).exit !== 0);
  ok('… the Resolve as signed applies', (await wallet.send(anyone, signed)).exit === 0
    && (await wallet.get('isRecoveryKey', [next.point.x, next.point.y])).readBoolean());
}

// The exit address: proposed only signed in the signing window, never through a plan; in effect after the delay; an exit
// to it runs at once, also during a recovery; a recovery voids a proposal.
{
  const owner = passkey();
  const recoveryKey = passkey();
  const wallet = await newWallet(owner, [recoveryKey], 1);
  const safeAccount = await blockchain.treasury('safe');
  const safe = toWallet.address(safeAccount.address);
  const propose: TonRootAction[] = [{ kind: 'ProposeSafeAddress', safe }];
  const exitTon = (amount: bigint, key: Key = owner): Promise<number> => wallet.root(key, [{ kind: 'Exit', jettonWallet: null, amount }]);
  ok('no exit before there is an exit address (436)', (await exitTon(toNano('1'))) === 436);
  ok('a proposal signed outside the signing window refused (427)', (await wallet.root(owner, propose, 'https://app.welsent.com')) === 427);
  ok('… nor through a plan (427)', (await wallet.planned(owner, propose)) === 427);
  ok('proposed in the window', (await wallet.root(owner, propose)) === 0);
  ok('… not in effect before the delay (424)', (await wallet.send(anyone, applySafeAddressBody())).exit === 424);
  blockchain.now! += DAY;
  ok('… then anyone applies it', (await wallet.send(anyone, applySafeAddressBody())).exit === 0
    && (await wallet.get('safeAddress')).readAddress().equals(safeAccount.address));
  const before = (await blockchain.getContract(safeAccount.address)).balance;
  const sent = await exitTon(toNano('2'));
  const received = (await blockchain.getContract(safeAccount.address)).balance - before;
  ok('TON to the exit address at once (the exit address pays its own receipt)', sent === 0 && received > toNano('1.99'));
  const all = await exitTon((await blockchain.getContract(wallet.address)).balance);
  ok('… never the storage reserve (419)', all === 419);
  // TON2-3 (R3-21): two TON exits in one operation keep the reserve together, not each on its own.
  const half = ((await blockchain.getContract(wallet.address)).balance) / 2n;
  ok('… nor by splitting it into two exits (419)', (await wallet.root(owner, [{ kind: 'Exit', jettonWallet: null, amount: half }, { kind: 'Exit', jettonWallet: null, amount: half - toNano('0.01') }])) === 419);
  ok('another Passkey cannot exit (403)', (await exitTon(toNano('0.1'), passkey())) === 403);
  ok('a jetton exit\'s fees come from the call (419)', (await wallet.root(owner, [{ kind: 'Exit', jettonWallet: safe, amount: 1n }], undefined, toNano('0.01'))) === 419);
  // TON-5 (R3-14): repeated jetton exits at exactly 0.05 TON burned the wallet's TON on their fees.
  ok('… and its margin (419 at exactly 0.05 TON)', (await wallet.root(owner, [{ kind: 'Exit', jettonWallet: safe, amount: 1n }], undefined, toNano('0.05'))) === 419);
  const heldBefore = (await blockchain.getContract(wallet.address)).balance;
  for (let i = 0; i < 3; i++) await wallet.root(owner, [{ kind: 'Exit', jettonWallet: safe, amount: 1n }], undefined, toNano('0.1'));
  const heldAfter = (await blockchain.getContract(wallet.address)).balance;
  ok(`jetton exits leave the wallet's TON as it was (${Number(heldAfter - heldBefore) / 1e9} TON), the rest of the call back`, heldAfter >= heldBefore - toNano('0.0001') && heldAfter <= heldBefore + toNano('0.0001'));

  const { req } = await start(wallet, [recoveryKey]);
  const during = await exitTon(toNano('1'));
  ok('during a recovery the exit still runs', during === 0);
  ok('… a new exit address does not (433)', (await wallet.root(owner, propose)) === 433);
  ok('the recovery key cancels it', (await cancelBy(wallet, req.requestId, [recoveryKey])) === 0);
  ok('a proposal made before a recovery …', (await wallet.root(owner, [{ kind: 'ProposeSafeAddress', safe: toWallet.address(anyone.address) }])) === 0);
  await start(wallet, [recoveryKey]);
  blockchain.now! += DAY;
  ok('… is void once it starts (436)', (await wallet.send(anyone, applySafeAddressBody())).exit === 436
    && (await wallet.get('safeAddress')).readAddress().equals(safeAccount.address));
  // R3-13: the recovery installs the new root key and clears the exit address (a thief's would outlive him).
  ok('the recovery clears the exit address', (await wallet.send(anyone, executeRecoveryBody())).exit === 0
    && (await wallet.get('safeAddress')).readAddressOpt() === null);
}

// The executor from the executors registry — an admin names it there, the registry sends it to the wallet, the wallet
// takes it only from its registry; no backup, the owner names none.
{
  const owner = passkey();
  const admin = passkey();
  const cold = await blockchain.treasury('registry-owner');
  const versionRegistry = await blockchain.treasury('version-registry');
  const registryCode = Cell.fromBase64((await compile('welsent_executors.tolk')).codeBoc64);
  const registryData = executorsLib.executorsRegistryData(toWallet.address(cold.address), toWallet.address(executor.address), CHAIN_ID, [admin.point]);
  const registry = (await import('@ton/core')).contractAddress(0, { code: registryCode, data: toSandbox.cell(registryData) });
  await anyone.send({ to: registry, value: toNano('1'), bounce: false, init: { code: registryCode, data: toSandbox.cell(registryData) } });
  const registryExit = async (from: SandboxContract<TreasuryContract>, body: { toBoc(): Buffer }) => {
    const result = await from.send({ to: registry, value: toNano('0.2'), body: toSandbox.cell(body) });
    const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === registry.toString());
    const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
    return { exit: description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1, result };
  };
  const nonce = async () => { const stack = (await blockchain.provider(registry).get('adminState', [])).stack; stack.readNumber(); return stack.readBigNumber(); };
  const signedBy = async (key: Key, action: bigint) => {
    const validUntil = blockchain.now! + 600;
    const digest = executorsLib.registryAdminDigest({ registry: toWallet.address(registry), chainId: CHAIN_ID, nonce: await nonce(), validUntil, action });
    const challenge = `0x${digest.toString(16).padStart(64, '0')}` as Hex;
    return { key: key.point, validUntil, webAuthn: assert(key.privateKey, challenge, 'https://admin.welsent.test') };
  };
  const walletSide = walletData({
    index: 0x2200n, chainId: CHAIN_ID, executor: toWallet.address(executor.address), root: owner.point, treasury: toWallet.address(treasury.address),
    registry: toWallet.address(versionRegistry.address), executorsRegistry: toWallet.address(registry),
  });
  const self = walletAddress(toWallet.cell(code), walletSide);
  const address = toSandbox.address(self);
  await anyone.send({ to: address, value: toNano('5'), bounce: false, init: { code, data: toSandbox.cell(walletSide) } });
  const exitOf = async (from: SandboxContract<TreasuryContract>, target: Address, body: { toBoc(): Buffer }) => {
    const result = await from.send({ to: target, value: toNano('0.2'), body: toSandbox.cell(body) });
    const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === target.toString());
    const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
    return description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1;
  };
  let counter = 0;
  const payBy = async (from: SandboxContract<TreasuryContract>, wallet = self) => {
    const item = {
      jettonWallet: null, recipient: toWallet.address((await blockchain.treasury(`reg-${(counter += 1)}`)).address), amount: toNano('0.1'),
      feeRecipient: toWallet.address(treasury.address), feeAmount: 0n, validUntil: blockchain.now! + 30 * DAY, itemId: keccak256(toHex(`reg-${counter}`)),
    };
    const tree = merkleTree([tonItemLeaf(CHAIN_ID, wallet, item)]);
    return exitOf(from, toSandbox.address(wallet), executeMandateBody({ item, proof: [], signer: owner.point, webAuthn: assert(owner.privateKey, mandateChallenge(tree.root)) }));
  };
  const walletExecutor = async () => (await blockchain.provider(address).get('executor', [])).stack.readAddress();
  ok('a wallet made with the registry is linked to it', (await blockchain.provider(address).get('executorsRegistry', [])).stack.readAddress().equals(registry));
  ok('the executor pays', (await payBy(executor)) === 0);
  const next = await blockchain.treasury('next-executor');
  ok('a key that is not an admin\'s cannot change the executor (522)',
    (await registryExit(anyone, executorsLib.setExecutorSignedBody(toWallet.address(next.address), await signedBy(passkey(), executorsLib.setExecutorAction(toWallet.address(next.address)))))).exit === 522);
  ok('an admin changes it at once', (await registryExit(anyone, executorsLib.setExecutorSignedBody(toWallet.address(next.address), await signedBy(admin, executorsLib.setExecutorAction(toWallet.address(next.address)))))).exit === 0
    && (await blockchain.provider(registry).get('registryExecutor', [])).stack.readAddress().equals(next.address));
  ok('… the registry sends it to the wallet (anyone asks)', (await registryExit(anyone, executorsLib.syncExecutorBody(toWallet.address(address)))).exit === 0
    && (await walletExecutor()).equals(next.address));
  ok('… the old executor refused (400), the new one pays', (await payBy(executor)) === 400 && (await payBy(next)) === 0);
  const fromStranger = toWallet.cell(beginCell().storeUint(0x57e1c00c, 32).storeUint(0, 64).storeAddress(anyone.address).endCell());
  ok('an executor from anyone else than its registry refused (446)', (await exitOf(anyone, address, fromStranger)) === 446 && (await walletExecutor()).equals(next.address));
  ok('the owner names no executor (445)', await (async () => {
    const actions: TonRootAction[] = [{ kind: 'SetExecutor', executor: toWallet.address(anyone.address) }];
    const until = blockchain.now! + 600;
    const body = executeRootBody({ actions, validUntil: until, proof: [], webAuthn: assert(owner.privateKey, tonRootDigest(CHAIN_ID, self, 0n, until, actions)) });
    return (await exitOf(anyone, address, body)) === 445;
  })());

  // TON-4 (R3-11): a wallet without a registry in its data is not linked by its executor any more — that key could name a
  // "registry" of its own and hold the executor seat for good. It keeps its stored executor.
  const earlierData = walletData({
    index: 0x2201n, chainId: CHAIN_ID, executor: toWallet.address(next.address), root: owner.point, treasury: toWallet.address(treasury.address),
    registry: toWallet.address(versionRegistry.address),
  });
  const earlier = walletAddress(toWallet.cell(code), earlierData);
  await anyone.send({ to: toSandbox.address(earlier), value: toNano('5'), bounce: false, init: { code, data: toSandbox.cell(earlierData) } });
  ok('LinkRegistry refused, even from its executor and to the real registry (446)',
    (await exitOf(next, toSandbox.address(earlier), linkRegistryBody(toWallet.address(registry)))) === 446
    && (await exitOf(next, toSandbox.address(earlier), linkRegistryBody(toWallet.address(anyone.address)))) === 446);
  ok('… the registry cannot reach it, its stored executor pays', (await registryExit(anyone, executorsLib.syncExecutorBody(toWallet.address(toSandbox.address(earlier))))).exit === 0
    && (await payBy(next, earlier)) === 0);

  // The registry's owner (a cold key, the reserve): a new admin list, 24 hours later.
  const second = passkey();
  ok('the owner announces a list; applied 24 hours later', (await registryExit(cold, executorsLib.proposeRegistryAdminsBody([second.point], null))).exit === 0
    && (await registryExit(anyone, executorsLib.applyRegistryAdminsBody([second.point]))).exit === 518
    && (blockchain.now! += DAY, (await registryExit(anyone, executorsLib.applyRegistryAdminsBody([second.point]))).exit === 0));
  ok('… the removed admin refused (522)',
    (await registryExit(anyone, executorsLib.setExecutorSignedBody(toWallet.address(next.address), await signedBy(admin, executorsLib.setExecutorAction(toWallet.address(next.address)))))).exit === 522);
}

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
