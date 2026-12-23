// ton/merchant_escrow.tolk, merchant_escrow_receiver.tolk and merchant_receiver_start.tolk in the sandbox emulator:
//   npx tsx ton/test/merchant-escrow.test.ts            (FUZZ_RUNS, FUZZ_STEPS, FUZZ_SEED, ORDER_RUNS, ORDER_STEPS, ORDER_SEED — the random parts)
// The jetton is the official Tolk one; a second one refuses transfers to or from chosen owners until a given time, as an
// issuer's block does. The network's id is mainnet's unless a test switches it.
//
// Addresses, actions, messages and digests are the ones of @welsent/signing; only what it refuses to build (a wrong version,
// an action of another role, an unknown scheme) and the contracts' messages to each other are put together here.
import { createHash, generateKeyPairSync, type KeyObject, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Address, beginCell, Cell, type Message, contractAddress, Dictionary, toNano, TupleBuilder } from '@ton/core';
import { Blockchain, type SandboxContract, type TreasuryContract } from '@ton/sandbox';
import { runTolkCompiler } from '@ton/tolk-js';
import type { P256Key } from '@welsent/signing/assertion';
import { authorityHash, certificateDigest, EscrowTermsError, refundDigest, refundGasCap, verifyRefundSignature, type RefundSignature } from '@welsent/signing/merchant-escrow';
import type { MandateWebAuthn } from '@welsent/signing/mandate';
import {
  accountId, parseTonFinished, TON_MERCHANT_ESCROW_ERRORS, tonAdminListCell, tonCallBody, tonCallByAdminsBody, tonEscrowAdminActions, tonEscrowAdminDigest, tonEscrowData,
  tonEscrowMessages, tonReceiverActionCell, tonReceiverAddress, tonTemplateHash, tonTermsCell, tonUpgradeCell,
  type TonAdminList, type TonEscrowTerms, type TonQuorumSignature, type TonReceiverAction, type TonUpgrade,
} from '@welsent/signing/ton-merchant-escrow';
import { type Hex, toHex } from 'viem';

const tonDir = fileURLToPath(new URL('..', import.meta.url));
async function build(entry: string, change: (path: string, source: string) => string = (_, source) => source): Promise<Cell> {
  const result = await runTolkCompiler({ entrypointFileName: entry, fsReadCallback: (path) => change(path, readFileSync(`${tonDir}${path}`, 'utf8')) });
  if (result.status !== 'ok') throw new Error(result.message);
  return Cell.fromBase64(result.codeBoc64);
}

let failed = 0;
let passed = 0;
const ok = (label: string, value: unknown) => { if (value) passed += 1; else failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const eq = (label: string, got: unknown, want: unknown) => ok(got === want ? label : `${label}: got ${String(got)}, want ${String(want)}`, got === want);
const section = (title: string) => console.log(`\n— ${title}`);

// ---- Codes and the two jettons ----
const escrowCode = await build('merchant_escrow.tolk');
const receiverCode = await build('merchant_escrow_receiver.tolk');
const startCode = await build('merchant_receiver_start.tolk');
const jettonWalletCode = await build('jetton/JettonWallet.tolk');
const minterCode = await build('jetton/JettonMinter.tolk');

const chain = await Blockchain.create();
const START = 1_800_000_123;
chain.now = START;
const mainnetConfig = chain.config;
let environment: 'MAINNET' | 'TESTNET' = 'MAINNET';
function network(id: number) {
  environment = id === -239 ? 'MAINNET' : 'TESTNET';
  if (id === -239) { chain.setConfig(mainnetConfig); return; }
  const config = Dictionary.loadDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell(), mainnetConfig);
  config.set(19, beginCell().storeInt(id, 32).endCell());
  chain.setConfig(beginCell().storeDictDirect(config).endCell());
}
const MINUTE = 60; const HOUR = 3600; const DAY = 86400;
const later = (seconds: number) => { chain.now! += seconds; };

const person = (name: string) => chain.treasury(name);
const owner = await person('owner');
const operator = await person('operator');
const stranger = await person('stranger');
const payer = await person('payer');
const merchant = (await person('merchant')).address;
const treasury = (await person('treasury')).address;
const platform = (await person('platform')).address;
const buyer = (await person('buyer')).address;

// `outBlocked`: the sender's own wallet refuses to send to this owner; `inBlocked`: this owner's wallet refuses to take.
const UNBLOCK = START + 400 * DAY;
const account = (address: Address) => `address("${address.toString()}")`;
const outBlocked = [(await person('blocked-merchant')).address, (await person('blocked-payer')).address];
const inBlocked = (await person('refusing-merchant')).address;
const blockingWallet = (until: number) => build('jetton/JettonWallet.tolk', (path, source) => (path === 'jetton/JettonWallet.tolk' ? source
  .replace('assert (msg.forwardPayload.remainingBitsCount() != 0) throw ERR_INVALID_PAYLOAD;',
    `assert (!((blockchain.now() < ${until}) & ((msg.transferRecipient == ${account(outBlocked[0]!)}) | (msg.transferRecipient == ${account(outBlocked[1]!)})))) throw 777;
            assert (msg.forwardPayload.remainingBitsCount() != 0) throw ERR_INVALID_PAYLOAD;`)
  .replace('var storage = lazy WalletStorage.load();\n            if (in.senderAddress != storage.minterAddress)',
    `var storage = lazy WalletStorage.load();
            assert (!((blockchain.now() < ${until}) & (storage.ownerAddress == ${account(inBlocked)}))) throw 778;
            if (in.senderAddress != storage.minterAddress)`) : source));
const blockingWalletCode = await blockingWallet(UNBLOCK);
if (blockingWalletCode.equals(jettonWalletCode)) throw new Error('the blocking jetton is not different');

async function newMinter(walletCode: Cell, mark: number, code = minterCode) {
  const data = beginCell().storeCoins(0).storeAddress(owner.address).storeRef(beginCell().storeUint(mark, 8).endCell()).storeRef(walletCode).endCell();
  const address = contractAddress(0, { code, data });
  await owner.send({ to: address, value: toNano('0.5'), init: { code, data } });
  return address;
}
const usdt = await newMinter(jettonWalletCode, 1);
const other = await newMinter(jettonWalletCode, 2);
const blocking = await newMinter(blockingWalletCode, 3);
const alwaysBlocking = await newMinter(await blockingWallet(4_000_000_000), 4);

async function walletOf(minter: Address, holder: Address) {
  const args = new TupleBuilder(); args.writeAddress(holder);
  return (await chain.provider(minter).get('get_wallet_address', args.build())).stack.readAddress();
}
async function jettons(minter: Address, holder: Address) {
  const wallet = await walletOf(minter, holder);
  if ((await chain.getContract(wallet)).accountState?.type !== 'active') return 0n;
  return (await chain.provider(wallet).get('get_wallet_data', [])).stack.readBigNumber();
}
async function mint(minter: Address, to: Address, amount: bigint) {
  const step = beginCell().storeUint(0x178d4519, 32).storeUint(0, 64).storeCoins(amount).storeAddress(null).storeAddress(owner.address).storeCoins(0).storeBit(false).endCell();
  await owner.send({ to: minter, value: toNano('0.2'), body: beginCell().storeUint(0x15, 32).storeUint(0, 64).storeAddress(to).storeCoins(toNano('0.1')).storeRef(step).endCell() });
}

// ---- Keys ----
interface Key { privateKey: KeyObject; x: bigint; y: bigint }
function passkey(): Key {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const number = (part: string) => BigInt(`0x${Buffer.from(part, 'base64url').toString('hex')}`);
  return { privateKey, x: number(jwk.x!), y: number(jwk.y!) };
}
const sha256 = (data: Buffer) => createHash('sha256').update(data).digest();
const WINDOW = 'https://sign.welsent.com';
const hex256 = (value: bigint) => toHex(value, { size: 32 });
const publicKey = ({ x, y }: Key): P256Key => ({ x: hex256(x), y: hex256(y) });
function assertion(key: Key, challenge: Hex, origin = WINDOW, flags = 0x05, crossOrigin: boolean | null = false): MandateWebAuthn {
  const clientDataJSON = JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin, ...(crossOrigin === null ? {} : { crossOrigin }) });
  const authenticatorData = Buffer.concat([sha256(Buffer.from('welsent.com')), Buffer.from([flags, 0, 0, 0, 1])]);
  const signatureDer = sign('sha256', Buffer.concat([authenticatorData, sha256(Buffer.from(clientDataJSON))]), key.privateKey);
  return { authenticatorData: toHex(authenticatorData), clientDataJSON, signatureDer: toHex(signatureDer) };
}
const idOf = (address: Address) => BigInt(`0x${address.hash.toString('hex')}`);
const keyHash = (key: Key) => BigInt(authorityHash(publicKey(key)));

// ---- Terms ----
interface TermsInput {
  version?: number; mode?: number; minter?: Address | null; merchant?: Address; authority?: bigint; treasury?: Address; welsentBps?: number;
  platform?: Address | null; platformBps?: number; maxGas?: bigint; refundGas?: bigint; hold?: number; ext?: bigint; index?: bigint; refundTo?: Address | null;
}
const authority = passkey();
const HOLD = 3 * DAY;
let nextIndex = 1n;
/** `typed` null — terms the package has no way to write. */
function terms(input: TermsInput = {}): { cell: Cell; typed: TonEscrowTerms | null; input: Required<TermsInput> } {
  const full: Required<TermsInput> = {
    version: 1, mode: 0, minter: usdt, merchant, authority: keyHash(authority), treasury, welsentBps: 100, platform, platformBps: 1000,
    maxGas: 500_000n, refundGas: 300_000n, hold: HOLD, ext: 0n, index: nextIndex++, refundTo: null, ...input,
  };
  const typed: TonEscrowTerms = {
    template: {
      mode: full.mode as 0 | 1, minter: full.minter, merchant: full.merchant, authority: hex256(full.authority), treasury: full.treasury, welsentBps: full.welsentBps,
      platform: full.platform, platformBps: full.platformBps, maxGasPerRelease: full.maxGas, maxGasPerRefund: full.refundGas, holdPeriod: full.hold,
    },
    index: hex256(full.index), refundTo: full.refundTo,
  };
  if (full.version === 1 && full.ext === 0n) return { cell: tonTermsCell(typed), typed, input: full };
  const tail = beginCell().storeAddress(full.treasury).storeUint(full.welsentBps, 16).storeAddress(full.platform).storeUint(full.platformBps, 16)
    .storeCoins(full.maxGas).storeUint(full.hold, 32).storeUint(full.ext, 256).endCell();
  const template = beginCell().storeUint(full.version, 8).storeUint(full.mode, 8).storeAddress(full.minter).storeAddress(full.merchant)
    .storeUint(full.authority, 256).storeCoins(full.refundGas).storeRef(tail).endCell();
  return { cell: beginCell().storeRef(template).storeUint(full.index, 256).storeAddress(full.refundTo).endCell(), typed: null, input: full };
}
type Terms = ReturnType<typeof terms>;

// ---- The escrow ----
const CHAIN_ID = 239;
const adminList = (keys: Key[], threshold: number): TonAdminList => ({ keys: keys.map(publicKey), threshold });
async function deployEscrow(keys: Key[], threshold: number, chainId = CHAIN_ID) {
  const data = tonEscrowData({ owner: owner.address, operator: operator.address, startCode, receiverCode, chainId, admins: adminList(keys, threshold) });
  const address = contractAddress(0, { code: escrowCode, data });
  await owner.send({ to: address, value: toNano('1'), init: { code: escrowCode, data } });
  return address;
}
const admin = passkey();
const escrow = await deployEscrow([admin], 1);
// By hand: tests also need the addresses of terms the package refuses.
const receiverInit = (from: Address, t: Terms) => ({ code: startCode, data: beginCell().storeAddress(from).storeBuffer(t.cell.hash()).storeUint(0, 16).storeBit(false).endCell() });
const receiverOf = (t: Terms, from = escrow) => contractAddress(0, receiverInit(from, t));

// ---- Actions ----
const cellOf = (action: TonReceiverAction | Cell) => (action instanceof Cell ? action : tonReceiverActionCell(action));
const REASON = hex256(1n);
const release = (seq: number, amount: bigint, welsentFee = 0n, gasSurcharge = 0n, close = false): TonReceiverAction => ({ kind: 'Release', seq, amount, welsentFee, gasSurcharge, close });
const refundPayer = (seq: number, amount: bigint, gas = 0n, close = false): TonReceiverAction => ({ kind: 'RefundPayer', seq, amount, gas, close });
const sendOther = (jettonWallet: Address | null, amount: bigint, toPayer = false, seq = 0): TonReceiverAction => ({ kind: 'SendOther', seq, jettonWallet, amount, toPayer });
const giveNotice = (amount: bigint): TonReceiverAction => ({ kind: 'GiveNotice', amount });
const releaseNoticed: TonReceiverAction = { kind: 'ReleaseNoticed' };
const payOwed = (recipient: Address): TonReceiverAction => ({ kind: 'PayOwed', recipient });
const releaseCleared = (amount: bigint): TonReceiverAction => ({ kind: 'ReleaseCleared', amount });
const prepareWallet: TonReceiverAction = { kind: 'PrepareWallet' };
const freeze = (amount: bigint): TonReceiverAction => ({ kind: 'Freeze', amount, reasonHash: REASON });
const releaseFrozen = (amount: bigint): TonReceiverAction => ({ kind: 'ReleaseFrozen', amount, reasonHash: REASON });
const unfreeze = (amount: bigint): TonReceiverAction => ({ kind: 'Unfreeze', amount, reasonHash: REASON });

interface RefundInput {
  to: Address; amount: bigint; gas?: bigint; refundId?: bigint; validUntil?: number; close?: boolean;
  signer?: Key; origin?: string; certificate?: { until?: number; issuer?: Key; origin?: string; templateHash?: bigint } | null; scheme?: number;
  signed?: { chainId?: bigint; escrow?: Address; receiver?: Address; token?: bigint; to?: Address; amount?: bigint; gas?: bigint }; flags?: number; crossOrigin?: boolean | null;
}
let nextRefundId = 1n;
/** What the package says of a refund signature, asked again when the contract answers. */
const opinions = new Map<TonReceiverAction, () => boolean>();
function refundSigned(t: Terms, input: RefundInput, from = escrow): TonReceiverAction | Cell {
  const validUntil = input.validUntil ?? chain.now! + HOUR;
  const refundId = hex256(input.refundId ?? nextRefundId++);
  const refund = {
    chainId: environment === 'MAINNET' ? CHAIN_ID : 3, escrow: accountId(from), receiver: accountId(receiverOf(t, from)), token: accountId(t.input.minter), to: accountId(input.to),
    amount: input.amount, gas: input.gas ?? 0n, refundId, validUntil,
  };
  const s = input.signed ?? {};
  const digest = refundDigest({
    ...refund, chainId: Number(s.chainId ?? CHAIN_ID), escrow: accountId(s.escrow ?? from), receiver: accountId(s.receiver ?? receiverOf(t, from)),
    token: s.token === undefined ? refund.token : hex256(s.token), to: accountId(s.to ?? input.to), amount: s.amount ?? input.amount, gas: s.gas ?? refund.gas,
  });
  const signer = input.signer ?? authority;
  const signature: RefundSignature = { key: publicKey(signer), webAuthn: assertion(signer, digest, input.origin ?? WINDOW, input.flags, input.crossOrigin) };
  const templateHash = tonTemplateHash(t.typed!.template);
  if (input.certificate) {
    const { until = chain.now! + 100 * DAY, issuer = authority, origin = WINDOW, templateHash: signedTemplate } = input.certificate;
    const certificate = certificateDigest({
      chainId: CHAIN_ID, escrow: accountId(from), templateHash: signedTemplate === undefined ? templateHash : hex256(signedTemplate), delegate: publicKey(signer), validUntil: until,
    });
    signature.certificate = { validUntil: until, authority: publicKey(issuer), webAuthn: assertion(issuer, certificate, origin) };
  }
  const action: TonReceiverAction = { kind: 'RefundSigned', to: input.to, amount: input.amount, gas: refund.gas, refundId, validUntil, signature, close: input.close ?? false };
  if (input.scheme === undefined) {
    const origins = environment === 'MAINNET' ? [WINDOW] : ['https://sign.welsent.dev', 'http://localhost:5190'];
    opinions.set(action, () => verifyRefundSignature({ refund, gasCap: refundGasCap(t.typed!.template, refund.amount), templateHash, authority: hex256(t.input.authority), signature, origins, now: chain.now! }));
    return action;
  }
  const cell = tonReceiverActionCell(action);
  const [proof] = cell.refs; const [key] = proof!.refs;
  const otherKey = beginCell().storeUint(input.scheme, 8).storeSlice(key!.beginParse().skip(8)).endCell();
  const otherProof = beginCell().storeRef(otherKey).storeUint(0, 32).storeMaybeRef(null).endCell();
  return beginCell().storeBits(cell.bits).storeRef(otherProof).endCell();
}

// ---- Calls ----
type Result = Awaited<ReturnType<SandboxContract<TreasuryContract>['send']>>;
function exitAt(result: Result, address: Address, last = true): number {
  const all = result.transactions.filter((tx) => tx.inMessage?.info.type === 'internal' && tx.inMessage.info.dest.equals(address) && !tx.inMessage.info.bounced);
  const description = (last ? all.at(-1) : all[0])?.description as { computePhase?: { type: string; exitCode?: number }; actionPhase?: { success: boolean; resultCode: number } } | undefined;
  if (description?.computePhase?.type !== 'vm') return -1;
  if (description.computePhase.exitCode === 0 && description.actionPhase && !description.actionPhase.success) return 1000 + description.actionPhase.resultCode;
  return description.computePhase.exitCode ?? -1;
}
/** The code of `Finished` (0 — done), or the exit code of the escrow or the receiver that threw, as `escrow 640`. */
function outcome(result: Result, receiver: Address, at = escrow): string {
  for (const tx of result.transactions) {
    for (const message of tx.outMessages.values()) {
      const finished = tx.inMessage?.info.dest?.toString() === receiver.toString() ? parseTonFinished(message.body) : null;
      if (finished) return String(finished.code);
    }
  }
  const atEscrow = exitAt(result, at);
  if (atEscrow !== 0) return `escrow ${atEscrow}`;
  const atReceiver = result.transactions.filter((tx) => tx.inMessage?.info.dest?.toString() === receiver.toString())
    .map((tx) => (tx.description as { computePhase?: { exitCode?: number } }).computePhase?.exitCode ?? -1).find((code) => code !== 0);
  return atReceiver === undefined ? 'waits' : `receiver ${atReceiver}`;
}
const VALUE = toNano('0.6');
/** TON amounts: a recipient pays the gas of the message it gets. */
const near = (amount: bigint, want: string) => amount <= toNano(want) && amount > toNano(want) - toNano('0.001');
async function coded(t: Terms, at: Address) {
  const state = (await chain.getContract(receiverOf(t, at))).accountState;
  if (state?.type !== 'active') return false;
  return state.state.code?.hash().toString('hex') !== startCode.hash().toString('hex');
}
interface CallOptions { value?: bigint; withCode?: boolean; at?: Address }
const OPERATOR = 0x57e1e101; const ANYONE = 0x57e1e102;
/** By the package when it sends the action by this role, else by hand. */
function callBody(op: number, t: Terms, action: TonReceiverAction | Cell, withCode: boolean): Cell {
  if (t.typed && !(action instanceof Cell) && !['Freeze', 'ReleaseFrozen', 'Unfreeze'].includes(action.kind)) {
    const body = tonCallBody({ terms: t.typed, action, withCode, queryId: 9n });
    if (body.beginParse().loadUint(32) === op) return body;
  }
  return beginCell().storeUint(op, 32).storeUint(9, 64).storeBit(withCode).storeRef(t.cell).storeRef(cellOf(action)).endCell();
}
async function send(from: SandboxContract<TreasuryContract>, op: number, t: Terms, action: TonReceiverAction | Cell, options: CallOptions = {}) {
  const at = options.at ?? escrow;
  return from.send({ to: at, value: options.value ?? VALUE, body: callBody(op, t, action, options.withCode ?? !(await coded(t, at))) });
}
/** The package and the contract on the same refund signatures; each disagreement by its answer. */
const refunds = { accepted: 0, refused: 0, disagreed: [] as string[] };
const SIGNATURE_REFUSED = ['receiver 523', 'receiver 612', 'receiver 613', 'receiver 616', 'receiver 617', 'receiver 618', 'receiver 623'];
async function byOperator(t: Terms, action: TonReceiverAction | Cell, options: CallOptions = {}) {
  const opinion = action instanceof Cell ? undefined : opinions.get(action)?.();
  const result = outcome(await send(operator, OPERATOR, t, action, options), receiverOf(t, options.at ?? escrow), options.at);
  if (opinion === false) { refunds.refused += 1; if (!SIGNATURE_REFUSED.includes(result)) refunds.disagreed.push(`refused, the contract: ${result}`); }
  if (opinion === true) { refunds.accepted += 1; if (SIGNATURE_REFUSED.includes(result)) refunds.disagreed.push(`accepted, the contract: ${result}`); }
  return result;
}
const byAnyone = async (t: Terms, action: TonReceiverAction | Cell, options: CallOptions = {}) => outcome(await send(stranger, ANYONE, t, action, options), receiverOf(t, options.at ?? escrow), options.at);

async function adminState(at = escrow) {
  const stack = (await chain.provider(at).get('adminState', [])).stack;
  return { chainId: stack.readNumber(), nonce: stack.readBigNumber(), threshold: stack.readNumber(), pendingHash: stack.readBigNumber(), pendingReadyAt: stack.readNumber() };
}
interface SignOptions { at?: Address; nonce?: bigint; validUntil?: number; domain?: number; chainId?: number; signedFor?: Address }
async function signatures(keys: Key[], action: Hex, options: SignOptions = {}): Promise<TonQuorumSignature[]> {
  const at = options.at ?? escrow;
  const validUntil = options.validUntil ?? chain.now! + HOUR;
  const nonce = options.nonce ?? (await adminState(at)).nonce;
  const input = { chainId: options.chainId ?? CHAIN_ID, escrow: options.signedFor ?? at, nonce, validUntil, action };
  const digest = options.domain === undefined ? tonEscrowAdminDigest(input) : toHex(beginCell().storeUint(options.domain, 32).storeUint(input.chainId, 32)
    .storeAddress(input.escrow).storeUint(nonce, 64).storeUint(validUntil, 32).storeUint(BigInt(action), 256).endCell().hash());
  return keys.map((key) => ({ key: publicKey(key), validUntil, webAuthn: assertion(key, digest, 'https://admin.welsent.test') }));
}
async function adminsBody(t: Terms, action: TonReceiverAction, keys: Key[], options: SignOptions & { signed?: TonReceiverAction } = {}): Promise<Cell> {
  const signed = await signatures(keys, tonEscrowAdminActions.receiver(t.typed!, options.signed ?? action), options);
  if (['Freeze', 'ReleaseFrozen', 'Unfreeze'].includes(action.kind)) return tonCallByAdminsBody({ terms: t.typed!, action, signatures: signed, queryId: 9n });
  // Another role's action: the envelope of a freeze around it.
  const envelope = tonCallByAdminsBody({ terms: t.typed!, action: freeze(1n), signatures: signed, queryId: 9n });
  return beginCell().storeBits(envelope.bits).storeRef(envelope.refs[0]!).storeRef(cellOf(action)).storeRef(envelope.refs[2]!).endCell();
}
async function byAdmins(t: Terms, action: TonReceiverAction, keys = [admin], options: SignOptions & { signed?: TonReceiverAction; value?: bigint } = {}) {
  const at = options.at ?? escrow;
  return outcome(await stranger.send({ to: at, value: options.value ?? VALUE, body: await adminsBody(t, action, keys, options) }), receiverOf(t, at), at);
}

// ---- Reading ----
async function state(t: Terms, at = escrow) {
  const stack = (await chain.provider(receiverOf(t, at)).get('receiverState', [])).stack;
  return { out: stack.readBigNumber(), frozen: stack.readBigNumber(), cleared: stack.readBigNumber(), owed: stack.readBigNumber(), seq: stack.readNumber(), waits: stack.readBoolean(), version: stack.readNumber(), refundGas: stack.readBigNumber() };
}
async function owedTo(t: Terms, to: Address) {
  const args = new TupleBuilder(); args.writeAddress(to);
  return (await chain.provider(receiverOf(t)).get('owedTo', args.build())).stack.readBigNumber();
}
const tonHeld = async (t: Terms) => (await chain.provider(receiverOf(t)).get('tonHeld', [])).stack.readBigNumber();
const tonOf = async (address: Address) => (await chain.getContract(address)).balance;
const TERMS_PROBLEMS = { INVALID_TERMS: 602, INVALID_SHARES: 603, INVALID_HOLD: 604, INVALID_REFUND_ADDRESS: 605 };
/** The contract's answer; the package's must be the same, an address or a refusal. */
const addresses = { asked: 0, disagreed: [] as string[] };
async function getterAddress(t: Terms, at = escrow): Promise<string> {
  const args = new TupleBuilder(); args.writeCell(t.cell);
  let answer: string;
  try { answer = (await chain.provider(at).get('receiverAddress', args.build())).stack.readAddress().toString(); } catch (error) { answer = `throws ${/(\d{3})/.exec(String((error as { exitCode?: number }).exitCode ?? error))?.[1]}`; }
  if (t.typed) {
    let ours: string;
    try { ours = tonReceiverAddress({ environment, escrow: at, startCode }, t.typed).toString(); } catch (error) { ours = error instanceof EscrowTermsError ? `throws ${TERMS_PROBLEMS[error.problem]}` : String(error); }
    addresses.asked += 1;
    if (ours !== answer) addresses.disagreed.push(`${ours}, the contract: ${answer}`);
  }
  return answer;
}
/** What the recipients got since the last call. */
const tracked = { merchant, treasury, platform, buyer, payer: payer.address };
type Tracked = keyof typeof tracked;
let seen: Record<string, bigint> = {};
async function got(minter = usdt): Promise<Record<Tracked, bigint>> {
  const result = {} as Record<Tracked, bigint>;
  for (const [name, address] of Object.entries(tracked) as [Tracked, Address][]) {
    const now = await jettons(minter, address);
    result[name] = now - (seen[`${minter}${name}`] ?? 0n);
    seen[`${minter}${name}`] = now;
  }
  return result;
}
const gave = (value: Record<Tracked, bigint>) => Object.entries(value).filter(([, amount]) => amount !== 0n).map(([name, amount]) => `${name} ${amount}`).join(', ');
const paid = async (label: string, want: string, minter = usdt) => eq(label, gave(await got(minter)), want);
async function funded(input: TermsInput, amount: bigint) {
  const t = terms(input);
  await mint(t.input.minter ?? usdt, receiverOf(t), amount);
  return t;
}
const M = 1_000_000n;

section('the package\'s names of the errors');
{
  const sources = ['merchant-escrow-types.tolk', 'admins.tolk', 'quorum-admins.tolk'].map((file) => readFileSync(`${tonDir}${file}`, 'utf8')).join('\n');
  const codes = [...sources.matchAll(/^const (?:ERR|REFUSED)_\w+ = (\d+)/gm)].map((match) => Number(match[1])).sort();
  eq('every code of the contracts has one', Object.keys(TON_MERCHANT_ESCROW_ERRORS).map(Number).sort().join(), codes.join());
}

// ======================================================================================================================
section('address and terms');
{
  const base = terms({ index: 5n });
  eq('the getter gives the address computed off chain', await getterAddress(base), receiverOf(base).toString());
  const changes: TermsInput[] = [
    { mode: 1 }, { minter: other }, { minter: null }, { merchant: buyer }, { authority: 1n }, { treasury: buyer }, { welsentBps: 99 }, { platform: buyer },
    { platformBps: 999 }, { platform: null, platformBps: 0 }, { maxGas: 1n }, { refundGas: 1n }, { hold: HOLD + 1 }, { index: 6n }, { mode: 1, refundTo: buyer }, { mode: 1, refundTo: payer.address },
  ];
  const changed = await Promise.all(changes.map((change) => getterAddress(terms({ index: 5n, ...change }))));
  eq('every field changes it', new Set([receiverOf(base).toString(), ...changed]).size, changes.length + 1);
  ok('and the getter agrees each time', changes.every((change, index) => changed[index] === receiverOf(terms({ index: 5n, ...change })).toString()));

  const masterchain = new Address(-1, merchant.hash);
  const refused: [string, TermsInput, number][] = [
    ['version 2', { version: 2 }, 602], ['mode 2', { mode: 2 }, 602], ['an extension', { ext: 1n }, 602],
    ['the treasury as the merchant', { merchant: treasury }, 602], ['the platform as the merchant', { platform: merchant }, 602], ['the platform as the treasury', { platform: treasury }, 602],
    ['the escrow as the merchant', { merchant: escrow }, 602], ['the escrow as the treasury', { treasury: escrow }, 602], ['the escrow as the platform', { platform: escrow }, 602],
    ['the minter as the merchant', { merchant: usdt }, 602], ['the minter as the treasury', { treasury: usdt }, 602], ['the minter as the platform', { platform: usdt }, 602],
    ['a merchant in the masterchain', { merchant: masterchain }, 602], ['a treasury in the masterchain', { treasury: masterchain }, 602], ['a platform in the masterchain', { platform: masterchain }, 602],
    ['a minter in the masterchain', { minter: new Address(-1, usdt.hash) }, 602],
    ['Welsent above 2%', { welsentBps: 201 }, 603], ['the platform above 50%', { platformBps: 5001 }, 603], ['a platform without a share', { platformBps: 0 }, 603], ['a share without a platform', { platform: null }, 603],
    ['a hold under 3 days', { hold: 3 * DAY - 1 }, 604], ['a hold over 7 days', { hold: 7 * DAY + 1 }, 604],
    ['a bound payer of a batch', { refundTo: buyer }, 605], ['the merchant as the payer', { mode: 1, refundTo: merchant }, 605], ['the treasury as the payer', { mode: 1, refundTo: treasury }, 605],
    ['the platform as the payer', { mode: 1, refundTo: platform }, 605], ['the escrow as the payer', { mode: 1, refundTo: escrow }, 605], ['the minter as the payer', { mode: 1, refundTo: usdt }, 605],
    ['a payer in the masterchain', { mode: 1, refundTo: new Address(-1, buyer.hash) }, 605],
  ];
  for (const [label, input, code] of refused) {
    const t = terms(input);
    eq(`refused: ${label} (getter)`, await getterAddress(t), `throws ${code}`);
    eq(`refused: ${label} (call)`, await byAnyone(t, prepareWallet), `receiver ${code}`);
  }
  for (const input of [{ welsentBps: 200, platformBps: 5000, hold: 7 * DAY }, { welsentBps: 0, platform: null, platformBps: 0 }, { mode: 1, refundTo: buyer }] as TermsInput[]) {
    const t = terms(input); eq(`accepted at the bound ${JSON.stringify(Object.keys(input))}`, await getterAddress(t), receiverOf(t).toString());
  }
  network(-3);
  eq('the testnet takes a hold of 5 minutes', await getterAddress(terms({ hold: 300, index: 5n })), receiverOf(terms({ hold: 300, index: 5n })).toString());
  eq('but not shorter', await getterAddress(terms({ hold: 299 })), 'throws 604');
  network(-239);
  ok(`the package gives the same address or refusal every time (${addresses.asked})`, addresses.asked > 40 && addresses.disagreed.length === 0);
  for (const line of addresses.disagreed) console.log(`   ${line}`);
}

// ======================================================================================================================
section('release');
{
  const t = await funded({}, 100n * M);
  eq('the operator releases 60 of 100', await byOperator(t, release(0, 60n * M, 600_000n, 500_000n)), '0');
  await paid('platform exactly 10%, the treasury the fee and the surcharge, the merchant the rest', 'merchant 52900000, treasury 1100000, platform 6000000');
  eq('the same call again moves nothing', await byOperator(t, release(0, 10n * M)), '631');
  eq('a later number moves nothing', await byOperator(t, release(2, 10n * M)), '631');
  eq('more than there is', await byOperator(t, release(1, 40n * M + 1n)), '634');
  eq('the failed proof did not use up the number', (await state(t)).seq, 1);
  eq('nothing', await byOperator(t, release(1, 0n)), '632');
  eq('the fee one unit above 1%', await byOperator(t, release(1, 10n * M, 100_001n)), 'receiver 609');
  eq('the surcharge one unit above the cap', await byOperator(t, release(1, 10n * M, 0n, 500_001n)), 'receiver 610');
  eq('the surcharge above 20% of the amount', await byOperator(t, release(1, 1n * M, 0n, 200_001n)), 'receiver 610');
  eq('exactly 20%', await byOperator(t, release(1, 1n * M, 10_000n, 200_000n)), '0');
  await paid('paid', 'merchant 690000, treasury 210000, platform 100000');
  eq('the exact rest', await byOperator(t, release(2, 39n * M)), '0');
  await paid('paid without a fee', 'merchant 35100000, platform 3900000');
  const after = await state(t);
  ok('out is everything, nothing waits', after.out === 100n * M && after.seq === 3 && !after.waits && after.owed === 0n);
  eq('the receiver is empty', await jettons(usdt, receiverOf(t)), 0n);

  eq('a stranger cannot call as the operator', outcome(await send(stranger, 0x57e1e101, t, release(3, M)), receiverOf(t)), 'escrow 640');
  eq('nor release through the public call', await byAnyone(t, release(3, M)), 'receiver 606');
  eq('nor refund to the payer', await byAnyone(t, refundPayer(3, M)), 'receiver 606');
  eq('nor send other tokens', await byAnyone(t, sendOther(usdt, M)), 'receiver 606');
  eq('nor freeze', await byAnyone(t, freeze(M)), 'receiver 606');
  eq('nor release frozen money', await byAnyone(t, releaseFrozen(M)), 'receiver 606');
  eq('the operator does not freeze', await byOperator(t, freeze(M)), 'receiver 606');
  eq('the operator does not release frozen money', await byOperator(t, releaseFrozen(M)), 'receiver 606');
  eq('admins do not release', await byAdmins(t, release(3, M)), 'receiver 606');
  const call = beginCell().storeUint(0x57e1e201, 32).storeUint(0, 64).storeUint(1, 16).storeUint(1, 8).storeUint(CHAIN_ID, 32).storeAddress(stranger.address).storeRef(t.cell).storeRef(cellOf(release(3, M))).endCell();
  eq('the receiver obeys only the escrow', exitAt(await operator.send({ to: receiverOf(t), value: VALUE, body: call }), receiverOf(t)), 600);
  const upgrade = beginCell().storeUint(0x57e1e202, 32).storeUint(0, 64).storeUint(9, 16).storeAddress(stranger.address).storeRef(startCode).endCell();
  eq('also for its code', exitAt(await operator.send({ to: receiverOf(t), value: VALUE, body: upgrade }), receiverOf(t)), 600);

  const plain = await funded({ platform: null, platformBps: 0, welsentBps: 200 }, 10n * M);
  eq('terms without a platform', await byOperator(plain, release(0, 10n * M, 200_000n)), '0');
  await paid('paid', 'merchant 9800000, treasury 200000');
  const tiny = await funded({}, 9n);
  eq('9 units: the shares round down', await byOperator(tiny, release(0, 9n)), '0');
  await paid('all to the merchant', 'merchant 9');

  const low = await funded({}, M);
  eq('too little TON for a first call', await byOperator(low, release(0, M), { value: toNano('0.3') }), 'receiver 608');
  eq('with enough', await byOperator(low, release(0, M)), '0');
  await got();
  await mint(usdt, receiverOf(low), M);
  eq('too little for a next one', await byOperator(low, release(1, M), { value: toNano('0.3') }), 'receiver 608');
  // The smallest value a release accepts pays every part, also when each recipient's jetton wallet is created by it.
  const smallest = async (t: Terms, seq: number, next: () => Promise<unknown>) => {
    for (let value = toNano('0.3'); ; value += toNano('0.005')) {
      const code = await byOperator(t, release(seq, 10n * M, 100_000n), { value });
      if (code !== 'receiver 608') { await next(); return `${code} at ${Number(value) / 1e9}`; }
    }
  };
  const fresh = () => new Address(0, beginCell().storeUint(0xf5e5, 32).storeUint(fresh.next++, 8).endCell().hash());
  fresh.next = 0;
  const people = { merchant: fresh(), treasury: fresh(), platform: fresh() };
  const least = await funded(people, 20n * M);
  const sums = async () => `${await jettons(usdt, people.merchant)} ${await jettons(usdt, people.treasury)} ${await jettons(usdt, people.platform)}`;
  ok('the smallest value of a first release', (await smallest(least, 0, async () => eq('pays everyone', await sums(), '8900000 100000 1000000'))).startsWith('0 at'));
  ok('the smallest value of a next one', (await smallest(least, 1, async () => eq('pays everyone', await sums(), '17800000 200000 2000000'))).startsWith('0 at'));
  eq('a call without the code to a receiver that has none', await byOperator(await funded({}, M), release(0, M), { withCode: false }), 'receiver 63');
}

// ======================================================================================================================
section('the notice');
{
  const t = await funded({}, 100n * M);
  const bucketStart = (Math.floor(chain.now! / HOUR) + 1) * HOUR;
  chain.now = bucketStart + 100;
  eq('anyone gives a notice of 100', await byAnyone(t, giveNotice(100n * M)), '0');
  eq('a notice of more than there is', await byAnyone(t, giveNotice(100n * M + 1n)), '634');
  eq('a notice of nothing', await byAnyone(t, giveNotice(0n)), '632');
  eq('the same again records nothing', await byAnyone(t, giveNotice(100n * M)), '635');
  eq('a smaller one too', await byAnyone(t, giveNotice(50n * M)), '635');
  await mint(usdt, receiverOf(t), 7n * M);
  const ready = bucketStart + HOUR + HOLD;
  chain.now = ready - 1;
  eq('not due a second earlier', await byAnyone(t, releaseNoticed), '633');
  chain.now = ready;
  eq('due', await byAnyone(t, releaseNoticed), '0');
  await paid('only what was there at the notice, Welsent at its cap, no surcharge', 'merchant 89000000, treasury 1000000, platform 10000000');
  eq('not twice', await byAnyone(t, releaseNoticed), '633');
  eq('it counts as a movement', await byOperator(t, release(0, M)), '631');

  eq('a notice of the later 7', await byAnyone(t, giveNotice(7n * M)), '0');
  eq('the operator releases 5 of them', await byOperator(t, release(1, 5n * M)), '0');
  await got();
  later(HOLD + HOUR);
  await mint(usdt, receiverOf(t), 50n * M);
  eq('the notice gives only what is left of it', await byAnyone(t, releaseNoticed), '0');
  await paid('2, not the new 50', 'merchant 1780000, treasury 20000, platform 200000');

  // Several notices: the latest due one covers the earlier.
  eq('notice of 50', await byAnyone(t, giveNotice(50n * M)), '0');
  later(HOUR); await mint(usdt, receiverOf(t), 10n * M);
  eq('an hour later of 60', await byAnyone(t, giveNotice(60n * M)), '0');
  later(HOUR); await mint(usdt, receiverOf(t), 5n * M);
  eq('an hour later of 65', await byAnyone(t, giveNotice(65n * M)), '0');
  later(HOLD);
  eq('two of three are due', await byAnyone(t, releaseNoticed), '0');
  await paid('60', 'merchant 53400000, treasury 600000, platform 6000000');
  later(HOUR);
  eq('then the third', await byAnyone(t, releaseNoticed), '0');
  await paid('5', 'merchant 4450000, treasury 50000, platform 500000');

  const many = terms({ hold: 7 * DAY });
  for (let index = 0; index < 160; index += 1) {
    await mint(usdt, receiverOf(many), M);
    const result = await byAnyone(many, giveNotice(BigInt(index + 1) * M));
    if (result !== '0') { ok(`notice ${index}: ${result}`, false); break; }
    later(HOUR);
  }
  later(7 * DAY);
  eq('160 hourly notices do not block the release by their number', await byAnyone(many, releaseNoticed), '0');
  await paid('all 160', 'merchant 142400000, treasury 1600000, platform 16000000');

  const bound = await funded({ mode: 1, refundTo: buyer }, 10n * M);
  eq('an invoice with a bound payer', await byAnyone(bound, giveNotice(10n * M)), '0');
  later(HOLD + HOUR);
  eq('the due notice returns it', await byAnyone(bound, releaseNoticed), '0');
  await paid('whole to the payer', 'buyer 10000000');
}

// ======================================================================================================================
section('refunds');
{
  const bound = await funded({ mode: 1, refundTo: buyer }, 10n * M);
  eq('the operator returns 4 to the bound payer', await byOperator(bound, refundPayer(0, 4n * M)), '0');
  await paid('whole', 'buyer 4000000');
  eq('the same call again', await byOperator(bound, refundPayer(0, 4n * M)), '631');
  eq('a signature for another address', await byOperator(bound, refundSigned(bound, { to: payer.address, amount: M })), 'receiver 605');
  eq('a signature for the bound payer', await byOperator(bound, refundSigned(bound, { to: buyer, amount: M })), '0');
  await paid('paid', 'buyer 1000000');
  eq('the rest is released as usual', await byOperator(bound, release(2, 5n * M)), '0');
  await got();

  // The network fee of a refund comes out of it.
  const less = await funded({ mode: 1, refundTo: buyer }, 21n * M);
  eq('above the cap of the terms', await byOperator(less, refundPayer(0, 10n * M, 300_001n)), 'receiver 623');
  eq('above 20%', await byOperator(less, refundPayer(0, M, 200_001n)), 'receiver 623');
  await paid('nothing moved', '');
  eq('at the cap', await byOperator(less, refundPayer(0, 10n * M, 300_000n)), '0');
  await paid('to the payer less the fee, the fee to the treasury', 'treasury 300000, buyer 9700000');
  eq('the caps are for all the operator\'s refunds together', await byOperator(less, refundPayer(1, M, 1n)), 'receiver 623');
  eq('another one goes whole', await byOperator(less, refundPayer(1, M)), '0');
  await paid('whole', 'buyer 1000000');
  eq('the getter tells what was taken', (await state(less)).refundGas, 300_000n);
  const parts = await funded({ mode: 1, refundTo: buyer }, 10n * M);
  eq('at 20%', await byOperator(parts, refundPayer(0, M, 200_000n)), '0');
  await paid('split', 'treasury 200000, buyer 800000');
  eq('together above 20%', await byOperator(parts, refundPayer(1, M, 1n)), 'receiver 623');
  eq('together above the cap of the terms', await byOperator(parts, refundPayer(1, 9n * M, 100_001n)), 'receiver 623');
  eq('an old call again', await byOperator(parts, refundPayer(0, M, 200_000n)), '631');
  eq('together at the cap', await byOperator(parts, refundPayer(1, 9n * M, 100_000n)), '0');
  await paid('split', 'treasury 100000, buyer 8900000');
  eq('a signed one', await byOperator(less, refundSigned(less, { to: buyer, amount: 5n * M, gas: 300_000n })), '0');
  await paid('split', 'treasury 300000, buyer 4700000');
  eq('what the merchant signed is not counted with the operator\'s', (await state(less)).refundGas, 300_000n);
  ok('the books count the whole', (await state(less)).out === 16n * M);
  eq('notice', await byAnyone(less, giveNotice(5n * M)), '0');
  later(HOLD + 2 * HOUR);
  eq('a due notice', await byAnyone(less, releaseNoticed), '0');
  await paid('gives the payer everything', 'buyer 5000000');
  // Too little TON for the two transfers is refused at the start; whatever is taken pays both.
  const cheap = await funded({ mode: 1, refundTo: buyer, refundGas: 50n * M }, 1000n * M);
  await byAnyone(cheap, prepareWallet);
  let refusedLow = 0; let paidBoth = 0; let half = 0; let count = 0;
  for (let value = toNano('0.36'); value <= toNano('0.48'); value += toNano('0.01')) {
    const code = await byOperator(cheap, refundPayer(count, 50n * M, 300_000n), { value });
    const moved = gave(await got());
    if (code === 'receiver 608' && moved === '') refusedLow += 1; else if (code === '0' && moved === 'treasury 300000, buyer 49700000') { paidBoth += 1; count += 1; } else half += 1;
  }
  ok(`the call's TON: ${refusedLow} refused, ${paidBoth} paid both, ${half} otherwise`, refusedLow > 0 && paidBoth > 0 && half === 0);
  const none = await funded({ mode: 1, refundTo: buyer, refundGas: 0n }, M);
  eq('terms without a network fee', await byOperator(none, refundPayer(0, M, 1n)), 'receiver 623');
  eq('refund whole', await byOperator(none, refundPayer(0, M)), '0');
  await got();

  const t = await funded({}, 100n * M);
  eq('no bound payer', await byOperator(t, refundPayer(0, M)), 'receiver 611');
  const good = refundSigned(t, { to: buyer, amount: 3n * M });
  eq('a stranger does not send a signed refund', await byAnyone(t, good), 'receiver 606');
  eq('the operator does', await byOperator(t, good), '0');
  await paid('exactly the signed amount, without shares', 'buyer 3000000');
  eq('not twice', await byOperator(t, good), 'receiver 615');
  const big = refundSigned(t, { to: buyer, amount: 200n * M });
  eq('more than there is', await byOperator(t, big), '634');
  await mint(usdt, receiverOf(t), 110n * M);
  eq('the same signature works when the money is there', await byOperator(t, big), '0');
  await paid('paid', 'buyer 200000000');
  await mint(usdt, receiverOf(t), 100n * M);

  const wrong = passkey();
  const server = passkey();
  const cases: [string, RefundInput, string][] = [
    ['another key', { to: buyer, amount: M, signer: wrong }, 'receiver 612'],
    ['another chain', { to: buyer, amount: M, signed: { chainId: 1n } }, 'receiver 523'],
    ['another escrow', { to: buyer, amount: M, signed: { escrow: usdt } }, 'receiver 523'],
    ['another receiver', { to: buyer, amount: M, signed: { receiver: usdt } }, 'receiver 523'],
    ['another token', { to: buyer, amount: M, signed: { token: idOf(other) } }, 'receiver 523'],
    ['another address', { to: buyer, amount: M, signed: { to: payer.address } }, 'receiver 523'],
    ['another amount', { to: buyer, amount: M, signed: { amount: M - 1n } }, 'receiver 523'],
    ['another network fee', { to: buyer, amount: M, gas: 200_000n, signed: { gas: 199_999n } }, 'receiver 523'],
    ['no network fee instead of the signed one', { to: buyer, amount: M, signed: { gas: 1n } }, 'receiver 523'],
    ['a signed network fee above 20%', { to: buyer, amount: M, gas: 200_001n }, 'receiver 623'],
    ['a signed network fee above the cap of the terms', { to: buyer, amount: 10n * M, gas: 300_001n }, 'receiver 623'],
    ['expired', { to: buyer, amount: M, validUntil: chain.now! - 1 }, 'receiver 613'],
    ['valid for more than 30 days', { to: buyer, amount: M, validUntil: chain.now! + 30 * DAY + 1 }, 'receiver 614'],
    ['signed on another site', { to: buyer, amount: M, origin: 'https://sign.welsent.com.evil.io' }, 'receiver 618'],
    ['signed in the staging window on mainnet', { to: buyer, amount: M, origin: 'https://sign.welsent.dev' }, 'receiver 618'],
    ['signed in a frame of another site', { to: buyer, amount: M, crossOrigin: true }, 'receiver 618'],
    ['without user verification', { to: buyer, amount: M, flags: 1 }, 'receiver 523'],
    ['an unknown scheme', { to: buyer, amount: M, scheme: 2 }, 'receiver 612'],
    ['to the merchant', { to: merchant, amount: M }, 'receiver 605'], ['to the treasury', { to: treasury, amount: M }, 'receiver 605'], ['to the platform', { to: platform, amount: M }, 'receiver 605'],
    ['to the escrow', { to: escrow, amount: M }, 'receiver 605'], ['to the minter', { to: usdt, amount: M }, 'receiver 605'], ['to the receiver itself', { to: receiverOf(t), amount: M }, 'receiver 605'],
    ['to the masterchain', { to: new Address(-1, buyer.hash), amount: M }, 'receiver 605'],
    ['a server key without a certificate', { to: buyer, amount: M, signer: server }, 'receiver 612'],
    ['a certificate from another key', { to: buyer, amount: M, signer: server, certificate: { issuer: wrong } }, 'receiver 612'],
    ['an expired certificate', { to: buyer, amount: M, signer: server, certificate: { until: chain.now! - 1 } }, 'receiver 616'],
    ['a certificate for more than 365 days', { to: buyer, amount: M, signer: server, certificate: { until: chain.now! + 365 * DAY + 1 } }, 'receiver 617'],
    ['a certificate signed on another site', { to: buyer, amount: M, signer: server, certificate: { origin: 'https://evil.io' } }, 'receiver 618'],
    ['a certificate for another template', { to: buyer, amount: M, signer: server, certificate: { templateHash: 1n } }, 'receiver 523'],
    ['a good certificate, a wrong server signature', { to: buyer, amount: M, signer: server, certificate: {}, signed: { amount: 2n } }, 'receiver 523'],
  ];
  for (const [label, input, want] of cases) eq(`refused: ${label}`, await byOperator(t, refundSigned(t, input)), want);
  await paid('none of them moved anything', '');
  eq('a server key with a certificate, signed outside the window', await byOperator(t, refundSigned(t, { to: buyer, amount: M, signer: server, origin: 'https://server.invalid', certificate: {} })), '0');
  eq('a signature valid for exactly 30 days', await byOperator(t, refundSigned(t, { to: buyer, amount: M, validUntil: chain.now! + 30 * DAY })), '0');
  eq('a browser that leaves out crossOrigin', await byOperator(t, refundSigned(t, { to: buyer, amount: M, crossOrigin: null })), '0');
  await paid('three refunds', 'buyer 3000000');
  const nobody = await funded({ authority: 0n }, M);
  eq('an authority of nobody refuses everything', await byOperator(nobody, refundSigned(nobody, { to: buyer, amount: M })), 'receiver 612');
  ok(`the package accepts and refuses the same signatures (${refunds.accepted} and ${refunds.refused})`, refunds.accepted > 8 && refunds.refused > 15 && refunds.disagreed.length === 0);
  for (const line of refunds.disagreed) console.log(`   ${line}`);

  // Used signatures are forgotten only after they expire.
  const short = refundSigned(t, { to: buyer, amount: M, validUntil: chain.now! + 100 });
  eq('a short signature', await byOperator(t, short), '0');
  later(100);
  eq('still refused as used at its last second', await byOperator(t, short), 'receiver 615');
  later(1);
  eq('and as expired after it', await byOperator(t, short), 'receiver 613');
  eq('the next refund forgets it', await byOperator(t, refundSigned(t, { to: buyer, amount: M })), '0');
  eq('and it stays refused', await byOperator(t, short), 'receiver 613');
  await got();

  network(-3);
  const testEscrow = await deployEscrow([admin], 1, 3);
  const onTest = terms({ hold: 300 });
  await mint(usdt, receiverOf(onTest, testEscrow), 10n * M);
  eq('the testnet refuses a signature for mainnet', await byOperator(onTest, refundSigned(onTest, { to: buyer, amount: M }, testEscrow), { at: testEscrow }), 'receiver 523');
  eq('and takes the staging window', await byOperator(onTest, refundSigned(onTest, { to: buyer, amount: M, signed: { chainId: 3n }, origin: 'https://sign.welsent.dev' }, testEscrow), { at: testEscrow }), '0');
  eq('and the local one', await byOperator(onTest, refundSigned(onTest, { to: buyer, amount: M, signed: { chainId: 3n }, origin: 'http://localhost:5190' }, testEscrow), { at: testEscrow }), '0');
  network(-239);
  await got();
}

// ======================================================================================================================
section('freeze');
{
  const t = await funded({}, 100n * M);
  eq('notice of 100', await byAnyone(t, giveNotice(100n * M)), '0');
  eq('the admins freeze 30', await byAdmins(t, freeze(30n * M)), '0');
  eq('71 are not free', await byOperator(t, release(0, 70n * M + 1n)), '634');
  later(HOLD + HOUR);
  eq('the due notice releases the rest', await byAnyone(t, releaseNoticed), '0');
  await paid('70', 'merchant 62300000, treasury 700000, platform 7000000');
  eq('a refund does not touch frozen money', await byOperator(t, refundSigned(t, { to: buyer, amount: 1n })), '634');
  eq('nor a notice', await byAnyone(t, giveNotice(1n)), '634');
  eq('not released yet', await byAnyone(t, releaseCleared(1n)), '632');
  eq('the admins release 10 of it', await byAdmins(t, releaseFrozen(10n * M)), '0');
  eq('not more than is frozen', await byAdmins(t, releaseFrozen(20n * M + 1n)), 'receiver 621');
  eq('not nothing', await byAdmins(t, releaseFrozen(0n)), 'receiver 621');
  eq('11 is more than cleared', await byAnyone(t, releaseCleared(10n * M + 1n)), '632');
  eq('anyone sends it on', await byAnyone(t, releaseCleared(10n * M)), '0');
  await paid('with the usual shares', 'merchant 8900000, treasury 100000, platform 1000000');
  const after = await state(t);
  ok('20 stay frozen, none cleared', after.frozen === 20n * M && after.cleared === 0n && after.out === 100n * M);

  const early = await funded({}, 10n * M);
  eq('a freeze of more than there is', await byAdmins(early, freeze(25n * M)), '0');
  eq('nothing is free', await byOperator(early, release(0, 1n)), '634');
  await mint(usdt, receiverOf(early), 20n * M);
  eq('later money is frozen first', await byOperator(early, release(0, 5n * M + 1n)), '634');
  eq('5 are free', await byOperator(early, release(0, 5n * M)), '0');
  await got();
  const boundTerms = await funded({ mode: 1, refundTo: buyer }, 10n * M);
  await byAdmins(boundTerms, freeze(10n * M));
  eq('frozen money of a bound invoice', await byAdmins(boundTerms, releaseFrozen(10n * M)), '0');
  eq('goes', await byAnyone(boundTerms, releaseCleared(10n * M)), '0');
  await paid('to the merchant', 'merchant 8900000, treasury 100000, platform 1000000');
}

// Messages delivered by hand: several operations at once, each stopped where the test wants. Messages of one flight go in
// the order they were sent.
type Transaction = Result['transactions'][number];
interface Flight { messages: Message[] }
const flight = (src: Address, dest: Address, body: Cell, value = VALUE): Flight => ({
  messages: [{ info: { type: 'internal', ihrDisabled: true, bounce: true, bounced: false, src, dest, value: { coins: value }, ihrFee: 0n, forwardFee: 0n, createdLt: 0n, createdAt: 0 }, body }],
});
async function run(one: Flight, until?: (tx: Transaction) => boolean): Promise<Result> {
  const transactions: Transaction[] = [];
  while (one.messages.length > 0) {
    const next = one.messages.shift()!;
    const tx = await (await chain.getContract(next.info.dest as Address)).receiveMessage(next) as unknown as Transaction;
    transactions.push(tx);
    one.messages.push(...[...tx.outMessages.values()].filter((sent) => sent.info.type === 'internal'));
    if (until?.(tx)) break;
  }
  return { transactions } as unknown as Result;
}

// ======================================================================================================================
section('proofs in flight');
{
  const steps = async (from: SandboxContract<TreasuryContract>, op: number, t: Terms, action: TonReceiverAction | Cell) =>
    flight(from.address, escrow, callBody(op, t, action, !(await coded(t, escrow))));
  const prepared = async (amount: bigint) => { const t = await funded({}, amount); await byAnyone(t, prepareWallet); return t; };
  /** The transaction in which the receiver sent its proof. */
  const proofSent = (t: Terms) => (tx: Transaction) => tx.inMessage?.info.dest?.toString() === receiverOf(t).toString()
    && [...tx.outMessages.values()].some((message) => message.body.beginParse().remainingBits >= 32 && message.body.beginParse().loadUint(32) === 0x0f8a7ea5);

  const t = await prepared(100n * M);
  let first = await steps(operator, 0x57e1e101, t, release(0, 60n * M));
  await run(first, proofSent(t));
  ok('a release waits for its proof', (await state(t)).waits);
  const second = await steps(stranger, 0x57e1e102, t, giveNotice(10n * M));
  eq('a second operation meanwhile', outcome(await run(second), receiverOf(t)), '630');
  await run(first);
  await paid('the first one is paid', 'merchant 54000000, platform 6000000');

  first = await steps(operator, 0x57e1e101, t, release(1, 40n * M));
  await run(first, proofSent(t));
  const freezing = flight(stranger.address, escrow, await adminsBody(t, freeze(10n * M), [admin]));
  eq('a freeze meanwhile works at once', outcome(await run(freezing), receiverOf(t)), '0');
  eq('and stops the payment', outcome(await run(first), receiverOf(t)), '632');
  await paid('nothing left', '');
  const stopped = await state(t);
  ok('10 are frozen, the number is free', stopped.frozen === 10n * M && stopped.seq === 1 && !stopped.waits);
  eq('30 are released with it', await byOperator(t, release(1, 30n * M)), '0');
  await got();

  // A proof that does not come back.
  const lost = await prepared(50n * M);
  const signedRefund = refundSigned(lost, { to: buyer, amount: 20n * M, gas: 300_000n });
  const gone = await steps(operator, 0x57e1e101, lost, signedRefund);
  await run(gone, proofSent(lost));
  later(10 * MINUTE - 1);
  eq('still waits a second before 10 minutes', outcome(await run(await steps(operator, 0x57e1e101, lost, release(0, 5n * M))), receiverOf(lost)), '630');
  later(1);
  const replacing = await steps(operator, 0x57e1e101, lost, release(0, 50n * M));
  await run(replacing, proofSent(lost));
  await run(gone);
  await paid('the late proof pays nothing', '');
  ok('the next operation still waits for its own', (await state(lost)).waits);
  eq('and then runs', outcome(await run(replacing), receiverOf(lost)), '0');
  await paid('once', 'merchant 45000000, platform 5000000');
  await mint(usdt, receiverOf(lost), 20n * M);
  eq('the dropped refund was not used up', await byOperator(lost, signedRefund), '0');
  await paid('paid, its network fee once', 'treasury 300000, buyer 19700000');

  // A freeze between the proof and the payment.
  const late = await prepared(50n * M);
  const stoppedRefund = refundSigned(late, { to: buyer, amount: 50n * M, gas: 300_000n });
  const waiting = await steps(operator, 0x57e1e101, late, stoppedRefund);
  await run(waiting, proofSent(late));
  await run(flight(stranger.address, escrow, await adminsBody(late, freeze(10n * M), [admin])));
  eq('a freeze meanwhile stops a refund', outcome(await run(waiting), receiverOf(late)), '632');
  await paid('no network fee either', '');
  await byAdmins(late, unfreeze(10n * M));
  eq('the same signature works after it', await byOperator(late, stoppedRefund), '0');
  await paid('paid', 'treasury 300000, buyer 49700000');
}

// ======================================================================================================================
section('forged messages');
{
  const t = await funded({}, 10n * M);
  await byAnyone(t, prepareWallet);
  const to = receiverOf(t);
  const before = await state(t);
  const notification = (queryId: bigint, amount: bigint, initiator: Address | null) => beginCell().storeUint(0x7362d09c, 32).storeUint(queryId, 64).storeCoins(amount).storeAddress(initiator).storeBit(false).endCell();
  const own = await walletOf(usdt, to);
  const forge = (from: Address, body: Cell) => chain.sendMessage({ info: { type: 'internal', ihrDisabled: true, bounce: true, bounced: false, src: from, dest: to, value: { coins: toNano('0.2') }, ihrFee: 0n, forwardFee: 0n, createdLt: 0n, createdAt: 0 }, body });
  // Leaves a release waiting: only the escrow's call and the receiver's transaction run.
  const call = beginCell().storeUint(0x57e1e201, 32).storeUint(9, 64).storeUint(1, 16).storeUint(1, 8).storeUint(CHAIN_ID, 32).storeAddress(operator.address).storeRef(t.cell).storeRef(cellOf(release(0, 10n * M))).endCell();
  const waiting = flight(escrow, to, call);
  await run(waiting, () => true);
  ok('a release waits', (await state(t)).waits);
  const query = 2n << 3n;
  await forge(stranger.address, notification(query, 10n * M, to));
  await forge(await walletOf(other, to), notification(query, 10n * M, to));
  await forge(own, notification(query, 10n * M, stranger.address));
  await forge(own, notification(query, 10n * M, null));
  await forge(own, notification(query - 8n, 10n * M, to));
  await forge(own, notification(query + 1n, 10n * M, to));
  ok('a notification from a stranger, another jetton, another initiator or with another number proves nothing', (await state(t)).waits && (await state(t)).seq === before.seq);
  const answer = (queryId: bigint, wallet: Address) => beginCell().storeUint(0xd1735400, 32).storeUint(queryId, 64).storeAddress(wallet).storeBit(false).endCell();
  await forge(usdt, answer(query + 5n, stranger.address));
  eq('the wallet is not changed by a late answer', (await chain.provider(to).get('jettonWallet', [])).stack.readAddress().toString(), own.toString());
  await run(waiting);
  await paid('the real proof pays', 'merchant 9000000, platform 1000000');

  const fresh = await funded({}, 10n * M);
  const at = receiverOf(fresh);
  await stranger.send({ to: escrow, value: VALUE, body: tonEscrowMessages.upgradeReceiver(fresh.typed!) });
  const start = beginCell().storeUint(0x57e1e201, 32).storeUint(9, 64).storeUint(1, 16).storeUint(1, 8).storeUint(CHAIN_ID, 32).storeAddress(operator.address).storeRef(fresh.cell).storeRef(cellOf(release(0, 10n * M))).endCell();
  const lookup = flight(escrow, at, start);
  await run(lookup, () => true);
  await stranger.send({ to: at, value: toNano('0.2'), body: answer((1n << 3n) | 5n, await walletOf(other, at)) });
  ok('an answer from somebody else is not the minter\'s', (await chain.provider(at).get('jettonWallet', [])).stack.readAddressOpt() === null);
  await run(lookup);
  eq('the minter\'s is', (await chain.provider(at).get('jettonWallet', [])).stack.readAddress().toString(), (await walletOf(usdt, at)).toString());
  await paid('and the release runs', 'merchant 9000000, platform 1000000');

  const silent = await funded({ minter: stranger.address }, 0n);
  await byAnyone(silent, prepareWallet);
  ok('a minter that does not answer only keeps its own receiver waiting', (await state(silent)).waits);
  const refusing = terms({ minter: await walletOf(usdt, merchant) });
  eq('a minter that refuses ends the operation', await byAnyone(refusing, prepareWallet), '634');
}

// ======================================================================================================================
section('refused transfers');
{
  const blockedMerchant = outBlocked[0]!;
  const stopped = await funded({ minter: blocking, merchant: blockedMerchant }, 100n * M);
  await got(blocking);
  eq('a notice for later', await byAnyone(stopped, giveNotice(100n * M)), '0');
  eq('the own wallet refuses the merchant\'s part', await byOperator(stopped, release(0, 10n * M, 100_000n)), '634');
  await paid('nobody is paid', '', blocking);
  eq('nothing left', JSON.stringify(Object.values(await state(stopped)).slice(0, 4).map(String)), '["0","0","0","0"]');
  eq('the next call is not held up', await byOperator(stopped, release(1, 10n * M)), '634');

  // A platform the own wallet refuses to send to.
  const blockedPlatform = outBlocked[0]!;
  const t = await funded({ minter: blocking, platform: blockedPlatform }, 100n * M);
  eq('the own wallet refuses the platform\'s part', await byOperator(t, release(0, 10n * M, 100_000n)), '0');
  await paid('the others are paid', 'merchant 8900000, treasury 100000', blocking);
  eq('the part stays owed', await owedTo(t, blockedPlatform), M);
  eq('a proof counts it as not free', await byOperator(t, release(1, 90n * M + 1n)), '634');
  eq('paying it while it is still refused', await byAnyone(t, payOwed(blockedPlatform)), '0');
  eq('it is owed again', await owedTo(t, blockedPlatform), M);
  eq('nothing is owed to a stranger', await byAnyone(t, payOwed(stranger.address)), '632');
  eq('another release', await byOperator(t, release(1, 10n * M)), '0');
  eq('adds to it', await owedTo(t, blockedPlatform), 2n * M);
  eq('the total too', (await state(t)).owed, 2n * M);
  eq('a notice leaves it out', await byAnyone(t, giveNotice(80n * M + 1n)), '634');
  eq('and takes the rest', await byAnyone(t, giveNotice(80n * M)), '0');

  const blockedPayer = outBlocked[1]!;
  const bound = await funded({ minter: blocking, mode: 1, refundTo: blockedPayer }, 10n * M);
  eq('a refund the own wallet refuses', await byOperator(bound, refundPayer(0, 10n * M, 300_000n)), '0');
  eq('stays owed to the payer', await owedTo(bound, blockedPayer), 9_700_000n);
  eq('the network fee is not', await owedTo(bound, treasury), 0n);
  // The payer's own wallet refuses: the money comes back without a word, the operator repeats the refund.
  const returned = await funded({ minter: blocking, mode: 1, refundTo: inBlocked }, 10n * M);
  await got(blocking);
  const treasuryHas = await jettons(blocking, treasury);
  eq('a refund the payer\'s wallet refuses', await byOperator(returned, refundPayer(0, 10n * M, 300_000n)), '0');
  eq('the money is back', await jettons(blocking, receiverOf(returned)), 9_700_000n);
  for (let round = 1; round < 6; round += 1) await byOperator(returned, refundPayer(round, 9_700_000n, 300_000n));
  eq('no second network fee', await byOperator(returned, refundPayer(1, 9_700_000n, 1n)), 'receiver 623');
  eq('repeated without it', await byOperator(returned, refundPayer(1, 9_700_000n)), '0');
  eq('nothing more left', await jettons(blocking, receiverOf(returned)), 9_700_000n);
  eq('the treasury has one fee', await jettons(blocking, treasury) - treasuryHas, 300_000n);
  await got(blocking);
  const neither = await funded({ minter: blocking, mode: 1, refundTo: blockedPayer, treasury: blockedPlatform }, 10n * M);
  eq('the own wallet refuses both parts', await byOperator(neither, refundPayer(0, 10n * M, 300_000n)), '0');
  ok('each is owed its own', await owedTo(neither, blockedPayer) === 9_700_000n && await owedTo(neither, blockedPlatform) === 300_000n);
  const poor = await funded({ minter: blocking, mode: 1, refundTo: buyer, treasury: blockedPayer }, 10n * M);
  await got(blocking);
  eq('a refund with a treasury that cannot be paid', await byOperator(poor, refundPayer(0, 10n * M, 300_000n)), '0');
  await paid('the payer has theirs', 'buyer 9700000', blocking);
  eq('the network fee is owed', await owedTo(poor, blockedPayer), 300_000n);

  // The merchant's wallet refuses: the part comes back without a word. No shares are charged, however often it is tried.
  const refusing = await funded({ minter: blocking, merchant: inBlocked }, 100n * M);
  await got(blocking);
  eq('a notice of it all', await byAnyone(refusing, giveNotice(100n * M)), '0');
  eq('the merchant\'s wallet refuses', await byOperator(refusing, release(0, 10n * M, 100_000n)), 'waits');
  eq('the next operation waits for the answer', await byOperator(refusing, release(1, M)), '630');
  const ownWallet = await walletOf(blocking, receiverOf(refusing));
  for (let number = 0n; number < 10n; number += 1n) {
    const proof = beginCell().storeUint(0x7362d09c, 32).storeUint(number << 3n, 64).storeCoins(10n * M).storeAddress(receiverOf(refusing)).storeBit(false).endCell();
    await chain.sendMessage({ info: { type: 'internal', ihrDisabled: true, bounce: true, bounced: false, src: ownWallet, dest: receiverOf(refusing), value: { coins: toNano('0.5') }, ihrFee: 0n, forwardFee: 0n, createdLt: 0n, createdAt: 0 }, body: proof });
  }
  ok('a second proof of the same operation pays nothing', (await state(refusing)).waits && (await state(refusing)).out === 10n * M && (await state(refusing)).seq === 1);
  later(10 * MINUTE);
  const round = async () => { for (let i = 0; i < 5; i += 1) { await byAnyone(refusing, giveNotice(100n * M)); later(HOLD + 2 * HOUR); await byAnyone(refusing, releaseNoticed); later(10 * MINUTE); } };
  await round();
  await paid('no shares in six attempts', '', blocking);
  eq('all the money is here', await jettons(blocking, receiverOf(refusing)), 100n * M);
  const taken = async (from: SandboxContract<TreasuryContract>, number: bigint) => from.send({ to: receiverOf(refusing), value: toNano('0.1'), body: beginCell().storeUint(0xd53276db, 32).storeUint(number, 64).endCell() });
  await byOperator(refusing, release((await state(refusing)).seq, 10n * M, 100_000n));
  for (let number = 0n; number < 200n; number += 1n) await taken(stranger, number);
  ok('a stranger does not answer for the merchant\'s wallet', (await state(refusing)).waits);
  await paid('and nobody is paid', '', blocking);
  later(10 * MINUTE);

  const now = chain.now!;
  chain.now = UNBLOCK;
  eq('after the block', await byAnyone(t, payOwed(blockedPlatform)), '0');
  eq('the whole debt is paid', await jettons(blocking, blockedPlatform), 2n * M);
  eq('once', await byAnyone(t, payOwed(blockedPlatform)), '632');
  eq('the stopped release by its old notice', await byAnyone(stopped, releaseNoticed), '0');
  eq('whole', await jettons(blocking, blockedMerchant), 2n * M + 89n * M);
  await got(blocking);
  eq('the refused one', await byOperator(refusing, release((await state(refusing)).seq, 100n * M)), '0');
  await paid('with the shares once', 'platform 10000000', blocking);
  eq('and the merchant', await jettons(blocking, inBlocked), 90n * M);
  eq('nothing is left', await jettons(blocking, receiverOf(refusing)), 0n);
  eq('the payer too', await byAnyone(bound, payOwed(blockedPayer)), '0');
  eq('all that was owed', await jettons(blocking, blockedPayer), 9_700_000n);
  ok('time goes on', chain.now! > now);
}

// ======================================================================================================================
section('other tokens and TON');
{
  const t = await funded({}, 10n * M);
  const to = receiverOf(t);
  await mint(other, to, 5n * M);
  eq('not before the own wallet is known', await byOperator(t, sendOther(await walletOf(other, to), 5n * M)), 'receiver 620');
  await byAnyone(t, prepareWallet);
  eq('never the terms\' own jetton', await byOperator(t, sendOther(await walletOf(usdt, to), M)), 'receiver 620');
  eq('another jetton', await byOperator(t, sendOther(await walletOf(other, to), 5n * M)), '0');
  await paid('whole to the merchant', 'merchant 5000000', other);
  eq('the same call again', await byOperator(t, sendOther(await walletOf(other, to), 5n * M)), '631');
  eq('no payer is bound', await byOperator(t, sendOther(await walletOf(other, to), M, true)), 'receiver 611');
  await payer.send({ to, value: toNano('3'), bounce: false });
  eq('TON held is the payer\'s', near(await tonHeld(t), '3'), true);
  const before = await tonOf(merchant);
  eq('a release does not spend it', await byOperator(t, release(1, 10n * M, 0n, 0n, true)), '0');
  eq('nor sweeps it when closing', near(await tonHeld(t), '3'), true);
  await got();
  eq('TON sent by mistake', await byOperator(t, sendOther(null, toNano('2.9'), false, 2)), '0');
  ok('whole to the merchant', near(await tonOf(merchant) - before, '2.9'));
  eq('not more than there is', await byOperator(t, sendOther(null, toNano('2.9'), false, 3)), '632');

  const bound = await funded({ mode: 1, refundTo: buyer }, M);
  await mint(other, receiverOf(bound), 4n * M);
  await byAnyone(bound, prepareWallet);
  eq('to the bound payer', await byOperator(bound, sendOther(await walletOf(other, receiverOf(bound)), 4n * M, true)), '0');
  await paid('whole', 'buyer 4000000', other);
}

// ======================================================================================================================
section('invoices in TON');
{
  const ton = async (who: Address, action: () => Promise<string>) => { const before = await tonOf(who); const code = await action(); return { code, got: await tonOf(who) - before }; };
  const t = terms({ minter: null, maxGas: toNano('0.1') });
  const to = receiverOf(t);
  await payer.send({ to, value: toNano('10'), bounce: false });
  const treasuryBefore = await tonOf(treasury); const platformBefore = await tonOf(platform);
  let result = await ton(merchant, () => byOperator(t, release(0, toNano('5'), toNano('0.05'), toNano('0.1'))));
  eq('release of 5', result.code, '0');
  ok('the merchant', near(result.got, '4.35'));
  ok('the treasury', near(await tonOf(treasury) - treasuryBefore, '0.15'));
  ok('the platform', near(await tonOf(platform) - platformBefore, '0.5'));
  const held = await tonHeld(t);
  ok('the rest is untouched', held > toNano('4.999') && held <= toNano('5'));
  eq('more than there is', await byOperator(t, release(1, toNano('5.1'))), '632');
  eq('its own TON is not another asset', await byOperator(t, sendOther(null, M, false, 1)), 'receiver 620');
  eq('notice', await byAnyone(t, giveNotice(0n)), '0');
  await payer.send({ to, value: toNano('2'), bounce: false });
  eq('freeze of 1', await byAdmins(t, freeze(toNano('1'))), '0');
  later(HOLD + HOUR);
  result = await ton(merchant, () => byAnyone(t, releaseNoticed));
  eq('the notice gives', result.code, '0');
  ok('what was there less the frozen, with the shares', result.got > toNano('3.55') && result.got <= toNano('3.56'));
  result = await ton(buyer, () => byOperator(t, refundSigned(t, { to: buyer, amount: toNano('1') })));
  eq('a signed refund', result.code, '0'); ok('paid', near(result.got, '1'));
  await byAdmins(t, releaseFrozen(toNano('1')));
  result = await ton(merchant, () => byAnyone(t, releaseCleared(toNano('1'))));
  eq('frozen TON released', result.code, '0'); ok('paid', near(result.got, '0.89'));

  const rent = terms({ minter: null });
  await payer.send({ to: receiverOf(rent), value: toNano('1'), bounce: false });
  await byAnyone(rent, giveNotice(0n));
  later(7 * DAY);
  result = await ton(merchant, () => byAnyone(rent, releaseNoticed));
  eq('a notice still releases when the storage fee took a little', result.code, '0');
  ok('less that fee', result.got > toNano('0.887') && result.got < toNano('0.89'));

  const once = terms({ minter: null, mode: 1, refundTo: buyer });
  await payer.send({ to: receiverOf(once), value: toNano('1'), bounce: false });
  eq('release and close', await byOperator(once, release(0, toNano('0.999'), 0n, 0n, true)), '0');
  eq('nothing stays', await tonOf(receiverOf(once)), 0n);
  await payer.send({ to: receiverOf(once), value: toNano('1'), bounce: false });
  result = await ton(buyer, () => byOperator(once, refundPayer(1, toNano('0.999'))));
  eq('a later payment goes back, the count kept', result.code, '0'); ok('paid', near(result.got, '0.999'));
  const less = terms({ minter: null, mode: 1, refundTo: buyer, refundGas: toNano('0.1') });
  await payer.send({ to: receiverOf(less), value: toNano('1'), bounce: false });
  eq('a network fee above the cap', await byOperator(less, refundPayer(0, toNano('0.999'), toNano('0.1') + 1n)), 'receiver 623');
  const treasuryHad = await tonOf(treasury);
  result = await ton(buyer, () => byOperator(less, refundPayer(0, toNano('0.999'), toNano('0.1'))));
  eq('a refund in TON', result.code, '0'); ok('less its network fee', near(result.got, '0.899'));
  ok('which the treasury has', near(await tonOf(treasury) - treasuryHad, '0.1'));
  const froze = terms({ minter: null });
  await payer.send({ to: receiverOf(froze), value: toNano('1'), bounce: false });
  await byAdmins(froze, freeze(toNano('0.005')));
  await byOperator(froze, release(0, toNano('0.994'), 0n, 0n, true));
  ok('close is ignored while something is frozen', await tonOf(receiverOf(froze)) > toNano('0.05'));
}

// ======================================================================================================================
section('close');
{
  const t = await funded({}, 10n * M);
  eq('release and close', await byOperator(t, release(0, 10n * M, 0n, 0n, true)), '0');
  eq('no TON stays', await tonOf(receiverOf(t)), 0n);
  await mint(usdt, receiverOf(t), M);
  later(30 * DAY);
  eq('a later payment is released by the next number', await byOperator(t, release(1, M)), '0');
  eq('not by the first', await byOperator(t, release(0, M)), '631');
  await got();
}

// ======================================================================================================================
section('admins, operator, owner');
const atEscrow = async (from: SandboxContract<TreasuryContract>, body: Cell, at = escrow) => exitAt(await from.send({ to: at, value: toNano('0.5'), body }), at, false);
const propose = async (list: TonAdminList, keys: Key[] | null, options: SignOptions = {}) =>
  tonEscrowMessages.proposeAdmins(list, keys && await signatures(keys, tonEscrowAdminActions.proposeAdmins(list), options));
const apply = (list: TonAdminList) => tonEscrowMessages.applyAdmins(list);
const cancel = async (keys: Key[] | null, options: SignOptions = {}) =>
  tonEscrowMessages.cancelAdmins(keys && await signatures(keys, tonEscrowAdminActions.cancelAdmins(hex256((await adminState(options.at)).pendingHash)), options));
const setOperator = async (to: Address | null, keys: Key[], options: SignOptions = {}) =>
  tonEscrowMessages.setOperator(to, await signatures(keys, tonEscrowAdminActions.setOperator(to), options));
const operatorNow = async (at = escrow) => (await chain.provider(at).get('escrowOperator', [])).stack.readAddressOpt()?.toString() ?? null;
const [a, b, c] = [passkey(), passkey(), passkey()];
const shared = await deployEscrow([a, b, c], 2);
{
  const t = await funded({}, 10n * M);
  const wrong = passkey();
  eq('refused: not an admin', await byAdmins(t, freeze(M), [wrong]), 'escrow 522');
  eq('refused: an old nonce', await byAdmins(t, freeze(M), [admin], { nonce: 0n }), 'escrow 523');
  eq('refused: a later nonce', await byAdmins(t, freeze(M), [admin], { nonce: (await adminState()).nonce + 1n }), 'escrow 523');
  eq('refused: expired', await byAdmins(t, freeze(M), [admin], { validUntil: chain.now! - 1 }), 'escrow 524');
  eq('refused: signed for another action', await byAdmins(t, freeze(M), [admin], { signed: freeze(M - 1n) }), 'escrow 523');
  eq('refused: for another network', await byAdmins(t, freeze(M), [admin], { chainId: 3 }), 'escrow 523');
  eq('refused: for another escrow', await byAdmins(t, freeze(M), [admin], { signedFor: usdt }), 'escrow 523');
  eq('refused: for an executors registry', await byAdmins(t, freeze(M), [admin], { domain: 0x57e1ad11 }), 'escrow 523');
  eq('refused: two signatures where one is asked', await byAdmins(t, freeze(M), [admin, admin]), 'escrow 529');
  eq('refused: too little TON for the receiver', await byAdmins(t, freeze(M), [admin], { value: toNano('0.2') }), 'escrow 608');
  const body = await adminsBody(t, freeze(M), [admin]);
  eq('the smallest accepted value is enough for a first call', outcome(await stranger.send({ to: escrow, value: toNano('0.25'), body }), receiverOf(t)), '0');
  eq('the same signature again', await atEscrow(stranger, body), 523);
  eq('once', (await state(t)).frozen, M);

  const s = terms({});
  const of = { at: shared };
  eq('2 of 3: one signature', await byAdmins(s, freeze(M), [a], of), 'escrow 529');
  eq('the same admin twice', await byAdmins(s, freeze(M), [a, a], of), 'escrow 530');
  eq('three', await byAdmins(s, freeze(M), [a, b, c], of), 'escrow 529');
  eq('one of them a stranger', await byAdmins(s, freeze(M), [a, wrong], of), 'escrow 522');
  eq('two different', await byAdmins(s, freeze(M), [c, a], of), '0');

  eq('the operator is renamed at once', await atEscrow(stranger, await setOperator(stranger.address, [admin])), 0);
  eq('the new one', await operatorNow(), stranger.address.toString());
  eq('a stranger does not stop the operator', await atEscrow(payer, tonEscrowMessages.disableOperator()), 642);
  eq('the operator stops itself', await atEscrow(stranger, tonEscrowMessages.disableOperator()), 0);
  eq('none', await operatorNow(), null);
  eq('nobody calls as the operator', await byOperator(t, release(0, M)), 'escrow 640');
  eq('a public call works without an operator', await byAnyone(t, giveNotice(M)), '0');
  eq('already stopped', await atEscrow(owner, tonEscrowMessages.disableOperator()), 643);
  eq('named again', await atEscrow(stranger, await setOperator(operator.address, [admin])), 0);
  eq('the owner stops it too', await atEscrow(owner, tonEscrowMessages.disableOperator()), 0);
  await atEscrow(stranger, await setOperator(operator.address, [admin]));
  eq('the owner does not name one', await atEscrow(owner, await setOperator(owner.address, [wrong])), 522);

  const list = adminList([a, b], 2);
  for (const [label, bad] of [['an empty list', adminList([], 1)], ['a threshold of 0', adminList([a], 0)], ['a threshold above the number', adminList([a], 2)], ['nine admins', adminList(Array.from({ length: 9 }, passkey), 1)]] as [string, TonAdminList][]) {
    eq(`refused: ${label}`, await atEscrow(stranger, await propose(bad, [admin])), 525);
  }
  eq('refused: the same admin twice in a list', await atEscrow(stranger, await propose(adminList([a, a], 2), [admin])), 525);
  eq('a stranger without signatures', await atEscrow(stranger, await propose(list, null)), 641);
  eq('the admins announce a list', await atEscrow(stranger, await propose(list, [admin])), 0);
  eq('early', await atEscrow(stranger, apply(list)), 644);
  later(DAY - 1);
  eq('a second before a day', await atEscrow(stranger, apply(list)), 644);
  eq('the admins cancel', await atEscrow(stranger, await cancel([admin])), 0);
  later(1);
  eq('nothing to apply', await atEscrow(stranger, apply(list)), 643);
  eq('nothing to cancel', await atEscrow(stranger, await cancel([admin])), 643);
  await atEscrow(stranger, await propose(list, [admin]));
  later(DAY + 7 * DAY + 1);
  eq('after its window', await atEscrow(stranger, apply(list)), 645);
  await atEscrow(stranger, await propose(list, [admin]));
  later(DAY);
  eq('another list', await atEscrow(stranger, apply(adminList([a, b], 1))), 526);
  eq('applied by anyone', await atEscrow(stranger, apply(list)), 0);
  eq('the earlier admin is out', await byAdmins(t, freeze(M), [admin]), 'escrow 522');
  eq('two are needed now', (await adminState()).threshold, 2);
  eq('they act', await byAdmins(t, freeze(M), [a, b]), '0');

  // The owner's list waits as long as an upgrade, and the admins do not stop it.
  const own = adminList([admin], 1);
  eq('the owner announces a list', await atEscrow(owner, await propose(own, null)), 0);
  eq('the admins do not cancel it', await atEscrow(stranger, await cancel([a, b])), 527);
  eq('nor replace it', await atEscrow(stranger, await propose(list, [a, b])), 527);
  later(8 * DAY - 1);
  eq('not due a second before 8 days', await atEscrow(stranger, apply(own)), 644);
  later(1);
  eq('due', await atEscrow(stranger, apply(own)), 0);
  await atEscrow(owner, await propose(list, null));
  eq('the owner cancels its own', await atEscrow(owner, await cancel(null)), 0);
  await atEscrow(owner, await propose(list, null));
  later(16 * DAY);
  eq('an owner\'s list past its window blocks nobody', await atEscrow(stranger, await propose(list, [admin])), 0);
  eq('the owner may stop the admins\' list', await atEscrow(owner, await cancel(null)), 0);

  const setOwner = tonEscrowMessages.setOwner(payer.address);
  eq('a stranger does not change the owner', await atEscrow(stranger, setOwner), 641);
  eq('the owner announces another', await atEscrow(owner, setOwner, shared), 0);
  later(8 * DAY - 1);
  eq('not yet', await atEscrow(payer, tonEscrowMessages.acceptOwner(), shared), 644);
  eq('the owner cancels it until then', await atEscrow(owner, tonEscrowMessages.cancelOwnerChange(), shared), 0);
  later(1);
  eq('gone', await atEscrow(payer, tonEscrowMessages.acceptOwner(), shared), 646);
  await atEscrow(owner, setOwner, shared);
  later(8 * DAY);
  eq('only the announced one', await atEscrow(stranger, tonEscrowMessages.acceptOwner(), shared), 646);
  eq('accepted', await atEscrow(payer, tonEscrowMessages.acceptOwner(), shared), 0);
  eq('the owner', (await chain.provider(shared).get('escrowOwner', [])).stack.readAddress().toString(), payer.address.toString());
}

// ======================================================================================================================
section('upgrade');
{
  const nextReceiver = await build('merchant_escrow_receiver.tolk', (path, source) => (path === 'merchant_escrow_receiver.tolk' ? `${source}\nget fun codeMark(): int {\n    return 2;\n}\n` : source));
  const nextEscrow = await build('merchant_escrow.tolk', (path, source) => (path === 'merchant_escrow.tolk' ? `${source}\nget fun codeMark(): int {\n    return 2;\n}\n` : source));
  const upgradeCell = (nonce: bigint, escrowPart: Cell | null, receiverPart: Cell | null): TonUpgrade => ({ nonce, escrowCode: escrowPart, receiverCode: receiverPart });
  const upgradeState = async () => { const stack = (await chain.provider(escrow).get('upgradeState', [])).stack; return { hash: stack.readBigNumber(), readyAt: stack.readNumber(), nonce: stack.readBigNumber(), version: stack.readNumber() }; };
  const proposeUpgrade = tonEscrowMessages.proposeUpgrade;
  const applyUpgrade = tonEscrowMessages.applyUpgrade;
  const cancelUpgrade = async (keys: Key[] | null) =>
    tonEscrowMessages.cancelUpgrade(keys && await signatures(keys, tonEscrowAdminActions.cancelUpgrade(hex256((await upgradeState()).hash))));
  const old = await funded({}, 10n * M);
  await byOperator(old, release(0, 4n * M)); await got();
  const unborn = terms({});
  const address = await getterAddress(unborn);

  const both = upgradeCell(0n, nextEscrow, nextReceiver);
  eq('a stranger does not announce', await atEscrow(stranger, proposeUpgrade(both)), 641);
  eq('a wrong number', await atEscrow(owner, proposeUpgrade(upgradeCell(1n, nextEscrow, null))), 648);
  eq('nothing to change', await atEscrow(owner, proposeUpgrade(upgradeCell(0n, null, null))), 648);
  eq('the owner announces', await atEscrow(owner, proposeUpgrade(both)), 0);
  eq('its hash is the package\'s', hex256((await upgradeState()).hash), toHex(tonUpgradeCell(both).hash()));
  eq('not a second one meanwhile', await atEscrow(owner, proposeUpgrade(upgradeCell(1n, nextEscrow, null))), 647);
  eq('early', await atEscrow(stranger, applyUpgrade(both)), 644);
  eq('a stranger does not cancel', await atEscrow(stranger, await cancelUpgrade(null)), 641);
  eq('the admins cancel', await atEscrow(stranger, await cancelUpgrade([admin])), 0);
  later(8 * DAY);
  eq('gone', await atEscrow(stranger, applyUpgrade(both)), 643);

  const second = upgradeCell(1n, nextEscrow, nextReceiver);
  await atEscrow(owner, proposeUpgrade(second));
  eq('the owner cancels too', await atEscrow(owner, await cancelUpgrade(null)), 0);

  // A stolen owner key: its upgrade and its admin list, both at once — the admins still cancel the upgrade in time.
  const third = upgradeCell(2n, nextEscrow, nextReceiver);
  await atEscrow(owner, await propose(adminList([passkey()], 1), null));
  await atEscrow(owner, proposeUpgrade(third));
  later(8 * DAY - 1);
  eq('a second before both are due the admins are still the admins', await atEscrow(stranger, await cancelUpgrade([admin])), 0);
  await atEscrow(owner, await cancel(null));

  const fourth = upgradeCell(3n, nextEscrow, nextReceiver);
  await atEscrow(owner, proposeUpgrade(fourth));
  later(15 * DAY + 1);
  eq('after its window', await atEscrow(stranger, applyUpgrade(fourth)), 645);
  const fifth = upgradeCell(4n, nextEscrow, nextReceiver);
  eq('a new one replaces an expired one', await atEscrow(owner, proposeUpgrade(fifth)), 0);
  later(8 * DAY - 1);
  eq('a second before 8 days', await atEscrow(stranger, applyUpgrade(fifth)), 644);
  later(1);
  eq('another code', await atEscrow(stranger, applyUpgrade(upgradeCell(4n, nextEscrow, receiverCode))), 648);
  eq('applied by anyone', await atEscrow(stranger, applyUpgrade(fifth)), 0);
  eq('the escrow runs the new code', (await chain.provider(escrow).get('codeMark', [])).stack.readNumber(), 2);
  eq('its state is kept', (await adminState()).threshold, 1);
  eq('the addresses do not change', await getterAddress(unborn), address);
  eq('a receiver on the earlier code refuses', await byOperator(old, release(1, M), { withCode: false }), 'receiver 607');
  eq('a call with the code upgrades it', await byOperator(old, release(1, M), { withCode: true }), '0');
  await paid('and pays', 'merchant 900000, platform 100000');
  const after = await state(old);
  ok('its state is kept too', after.version === 2 && after.out === 5n * M && after.seq === 2);
  eq('the new code runs', (await chain.provider(receiverOf(old)).get('codeMark', [])).stack.readNumber(), 2);
  eq('the code again changes nothing', await byOperator(old, release(2, M), { withCode: true }), '0');
  await mint(usdt, receiverOf(unborn), M);
  eq('a new receiver starts on the current code', await byOperator(unborn, release(0, M)), '0');
  eq('it runs', (await chain.provider(receiverOf(unborn)).get('codeMark', [])).stack.readNumber(), 2);
  await got();
}

// ======================================================================================================================
section('costs');
{
  const spent = async (who: SandboxContract<TreasuryContract>, action: () => Promise<unknown>) => { const before = await who.getBalance(); await action(); return Number(before - await who.getBalance()) / 1e9; };
  const t = await funded({}, 100n * M);
  const kept = await tonOf(escrow);
  const first = await spent(operator, () => byOperator(t, release(0, M)));
  const next = await spent(operator, () => byOperator(t, release(1, M)));
  const notice = await spent(stranger, () => byAnyone(t, giveNotice(98n * M)));
  const result = await send(operator, 0x57e1e101, t, release(2, M));
  const gas = Math.max(...result.transactions.filter((tx) => tx.inMessage?.info.dest?.toString() === receiverOf(t).toString()).map((tx) => Number((tx.description as { computePhase: { gasUsed?: bigint } }).computePhase.gasUsed ?? 0n)));
  console.log(`   first release ${first.toFixed(4)} TON, next ${next.toFixed(4)}, notice ${notice.toFixed(4)}; the receiver's largest gas ${gas}`);
  ok('the next release costs less than 0.12 TON', next < 0.12);
  ok('the notice takes no money but its fees', notice < 0.06);
  const lost = kept - await tonOf(escrow);
  ok('the escrow still has its own TON', kept > toNano('0.9'));
  ok(`the escrow pays for none of it (${lost} nanoton)`, lost <= 0n);
}

// ======================================================================================================================
section('limits of strangers and admins');
{
  // A frozen receiver that does not know its wallets yet: an absurd notice does not occupy it.
  const t = await funded({}, 100n * M);
  eq('a freeze first of all', await byAdmins(t, freeze(1n)), '0');
  for (const amount of [(1n << 120n) - 1n, (1n << 100n) + 1n]) eq('an absurd notice ends at once', await byAnyone(t, giveNotice(amount)), '632');
  eq('the largest one too', await byAnyone(t, giveNotice(1n << 100n)), '634');
  eq('and the operator pays', await byOperator(t, release(0, 50n * M)), '0');
  eq('an absurd freeze', await byAdmins(t, freeze((1n << 100n))), 'receiver 622');
  eq('an empty freeze', await byAdmins(t, freeze(0n)), 'receiver 622');

  // A freeze that came after the money had left.
  const late = await funded({ mode: 1, refundTo: buyer }, 100n * M);
  await byAnyone(late, giveNotice(100n * M));
  await byOperator(late, release(0, 100n * M));
  eq('a late freeze', await byAdmins(late, freeze(100n * M)), '0');
  eq('cleared by mistake', await byAdmins(late, releaseFrozen(60n * M)), '0');
  eq('not more than is frozen', await byAdmins(late, unfreeze(100n * M + 1n)), 'receiver 621');
  eq('only the admins', await byOperator(late, unfreeze(M)), 'receiver 606');
  eq('taken back', await byAdmins(late, unfreeze(100n * M)), '0');
  const back = await state(late);
  ok('as if it had not been', back.out === 100n * M && back.frozen === 0n && back.cleared === 0n);
  await mint(usdt, receiverOf(late), 100n * M);
  eq('the next payment is not released as cleared', await byAnyone(late, releaseCleared(100n * M)), '632');
  later(HOLD + 2 * HOUR);
  eq('nor by the old notice', await byAnyone(late, releaseNoticed), '633');
  eq('it can be refunded', await byOperator(late, refundPayer(1, 100n * M)), '0');

  // The payers' TON never fills the storage reserve.
  const ton = terms({ minter: null });
  await payer.send({ to: receiverOf(ton), value: toNano('1'), bounce: false });
  eq('a call with 0.1 TON, the code included', await byAnyone(ton, releaseNoticed, { value: toNano('0.1') }), 'receiver 608');
  eq('a call that pays for itself', await byAnyone(ton, releaseNoticed, { value: toNano('0.2') }), '633');
  for (const value of ['0.05', '0.09']) eq(`then one with ${value}`, await byAnyone(ton, releaseNoticed, { value: toNano(value) }), 'receiver 608');
  ok('the payer\'s TON is whole', near(await tonHeld(ton), '1'));
  eq('and is released', await byOperator(ton, release(0, toNano('0.999'))), '0');

  // Admin lists.
  const list = (keys: Key[], n: number) => tonEscrowMessages.proposeAdmins(adminList(keys, n), null);
  const [a, b, c] = [passkey(), passkey(), passkey()];
  const at = await deployEscrow([a, b, c], 2);
  eq('one Passkey under two y', await atEscrow(owner, list([a, { ...a, y: a.y + 2n }], 2), at), 525);
  eq('the mirrored key', await atEscrow(owner, list([a, b, { ...a, y: a.y ^ 1n }], 2), at), 525);
  const one = await setOperator(stranger.address, [a], { at, validUntil: chain.now! + 30 * DAY });
  eq('one signature of two', await atEscrow(stranger, one, at), 529);
  eq('a list with a lower threshold', await atEscrow(owner, list([a], 1), at), 0);
  later(8 * DAY);
  eq('applies', await atEscrow(stranger, apply(adminList([a], 1)), at), 0);
  eq('the earlier signature is void', await atEscrow(stranger, one, at), 523);
}

// ======================================================================================================================
section('random sequences');
{
  // A model of the money: every unit that came is either with a recipient, owed, frozen or free; nothing leaves without
  // the operator's, the merchant's or the notice's right. The receiver's own numbers must agree with it at every step.
  const runs = Number(process.env.FUZZ_RUNS ?? 12);
  const stepsPerRun = Number(process.env.FUZZ_STEPS ?? 25);
  let seed = Number(process.env.FUZZ_SEED ?? 20261214);
  const random = (limit: number) => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return Math.floor((seed / 2 ** 32) * limit); };
  const part = (limit: bigint) => (limit <= 0n ? 0n : (limit * BigInt(1 + random(1100))) / 1000n);
  const counts: Record<string, number> = {};
  let bad: string | null = null;
  for (let run = 0; run < runs && bad === null; run += 1) {
    const bound = random(3) === 0;
    const jetton = random(2) === 0 ? usdt : alwaysBlocking;
    const shop = jetton.equals(alwaysBlocking) ? outBlocked[0]! : platform; // the platform, owed its parts under the blocking jetton
    const t = terms({ minter: jetton, platform: shop, welsentBps: random(201), platformBps: 1 + random(5000), maxGas: 10_000n, refundGas: BigInt(random(2_000_000)), ...(bound ? { mode: 1, refundTo: buyer } : {}) });
    const to = receiverOf(t);
    const bps = BigInt(t.input.welsentBps);
    let arrived = 0n; let out = 0n; let frozen = 0n; let cleared = 0n; let seq = 0;
    const notices: { at: number; total: bigint }[] = [];
    const start = { shop: await jettons(jetton, shop), treasury: await jettons(jetton, treasury), merchant: await jettons(jetton, merchant), buyer: await jettons(jetton, buyer) };
    const want = { shop: 0n, treasury: 0n, merchant: 0n, buyer: 0n };
    const split = (amount: bigint, fee: bigint) => {
      const share = (amount * BigInt(t.input.platformBps)) / 10_000n;
      want.shop += share; want.treasury += fee; want.merchant += amount - share - fee;
    };
    for (let step = 0; step < stepsPerRun && bad === null; step += 1) {
      const free = arrived > out ? arrived - out : 0n;
      const kind = random(11);
      let name: string; let code: string; let expected: string;
      if (kind <= 1) {
        const amount = BigInt(1 + random(50_000_000));
        await mint(jetton, to, amount); arrived += amount; name = 'pay'; code = expected = '0';
      } else if (kind === 2) {
        const amount = random(8) === 0 ? free + 1n : part(free); const fee = (amount * bps) / 10_000n;
        name = 'release'; code = await byOperator(t, release(seq, amount, fee));
        expected = amount === 0n ? '632' : amount > free ? '634' : '0';
        if (expected === '0') { out += amount; seq += 1; split(amount, fee); }
      } else if (kind === 3) {
        const amount = part(free); const most = amount / 5n < t.input.refundGas ? amount / 5n : t.input.refundGas;
        const gas = random(6) === 0 ? most + 1n : random(2) === 0 ? most : 0n;
        name = 'refund'; code = await byOperator(t, refundSigned(t, { to: buyer, amount, gas }));
        expected = gas > most ? 'receiver 623' : amount === 0n ? '632' : amount > free ? '634' : '0';
        if (expected === '0') { out += amount; seq += 1; want.buyer += amount - gas; want.treasury += gas; }
      } else if (kind <= 5) {
        const amount = random(3) === 0 ? part(free) : free;
        name = 'notice'; code = await byAnyone(t, giveNotice(amount));
        const total = out + amount; const last = notices.at(-1);
        expected = amount === 0n ? '632' : amount > free ? '634' : last && last.total >= total ? '635' : '0';
        if (expected === '0') notices.push({ at: (Math.floor(chain.now! / HOUR) + 1) * HOUR + HOLD, total });
      } else if (kind === 6) {
        name = 'noticed'; code = await byAnyone(t, releaseNoticed);
        const due = notices.filter((notice) => notice.at <= chain.now!).at(-1);
        // Two notices of one hour are one: the later total, the same time.
        const covered = due ? due.total - out : 0n; const amount = covered < free ? covered : free;
        expected = covered <= 0n ? '633' : amount <= 0n ? '634' : '0';
        if (code === '632' && amount <= 0n) expected = '632';
        if (amount > 0n && covered > free) {
          // Money frozen after the notice: the proof asks for what the notice covers and fails.
          expected = code;
          if (code === '0') bad = `run ${run} step ${step}: released more than is free`;
        } else if (expected === '0') {
          out += amount; seq += 1;
          if (bound) want.buyer += amount; else split(amount, (amount * bps) / 10_000n);
        }
      } else if (kind === 7) {
        const amount = random(5) === 0 ? free + BigInt(random(5_000_000)) : part(free / 4n);
        name = 'freeze'; code = await byAdmins(t, freeze(amount)); expected = amount === 0n ? 'receiver 622' : '0';
        frozen += amount; out += amount;
      } else if (kind === 8) {
        const amount = part(frozen - cleared);
        if (amount > 0n && amount <= frozen - cleared) { await byAdmins(t, releaseFrozen(amount)); cleared += amount; }
        name = 'cleared'; code = await byAnyone(t, releaseCleared(cleared)); expected = cleared === 0n ? '632' : cleared > arrived - out + frozen ? '634' : '0';
        if (expected === '0') { split(cleared, (cleared * bps) / 10_000n); frozen -= cleared; cleared = 0n; seq += 1; }
      } else if (kind === 9) {
        const amount = part(frozen);
        name = 'unfreeze'; code = await byAdmins(t, unfreeze(amount)); expected = amount === 0n || amount > frozen ? 'receiver 621' : '0';
        if (expected === '0') { frozen -= amount; out -= amount; if (cleared > frozen) cleared = frozen; }
      } else {
        later(random(5 * DAY)); name = 'wait'; code = expected = '0';
      }
      counts[`${name} ${code}`] = (counts[`${name} ${code}`] ?? 0) + 1;
      if (bad === null && code !== expected) bad = `run ${run} step ${step}: ${name} gave ${code}, want ${expected}`;
      if (bad !== null || seq === 0 && out === 0n && notices.length === 0) continue;
      const real = await state(t);
      const owed = await owedTo(t, shop);
      const balance = await jettons(jetton, to);
      const moved = { shop: await jettons(jetton, shop) - start.shop, treasury: await jettons(jetton, treasury) - start.treasury, merchant: await jettons(jetton, merchant) - start.merchant, buyer: await jettons(jetton, buyer) - start.buyer };
      if (real.out !== out || real.frozen !== frozen || real.cleared !== cleared || real.seq !== seq || real.waits || real.owed !== owed) bad = `run ${run} step ${step}: ${name}: the receiver's numbers differ`;
      else if (balance !== arrived - out + frozen + owed) bad = `run ${run} step ${step}: ${name}: the balance is ${balance}, want ${arrived - out + frozen + owed}`;
      else if (moved.shop + owed !== want.shop || moved.treasury !== want.treasury || moved.merchant !== want.merchant || moved.buyer !== want.buyer) bad = `run ${run} step ${step}: ${name}: the recipients differ`;
    }
  }
  ok(bad ?? `${runs} sequences of ${stepsPerRun} steps agree with the model (${Object.entries(counts).map(([name, count]) => `${name}: ${count}`).join(', ')})`, bad === null);
}

// ======================================================================================================================
section('messages in any order');
{
  // Messages of different pairs of accounts are delivered in any order, those of one pair in the order they were sent; time
  // runs meanwhile, past the 10-minute limit too. An observer sees only the transfers and the arrivals.
  let seed = Number(process.env.ORDER_SEED ?? 1); const RUNS = Number(process.env.ORDER_RUNS ?? 10); const STEPS = Number(process.env.ORDER_STEPS ?? 60);
  const forged = new Set<Message>();
  const rnd = (n: number) => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return Math.floor((seed / 2 ** 32) * n); };
  const part = (x: bigint) => (x <= 0n ? 1n : (x * BigInt(1 + rnd(1000))) / 1000n + 1n);
  const key = (m: Message) => `${m.info.src}>${m.info.dest}`;
  const stats: Record<string, number> = {};
  let bad = 0;
  for (let run = 0; run < RUNS; run += 1) {
    const bound = rnd(3) === 0;
    const t = terms({ minter: usdt, welsentBps: rnd(201), platformBps: 1 + rnd(5000), maxGas: 1_000_000n, refundGas: 700_000n, ...(bound ? { mode: 1, refundTo: buyer } : {}) });
    const to = receiverOf(t); const own = await walletOf(usdt, to); const answering = await walletOf(usdt, merchant);
    const tag = (o: object) => ({ run, ...o });
    const fail = (why: string, o: object = {}) => { bad += 1; console.log('BAD', why, JSON.stringify(tag(o), (_, v) => (typeof v === 'bigint' ? v.toString() : v))); };
    if (rnd(2)) await byAnyone(t, prepareWallet); else await byAnyone(t, releaseNoticed);
    const start = new Map<string, bigint>();
    const who = { merchant, treasury, platform, buyer } as Record<string, Address>;
    for (const [n, a] of Object.entries(who)) start.set(n, await jettons(usdt, a));
    let queue: Message[] = []; let open: { total: bigint; merchant: bigint } | null = null;
    const arrivals: { at: number; amount: bigint }[] = []; let left = 0n; let frozenTotal = 0n; let frozen = 0n; let over = false;
    const refunds = new Map<string, number>(); const sentRefunds: { action: TonReceiverAction | Cell; amount: bigint }[] = [];
    const releasesBySeq = new Map<number, number>();
    let seqSeen = 0; let balance = 0n;
    const push = (from: Address, body: Cell, value = toNano('0.7')) => queue.push({ info: { type: 'internal', ihrDisabled: true, bounce: true, bounced: false, src: from, dest: escrow, value: { coins: value }, ihrFee: 0n, forwardFee: 0n, createdLt: 0n, createdAt: 0 }, body });
    const call = (op: number, action: TonReceiverAction | Cell) => callBody(op, t, action, rnd(6) === 0);
    const deliver = async () => {
      const pairs = [...new Set(queue.map(key))]; if (!pairs.length) return false;
      if (rnd(40) === 0) later(rnd(900));
      const pick = pairs[rnd(pairs.length)]!; const i = queue.findIndex((m) => key(m) === pick); const m = queue.splice(i, 1)[0]!;
      const dest = m.info.dest as Address; const atReceiver = dest.equals(to);
      const before = atReceiver ? await state(t) : null;
      const tx = await (await chain.getContract(dest)).receiveMessage(m);
      const outs = [...tx.outMessages.values()].filter((x) => x.info.type === 'internal'); queue.push(...outs);
      if (!atReceiver) return true;
      const d = tx.description as any;
      if (d.computePhase?.type === 'vm' && d.computePhase.exitCode !== 0 && !m.info.bounced) stats[`throw ${d.computePhase.exitCode}`] = (stats[`throw ${d.computePhase.exitCode}`] ?? 0) + 1;
      if (d.actionPhase && !d.actionPhase.success) fail('action phase', { code: d.actionPhase.resultCode });
      const after = await state(t);
      // What this transaction told the own jetton wallet to do.
      let paid = 0n; const legs: Record<string, bigint> = {};
      for (const x of outs) {
        const s = x.body.beginParse(); if (!(x.info.dest as Address).equals(own) || s.remainingBits < 96 || s.loadUint(32) !== 0x0f8a7ea5) continue;
        const q = s.loadUintBig(64); const amount = s.loadCoins(); const r = s.loadAddress();
        if (r.equals(to)) { if ((q & 7n) !== 0n) fail('self leg'); continue; }
        const name = Object.entries(who).find(([, a]) => a.equals(r))?.[0];
        if (!name) { fail('E1: stranger paid', { r: r.toString() }); continue; }
        legs[name] = (legs[name] ?? 0n) + amount; paid += amount;
      }
      const froze = (() => { const s = m.body.beginParse(); if (m.info.bounced || s.remainingBits < 32 || s.loadUint(32) !== 0x57e1e201 || d.computePhase.exitCode !== 0) return 0n; const a = m.body.refs[1]!.beginParse(); return a.loadUint(32) === 0x57e1e30a ? a.loadCoins() : 0n; })();
      const moved = after.out - before!.out - froze;
      // A release in two steps: the merchant's part, later both shares; what `out` or `frozen` moved by is the whole.
      if (paid > 0n && !legs.buyer && !legs.merchant) {
        if (!open) fail('shares without a merchant part', legs); else {
          const share = open.total * BigInt(t.input.platformBps) / 10000n;
          if ((legs.platform ?? 0n) !== share || (legs.treasury ?? 0n) !== open.total - share - open.merchant) fail('E3 shares', { ...legs, ...open });
          if (after.seq !== before!.seq || after.out !== before!.out) fail('shares move the books');
          if (forged.has(m)) fail('shares on a forged answer');
          open = null; stats.sharesPaid = (stats.sharesPaid ?? 0) + 1;
        }
      } else if (paid === 0n && moved < 0n) {
        // Expired without an answer: the shares never left.
        if (!open || -moved !== open.total - open.merchant) fail('out fell', { by: -moved, open }); else { left -= open.total - open.merchant; open = null; stats.expiredShares = (stats.expiredShares ?? 0) + 1; }
      } else if (paid > 0n) {
        const cleared = before!.frozen > after.frozen; const outDelta = after.out - before!.out; const total = cleared ? before!.frozen - after.frozen : legs.merchant ? outDelta : paid;
        if (legs.merchant) { if (Object.keys(legs).length !== 1) fail('shares together with the merchant', legs); if (open) fail('two open releases', { ...open }); open = total > legs.merchant ? { total, merchant: legs.merchant } : null; }
        if (after.seq !== before!.seq + 1) fail('seq', { before: before!.seq, after: after.seq });
        if (legs.buyer) { if (legs.merchant || legs.platform) fail('refund with shares', legs); const most = paid / 5n < 700_000n ? paid / 5n : 700_000n; if ((legs.treasury ?? 0n) > (pendingNoticed.has(waitingId) ? 0n : most)) fail('network fee of a refund', { ...legs, most }); if (legs.treasury) stats.refundGas = (stats.refundGas ?? 0) + 1; } else {
          const share = total * BigInt(t.input.platformBps) / 10000n; const cap = total * BigInt(t.input.welsentBps) / 10000n;
          if (total - legs.merchant! - share > cap + (total / 5n < 1_000_000n ? total / 5n : 1_000_000n)) fail('E3 treasury', { ...legs, cap, total });
        }
        if (cleared) { frozen -= total; } else {
          left += total;
          const msg = m as any; void msg;
          stats[lastKind(after.out - before!.out)] = (stats[lastKind(0n)] ?? 0) + 1;
        }
        const arrived = arrivals.reduce((s, a) => s + a.amount, 0n);
        if (left + frozenTotal > arrived && !over) fail('more left than arrived', { left, frozenTotal, arrived });
        if (!over && arrived - left - (frozenTotal - frozen) < frozen) fail('E6 frozen touched');
        if (pendingNoticed.has(waitingId)) { const old = arrivals.filter((a) => a.at <= chain.now! - HOLD).reduce((s, a) => s + a.amount, 0n); if (!cleared && left + frozenTotal > old && !over) fail('E5 too early', { left, frozenTotal, old }); stats.noticedPaid = (stats.noticedPaid ?? 0) + 1; }
        if (cleared && !over && frozen < 0n) fail('cleared more than frozen');
      }
      // Which operation waits now: the call delivered here.
      const s = m.body.beginParse();
      if (!m.info.bounced && s.remainingBits >= 32) {
        const op = s.loadUint(32);
        if (op === 0x57e1e201 && d.computePhase.exitCode === 0) {
          const act = m.body.refs[1]!.beginParse().loadUint(32);
          if (outs.some((x) => (x.info.dest as Address).equals(own) )) { waitingId += 1; if (act === 0x57e1e306) pendingNoticed.add(waitingId); }
          if (act === 0x57e1e30a) { const a = m.body.refs[1]!.beginParse().skip(32).loadCoins(); frozen += a; frozenTotal += a; const arrived = arrivals.reduce((x, y) => x + y.amount, 0n); if (left + frozenTotal > arrived) over = true; stats.freeze = (stats.freeze ?? 0) + 1; }
        }
      }
      return true;
    };
    let waitingId = 0; const pendingNoticed = new Set<number>(); const lastKind = (_: bigint) => 'paid';
    const drain = async () => { let n = 0; while (await deliver()) if (++n > 5000) { fail('endless'); break; } };
    for (let step = 0; step < STEPS; step += 1) {
      const arrived = arrivals.reduce((s, a) => s + a.amount, 0n); const free = arrived - left - frozenTotal; const seq = (await state(t)).seq;
      const k = rnd(15);
      if (k <= 1) { const a = BigInt(1 + rnd(50_000_000)); await mint(usdt, to, a); arrivals.push({ at: chain.now!, amount: a }); }
      else if (k <= 3) { const a = rnd(3) ? (free > 0n ? free : 1n) : part(free); const b = call(0x57e1e101, release(seq, a, a * BigInt(t.input.welsentBps) / 10000n, a / 5n < 1_000_000n ? a / 5n : 1_000_000n, rnd(5) === 0)); for (let i = 0; i <= rnd(3); i += 1) push(operator.address, b); }
      else if (k === 4) { const a = part(free); const c = refundSigned(t, { to: buyer, amount: a, gas: rnd(2) ? (a / 5n < 700_000n ? a / 5n : 700_000n) : 0n, validUntil: chain.now! + HOUR * 5 }); sentRefunds.push({ action: c, amount: a }); push(operator.address, call(0x57e1e101, c)); if (rnd(2)) push(operator.address, call(0x57e1e101, c)); }
      else if (k === 5 && sentRefunds.length) push(operator.address, call(0x57e1e101, sentRefunds[rnd(sentRefunds.length)]!.action));
      else if (k <= 7) push(stranger.address, call(0x57e1e102, giveNotice(rnd(2) ? (free > 0n ? free : 1n) : part(free))));
      else if (k <= 9) push(payer.address, call(0x57e1e102, releaseNoticed));
      else if (k === 10) { const a = rnd(6) ? part(free / 3n) : part(free - 1n); const act = freeze(a); push(stranger.address, await adminsBody(t, act, [admin])); }
      else if (k === 11) { const s = await state(t); if (s.frozen > s.cleared) { const act = releaseFrozen((s.frozen - s.cleared + 1n) / 2n); push(stranger.address, await adminsBody(t, act, [admin])); } push(stranger.address, call(0x57e1e102, releaseCleared(part((await state(t)).cleared)))); }
      else if (k === 12) later([rnd(1200), rnd(1200), rnd(3 * DAY), HOLD + HOUR][rnd(4)]!);
      else if (k === 13) push(operator.address, call(0x57e1e101, bound ? ((a) => refundPayer(seq, a, rnd(2) ? a / 50n : 0n))(part(free)) : sendOther(own, M, false, seq)));
      else push(stranger.address, tonEscrowMessages.upgradeReceiver(t.typed!));
      if (rnd(2)) {
        // Answers about other transfers from the merchant's wallet, and any from a stranger.
        const real = rnd(2) === 0; const number = BigInt(rnd(STEPS * 2)) * 8n + (real ? [0n, 2n, 3n, 4n, 6n][rnd(5)]! : 1n);
        const m: Message = { info: { type: 'internal', ihrDisabled: true, bounce: false, bounced: false, src: real ? answering : stranger.address, dest: to, value: { coins: toNano('0.05') }, ihrFee: 0n, forwardFee: 0n, createdLt: 0n, createdAt: 0 }, body: beginCell().storeUint(0xd53276db, 32).storeUint(number, 64).endCell() };
        forged.add(m); queue.push(m);
      }
      const n = rnd(7); for (let i = 0; i < n; i += 1) await deliver();
      if (rnd(8) === 0) await drain();
    }
    await drain();
    const gone: Record<string, bigint> = {}; let sum = 0n;
    for (const [n, a] of Object.entries(who)) { gone[n] = await jettons(usdt, a) - start.get(n)!; sum += gone[n]!; }
    balance = await jettons(usdt, to); const arrived = arrivals.reduce((s, a) => s + a.amount, 0n); const s = await state(t);
    if (sum + balance !== arrived) fail('conservation', { sum, balance, arrived });
    if (s.refundGas > 700_000n) fail('network fees of the operator\'s refunds', { taken: s.refundGas });
    if (s.out !== left + frozenTotal || s.frozen !== frozen || s.owed !== 0n) fail('books', { out: s.out, left, frozenTotal, frozen, f: s.frozen });
    if (!over && balance !== arrived - s.out + s.frozen) fail('balance', { balance });
    // Liveness: whatever is free can be released at the end.
    later(700); const free = balance - s.frozen;
    if (free > 0n) { push(operator.address, call(0x57e1e101, release(s.seq, free))); await drain(); if ((await state(t)).seq !== s.seq + 1) fail('stuck', { free }); }
    stats.over = (stats.over ?? 0) + (over ? 1 : 0);
  }
  ok(`${RUNS} runs of ${STEPS} steps, ${bad} violations ${JSON.stringify(stats)}`, bad === 0);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
