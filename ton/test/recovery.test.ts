// Recovery of WelsentWallet on the v2 code (ton/legacy/) in the sandbox emulator (@ton/sandbox ≥ 0.45):
//   npx tsx recovery.test.ts
// A wallet on the v1 code gets the v2 code by SetCode and keeps its data; 1-of-1 recovery: started by an approval,
// refused before 24 hours, executed after — the new Passkey is the only root key and signer; 2-of-3 with the EVM scope:
// one key, a stranger or the same key twice do not start it, two keys do; the root key cancels (only the v2 code allows
// it: the current code refuses CancelRecovery, see recovery-v11.test.ts); the challenge is the EVM RecoveryModule's; a
// wallet created on the v2 code works. Encodings: `signing/` (@welsent/signing/ton).
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, Cell, toNano, TupleBuilder } from '@ton/core';
// The `signing/` encoders may run on their own @ton/core: cells and addresses cross between the two by their serialization.
import { Address as WalletAddress, Cell as WalletCell } from '@ton/core';
const toWallet = { cell: (cell: Cell) => WalletCell.fromBoc(cell.toBoc())[0]!, address: (address: Address) => WalletAddress.parse(address.toRawString()) };
const toSandbox = { cell: (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!, address: (address: { toRawString(): string }) => Address.parse(address.toRawString()) };
import { Blockchain, type SandboxContract, type TreasuryContract } from '@ton/sandbox';
import { keccak256, toHex, type Hex } from 'viem';
import { compile } from './compile.ts';
import {
  executeRecoveryBody, executeRootBody, initiateRecoveryBody, sha256, tonRecoveryChallenge, tonRootDigest, walletAddress, walletData,
  type P256Point, type TonRecoveryRequest, type TonRootAction, type TonWebAuthn,
} from '@welsent/signing/ton';
import { recoveryChallenge } from '@welsent/signing/recovery';

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const CHAIN_ID = 3;
const word = (value: bigint) => `0x${value.toString(16).padStart(64, '0')}` as Hex;

const v1Code = Cell.fromBase64((await compile('v1_welsent_wallet.tolk')).codeBoc64);
const v2Code = Cell.fromBase64((await compile('v2_welsent_wallet.tolk')).codeBoc64);
const blockchain = await Blockchain.create();
const executor = await blockchain.treasury('executor');
const anyone = await blockchain.treasury('anyone');

function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const point: P256Point = { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) };
  return { privateKey, point };
}
function assert(privateKey: KeyObject, challenge: Hex): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin: 'https://app.welsent.com', crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('app.welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

function walletOf(code: Cell, owner: P256Point, index: bigint) {
  const walletSide = walletData({ index, chainId: CHAIN_ID, executor: toWallet.address(executor.address), root: owner });
  const walletSideAddress = walletAddress(toWallet.cell(code), walletSide);
  const data = toSandbox.cell(walletSide);
  const address = toSandbox.address(walletSideAddress);
  const get = async (method: string, args: Array<bigint> = []) => {
    const tuple = new TupleBuilder();
    for (const arg of args) tuple.writeNumber(arg);
    return (await blockchain.provider(address).get(method, tuple.build())).stack;
  };
  async function send(from: SandboxContract<TreasuryContract>, body: { toBoc(): Buffer }, deploy = false) {
    const result = await from.send({ to: address, value: toNano('0.2'), body: toSandbox.cell(body), ...(deploy ? { init: { code, data } } : {}) });
    const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === address.toString());
    const description = tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined;
    return description?.computePhase?.type === 'vm' ? description.computePhase.exitCode : -1;
  }
  let nonce = 0n;
  async function root(key: { privateKey: KeyObject }, actions: TonRootAction[], deploy = false) {
    const validUntil = Math.floor(blockchain.now ?? Date.now() / 1000) + 600;
    const digest = tonRootDigest(CHAIN_ID, walletSideAddress, nonce, validUntil, actions);
    const exit = await send(anyone, executeRootBody({ actions, validUntil, proof: [], webAuthn: assert(key.privateKey, digest) }), deploy);
    if (exit === 0) nonce += 1n;
    return exit;
  }
  return { address: walletSideAddress, get, send, root };
}

const isSigner = async (wallet: ReturnType<typeof walletOf>, key: P256Point) => (await wallet.get('isSigner', [key.x, key.y])).readBoolean();
const recoveryState = async (wallet: ReturnType<typeof walletOf>) => {
  const stack = await wallet.get('recoveryState');
  return { threshold: stack.readNumber(), scopeModule: stack.readBigNumber(), scopeAccount: stack.readBigNumber(), requestId: stack.readBigNumber(), readyAt: stack.readNumber() };
};
const request = (id: string, newOwner: P256Point, now: number): TonRecoveryRequest => ({
  requestId: keccak256(toHex(id)), newX: word(newOwner.x), newY: word(newOwner.y), authenticatorIdHash: keccak256(toHex(`credential-${id}`)), validUntil: now + 7 * 86400,
});
const approve = (key: ReturnType<typeof passkey>, scope: { module: bigint; account: bigint } | null, address: WalletAddress, req: TonRecoveryRequest) =>
  ({ key: key.point, webAuthn: assert(key.privateKey, tonRecoveryChallenge(scope, address, req)) });

blockchain.now = Math.floor(Date.now() / 1000);
const owner = passkey();
const employee = passkey();

// 1. A wallet on the v1 code (deployed by its first root operation) gets the v2 code by SetCode; its data and signers stay.
const wallet = walletOf(v1Code, owner.point, 11n);
ok(`v1 deployed by a root operation adding a signer (exit ${await wallet.root(owner, [{ kind: 'AddSigner', key: employee.point }], true)})`, await isSigner(wallet, employee.point));
ok(`SetCode → v2 (exit ${await wallet.root(owner, [{ kind: 'SetCode', code: toWallet.cell(v2Code) }])})`, (await wallet.get('version')).readNumber() === 2);
ok('the v1 data reads in v2: signers kept, nonce 2, no recovery keys',
  (await isSigner(wallet, employee.point)) && (await wallet.get('rootNonce')).readNumber() === 2 && (await recoveryState(wallet)).threshold === 0);

// 2. 1 of 1, no scope (no EVM account): the approval is over the wallet's own challenge.
const recoveryA = passkey();
ok(`recovery key set (exit ${await wallet.root(owner, [{ kind: 'SetRecoveryKeys', threshold: 1, keys: [recoveryA.point], scopeModule: 0n, scopeAccount: 0n }])})`,
  (await wallet.get('isRecoveryKey', [recoveryA.point.x, recoveryA.point.y])).readBoolean());
const newOwner = passkey();
const first = request('one', newOwner.point, blockchain.now);
const stranger = passkey();
ok(`a stranger's approval does not start it (exit ${await wallet.send(anyone, initiateRecoveryBody(first, [approve(stranger, null, wallet.address, first)]))} = 414)`,
  (await recoveryState(wallet)).readyAt === 0);
ok(`the recovery key starts it (exit ${await wallet.send(anyone, initiateRecoveryBody(first, [approve(recoveryA, null, wallet.address, first)]))})`,
  (await recoveryState(wallet)).readyAt === blockchain.now + 86400);
const again = await wallet.send(anyone, initiateRecoveryBody(first, [approve(recoveryA, null, wallet.address, first)]));
ok(`the same request again refused (exit ${again} = 413)`, again === 413);
ok(`execute before 24 hours refused (exit ${await wallet.send(anyone, executeRecoveryBody())} = 416)`, (await recoveryState(wallet)).readyAt !== 0);
blockchain.now += 86400;
ok(`execute after 24 hours (exit ${await wallet.send(anyone, executeRecoveryBody())})`, (await recoveryState(wallet)).readyAt === 0);
const rootKey = (await wallet.get('rootKey'));
ok('the new Passkey is the root key and the only signer',
  rootKey.readBigNumber() === newOwner.point.x && (await isSigner(wallet, newOwner.point)) && !(await isSigner(wallet, owner.point)) && !(await isSigner(wallet, employee.point)));
ok(`the old root key is refused (exit ${await wallet.root(owner, [{ kind: 'AddSigner', key: owner.point }])} = 403)`, !(await isSigner(wallet, owner.point)));
ok(`the new one signs root operations (exit ${await wallet.root(newOwner, [{ kind: 'AddSigner', key: employee.point }])})`, await isSigner(wallet, employee.point));

// 3. 2 of 3 scoped to the owner's EVM smart account and its RecoveryModule: one approval per key covers every network.
const [keyA, keyB, keyC] = [passkey(), passkey(), passkey()];
const scope = { module: BigInt('0xd30aA8185d73Bdf1F6030f7c05E9643e408fB95b'), account: BigInt('0x1111111111111111111111111111111111111111') };
ok(`2-of-3 keys with the EVM scope (exit ${await wallet.root(newOwner, [{ kind: 'SetRecoveryKeys', threshold: 2, keys: [keyA.point, keyB.point, keyC.point], scopeModule: scope.module, scopeAccount: scope.account }])})`,
  (await recoveryState(wallet)).threshold === 2);
const second = request('two', owner.point, blockchain.now);
const evm = recoveryChallenge(word(scope.module).replace(/^0x0{24}/, '0x') as Hex, word(scope.account).replace(/^0x0{24}/, '0x') as Hex,
  { requestId: second.requestId, newX: second.newX, newY: second.newY, authenticatorIdHash: second.authenticatorIdHash, validUntil: second.validUntil });
ok('the TON challenge is the EVM RecoveryModule challenge byte for byte', tonRecoveryChallenge(scope, wallet.address, second) === evm);
await wallet.send(anyone, initiateRecoveryBody(second, [approve(keyA, scope, wallet.address, second)]));
ok('one key is not enough', (await recoveryState(wallet)).readyAt === 0);
await wallet.send(anyone, initiateRecoveryBody(second, [approve(keyA, scope, wallet.address, second), approve(keyA, scope, wallet.address, second)]));
ok('the same key twice counts once', (await recoveryState(wallet)).readyAt === 0);
await wallet.send(anyone, initiateRecoveryBody(second, [approve(keyA, scope, wallet.address, second), approve(stranger, scope, wallet.address, second)]));
ok('a key and a stranger are not enough', (await recoveryState(wallet)).readyAt === 0);
await wallet.send(anyone, initiateRecoveryBody(second, [approve(keyC, scope, wallet.address, second), approve(keyA, scope, wallet.address, second)]));
ok('two distinct keys start it', (await recoveryState(wallet)).readyAt === blockchain.now + 86400);

// 4. The root key cancels it during the timelock (the v2 code; the current code refuses this).
ok(`the owner cancels (exit ${await wallet.root(newOwner, [{ kind: 'CancelRecovery' }])})`, (await recoveryState(wallet)).readyAt === 0);
blockchain.now += 86400;
ok(`nothing to execute after the cancel (exit ${await wallet.send(anyone, executeRecoveryBody())} = 415)`, await isSigner(wallet, newOwner.point));
ok(`keys removed (exit ${await wallet.root(newOwner, [{ kind: 'RemoveRecoveryKeys' }])})`, (await recoveryState(wallet)).threshold === 0);

// 5. A wallet created on the v2 code: deployed by its first root operation, recovery keys right away.
const born = walletOf(v2Code, owner.point, 12n);
ok(`v2 wallet deployed with recovery keys in its first root operation (exit ${await born.root(owner, [{ kind: 'SetRecoveryKeys', threshold: 1, keys: [recoveryA.point], scopeModule: 0n, scopeAccount: 0n }], true)})`,
  (await born.get('version')).readNumber() === 2 && (await recoveryState(born)).threshold === 1);

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
