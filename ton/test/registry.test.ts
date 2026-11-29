// welsent_registry.tolk with welsent_wallet.tolk in the sandbox emulator: Welsent's cold key proposes a code hash with
// its version, approved a delay later; a wallet created with the registry in its settings takes a SetCode of exactly
// that code of a higher version at once, under the owner's signature, through the registry — and in no other way.
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { Address, beginCell, Cell, toNano, TupleBuilder } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import type { Hex } from 'viem';
import { compile, compileWalletVersion } from './compile.ts';
import { sha256, type TonWebAuthn } from './ton-wallet.ts';
import {
  executeRootBody, registryCancelBody, registryData, registryForwardBody, registryProposeBody, tonRootDigest, walletData, type TonRootAction,
} from '@welsent/signing/ton';
import { Address as WalletAddress, Cell as WalletCell, contractAddress } from '@ton/core';

let failed = 0;
const ok = (label: string, value: unknown) => { if (!value) failed += 1; console.log(`${value ? '✅' : '❌'} ${label}`); };
const CHAIN_ID = 3;
const DAY = 86400;
const toWallet = (cell: Cell) => WalletCell.fromBoc(cell.toBoc())[0]!;
const toSandbox = (cell: { toBoc(): Buffer }) => Cell.fromBoc(cell.toBoc())[0]!;
const addressOf = (address: { toRawString(): string }) => WalletAddress.parse(address.toRawString());

const walletCode = Cell.fromBase64((await compile('welsent_wallet.tolk')).codeBoc64);
const registryCode = Cell.fromBase64((await compile('welsent_registry.tolk')).codeBoc64);
// A move goes only to a higher version — the next one is this code as version 15 (the current VERSION is 14).
const newCode = Cell.fromBase64((await compileWalletVersion(15)).codeBoc64);
const newHash = BigInt(`0x${newCode.hash().toString('hex')}`);
const oldCode = Cell.fromBase64((await compile('v7_welsent_wallet.tolk')).codeBoc64);
const oldHash = BigInt(`0x${oldCode.hash().toString('hex')}`);

const blockchain = await Blockchain.create();
blockchain.now = Math.floor(Date.now() / 1000);
const cold = await blockchain.treasury('cold');
const relayer = await blockchain.treasury('relayer');
const executor = await blockchain.treasury('executor');
const treasury = await blockchain.treasury('treasury');

function passkey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  return { privateKey, point: { x: BigInt(`0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`), y: BigInt(`0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`) } };
}
function assertion(privateKey: KeyObject, challenge: Hex): TonWebAuthn {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin: 'https://wallet.welsent.com', crossOrigin: false }));
  const authenticatorData = Buffer.concat([sha256(Buffer.from('app.welsent.com')), Buffer.from([0x05, 0, 0, 0, 9])]);
  return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey) };
}

// The registry: Welsent's cold key, a one-day delay.
const registryInit = { code: registryCode, data: toSandbox(registryData(addressOf(cold.address), DAY)) };
const registryAddress = contractAddress(0, { code: toWallet(registryInit.code), data: toWallet(registryInit.data) });
const registrySandbox = Address.parse(registryAddress.toRawString());
await cold.send({ to: registrySandbox, value: toNano('1'), init: registryInit, bounce: false });

// A wallet created with the registry in its settings.
const owner = passkey();
const data = toSandbox(walletData({ index: 1n, chainId: CHAIN_ID, executor: addressOf(executor.address), root: owner.point, treasury: addressOf(treasury.address), registry: registryAddress }));
const walletAddress = contractAddress(0, { code: toWallet(walletCode), data: toWallet(data) });
const wallet = Address.parse(walletAddress.toRawString());
await relayer.send({ to: wallet, value: toNano('1'), init: { code: walletCode, data }, bounce: false });
const version = async () => (await blockchain.provider(wallet).get('version', [])).stack.readNumber();
ok(`a wallet of the latest code with the registry (version ${await version()})`, (await version()) === 14);

let nonce = 0n;
const upgrade: TonRootAction[] = [{ kind: 'SetCode', code: toWallet(newCode) }];
const signedRoot = (actions: TonRootAction[], key = owner) => {
  const until = blockchain.now! + 600;
  return executeRootBody({ actions, validUntil: until, proof: [], webAuthn: assertion(key.privateKey, tonRootDigest(CHAIN_ID, walletAddress, nonce, until, actions)) });
};
/** The exit code of `to`'s transaction for a message `from` sends. */
async function exitAt(from: typeof relayer, to: Address, body: Cell, at = to) {
  const result = await from.send({ to, value: toNano('0.3'), body });
  const tx = result.transactions.find((candidate) => candidate.inMessage?.info.dest?.toString() === at.toString());
  const phase = (tx?.description as { computePhase?: { type: string; exitCode?: number } } | undefined)?.computePhase;
  return phase?.type === 'vm' ? phase.exitCode : -1;
}
const forward = (actions = upgrade, codeHash = newHash) =>
  exitAt(relayer, registrySandbox, toSandbox(registryForwardBody({ wallet: walletAddress, codeHash, root: signedRoot(actions) })));
const forwardToWallet = (actions = upgrade, codeHash = newHash) =>
  exitAt(relayer, registrySandbox, toSandbox(registryForwardBody({ wallet: walletAddress, codeHash, root: signedRoot(actions) })), wallet);
const approvedAt = async () => {
  const args = new TupleBuilder();
  args.writeNumber(newHash);
  return (await blockchain.provider(registrySandbox).get('approvedAt', args.build())).stack.readNumber();
};

ok('a SetCode under a signature alone waits the delay (420)', (await exitAt(relayer, wallet, toSandbox(signedRoot(upgrade)))) === 420);
ok('the registry forwards no code it has not approved (602)', (await forward()) === 602);
ok('only the owner proposes (600)', (await exitAt(relayer, registrySandbox, toSandbox(registryProposeBody(newHash, 15)))) === 600);
ok('the cold key proposes it with its version', (await exitAt(cold, registrySandbox, toSandbox(registryProposeBody(newHash, 15)))) === 0 && (await approvedAt()) === blockchain.now! + DAY);
// An older code (v7, ton/legacy/) approved too: the wallet never moves back to it at once.
ok('… and an older one', (await exitAt(cold, registrySandbox, toSandbox(registryProposeBody(oldHash, 7)))) === 0);
blockchain.now! += DAY - 60;
ok('not before its delay (602)', (await forward()) === 602);
blockchain.now! += 60;

// Anything but the owner's signed lone SetCode of exactly the approved code is refused by the wallet.
ok('another Passkey\'s signature refused (403)', (await exitAt(relayer, registrySandbox,
  toSandbox(registryForwardBody({ wallet: walletAddress, codeHash: newHash, root: signedRoot(upgrade, passkey()) })), wallet)) === 403);
const otherCode = toWallet(Cell.fromBase64((await compile('v6_welsent_wallet.tolk')).codeBoc64));
ok('another code under the approved hash refused (420)', (await forwardToWallet([{ kind: 'SetCode', code: otherCode }])) === 420);
ok('anything carried along refused (420)', (await forwardToWallet([...upgrade, { kind: 'RemoveRecoveryKeys' } as TonRootAction])) === 420);
// What a fake "registry" would send the wallet directly (ExecuteApprovedUpgrade).
const fakeApproval = beginCell().storeUint(0x57e1c006, 32).storeUint(0, 64).storeUint(newHash, 256).storeRef(toSandbox(signedRoot(upgrade))).endCell();
ok('only the wallet\'s registry may claim an approval (431)', (await exitAt(relayer, wallet, fakeApproval)) === 431);
{
  // A wallet created without a registry takes no approval at all (431).
  const plain = toSandbox(walletData({ index: 2n, chainId: CHAIN_ID, executor: addressOf(executor.address), root: owner.point, treasury: addressOf(treasury.address) }));
  const plainAddress = Address.parse(contractAddress(0, { code: toWallet(walletCode), data: toWallet(plain) }).toRawString());
  await relayer.send({ to: plainAddress, value: toNano('1'), init: { code: walletCode, data: plain }, bounce: false });
  ok('a wallet without a registry takes no approval (431)', (await exitAt(relayer, plainAddress, fakeApproval)) === 431);
}
ok('still the same version', (await version()) === 14);
ok('an approved older version is no move at once (420)', (await forwardToWallet([{ kind: 'SetCode', code: toWallet(oldCode) }], oldHash)) === 420 && (await version()) === 14);

ok('through the registry the owner\'s SetCode of a newer version applies at once', (await forwardToWallet()) === 0 && (await version()) === 15);

// A cancelled (revoked) version is forwarded no more.
ok('the cold key revokes it', (await exitAt(cold, registrySandbox, toSandbox(registryCancelBody(newHash)))) === 0 && (await approvedAt()) === 0);
ok('… and the registry forwards it no more (602)', (await forward()) === 602);

console.log(failed === 0 ? 'all passed' : `${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
