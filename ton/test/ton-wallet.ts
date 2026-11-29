// Test-side encodings of ton/welsent_wallet.tolk: the wallet's initial state and address, the mandate item leaf and the
// root digest a Passkey signs, and the messages the executor sends. Every encoding must match the contract byte for byte
// (sandbox tests: wallet.test.ts); the published encodings are in `signing/`.
import { createHash } from 'node:crypto';
import { Address, beginCell, Builder, Cell, contractAddress, Dictionary, type DictionaryValue } from '@ton/core';
import { concatHex, keccak256, toHex, type Hex } from 'viem';

export const ITEM_TYPEHASH = keccak256(toHex('TonMandateItem(uint256 chainId,bytes32 wallet,bytes32 token,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)'));
export const ROOT_TYPEHASH = keccak256(toHex('TonRootOperation(uint256 chainId,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)'));
export const OP_EXECUTE_MANDATE = 0x57e1c001;
export const OP_EXECUTE_ROOT = 0x57e1c002;

export interface P256Point { x: bigint; y: bigint }

const word = (value: bigint | number): Hex => `0x${BigInt(value).toString(16).padStart(64, '0')}`;
const accountId = (address: Address): Hex => {
  if (address.workChain !== 0) throw new Error('Only basechain addresses');
  return `0x${address.hash.toString('hex')}`;
};

const p256KeyValue: DictionaryValue<P256Point> = {
  serialize: (key, builder) => { builder.storeUint(key.x, 256).storeUint(key.y, 256); },
  parse: (slice) => ({ x: slice.loadUintBig(256), y: slice.loadUintBig(256) }),
};

export const keyId = (key: P256Point) => BigInt(keccak256(concatHex([word(key.x), word(key.y)])));

/** The wallet's initial data (WalletStorage): its root key is the only signer; nothing used yet; the treasury in the settings. */
export function walletData(input: { index: bigint; chainId: number; executor: Address; root: P256Point; treasury?: Address }): Cell {
  const signers = Dictionary.empty(Dictionary.Keys.BigUint(256), p256KeyValue);
  signers.set(keyId(input.root), input.root);
  const root = beginCell().storeUint(input.root.x, 256).storeUint(input.root.y, 256);
  if (input.treasury) {
    const settings = beginCell().storeAddress(input.treasury).storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool()));
    root.storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Uint(48))).storeMaybeRef(settings.endCell());
  }
  return beginCell()
    .storeUint(input.index, 256)
    .storeUint(input.chainId, 32)
    .storeAddress(input.executor)
    .storeUint(0, 64)
    .storeRef(root)
    .storeDict(signers)
    .storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Uint(48)))
    .endCell();
}

/** The wallet's address: the hash of its initial state (known before it exists). */
export function walletAddress(code: Cell, data: Cell): Address {
  return contractAddress(0, { code, data });
}

/** One payout. `jettonWallet` — this wallet's jetton wallet of the token (null — TON). */
export interface TonMandateItem {
  jettonWallet: Address | null;
  recipient: Address;
  amount: bigint;
  feeRecipient: Address;
  feeAmount: bigint;
  validUntil: number;
  itemId: Hex;
}

export function tonItemLeaf(chainId: number, wallet: Address, item: TonMandateItem): Hex {
  return keccak256(concatHex([
    ITEM_TYPEHASH, word(chainId), accountId(wallet), item.jettonWallet ? accountId(item.jettonWallet) : word(0), accountId(item.recipient),
    word(item.amount), accountId(item.feeRecipient), word(item.feeAmount), word(item.validUntil), item.itemId,
  ]));
}

/** A WebAuthn assertion (the authenticator's DER signature) as the contract takes it. */
export interface TonWebAuthn { authenticatorData: Buffer; clientDataJSON: Buffer; signatureDer: Buffer }

const CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"';

/** r ‖ s from DER (any S: TVM's check accepts both). */
function rawSignature(der: Buffer): Buffer {
  let offset = 3;
  const rLength = der[offset]!; offset += 1;
  const r = BigInt(`0x${der.subarray(offset, offset + rLength).toString('hex')}`); offset += rLength + 1;
  const sLength = der[offset]!; offset += 1;
  const s = BigInt(`0x${der.subarray(offset, offset + sLength).toString('hex')}`);
  return Buffer.from(r.toString(16).padStart(64, '0') + s.toString(16).padStart(64, '0'), 'hex');
}

/** The assertion cell: r ‖ s, authenticatorData, and clientDataJSON after the challenge (the contract rebuilds the rest). */
export function webAuthnCell(webAuthn: TonWebAuthn): Cell {
  const json = webAuthn.clientDataJSON.toString('utf8');
  if (!json.startsWith(CLIENT_DATA_PREFIX)) throw new Error('clientDataJSON does not start with the WebAuthn type and challenge');
  const rest = Buffer.from(json.slice(CLIENT_DATA_PREFIX.length + 43), 'utf8');
  if (rest.length > 254) throw new Error('clientDataJSON is too long');
  const head = rest.subarray(0, 127);
  const tail = rest.subarray(127);
  const restCell = beginCell().storeBuffer(head);
  if (tail.length > 0) restCell.storeRef(beginCell().storeBuffer(tail));
  return beginCell()
    .storeBuffer(rawSignature(webAuthn.signatureDer))
    .storeRef(beginCell().storeBuffer(webAuthn.authenticatorData))
    .storeRef(restCell)
    .endCell();
}

function proofDict(proof: Hex[]) {
  const dict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.BigUint(256));
  proof.forEach((sibling, index) => dict.set(index, BigInt(sibling)));
  return dict;
}

const keyCell = (key: P256Point) => beginCell().storeUint(key.x, 256).storeUint(key.y, 256).endCell();

/** The executor's ExecuteMandate body for one item with its proof and the signer's assertion. */
export function executeMandateBody(input: { item: TonMandateItem; proof: Hex[]; signer: P256Point; webAuthn: TonWebAuthn; queryId?: bigint }): Cell {
  const { item } = input;
  const itemCell = beginCell()
    .storeAddress(item.jettonWallet)
    .storeAddress(item.recipient)
    .storeCoins(item.amount)
    .storeUint(item.validUntil, 48)
    .storeUint(BigInt(item.itemId), 256)
    .storeRef(beginCell().storeAddress(item.feeRecipient).storeCoins(item.feeAmount))
    .endCell();
  return beginCell()
    .storeUint(OP_EXECUTE_MANDATE, 32)
    .storeUint(input.queryId ?? 0n, 64)
    .storeRef(itemCell)
    .storeDict(proofDict(input.proof))
    .storeRef(keyCell(input.signer))
    .storeRef(webAuthnCell(input.webAuthn))
    .endCell();
}

export type TonRootAction =
  | { kind: 'AddSigner' | 'RemoveSigner' | 'SetRootKey'; key: P256Point }
  | { kind: 'SetExecutor'; executor: Address }
  | { kind: 'SetCode'; code: Cell };

const ACTION_PREFIX = { AddSigner: 1, RemoveSigner: 2, SetRootKey: 3, SetExecutor: 4, SetCode: 5 } as const;

function actionCell(action: TonRootAction): Cell {
  const builder: Builder = beginCell().storeUint(ACTION_PREFIX[action.kind], 8);
  if (action.kind === 'SetExecutor') builder.storeAddress(action.executor);
  else if (action.kind === 'SetCode') builder.storeRef(action.code);
  else builder.storeUint(action.key.x, 256).storeUint(action.key.y, 256);
  return builder.endCell();
}

function actionsDict(actions: TonRootAction[]) {
  const dict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  actions.forEach((action, index) => dict.set(index, actionCell(action)));
  return dict;
}

/** `keccak256(ROOT_TYPEHASH ‖ chainId ‖ wallet ‖ nonce ‖ validUntil ‖ cell hash of the actions dictionary)`. */
export function tonRootDigest(chainId: number, wallet: Address, nonce: bigint, validUntil: number, actions: TonRootAction[]): Hex {
  const dictCell = beginCell().storeDictDirect(actionsDict(actions)).endCell();
  return keccak256(concatHex([ROOT_TYPEHASH, word(chainId), accountId(wallet), word(nonce), word(validUntil), `0x${dictCell.hash().toString('hex')}`]));
}

export function executeRootBody(input: { actions: TonRootAction[]; validUntil: number; proof: Hex[]; webAuthn: TonWebAuthn; queryId?: bigint }): Cell {
  return beginCell()
    .storeUint(OP_EXECUTE_ROOT, 32)
    .storeUint(input.queryId ?? 0n, 64)
    .storeDict(actionsDict(input.actions))
    .storeUint(input.validUntil, 48)
    .storeDict(proofDict(input.proof))
    .storeRef(webAuthnCell(input.webAuthn))
    .endCell();
}

export const sha256 = (data: Buffer) => createHash('sha256').update(data).digest();
