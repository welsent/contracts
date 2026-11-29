import { Buffer } from 'buffer';
import {
  concatHex, encodeAbiParameters, encodeFunctionData, getContractAddress, keccak256, pad, parseAbiParameters, toFunctionSelector, toHex,
  type Hex,
} from 'viem';

/**
 * Off-chain side of `WelsentMandateValidator` (src/WelsentMandateValidator.sol; SECURITY-CRITICAL):
 * item leaves, the Merkle root a Passkey signs, and the UserOperation signature the module verifies.
 * Every encoding here must match the contract byte for byte (checked against its view functions).
 */

export const MANDATE_DOMAIN = keccak256(toHex('Welsent.Mandate.v1'));
export const EXECUTOR_TYPEHASH = keccak256(toHex(
  'MandateExecution(uint256 chainId,address module,address account,uint256 nonce,bytes32 callDataHash)',
));
export const ITEM_TYPEHASH = keccak256(toHex(
  'MandateItem(uint256 chainId,address module,address account,address token,address recipient,uint256 amount,address feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)',
));
export const EXECUTE_SELECTOR: Hex = '0xe9ae5c53';
export const SINGLE_CALL: Hex = `0x${'00'.repeat(32)}`;
export const BATCH_CALL: Hex = `0x01${'00'.repeat(31)}`;
export const ZERO_ADDRESS: Hex = '0x0000000000000000000000000000000000000000';
const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;

/** One payout. `token` = zero address for the native coin; `feeAmount` 0 = no fee leg. */
export interface MandateItem {
  token: Hex;
  recipient: Hex;
  amount: bigint;
  feeRecipient: Hex;
  feeAmount: bigint;
  validUntil: number;
  itemId: Hex;
}

/** Where an item lives: the leaf binds the chain, the module and the account. */
export interface MandateScope {
  chainId: number;
  module: Hex;
  account: Hex;
}

export function itemLeaf(scope: MandateScope, item: MandateItem): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, address, address, address, address, uint256, address, uint256, uint48, bytes32'),
    [ITEM_TYPEHASH, BigInt(scope.chainId), scope.module, scope.account, item.token, item.recipient, item.amount,
      item.feeRecipient, item.feeAmount, item.validUntil, item.itemId],
  ));
}

function hashPair(a: Hex, b: Hex): Hex {
  return BigInt(a) < BigInt(b) ? keccak256(concatHex([a, b])) : keccak256(concatHex([b, a]));
}

/** Sorted-pair Merkle tree (the contract's `_processProof`): root and a proof per leaf, in input order. */
export function merkleTree(leaves: Hex[]): { root: Hex; proofs: Hex[][] } {
  if (leaves.length === 0) throw new Error('A mandate needs at least one item');
  const proofs: Hex[][] = leaves.map(() => []);
  let level = leaves.map((hash, index) => ({ hash, members: [index] }));
  while (level.length > 1) {
    const next: typeof level = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1];
      if (!right) { next.push(left); continue; } // odd node is promoted unchanged
      for (const member of left.members) proofs[member]!.push(right.hash);
      for (const member of right.members) proofs[member]!.push(left.hash);
      next.push({ hash: hashPair(left.hash, right.hash), members: [...left.members, ...right.members] });
    }
    level = next;
  }
  return { root: level[0]!.hash, proofs };
}

/** The WebAuthn challenge the signer's Passkey signs (32 bytes). */
export function mandateChallenge(root: Hex): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, bytes32'), [MANDATE_DOMAIN, root]));
}

function leg(token: Hex, to: Hex, amount: bigint) {
  if (BigInt(token) === 0n) return { target: to, value: amount, callData: '0x' as Hex };
  return {
    target: token,
    value: 0n,
    callData: encodeFunctionData({
      abi: [{ type: 'function', name: 'transfer', stateMutability: 'nonpayable', inputs: [{ type: 'address' }, { type: 'uint256' }], outputs: [{ type: 'bool' }] }],
      functionName: 'transfer',
      args: [to, amount],
    }),
  };
}

/** Kernel `execute` in DELEGATECALL mode — the only mode a mandate operation runs. */
export const DELEGATE_CALL: Hex = `0xff${'00'.repeat(31)}`;
/** Bytes of a packed item (`packedItem`): token 20 | recipient 20 | amount 16 | feeAmount 16 | validUntil 6 | itemId 32. */
export const PACKED_ITEM_BYTES = 110;

/**
 * The item as `WelsentMandatePayer.payItems` (EVM v6) and `WelsentWallet.executeMandates` (TRON v8) read it: no ABI padding;
 * the fee recipient is not carried — the contracts put the treasury (none without a fee) into the leaf.
 */
export function packedItem(item: MandateItem): Hex {
  if (item.amount >= 1n << 128n || item.feeAmount >= 1n << 128n) throw new Error('A mandate amount is at most 128 bits');
  return concatHex([
    item.token, item.recipient, pad(toHex(item.amount), { size: 16 }), pad(toHex(item.feeAmount), { size: 16 }),
    pad(toHex(item.validUntil), { size: 6 }), item.itemId,
  ]).toLowerCase() as Hex;
}

/** The payer (`WelsentMandatePayer`) `WelsentMandateValidator` deploys in its constructor (its first CREATE: nonce 1). */
export function mandatePayerOf(mandateValidator: Hex): Hex {
  return getContractAddress({ from: mandateValidator, nonce: 1n });
}

/**
 * The only `callData` the module accepts for a set of items: Kernel `execute` (DELEGATECALL) of the payer's
 * `payItems(treasury, count ‖ items)`. The same bytes as the contract's `expectedCallData(treasury, items)`.
 */
export function expectedCallData(payer: Hex, treasury: Hex, items: MandateItem[]): Hex {
  if (items.length === 0 || items.length > 255) throw new Error('A mandate operation carries 1 to 255 items');
  const packed = concatHex([pad(toHex(items.length), { size: 1 }), ...items.map(packedItem)]);
  const payItems = encodeFunctionData({
    abi: [{ type: 'function', name: 'payItems', stateMutability: 'nonpayable', inputs: [{ type: 'address' }, { type: 'bytes' }], outputs: [] }],
    functionName: 'payItems',
    args: [treasury, packed],
  });
  // Lower-case hex: the same bytes as the contract's, comparable as strings.
  return concatHex([EXECUTE_SELECTOR, encodeAbiParameters(parseAbiParameters('bytes32, bytes'), [DELEGATE_CALL, concatHex([payer, payItems])])]).toLowerCase() as Hex;
}

/** A Passkey's WebAuthn assertion over a mandate challenge, as the module verifies it. */
export interface MandateWebAuthn {
  authenticatorData: Hex;
  clientDataJSON: string;
  /** DER signature from the authenticator. */
  signatureDer: Hex;
}

/** r/s of a DER ECDSA signature, `s` normalised to the lower half (the module rejects malleable signatures). */
export function p256RS(der: Hex): { r: Hex; s: Hex } {
  const bytes = Buffer.from(der.slice(2), 'hex');
  if (bytes[0] !== 0x30) throw new Error('Not a DER signature');
  let offset = 2;
  const integer = () => {
    if (bytes[offset] !== 0x02) throw new Error('Not a DER signature');
    const length = bytes[offset + 1]!;
    const value = bytes.subarray(offset + 2, offset + 2 + length);
    offset += 2 + length;
    return BigInt(`0x${value.toString('hex') || '0'}`);
  };
  const r = integer();
  let s = integer();
  if (s > P256_N / 2n) s = P256_N - s;
  return { r: pad(toHex(r), { size: 32 }), s: pad(toHex(s), { size: 32 }) };
}

export interface MandateProof {
  item: MandateItem;
  merkleProof: Hex[];
  signerX: Hex;
  signerY: Hex;
  webAuthn: MandateWebAuthn;
}

/**
 * The signature part both packed formats share (EVM v6 after the executor's signature, TRON v8 first): signerX 32 |
 * signerY 32 | r 32 | s 32 | challengeIndex 2 | typeIndex 2 | authenticatorData length 2 + bytes | clientDataJSON length
 * 2 + bytes.
 */
export function mandateSignatureHeader(signerX: Hex, signerY: Hex, webAuthn: MandateWebAuthn): Hex {
  const { r, s } = p256RS(webAuthn.signatureDer);
  const json = toHex(webAuthn.clientDataJSON);
  const u16 = (value: number) => pad(toHex(value), { size: 2 });
  return concatHex([
    signerX, signerY, r, s, u16(webAuthn.clientDataJSON.indexOf('"challenge"')), u16(webAuthn.clientDataJSON.indexOf('"type"')),
    u16((webAuthn.authenticatorData.length - 2) / 2), webAuthn.authenticatorData, u16((json.length - 2) / 2), json,
  ]).toLowerCase() as Hex;
}

function packedProof(proof: Hex[]): Hex {
  return concatHex([pad(toHex(proof.length), { size: 1 }), ...proof]);
}

/** `userOp.signature` — the executor's signature, the Passkey's once, then each item's proof (in `callData` order). */
export function encodeMandateSignature(executorSignature: Hex, signerX: Hex, signerY: Hex, webAuthn: MandateWebAuthn, proofs: Hex[][]): Hex {
  return concatHex([executorSignature, mandateSignatureHeader(signerX, signerY, webAuthn), ...proofs.map(packedProof)]).toLowerCase() as Hex;
}

/** TRON (wallet v8 and later): `executeMandates`' data — the Passkey's signature once, then each item with its proof. */
export function encodeTronMandates(signerX: Hex, signerY: Hex, webAuthn: MandateWebAuthn, entries: Array<{ item: MandateItem; proof: Hex[] }>): Hex {
  if (entries.length === 0 || entries.length > 255) throw new Error('A mandate call carries 1 to 255 items');
  return concatHex([
    mandateSignatureHeader(signerX, signerY, webAuthn), pad(toHex(entries.length), { size: 1 }),
    ...entries.map(({ item, proof }) => concatHex([packedItem(item), packedProof(proof)])),
  ]).toLowerCase() as Hex;
}

/** The first TRON `WelsentWallet` version paying a signed set in one packed call (`executeMandates(bytes)`, v8). */
export const TRON_PACKED_MANDATES_VERSION = 8;
/** From TRON wallet v10 the packed data follows the selector as is (`executeMandates()`, no ABI wrapping). */
export const TRON_RAW_MANDATES_VERSION = 10;

/**
 * The `executeMandates` call of a TRON wallet of `version` (its `VERSION()`): v10 and later — the selector, then the
 * packed data as is; v8–v9 — `executeMandates(bytes)`. Earlier wallets have no packed call: refused.
 */
export function tronExecuteMandatesData(packed: Hex, version = TRON_RAW_MANDATES_VERSION): Hex {
  if (version >= TRON_RAW_MANDATES_VERSION) return concatHex([toFunctionSelector('function executeMandates()'), packed]).toLowerCase() as Hex;
  if (version < TRON_PACKED_MANDATES_VERSION) throw new Error(`A TRON wallet of version ${version} has no packed mandate call: it must be upgraded first`);
  return concatHex([toFunctionSelector('function executeMandates(bytes)'), encodeAbiParameters([{ type: 'bytes' }], [packed])]).toLowerCase() as Hex;
}

/**
 * The bitmap index of an item (EVM v6, TRON v8: one bit per item, 256 per storage slot) is the low 64 bits of its
 * `itemId`: `itemIdWithIndex` keeps the id's other bits and puts the wallet's sequence number there, so a wallet's items
 * share slots.
 */
export function itemIdWithIndex(itemId: Hex, index: bigint): Hex {
  if (index < 0n || index >= 1n << 64n) throw new Error('An item index is 64 bits');
  return pad(toHex((BigInt(itemId) & ~((1n << 64n) - 1n)) | index), { size: 32 });
}

/** `MandateItemSkipped(bytes32 indexed itemId, uint8 reason)` — emitted by the TRON wallet and (DELEGATECALL) the EVM account. */
export const MANDATE_ITEM_SKIPPED_TOPIC = keccak256(toHex('MandateItemSkipped(bytes32,uint8)'));
/** Why a contract skipped an item (`SKIP_*` of the TRON wallet; the EVM payer uses 8 and 9). */
export const MANDATE_SKIP_REASONS: Record<number, string> = {
  1: 'The item is malformed', 2: 'The item expired before it was paid', 3: 'The item was already paid',
  4: 'The item is not in the signed mandate', 5: 'The fee is not allowed', 6: 'This signer pays known recipients only',
  7: 'A new recipient needs a signature made in the signing window', 8: 'The wallet does not hold enough for the payout and its fee',
  9: 'The token transfer failed',
  // TRON `SKIP_ALREADY_KNOWN` (wallet v12 and later): an item of amount 0 adds its recipient — refused for one already known.
  10: 'The recipient is already known to the wallet',
};

/** What the executor key signs (EIP-191) for an operation: chain, module, account, nonce, callData — no gas fields. */
export function executorDigest(scope: MandateScope, nonce: bigint, callData: Hex): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, address, address, uint256, bytes32'),
    [EXECUTOR_TYPEHASH, BigInt(scope.chainId), scope.module, scope.account, nonce, keccak256(callData)],
  ));
}

/**
 * Nonce key of operations validated by the module: validator mode 0x00, type 0x01, module address, 2-byte lane.
 * Each lane has its own sequence, so payouts on different lanes never wait for each other.
 */
export function mandateNonceKey(module: Hex, lane = 0): bigint {
  if (!Number.isInteger(lane) || lane < 0 || lane > 0xffff) throw new Error('A nonce lane is a 2-byte integer');
  return (1n << 176n) | (BigInt(module) << 16n) | BigInt(lane);
}

