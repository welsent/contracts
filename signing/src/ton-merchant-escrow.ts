import { Buffer } from 'buffer';
import { Address, beginCell, type Builder, Cell, contractAddress, Dictionary } from '@ton/core';
import { toHex, type Hex } from 'viem';
import type { P256Key } from './assertion.js';
import {
  checkShares, EscrowTermsError, MODE_BATCH, MODE_INSTANT, ZERO_BYTES32,
  type EscrowEnvironment, type RefundSignature,
} from './merchant-escrow.js';
import type { MandateWebAuthn } from './mandate.js';
import { webAuthnCell } from './ton.js';

/**
 * Off-chain side of `merchant_escrow.tolk` and `merchant_escrow_receiver.tolk` (SECURITY-CRITICAL): a merchant's template
 * and terms as cells, the address of a receiver, every message and what the admins sign. The template's signature, a
 * refund's and a certificate's digest are those of `merchant-escrow`, over account ids (`accountId`) and the hash of the
 * template's cell (`tonTemplateHash`).
 */

// ---- Terms ----

export interface TonEscrowTemplate {
  /** 0 BATCH — one receiver for many payments; 1 INSTANT — one receiver per payment. */
  mode: 0 | 1;
  /** The jetton's minter; null — TON. */
  minter: Address | null;
  merchant: Address;
  /** Who signs refunds (`authorityHash`); `ZERO_BYTES32` — nobody. */
  authority: Hex;
  treasury: Address;
  welsentBps: number;
  /** null — none, with `platformBps` 0. */
  platform: Address | null;
  platformBps: number;
  maxGasPerRelease: bigint;
  /** Cap of the network fee kept from one refund. */
  maxGasPerRefund: bigint;
  holdPeriod: number;
}

export interface TonEscrowTerms {
  template: TonEscrowTemplate;
  index: Hex;
  /** INSTANT only: the payer; null — unknown. */
  refundTo: Address | null;
}

const hashOf = (cell: Cell): Hex => toHex(cell.hash());

/** An account as the digests of `merchant-escrow` take it; null (TON, no platform) — 0. */
export const accountId = (account: Address | null): Hex => (account ? toHex(account.hash) : ZERO_BYTES32);

export function tonTemplateCell(t: TonEscrowTemplate): Cell {
  const tail = beginCell().storeAddress(t.treasury).storeUint(t.welsentBps, 16).storeAddress(t.platform).storeUint(t.platformBps, 16)
    .storeCoins(t.maxGasPerRelease).storeUint(t.holdPeriod, 32).storeUint(0, 256);
  return beginCell().storeUint(1, 8).storeUint(t.mode, 8).storeAddress(t.minter).storeAddress(t.merchant).storeUint(BigInt(t.authority), 256).storeCoins(t.maxGasPerRefund).storeRef(tail).endCell();
}

export const tonTemplateHash = (t: TonEscrowTemplate): Hex => hashOf(tonTemplateCell(t));

export function tonTermsCell(terms: TonEscrowTerms): Cell {
  return beginCell().storeRef(tonTemplateCell(terms.template)).storeUint(BigInt(terms.index), 256).storeAddress(terms.refundTo).endCell();
}

/** Throws `EscrowTermsError` for what the escrow refuses, so that no address of invalid terms is ever shown. */
export function checkTonTerms(terms: TonEscrowTerms, escrow: Address, environment: EscrowEnvironment): void {
  const t = terms.template;
  const ownOrMinter = (account: Address) => account.equals(escrow) || (t.minter !== null && account.equals(t.minter));
  const recipients = [t.merchant, t.treasury, ...(t.platform ? [t.platform] : [])];
  if (t.mode !== MODE_BATCH && t.mode !== MODE_INSTANT) throw new EscrowTermsError('INVALID_TERMS');
  if (t.minter && t.minter.workChain !== 0) throw new EscrowTermsError('INVALID_TERMS');
  if (recipients.some((account, i) => account.workChain !== 0 || ownOrMinter(account) || recipients.slice(0, i).some((earlier) => earlier.equals(account)))) {
    throw new EscrowTermsError('INVALID_TERMS');
  }
  checkShares(t, t.platform !== null, environment);
  const payer = terms.refundTo;
  if (payer && (t.mode !== MODE_INSTANT || payer.workChain !== 0 || ownOrMinter(payer) || recipients.some((account) => account.equals(payer)))) {
    throw new EscrowTermsError('INVALID_REFUND_ADDRESS');
  }
}

/** `startCode` — the code every receiver is born with (merchant_receiver_start.tolk); it never changes. */
export interface TonEscrowDeployment { environment: EscrowEnvironment; escrow: Address; startCode: Cell }

/** The address a buyer pays to, before anything is deployed there. Throws for terms the escrow refuses. */
export function tonReceiverAddress(deployment: TonEscrowDeployment, terms: TonEscrowTerms): Address {
  checkTonTerms(terms, deployment.escrow, deployment.environment);
  const data = beginCell().storeAddress(deployment.escrow).storeBuffer(tonTermsCell(terms).hash()).storeUint(0, 16).storeBit(false).endCell();
  return contractAddress(0, { code: deployment.startCode, data });
}

// ---- What a receiver does ----

export type TonReceiverAction =
  | { kind: 'Release'; seq: number; amount: bigint; welsentFee: bigint; gasSurcharge: bigint; close?: boolean }
  /** `gas` of a refund: its network fee, out of `amount`, to the treasury (`refundGasCap`). */
  | { kind: 'RefundPayer'; seq: number; amount: bigint; gas: bigint; close?: boolean }
  | { kind: 'RefundSigned'; to: Address; amount: bigint; gas: bigint; refundId: Hex; validUntil: number; signature: RefundSignature; close?: boolean }
  /** TON (null) or another jetton sent by mistake: to the merchant or the bound payer. */
  | { kind: 'SendOther'; seq: number; jettonWallet: Address | null; amount: bigint; toPayer: boolean }
  | { kind: 'GiveNotice'; amount: bigint }
  | { kind: 'ReleaseNoticed' }
  | { kind: 'PayOwed'; recipient: Address }
  | { kind: 'ReleaseCleared'; amount: bigint }
  | { kind: 'PrepareWallet' }
  | { kind: 'Freeze' | 'ReleaseFrozen' | 'Unfreeze'; amount: bigint; reasonHash: Hex };

const ACTION: Record<TonReceiverAction['kind'], number> = {
  Release: 0x57e1e301, RefundPayer: 0x57e1e302, RefundSigned: 0x57e1e303, SendOther: 0x57e1e304, GiveNotice: 0x57e1e305, ReleaseNoticed: 0x57e1e306,
  PayOwed: 0x57e1e307, ReleaseCleared: 0x57e1e308, PrepareWallet: 0x57e1e309, Freeze: 0x57e1e30a, ReleaseFrozen: 0x57e1e30b, Unfreeze: 0x57e1e30c,
};

const assertionOf = (webAuthn: MandateWebAuthn) => webAuthnCell({
  authenticatorData: Buffer.from(webAuthn.authenticatorData.slice(2), 'hex'),
  clientDataJSON: Buffer.from(webAuthn.clientDataJSON, 'utf8'),
  signatureDer: Buffer.from(webAuthn.signatureDer.slice(2), 'hex'),
});
const storeKey = (builder: Builder, key: P256Key) => builder.storeUint(BigInt(key.x), 256).storeUint(BigInt(key.y), 256);
const keySignatureCell = (key: P256Key, webAuthn: MandateWebAuthn) => storeKey(beginCell().storeUint(1, 8), key).storeRef(assertionOf(webAuthn)).endCell();

function refundProofCell({ key, webAuthn, certificate }: RefundSignature): Cell {
  return beginCell().storeRef(keySignatureCell(key, webAuthn)).storeUint(certificate?.validUntil ?? 0, 32)
    .storeMaybeRef(certificate ? keySignatureCell(certificate.authority, certificate.webAuthn) : null).endCell();
}

export function tonReceiverActionCell(action: TonReceiverAction): Cell {
  const cell = beginCell().storeUint(ACTION[action.kind], 32);
  switch (action.kind) {
    case 'Release':
      return cell.storeUint(action.seq, 32).storeCoins(action.amount).storeCoins(action.welsentFee).storeCoins(action.gasSurcharge).storeBit(action.close ?? false).endCell();
    case 'RefundPayer':
      return cell.storeUint(action.seq, 32).storeCoins(action.amount).storeCoins(action.gas).storeBit(action.close ?? false).endCell();
    case 'RefundSigned':
      return cell.storeAddress(action.to).storeCoins(action.amount).storeCoins(action.gas).storeUint(BigInt(action.refundId), 256).storeUint(action.validUntil, 32)
        .storeBit(action.close ?? false).storeRef(refundProofCell(action.signature)).endCell();
    case 'SendOther':
      return cell.storeUint(action.seq, 32).storeAddress(action.jettonWallet).storeCoins(action.amount).storeBit(action.toPayer).endCell();
    case 'GiveNotice':
    case 'ReleaseCleared':
      return cell.storeCoins(action.amount).endCell();
    case 'ReleaseNoticed':
    case 'PrepareWallet':
      return cell.endCell();
    case 'PayOwed':
      return cell.storeAddress(action.recipient).endCell();
    case 'Freeze':
    case 'ReleaseFrozen':
    case 'Unfreeze':
      return cell.storeCoins(action.amount).storeUint(BigInt(action.reasonHash), 256).endCell();
  }
}

// ---- Messages to the escrow ----

/** A refund signature is valid for at most this long on TON. */
export const TON_MAX_REFUND_SECONDS = 2_592_000;

const OPERATOR_ACTIONS: ReadonlySet<string> = new Set(['Release', 'RefundPayer', 'RefundSigned', 'SendOther']);
const ADMIN_ACTIONS: ReadonlySet<string> = new Set(['Freeze', 'ReleaseFrozen', 'Unfreeze']);

const message = (op: number, queryId: bigint) => beginCell().storeUint(op, 32).storeUint(queryId, 64);

/** `withCode`: the receiver has no code yet or an earlier one; it is sent first. */
export interface TonCall { terms: TonEscrowTerms; action: TonReceiverAction; withCode: boolean; queryId?: bigint }

/** From the operator for its four actions, from anyone for the public ones. The admins' go through `tonCallByAdminsBody`. */
export function tonCallBody({ terms, action, withCode, queryId = 0n }: TonCall): Cell {
  if (ADMIN_ACTIONS.has(action.kind)) throw new Error(`${action.kind} needs the admins' signatures`);
  return message(OPERATOR_ACTIONS.has(action.kind) ? 0x57e1e101 : 0x57e1e102, queryId).storeBit(withCode)
    .storeRef(tonTermsCell(terms)).storeRef(tonReceiverActionCell(action)).endCell();
}

export interface TonQuorumSignature { key: P256Key; validUntil: number; webAuthn: MandateWebAuthn }

function quorumCell(signatures: TonQuorumSignature[]): Cell {
  const cell = signatures.reduceRight<Cell | null>((next, { key, validUntil, webAuthn }) => beginCell()
    .storeRef(storeKey(beginCell(), key).storeUint(validUntil, 32).storeRef(assertionOf(webAuthn))).storeMaybeRef(next).endCell(), null);
  if (!cell) throw new Error('An admin action needs a signature');
  return cell;
}

/** Anyone sends it, with at least 0.25 TON. */
export function tonCallByAdminsBody(input: { terms: TonEscrowTerms; action: TonReceiverAction; signatures: TonQuorumSignature[]; queryId?: bigint }): Cell {
  if (!ADMIN_ACTIONS.has(input.action.kind)) throw new Error(`${input.action.kind} is not an admin action`);
  return message(0x57e1e103, input.queryId ?? 0n).storeRef(tonTermsCell(input.terms)).storeRef(tonReceiverActionCell(input.action)).storeRef(quorumCell(input.signatures)).endCell();
}

export interface TonAdminList { keys: P256Key[]; threshold: number }

export function tonAdminListCell({ keys, threshold }: TonAdminList): Cell {
  const list = Dictionary.empty(Dictionary.Keys.Uint(8), {
    serialize: (key: P256Key, builder: Builder) => { storeKey(builder, key); },
    parse: (slice) => ({ x: toHex(slice.loadBuffer(32)), y: toHex(slice.loadBuffer(32)) }),
  });
  keys.forEach((key, index) => list.set(index, key));
  return beginCell().storeUint(threshold, 8).storeRef(beginCell().storeDict(list)).endCell();
}

export interface TonUpgrade { nonce: bigint; escrowCode: Cell | null; receiverCode: Cell | null }
export const tonUpgradeCell = (upgrade: TonUpgrade): Cell =>
  beginCell().storeUint(upgrade.nonce, 64).storeMaybeRef(upgrade.escrowCode).storeMaybeRef(upgrade.receiverCode).endCell();

const maybeQuorum = (signatures: TonQuorumSignature[] | null) => (signatures ? quorumCell(signatures) : null);

/** The other messages; `signatures` null — sent by the owner. */
export const tonEscrowMessages = {
  upgradeReceiver: (terms: TonEscrowTerms, queryId = 0n) => message(0x57e1e104, queryId).storeBuffer(tonTermsCell(terms).hash()).endCell(),
  setOperator: (operator: Address | null, signatures: TonQuorumSignature[], queryId = 0n) => message(0x57e1e105, queryId).storeAddress(operator).storeRef(quorumCell(signatures)).endCell(),
  disableOperator: (queryId = 0n) => message(0x57e1e106, queryId).endCell(),
  proposeAdmins: (list: TonAdminList, signatures: TonQuorumSignature[] | null, queryId = 0n) => message(0x57e1e107, queryId).storeRef(tonAdminListCell(list)).storeMaybeRef(maybeQuorum(signatures)).endCell(),
  applyAdmins: (list: TonAdminList, queryId = 0n) => message(0x57e1e108, queryId).storeRef(tonAdminListCell(list)).endCell(),
  cancelAdmins: (signatures: TonQuorumSignature[] | null, queryId = 0n) => message(0x57e1e109, queryId).storeMaybeRef(maybeQuorum(signatures)).endCell(),
  setOwner: (owner: Address, queryId = 0n) => message(0x57e1e10a, queryId).storeAddress(owner).endCell(),
  acceptOwner: (queryId = 0n) => message(0x57e1e10b, queryId).endCell(),
  cancelOwnerChange: (queryId = 0n) => message(0x57e1e10c, queryId).endCell(),
  proposeUpgrade: (upgrade: TonUpgrade, queryId = 0n) => message(0x57e1e10d, queryId).storeRef(tonUpgradeCell(upgrade)).endCell(),
  applyUpgrade: (upgrade: TonUpgrade, queryId = 0n) => message(0x57e1e10e, queryId).storeRef(tonUpgradeCell(upgrade)).endCell(),
  cancelUpgrade: (signatures: TonQuorumSignature[] | null, queryId = 0n) => message(0x57e1e10f, queryId).storeMaybeRef(maybeQuorum(signatures)).endCell(),
};

// ---- What the admins sign ----

const ADMIN_DOMAIN = 0x57e1ad21;
const adminsAction = (tag: number, hash: Hex) => hashOf(beginCell().storeUint(tag, 32).storeUint(BigInt(hash), 256).endCell());

export const tonEscrowAdminActions = {
  receiver: (terms: TonEscrowTerms, action: TonReceiverAction) => hashOf(beginCell().storeUint(0x57e1ad22, 32).storeBuffer(tonTermsCell(terms).hash()).storeRef(tonReceiverActionCell(action)).endCell()),
  setOperator: (operator: Address | null) => hashOf(beginCell().storeUint(0x57e1ad23, 32).storeAddress(operator).endCell()),
  proposeAdmins: (list: TonAdminList) => adminsAction(0x57e1ad03, hashOf(tonAdminListCell(list))),
  cancelAdmins: (pendingHash: Hex) => adminsAction(0x57e1ad04, pendingHash),
  cancelUpgrade: (upgradeHash: Hex) => adminsAction(0x57e1ad24, upgradeHash),
};

/** The challenge an admin's Passkey signs. `chainId` — the network's global id without its sign: 239 mainnet, 3 testnet. */
export function tonEscrowAdminDigest(input: { chainId: number; escrow: Address; nonce: bigint; validUntil: number; action: Hex }): Hex {
  return hashOf(beginCell().storeUint(ADMIN_DOMAIN, 32).storeUint(input.chainId, 32).storeAddress(input.escrow).storeUint(input.nonce, 64)
    .storeUint(input.validUntil, 32).storeUint(BigInt(input.action), 256).endCell());
}

// ---- The deployment and the answers ----

/** The key id of `isAdmin`: the hash of the key's cell. */
export const tonAdminKeyHash = (key: P256Key): Hex => hashOf(storeKey(beginCell(), key).endCell());

/** The escrow's initial data; with its code it makes the escrow's address. */
export function tonEscrowData(input: { owner: Address; operator: Address | null; startCode: Cell; receiverCode: Cell; chainId: number; admins: TonAdminList }): Cell {
  const { keys, threshold } = input.admins;
  if (threshold < 1 || threshold > keys.length || keys.length > 8 || new Set(keys.map((key) => BigInt(key.x))).size !== keys.length) throw new Error('Invalid admins');
  const admins = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool());
  for (const key of keys) admins.set(BigInt(tonAdminKeyHash(key)), true);
  return beginCell().storeAddress(input.owner).storeAddress(input.operator)
    .storeRef(beginCell().storeRef(input.startCode).storeRef(input.receiverCode).storeUint(1, 16))
    .storeRef(beginCell().storeUint(input.chainId, 32).storeUint(0, 64).storeUint(threshold, 8).storeDict(admins).storeUint(0, 256).storeUint(0, 32).storeBit(false))
    .storeRef(beginCell().storeAddress(null).storeUint(0, 32).storeUint(0, 256).storeUint(0, 32).storeUint(0, 64))
    .endCell();
}

/** A receiver's answer to whoever called: `code` 0 — done, otherwise `TON_MERCHANT_ESCROW_ERRORS`; null — another message. */
export function parseTonFinished(body: Cell): { queryId: bigint; code: number; seq: number } | null {
  const slice = body.beginParse();
  if (slice.remainingBits !== 144 || slice.loadUint(32) !== 0x57e1e203) return null;
  return { queryId: slice.loadUintBig(64), code: slice.loadUint(16), seq: slice.loadUint(32) };
}

export const TON_MERCHANT_ESCROW_ERRORS: Record<number, string> = {
  511: 'ONLY_OWNER', 522: 'NOT_AN_ADMIN', 523: 'INVALID_ADMIN_SIGNATURE', 524: 'ADMIN_SIGNATURE_EXPIRED', 525: 'INVALID_ADMINS', 526: 'ADMINS_MISMATCH',
  527: 'OWNER_ADMINS_PENDING', 529: 'WRONG_NUMBER_OF_SIGNATURES', 530: 'SAME_ADMIN_TWICE',
  600: 'ONLY_ESCROW', 601: 'WRONG_TERMS', 602: 'INVALID_TERMS', 603: 'INVALID_SHARES', 604: 'INVALID_HOLD', 605: 'INVALID_REFUND_ADDRESS',
  606: 'NOT_THIS_ROLE', 607: 'OLD_RECEIVER_CODE', 608: 'CALL_VALUE_TOO_LOW', 609: 'FEE_ABOVE_CAP', 610: 'GAS_SURCHARGE_ABOVE_CAP', 611: 'NO_BOUND_PAYER',
  612: 'NOT_THE_AUTHORITY', 613: 'REFUND_EXPIRED', 614: 'REFUND_VALID_TOO_LONG', 615: 'REFUND_ALREADY_USED', 616: 'CERTIFICATE_EXPIRED',
  617: 'CERTIFICATE_TOO_LONG', 618: 'NOT_FROM_SIGNING_WINDOW', 619: 'UNKNOWN_SCHEME', 620: 'OWN_ASSET', 621: 'MORE_THAN_FROZEN', 622: 'INVALID_AMOUNT', 623: 'REFUND_GAS_ABOVE_CAP',
  630: 'BUSY', 631: 'UNEXPECTED_SEQUENCE', 632: 'MORE_THAN_AVAILABLE', 633: 'NOTICE_NOT_DUE', 634: 'BALANCE_TOO_SMALL', 635: 'NOTHING_NEW_TO_NOTICE',
  640: 'ONLY_OPERATOR', 641: 'ONLY_OWNER', 642: 'ONLY_OWNER_OR_OPERATOR', 643: 'NOTHING_PENDING', 644: 'CHANGE_NOT_DUE', 645: 'CHANGE_EXPIRED',
  646: 'ONLY_PENDING_OWNER', 647: 'UPGRADE_PENDING', 648: 'UPGRADE_MISMATCH',
};
