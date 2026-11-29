// Off-chain side of the TON acquiring escrow (ton/welsent_escrow.tolk and ton/welsent_escrow_receiver.tolk;
// SECURITY-CRITICAL): a payment's terms cell, its receiver (address — the hash of the receiver's initial state: the
// escrow and the terms' cell hash), the operator's Release / Refund messages, the unbound refund timelock (ScheduleRefund,
// CancelRefund, the refund id), the owner's SetOperator and the escrow's initial state. Must match the contracts byte for byte (sandbox tests: ton/test/escrow.test.ts).
import { Address, beginCell, type Builder, Cell, contractAddress, Dictionary } from '@ton/core';
import { webAuthnCell, type TonWebAuthn } from './ton.js';

export const OP_ESCROW_RELEASE = 0x57e1e001;
export const OP_ESCROW_REFUND = 0x57e1e002;
export const OP_ESCROW_REFUND_TON = 0x57e1e004;
export const OP_ESCROW_SET_OWNER = 0x57e1e007;
export const OP_ESCROW_RELEASE_TON = 0x57e1e008;
export const OP_ESCROW_ACCEPT_OWNER = 0x57e1e00a;
export const OP_ESCROW_CANCEL_CHANGE = 0x57e1e00b;
/** The owner or the operator stops the operator at once (the escrow's own address stands in). */
export const OP_ESCROW_DISABLE_OPERATOR = 0x57e1e00c;
/** Escrow v8 and later (admin Passkeys): an admin's refund, operator, admin list. */
export const OP_ESCROW_REFUND_SIGNED = 0x57e1e015;
export const OP_ESCROW_SET_OPERATOR_SIGNED = 0x57e1e016;
export const OP_ESCROW_PROPOSE_ADMINS = 0x57e1e017;
export const OP_ESCROW_APPLY_ADMINS = 0x57e1e018;
export const OP_ESCROW_CANCEL_ADMINS = 0x57e1e019;
export const OP_RECEIVER_RELEASE = 0x57e1e011;
export const OP_RECEIVER_REFUND = 0x57e1e012;
export const OP_RECEIVER_REFUND_TON = 0x57e1e013;
export const OP_RECEIVER_RELEASE_TON = 0x57e1e014;

export const ESCROW_ERRORS: Record<number, string> = {
  500: 'ONLY_MASTER', 501: 'WRONG_TERMS', 502: 'OPERATION_USED', 503: 'FEE_ABOVE_CAP', 504: 'REFUND_DESTINATION_BOUND', 505: 'INVALID_AMOUNT', 506: 'CALL_VALUE_TOO_LOW',
  510: 'ONLY_OPERATOR', 511: 'ONLY_OWNER', 512: 'ONLY_OWNER_OR_OPERATOR', 513: 'BOUND_REFUND_IS_IMMEDIATE', 514: 'REFUND_ALREADY_SCHEDULED',
  515: 'REFUND_NOT_DUE', 516: 'REFUND_NOT_SCHEDULED', 517: 'NOTHING_PENDING', 518: 'CHANGE_NOT_DUE', 519: 'CHANGE_EXPIRED',
  520: 'ONLY_PENDING_OWNER', 521: 'NOT_A_TON_INVOICE',
  522: 'NOT_AN_ADMIN', 523: 'INVALID_ADMIN_SIGNATURE', 524: 'ADMIN_SIGNATURE_EXPIRED', 525: 'INVALID_ADMINS', 526: 'ADMINS_MISMATCH',
};

/** The minter of an invoice in TON: the zero address `0:000…0`. */
export const TON_INVOICE_MINTER = new Address(0, Buffer.alloc(32));

export interface TonPaymentTerms {
  paymentId: bigint;
  minter: Address;
  company: Address;
  treasury: Address;
  maxFee: bigint;
  /** The bound refund destination, or null — decided at refund time. */
  refundTo: Address | null;
}

export function termsCell(terms: TonPaymentTerms): Cell {
  return beginCell()
    .storeUint(terms.paymentId, 256)
    .storeAddress(terms.minter)
    .storeAddress(terms.company)
    .storeRef(beginCell().storeAddress(terms.treasury).storeCoins(terms.maxFee).storeAddress(terms.refundTo))
    .endCell();
}

/** The receiver's initial state (ReceiverStorage): the escrow, the terms' hash, no fee taken, nothing used. */
export function receiverInit(escrow: Address, receiverCode: Cell, terms: TonPaymentTerms) {
  const data = beginCell().storeAddress(escrow).storeBuffer(termsCell(terms).hash()).storeCoins(0).storeBit(false).endCell();
  return { code: receiverCode, data };
}

export function receiverAddress(escrow: Address, receiverCode: Cell, terms: TonPaymentTerms): Address {
  return contractAddress(0, receiverInit(escrow, receiverCode, terms));
}

/** The escrow's initial state (EscrowStorage; no refund scheduled). */
export function escrowData(owner: Address, operator: Address, receiverCode: Cell): Cell {
  // owner, operator, receiver code, no scheduled refunds, no announced changes.
  return beginCell().storeAddress(owner).storeAddress(operator).storeRef(receiverCode).storeBit(false).storeBit(false).endCell();
}

/** A jetton transfer's query id for an operation: its id's low 64 bits. */
export const escrowQueryId = (opId: bigint) => opId & 0xFFFFFFFFFFFFFFFFn;

/**
 * The receiver closes itself after the call: one bit at the very end of `Release`, `Refund`,
 * `ReleaseTon` and `RefundTon`, after `fee` — sent only when set, so every earlier encoding stays as it was. Only the
 * escrow of the receiver code `443f643a…0712` or later reads it (an earlier escrow refuses a trailing bit); it closes
 * the receiver only when at most its reserve of TON stays, so a payer's TON is never swept to the operator. From code
 * `4269f837…50be` a closed receiver stays with zero balance and its fee count (audit R3-10).
 */
function storeClose(builder: Builder, close: boolean | undefined): Builder {
  return close ? builder.storeBit(true) : builder;
}

/** `Release`: `amount` of the receiver's jetton wallet — `fee` to the Treasury, the rest to the company. */
export function releaseBody(input: { opId: bigint; terms: TonPaymentTerms; jettonWallet: Address; amount: bigint; fee: bigint; close?: boolean }): Cell {
  return storeClose(beginCell()
    .storeUint(OP_ESCROW_RELEASE, 32).storeUint(escrowQueryId(input.opId), 64).storeUint(input.opId, 256)
    .storeRef(termsCell(input.terms))
    .storeAddress(input.jettonWallet).storeCoins(input.amount).storeCoins(input.fee), input.close)
    .endCell();
}

/**
 * A refund's fee to the Treasury, the last field of `Refund`, `RefundTon`, `ScheduleRefund` and `RefundKey`;
 * `null` — an earlier escrow, whose messages end at the amount.
 */
function storeFee(builder: Builder, fee: bigint | null | undefined): Builder {
  return fee === null || fee === undefined ? builder : builder.storeCoins(fee);
}

/** `Refund`: `amount` of the receiver's jetton wallet (any jetton it holds) to `to`, `fee` to the Treasury. */
export function refundBody(input: { opId: bigint; terms: TonPaymentTerms; jettonWallet: Address; to: Address; amount: bigint; fee?: bigint | null; close?: boolean }): Cell {
  return storeClose(storeFee(beginCell()
    .storeUint(OP_ESCROW_REFUND, 32).storeUint(escrowQueryId(input.opId), 64).storeUint(input.opId, 256)
    .storeRef(termsCell(input.terms))
    .storeAddress(input.jettonWallet).storeAddress(input.to).storeCoins(input.amount), feeBeforeClose(input)), input.close)
    .endCell();
}

/** `close` follows `fee`: a call that closes always carries its fee (0 — none). */
function feeBeforeClose(input: { fee?: bigint | null; close?: boolean }): bigint | null | undefined {
  return input.close ? input.fee ?? 0n : input.fee;
}

/**
 * `RefundTon` (escrow v2 and later): `amount` of the TON the receiver holds — a payer's mistaken transfer — to `to` (only the
 * bound payer when the terms have one). The call's own value pays the transfer's fees.
 */
export function refundTonBody(input: { opId: bigint; terms: TonPaymentTerms; to: Address; amount: bigint; fee?: bigint | null; close?: boolean }): Cell {
  return storeClose(storeFee(beginCell()
    .storeUint(OP_ESCROW_REFUND_TON, 32).storeUint(escrowQueryId(input.opId), 64).storeUint(input.opId, 256)
    .storeRef(termsCell(input.terms))
    .storeAddress(input.to).storeCoins(input.amount), feeBeforeClose(input)), input.close)
    .endCell();
}

/** `SetOwner` (the owner): announces another owner, who accepts the escrow 24 hours later (`acceptOwnerBody`). */
export function setOwnerBody(owner: Address): Cell {
  return beginCell().storeUint(OP_ESCROW_SET_OWNER, 32).storeUint(0, 64).storeAddress(owner).endCell();
}

export function disableOperatorBody(): Cell {
  return beginCell().storeUint(OP_ESCROW_DISABLE_OPERATOR, 32).storeUint(0, 64).endCell();
}

export function acceptOwnerBody(): Cell {
  return beginCell().storeUint(OP_ESCROW_ACCEPT_OWNER, 32).storeUint(0, 64).endCell();
}

/** `CancelChange` (the owner): stops the announced operator change (`true`) or owner change. */
export function cancelChangeBody(operator: boolean): Cell {
  return beginCell().storeUint(OP_ESCROW_CANCEL_CHANGE, 32).storeUint(0, 64).storeBit(operator).endCell();
}

/** `ReleaseTon`: `amount` of the TON the receiver of a TON invoice holds — `fee` to the Treasury, the rest to the company. */
export function releaseTonBody(input: { opId: bigint; terms: TonPaymentTerms; amount: bigint; fee: bigint; close?: boolean }): Cell {
  return storeClose(beginCell()
    .storeUint(OP_ESCROW_RELEASE_TON, 32).storeUint(escrowQueryId(input.opId), 64).storeUint(input.opId, 256)
    .storeRef(termsCell(input.terms)).storeCoins(input.amount).storeCoins(input.fee), input.close)
    .endCell();
}

// ---- escrow v8 and later: admin Passkeys (ton/welsent_escrow.tolk «Admin Passkeys») ----

/** An admin's P-256 public key (a Passkey). */
export interface TonAdminKey { x: bigint; y: bigint }

const ADMIN_DOMAIN = 0x57e1ad01;
const SET_OPERATOR_TAG = 0x57e1ad02;
const PROPOSE_ADMINS_TAG = 0x57e1ad03;
const CANCEL_ADMINS_TAG = 0x57e1ad04;

export function adminKeyCell(key: TonAdminKey): Cell {
  return beginCell().storeUint(key.x, 256).storeUint(key.y, 256).endCell();
}

/** The admin's key id the escrow keeps (`isAdmin(keyHash)`): the hash of its key cell. */
export function adminKeyHash(key: TonAdminKey): bigint {
  return BigInt(`0x${adminKeyCell(key).hash().toString('hex')}`);
}

/** `AdminList`: the keys by index (1..8), as proposed and applied. */
export function adminListCell(keys: TonAdminKey[]): Cell {
  const dict = Dictionary.empty(Dictionary.Keys.Uint(8), {
    serialize: (key: TonAdminKey, builder: Builder) => { builder.storeUint(key.x, 256).storeUint(key.y, 256); },
    parse: (slice) => ({ x: slice.loadUintBig(256), y: slice.loadUintBig(256) }),
  });
  keys.forEach((key, index) => dict.set(index, key));
  return beginCell().storeDict(dict).endCell();
}

/**
 * The v8 escrow's initial state: owner, operator, receiver code, no announced owner change, and `AdminState` — the
 * network's global id (`chainId`: 239 mainnet, 3 testnet; signed into every admin action), nonce 0, the admins' keys,
 * nothing announced.
 */
export function escrowDataV8(owner: Address, operator: Address, receiverCode: Cell, chainId: number, admins: TonAdminKey[]): Cell {
  const keys = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool());
  for (const key of admins) keys.set(adminKeyHash(key), true);
  const state = beginCell().storeUint(chainId, 32).storeUint(0, 64).storeDict(keys).storeUint(0, 256).storeUint(0, 32).storeBit(false).endCell();
  return beginCell().storeAddress(owner).storeAddress(operator).storeRef(receiverCode).storeBit(false).storeRef(state).endCell();
}

/** What an admin's WebAuthn challenge is for `action` on `escrow` (the hash of the `AdminDigest` cell). */
export function adminDigest(input: { escrow: Address; chainId: number; nonce: bigint; validUntil: number; action: bigint; domain?: number }): bigint {
  const cell = beginCell().storeUint(input.domain ?? ADMIN_DOMAIN, 32).storeUint(input.chainId, 32).storeAddress(input.escrow)
    .storeUint(input.nonce, 64).storeUint(input.validUntil, 32).storeUint(input.action, 256).endCell();
  return BigInt(`0x${cell.hash().toString('hex')}`);
}

/**
 * The action of a signed refund: the cell hash of SignedRefundKey — the operation id, then a reference to RefundKey: the
 * terms' hash, the receiver's jetton wallet (null — its TON), the destination, the amount and the fee. The id is signed
 * (audit R3-15): a relayer cannot send the signature with an id the receiver already used.
 */
export function refundAction(input: { opId?: bigint; terms: TonPaymentTerms; jettonWallet: Address | null; to: Address; amount: bigint; fee: bigint }): bigint {
  const key = storeFee(beginCell().storeBuffer(termsCell(input.terms).hash()).storeAddress(input.jettonWallet).storeAddress(input.to).storeCoins(input.amount), input.fee).endCell();
  // No `opId`: an escrow before R3-15 signs RefundKey alone.
  const signed = input.opId === undefined ? key : beginCell().storeUint(input.opId, 256).storeRef(key).endCell();
  return BigInt(`0x${signed.hash().toString('hex')}`);
}

export function setOperatorAction(operator: Address): bigint {
  return BigInt(`0x${beginCell().storeUint(SET_OPERATOR_TAG, 32).storeAddress(operator).endCell().hash().toString('hex')}`);
}

export function proposeAdminsAction(keys: TonAdminKey[]): bigint {
  return adminsAction(PROPOSE_ADMINS_TAG, BigInt(`0x${adminListCell(keys).hash().toString('hex')}`));
}

export function cancelAdminsAction(pendingHash: bigint): bigint {
  return adminsAction(CANCEL_ADMINS_TAG, pendingHash);
}

export function adminsAction(tag: number, adminsHash: bigint): bigint {
  return BigInt(`0x${beginCell().storeUint(tag, 32).storeUint(adminsHash, 256).endCell().hash().toString('hex')}`);
}

/** An admin's signature of one action: the key, the deadline (unix seconds), the browser's assertion. */
export interface TonAdminSignature { key: TonAdminKey; validUntil: number; webAuthn: TonWebAuthn }

export function adminSignatureCell(signature: TonAdminSignature): Cell {
  return beginCell().storeUint(signature.key.x, 256).storeUint(signature.key.y, 256).storeUint(signature.validUntil, 32)
    .storeRef(webAuthnCell(signature.webAuthn)).endCell();
}

/**
 * `RefundSigned`: an admin's refund of `amount` of the receiver's jetton wallet (null — its TON) to `to`, `fee` to the
 * Treasury — at once (a bound payment: only its payer). Sent with at least 0.15 TON (jetton) / 0.05 TON.
 */
export function refundSignedBody(input: {
  opId: bigint; terms: TonPaymentTerms; jettonWallet: Address | null; to: Address; amount: bigint; fee: bigint; signature: TonAdminSignature; close?: boolean;
}): Cell {
  return storeClose(beginCell()
    .storeUint(OP_ESCROW_REFUND_SIGNED, 32).storeUint(escrowQueryId(input.opId), 64).storeUint(input.opId, 256)
    .storeRef(termsCell(input.terms))
    .storeAddress(input.jettonWallet).storeAddress(input.to).storeCoins(input.amount).storeCoins(input.fee)
    .storeRef(adminSignatureCell(input.signature)), input.close)
    .endCell();
}

/** `SetOperatorSigned`: an admin names the operator, at once. */
export function setOperatorSignedBody(operator: Address, signature: TonAdminSignature): Cell {
  return beginCell().storeUint(OP_ESCROW_SET_OPERATOR_SIGNED, 32).storeUint(0, 64).storeAddress(operator).storeRef(adminSignatureCell(signature)).endCell();
}

/** `ProposeAdmins`: an admin (signed) or the owner (`signature` null) announces a new list; applied 24 hours later. */
export function proposeAdminsBody(keys: TonAdminKey[], signature: TonAdminSignature | null): Cell {
  return beginCell().storeUint(OP_ESCROW_PROPOSE_ADMINS, 32).storeUint(0, 64).storeRef(adminListCell(keys))
    .storeMaybeRef(signature ? adminSignatureCell(signature) : null).endCell();
}

export function applyAdminsBody(keys: TonAdminKey[]): Cell {
  return beginCell().storeUint(OP_ESCROW_APPLY_ADMINS, 32).storeUint(0, 64).storeRef(adminListCell(keys)).endCell();
}

/** `CancelAdmins`: an admin (signed) or the owner (`signature` null) stops the announced list. */
export function cancelAdminsBody(signature: TonAdminSignature | null): Cell {
  return beginCell().storeUint(OP_ESCROW_CANCEL_ADMINS, 32).storeUint(0, 64).storeMaybeRef(signature ? adminSignatureCell(signature) : null).endCell();
}
