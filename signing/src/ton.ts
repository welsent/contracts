// Off-chain side of ton/welsent_wallet.tolk: the wallet's
// initial state and address, the mandate item leaf and the root digest a Passkey signs, and the messages the executor
// sends. Every encoding must match the contract byte for byte (sandbox tests: ton/test/*.test.ts).
import { memoBytes, memoLeaf } from './memo.js';
import { raisesRootDelay } from './root-operation.js';
import { Buffer } from 'buffer';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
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

/**
 * The wallet's initial data (WalletStorage): its root key is the only signer; nothing used yet. From v6 (`treasury`,
 * audit/INTERNAL_REVIEW.md X-1) the root cell also holds no plans and the settings — the treasury, no known recipients — so the address
 * commits to the treasury too. Without it: the data of v1–v5.
 */
/**
 * The wallet's initial data. From v8, `registry` — the version registry the wallet may move to newer code
 * through at once (welsent_registry.tolk), in the settings after the treasury (needs it) and so in the address.
 */
export function walletData(input: {
  index: bigint; chainId: number; executor: Address; root: P256Point; treasury?: Address; registry?: Address; backup?: Address;
  /** From v13: the wallet's executors registry (welsent_executors.tolk) — linked from the start, in the address. */
  executorsRegistry?: Address;
}): Cell {
  const signers = Dictionary.empty(Dictionary.Keys.BigUint(256), p256KeyValue);
  signers.set(keyId(input.root), input.root);
  const root = beginCell().storeUint(input.root.x, 256).storeUint(input.root.y, 256);
  if (input.treasury) {
    const settings = beginCell().storeAddress(input.treasury).storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool()));
    // From v8: no known-only signers, the default delay, then the registry.
    if (input.registry) settings.storeDict(Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool())).storeBit(false).storeAddress(input.registry);
    // From v11: no exit address, no proposal, then the backup executor (not revoked) — in the address too.
    if (input.registry && input.executorsRegistry) {
      // From v13: the executors cell ends with the registry (its backup place holds the registry too: no backup executes).
      settings.storeAddress(null).storeBit(false)
        .storeMaybeRef(beginCell().storeAddress(input.executorsRegistry).storeBit(false).storeAddress(input.executorsRegistry).endCell());
    } else if (input.registry && input.backup) {
      settings.storeAddress(null).storeBit(false).storeMaybeRef(beginCell().storeAddress(input.backup).storeBit(false).endCell());
    }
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
  /** From v9: the recipient's comment (an exchange's deposit memo), part of the signature; v9 and later wallets only. */
  memo?: string | null | undefined;
}

export function tonItemLeaf(chainId: number, wallet: Address, item: TonMandateItem): Hex {
  const leaf = keccak256(concatHex([
    ITEM_TYPEHASH, word(chainId), accountId(wallet), item.jettonWallet ? accountId(item.jettonWallet) : word(0), accountId(item.recipient),
    word(item.amount), accountId(item.feeRecipient), word(item.feeAmount), word(item.validUntil), item.itemId,
  ]));
  return item.memo ? memoLeaf(leaf, item.memo) : leaf;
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
    .storeRef(beginCell().storeAddress(item.feeRecipient).storeCoins(item.feeAmount));
  // From v9: the memo after the fee leg, only when there is one — an item without it keeps the earlier encoding (any version).
  if (item.memo) itemCell.storeMaybeRef(beginCell().storeBuffer(memoBytes(item.memo)).endCell());
  return beginCell()
    .storeUint(OP_EXECUTE_MANDATE, 32)
    .storeUint(input.queryId ?? 0n, 64)
    .storeRef(itemCell.endCell())
    .storeDict(proofDict(input.proof))
    .storeRef(keyCell(input.signer))
    .storeRef(webAuthnCell(input.webAuthn))
    .endCell();
}

export type TonRootAction =
  | { kind: 'AddSigner' | 'RemoveSigner' | 'SetRootKey'; key: P256Point }
  | { kind: 'SetExecutor'; executor: Address }
  | { kind: 'SetCode'; code: Cell }
  /** v2: the recovery keys (1 of 1, 2 of 3) and the scope their approvals sign — the EVM RecoveryModule and account (0 — none). */
  | { kind: 'SetRecoveryKeys'; threshold: 1 | 2; keys: P256Point[]; scopeModule: bigint; scopeAccount: bigint }
  | { kind: 'RemoveRecoveryKeys' | 'CancelRecovery' }
  /** v3: any outgoing message of the wallet (a MessageRelaxed cell, e.g. `tonTransferMessage`) with its send mode. */
  | { kind: 'SendMessage'; mode: number; message: Cell }
  /** v5, the root timelock (audit/INTERNAL_REVIEW.md X-1): the actions with this dictionary cell hash (`tonActionsHash`) run after the root delay (24 hours before v8); its cancel. */
  | { kind: 'Schedule' | 'CancelScheduled'; actionsHash: Hex }
  /** v6 (audit/INTERNAL_REVIEW.md X-1): where the fee legs go — scheduled, like the executor. */
  | { kind: 'SetTreasury'; treasury: Address }
  /** v7: a signer that pays only recipients the wallet has paid (a company's server key) — scheduled, like AddSigner. */
  | { kind: 'AddKnownOnlySigner'; key: P256Point }
  /** v8: the owner's root delay in seconds (at most 72 hours, no less than the contract's minimum) — a raise applies at once, a shorter one is scheduled. */
  | { kind: 'SetRootDelay'; delay: number }
  /** v11: the emergency exit address — signed in the signing window, at once; never through a plan. */
  | { kind: 'ProposeSafeAddress'; safe: Address }
  /** v11: `amount` to the exit address at once — TON (`jettonWallet` null) or a jetton through the wallet's own jetton wallet (the call pays its fees). */
  | { kind: 'Exit'; jettonWallet: Address | null; amount: bigint }
  /** v11: a new backup executor (null — none) — scheduled. */
  | { kind: 'SetBackupExecutor'; backup: Address | null };

const ACTION_PREFIX = {
  AddSigner: 1, RemoveSigner: 2, SetRootKey: 3, SetExecutor: 4, SetCode: 5, SetRecoveryKeys: 6, RemoveRecoveryKeys: 7, CancelRecovery: 8, SendMessage: 9,
  Schedule: 10, CancelScheduled: 11, SetTreasury: 12, AddKnownOnlySigner: 13, SetRootDelay: 14, ProposeSafeAddress: 15, Exit: 16, SetBackupExecutor: 17,
} as const;

function actionCell(action: TonRootAction): Cell {
  const builder: Builder = beginCell().storeUint(ACTION_PREFIX[action.kind], 8);
  if (action.kind === 'SetExecutor') builder.storeAddress(action.executor);
  else if (action.kind === 'SetTreasury') builder.storeAddress(action.treasury);
  else if (action.kind === 'SetCode') builder.storeRef(action.code);
  else if (action.kind === 'SetRootDelay') builder.storeUint(action.delay, 32);
  else if (action.kind === 'ProposeSafeAddress') builder.storeAddress(action.safe);
  else if (action.kind === 'Exit') builder.storeAddress(action.jettonWallet).storeCoins(action.amount);
  else if (action.kind === 'SetBackupExecutor') builder.storeAddress(action.backup);
  else if (action.kind === 'SendMessage') builder.storeUint(action.mode, 8).storeRef(action.message);
  else if (action.kind === 'SetRecoveryKeys') {
    const keys = Dictionary.empty(Dictionary.Keys.BigUint(256), p256KeyValue);
    for (const key of action.keys) keys.set(keyId(key), key);
    builder.storeUint(action.threshold, 8).storeDict(keys).storeUint(action.scopeModule, 160).storeUint(action.scopeAccount, 160);
  } else if (action.kind === 'AddSigner' || action.kind === 'RemoveSigner' || action.kind === 'SetRootKey' || action.kind === 'AddKnownOnlySigner') {
    builder.storeUint(action.key.x, 256).storeUint(action.key.y, 256);
  } else if (action.kind === 'Schedule' || action.kind === 'CancelScheduled') {
    builder.storeUint(BigInt(action.actionsHash), 256);
  } // RemoveRecoveryKeys, CancelRecovery: no fields
  return builder.endCell();
}

/** Send mode of a root `SendMessage`: the wallet pays the forward fees separately (+1), errors are not ignored. */
export const TON_SEND_PAY_FEES_SEPARATELY = 1;

/** An internal message of `value` nanoton to `to` (non-bounceable to a wallet that may not exist yet). */
export function tonTransferMessage(to: Address, value: bigint, bounce = false): Cell {
  return beginCell()
    .storeUint(0, 1).storeBit(true).storeBit(bounce).storeBit(false) // int_msg_info$0 ihr_disabled bounce bounced
    .storeUint(0, 2).storeAddress(to) // src: addr_none (the wallet), dest
    .storeCoins(value).storeBit(false) // value, no extra currencies
    .storeCoins(0).storeCoins(0).storeUint(0, 64).storeUint(0, 32) // ihr_fee, fwd_fee, created_lt, created_at
    .storeBit(false).storeBit(false) // no state init, empty body in place
    .endCell();
}

/**
 * A jetton transfer from the wallet's own jetton wallet (`jettonWallet`): `amount` to `to`, the excess TON back to
 * `responseTo`; `attach` nanoton pays the jetton wallets' fees.
 */
export function jettonTransferMessage(jettonWallet: Address, to: Address, amount: bigint, responseTo: Address, attach: bigint, queryId = 0n): Cell {
  const body = beginCell()
    .storeUint(0x0f8a7ea5, 32).storeUint(queryId, 64).storeCoins(amount).storeAddress(to).storeAddress(responseTo)
    .storeBit(false).storeCoins(1n).storeBit(false) // no custom payload, 1 nanoton forwarded with an empty payload
    .endCell();
  return beginCell()
    .storeUint(0, 1).storeBit(true).storeBit(true).storeBit(false)
    .storeUint(0, 2).storeAddress(jettonWallet)
    .storeCoins(attach).storeBit(false)
    .storeCoins(0).storeCoins(0).storeUint(0, 64).storeUint(0, 32)
    .storeBit(false).storeBit(true).storeRef(body) // body by reference
    .endCell();
}

function actionsDict(actions: TonRootAction[]) {
  const dict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  actions.forEach((action, index) => dict.set(index, actionCell(action)));
  return dict;
}

/** The cell hash of the actions dictionary — what a v5 wallet schedules them under (and the `actionsHash` of the digest). */
export function tonActionsHash(actions: TonRootAction[]): Hex {
  // No actions: 0, as the wallet hashes an empty map (audit TON-10).
  if (actions.length === 0) return `0x${'0'.repeat(64)}`;
  return `0x${beginCell().storeDictDirect(actionsDict(actions)).endCell().hash().toString('hex')}`;
}

/** The first wallet code version with the 24-hour root timelock (audit/INTERNAL_REVIEW.md X-1). */
export const TON_WALLET_TIMELOCK_VERSION = 5;
/** The first version with the owner's root delay (`SetRootDelay`, getter `rootDelay`). */
export const TON_ROOT_DELAY_VERSION = 8;
/** The first version with the fee cap's per-token allowance; earlier wallets refuse a fee leg above a tenth. */
export const TON_FEE_ALLOWANCE_VERSION = 10;
/** The first version where recovery ranks above root (the recovery keys cancel, root + recovery keys resolve), the exit address. */
export const TON_RECOVERY_ABOVE_ROOT_VERSION = 11;
/** The first code with the 2-of-2 recovery policy (two keys, both start a recovery, one cancels). */
export const TON_RECOVERY_TWO_OF_TWO_VERSION = 15;
/** The first wallet code that adds a known recipient by an amount-0 item and forgets one (exits 442/443). */
export const TON_KNOWN_CHANGE_VERSION = 12;
/** The first version with Welsent's backup executor in the initial data (`walletData({ backup })`, with a registry) — the address. */
export const TON_BACKUP_EXECUTOR_VERSION = 11;
export const OP_EXECUTE_SCHEDULED = 0x57e1c005;

/** `ExecuteScheduled`: anyone runs what the root key scheduled, once due — its exact actions, no signature (v5). */
export function executeScheduledBody(actions: TonRootAction[], queryId = 0n): Cell {
  return beginCell().storeUint(OP_EXECUTE_SCHEDULED, 32).storeUint(queryId, 64).storeDict(actionsDict(actions)).endCell();
}

/**
 * How a v5 wallet's timelock splits a root operation: a signature applies at once only to `RemoveSigner`,
 * `CancelRecovery` and `CancelScheduled`. All of them cancellations — as they are (`scheduled: null`); otherwise every
 * action but the stops (`CancelRecovery`, `CancelScheduled`) is scheduled — a signer removal with it, so a root key change
 * never drops the old key before the new one is in. The stops go in the same signed operation as the `Schedule`.
 */
export function splitTonRootActions(
  actions: TonRootAction[], currentDelay?: number,
  /** The SetCode is of a code the wallet's registry approved, sent through it (`registryForwardBody`): at once (v8). */
  approvedSetCode = false,
): { immediate: TonRootAction[]; scheduled: TonRootAction[] | null } {
  const stop = (action: TonRootAction) => action.kind === 'CancelRecovery' || action.kind === 'CancelScheduled' || (approvedSetCode && action.kind === 'SetCode');
  // v8: a delay no shorter than the current one applies at once.
  const raise = (action: TonRootAction) => currentDelay !== undefined && action.kind === 'SetRootDelay' && raisesRootDelay(action.delay, currentDelay);
  if (actions.every((action) => stop(action) || raise(action) || action.kind === 'RemoveSigner')) return { immediate: actions, scheduled: null };
  return { immediate: actions.filter(stop), scheduled: actions.filter((action) => !stop(action)) };
}

/** `keccak256(ROOT_TYPEHASH ‖ chainId ‖ wallet ‖ nonce ‖ validUntil ‖ cell hash of the actions dictionary)`. */
export function tonRootDigest(chainId: number, wallet: Address, nonce: bigint, validUntil: number, actions: TonRootAction[]): Hex {
  return keccak256(concatHex([ROOT_TYPEHASH, word(chainId), accountId(wallet), word(nonce), word(validUntil), tonActionsHash(actions)]));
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

export const sha256 = (data: Buffer) => Buffer.from(nobleSha256(data));

export const OP_INITIATE_RECOVERY = 0x57e1c003;
export const OP_EXECUTE_RECOVERY = 0x57e1c004;
const RECOVERY_DOMAIN = keccak256(toHex('Welsent.Recovery.v1'));

export interface TonRecoveryRequest {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  authenticatorIdHash: Hex;
  validUntil: number;
}

/**
 * What a recovery key signs for a v2 wallet: the EVM RecoveryModule's challenge for the scope (its module and the owner's
 * smart account, as 32-byte words) — the same bytes the EVM module and the TRON wallet check, so one approval covers
 * every network; without a scope, this wallet's account id as both module and account.
 */
export function tonRecoveryChallenge(scope: { module: bigint; account: bigint } | null, wallet: Address, request: TonRecoveryRequest): Hex {
  const self = accountId(wallet);
  return keccak256(concatHex([
    RECOVERY_DOMAIN, scope ? word(scope.module) : self, scope ? word(scope.account) : self,
    request.requestId, request.newX, request.newY, request.authenticatorIdHash, word(request.validUntil),
  ]));
}

/** Anyone's InitiateRecovery: the request and the recovery keys' approvals of its challenge. */
export function initiateRecoveryBody(request: TonRecoveryRequest, approvals: Array<{ key: P256Point; webAuthn: TonWebAuthn }>, queryId = 0n): Cell {
  const dict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  approvals.forEach((approval, index) => dict.set(index, beginCell()
    .storeUint(approval.key.x, 256).storeUint(approval.key.y, 256).storeRef(webAuthnCell(approval.webAuthn)).endCell()));
  const requestCell = beginCell()
    .storeUint(BigInt(request.requestId), 256).storeUint(BigInt(request.newX), 256).storeUint(BigInt(request.newY), 256)
    .storeRef(beginCell().storeUint(BigInt(request.authenticatorIdHash), 256).storeUint(request.validUntil, 48))
    .endCell();
  return beginCell().storeUint(OP_INITIATE_RECOVERY, 32).storeUint(queryId, 64).storeRef(requestCell).storeDict(dict).endCell();
}

/** Anyone's ExecuteRecovery once the timelock is over. */
export function executeRecoveryBody(queryId = 0n): Cell {
  return beginCell().storeUint(OP_EXECUTE_RECOVERY, 32).storeUint(queryId, 64).endCell();
}

// ------------------------------------------------------------------ the version registry (welsent_registry.tolk, v8)

/** `Forward` to the registry; what the registry sends the wallet (`ExecuteApprovedUpgrade`). */
export const OP_REGISTRY_FORWARD = 0x57e1f003;
export const OP_EXECUTE_APPROVED_UPGRADE = 0x57e1c006;

/** The registry's initial data: its owner and the approval delay in seconds. */
export function registryData(owner: Address, delay: number): Cell {
  return beginCell().storeAddress(owner).storeUint(delay, 32).storeDict(null).storeAddress(null).storeUint(0, 32).endCell();
}

/** `Propose` (the owner): the code hash is approved `delay` later; a v2 registry also takes its version number. */
export function registryProposeBody(codeHash: bigint, version?: number): Cell {
  const body = beginCell().storeUint(0x57e1f001, 32).storeUint(0, 64).storeUint(codeHash, 256);
  if (version !== undefined) body.storeUint(version, 32);
  return body.endCell();
}

/** v2 registry → v11 wallet: an approved code with its version number (a SetCode at once only for a higher version). */
export const OP_EXECUTE_APPROVED_UPGRADE_V2 = 0x57e1c00a;

/** `Cancel` (the owner): a proposal, or an approved version, at once. */
export function registryCancelBody(codeHash: bigint): Cell {
  return beginCell().storeUint(0x57e1f002, 32).storeUint(0, 64).storeUint(codeHash, 256).endCell();
}

/**
 * `Forward` (anyone): the owner's signed root operation (`executeRootBody` of a lone SetCode) to `wallet`, with the
 * approved code's hash — the registry checks it and the wallet applies the SetCode at once.
 */
export function registryForwardBody(input: { wallet: Address; codeHash: bigint; root: Cell; queryId?: bigint }): Cell {
  // The query id goes on to the wallet (`ExecuteApprovedUpgrade`): its execution is found by it.
  return beginCell().storeUint(OP_REGISTRY_FORWARD, 32).storeUint(input.queryId ?? 0n, 64).storeAddress(input.wallet).storeUint(input.codeHash, 256).storeRef(input.root).endCell();
}

// ------------------------------------------------------------------ recovery above root, the exit address (v11)

export const OP_APPLY_SAFE_ADDRESS = 0x57e1c007;
export const OP_CANCEL_RECOVERY_BY_KEYS = 0x57e1c008;
export const OP_RESOLVE = 0x57e1c009;
const CANCEL_DOMAIN = keccak256(toHex('Welsent.RecoveryCancel.v1'));
const RESOLVE_DOMAIN = keccak256(toHex('Welsent.RecoveryResolve.v1'));

export interface TonCancelRequest {
  requestId: Hex;
  validUntil: number;
}

/** What the root key and the recovery keys decide together: zero `newX`/`newY` keeps the root key; `threshold` 0 keeps the recovery keys. */
export interface TonResolveRequest {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  authenticatorIdHash: Hex;
  threshold: 0 | 1 | 2;
  keysHash: Hex;
  validUntil: number;
}

const scopeOf = (scope: { module: bigint; account: bigint } | null, wallet: Address): [Hex, Hex] => {
  const self = accountId(wallet);
  return [scope ? word(scope.module) : self, scope ? word(scope.account) : self];
};

/** The EVM RecoveryModule's cancel challenge for the scope (one approval covers every network). */
export function tonCancelChallenge(scope: { module: bigint; account: bigint } | null, wallet: Address, request: TonCancelRequest): Hex {
  return keccak256(concatHex([CANCEL_DOMAIN, ...scopeOf(scope, wallet), request.requestId, word(request.validUntil)]));
}

/** The EVM RecoveryModule's resolve challenge for the scope (one approval covers every network). */
export function tonResolveChallenge(scope: { module: bigint; account: bigint } | null, wallet: Address, request: TonResolveRequest): Hex {
  return keccak256(concatHex([
    RESOLVE_DOMAIN, ...scopeOf(scope, wallet), request.requestId, request.newX, request.newY, request.authenticatorIdHash,
    word(request.threshold), request.keysHash, word(request.validUntil),
  ]));
}

/** The new recovery keys in key id order — the order every network's `keysHash` is computed in. */
export function sortedRecoveryKeys(keys: P256Point[]): P256Point[] {
  return [...keys].sort((a, b) => (keyId(a) < keyId(b) ? -1 : keyId(a) > keyId(b) ? 1 : 0));
}

/** `keccak256(abi.encode(bytes32[2][] keys))` of `keys` in key id order — the EVM module's `keysHash`. */
export function tonRecoveryKeysHash(keys: P256Point[]): Hex {
  return keccak256(concatHex([word(32), word(keys.length), ...sortedRecoveryKeys(keys).flatMap((key) => [word(key.x), word(key.y)])]));
}

const approvalsDict = (approvals: Array<{ key: P256Point; webAuthn: TonWebAuthn }>) => {
  const dict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  approvals.forEach((approval, index) => dict.set(index, approvalCell(approval)));
  return dict;
};
const approvalCell = (approval: { key: P256Point; webAuthn: TonWebAuthn }) =>
  beginCell().storeUint(approval.key.x, 256).storeUint(approval.key.y, 256).storeRef(webAuthnCell(approval.webAuthn)).endCell();

/** Anyone's CancelRecoveryByKeys: the recovery keys' approvals of cancelling the pending recovery. */
export function cancelRecoveryByKeysBody(request: TonCancelRequest, approvals: Array<{ key: P256Point; webAuthn: TonWebAuthn }>, queryId = 0n): Cell {
  const requestCell = beginCell().storeUint(BigInt(request.requestId), 256).storeUint(request.validUntil, 48).endCell();
  return beginCell().storeUint(OP_CANCEL_RECOVERY_BY_KEYS, 32).storeUint(queryId, 64).storeRef(requestCell).storeDict(approvalsDict(approvals)).endCell();
}

/** Anyone's Resolve: the decision, the new recovery keys (empty when kept), the root key's and the recovery keys' approvals. */
export function resolveBody(
  request: TonResolveRequest, keys: P256Point[], rootApproval: { key: P256Point; webAuthn: TonWebAuthn },
  approvals: Array<{ key: P256Point; webAuthn: TonWebAuthn }>, queryId = 0n,
): Cell {
  const terms = beginCell().storeUint(BigInt(request.authenticatorIdHash), 256).storeUint(request.threshold, 8).storeUint(BigInt(request.keysHash), 256)
    .storeUint(request.validUntil, 48).endCell();
  const requestCell = beginCell().storeUint(BigInt(request.requestId), 256).storeUint(BigInt(request.newX), 256).storeUint(BigInt(request.newY), 256)
    .storeRef(terms).endCell();
  const keyDict = Dictionary.empty(Dictionary.Keys.BigUint(256), p256KeyValue);
  for (const key of keys) keyDict.set(keyId(key), key);
  return beginCell().storeUint(OP_RESOLVE, 32).storeUint(queryId, 64).storeRef(requestCell).storeDict(keyDict)
    .storeRef(approvalCell(rootApproval)).storeDict(approvalsDict(approvals)).endCell();
}

/** v13: the executors registry's message a wallet takes its executor from (welsent_executors.tolk). */
export const OP_EXECUTOR_FROM_REGISTRY = 0x57e1c00c;
/** v13: the executor links a wallet made before to its executors registry, once (refused from v14). */
export const OP_LINK_REGISTRY = 0x57e1c00d;
/** v13: the first wallet code with an executors registry. */
export const TON_EXECUTORS_REGISTRY_VERSION = 13;
/** v14 (audit R3-11): the first wallet code that refuses LinkRegistry — only a wallet made with its registry is linked. */
export const TON_LINK_REFUSED_VERSION = 14;

export function linkRegistryBody(registry: Address, queryId = 0n): Cell {
  return beginCell().storeUint(OP_LINK_REGISTRY, 32).storeUint(queryId, 64).storeAddress(registry).endCell();
}

/** Anyone's ApplySafeAddress: the proposed exit address takes effect once due. */
export function applySafeAddressBody(queryId = 0n): Cell {
  return beginCell().storeUint(OP_APPLY_SAFE_ADDRESS, 32).storeUint(queryId, 64).endCell();
}
