import { raisesRootDelay } from './root-operation.js';
import { Buffer } from 'buffer';
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, parseAbiParameters, toFunctionSelector, type Abi, type Hex } from 'viem';
import { base58CheckDecode, base58CheckEncode } from './encoding.js';
import { p256RS, type MandateWebAuthn } from './mandate.js';
import {
  approvalArg, canonicalKeySet, recoveryKeyId, sortedApprovals, type RecoveryApproval, type RecoveryCancelTerms, type RecoveryKey, type RecoveryKeySet, type RecoveryRequestTerms,
  type RecoveryResolveTerms,
} from './recovery.js';

/**
 * TRON's WelsentWallet (src/WelsentWallet.sol; SECURITY-CRITICAL): addresses, the root digest the
 * Passkey signs and the wallet's own calls. Must match the contract byte for byte.
 */

// Parsed at runtime only: viem's type-level parsing of a human-readable ABI this size costs minutes of typecheck.
const WELSENT_WALLET_ABI: readonly string[] = [
  'struct MandateItem { address token; address recipient; uint256 amount; address feeRecipient; uint256 feeAmount; uint48 validUntil; bytes32 itemId; }',
  'struct WebAuthnAuth { bytes authenticatorData; string clientDataJSON; uint256 challengeIndex; uint256 typeIndex; bytes32 r; bytes32 s; }',
  'function executeMandate(MandateItem item, bytes32[] proof, bytes32 signerX, bytes32 signerY, WebAuthnAuth auth)',
  'function used(bytes32 leaf) view returns (bool)',
  // v8 and later: a signed set in one packed call (`encodeTronMandates`), items skipped when unpayable; the fee reserve.
  'function executeMandates(bytes data)',
  // v10 and later: the packed data is the calldata after the selector, no ABI wrapping (`tronExecuteMandatesData`).
  'function executeMandates()',
  'function isRootKey(bytes32 x, bytes32 y) view returns (bool)',
  'function rootKey() view returns (bytes32)',
  'error NotRootKey()',
  'error InsufficientFunds()',
  'function itemPaid(bytes32 itemId) view returns (bool)',
  'function reserved(address token) view returns (uint256)',
  'function reserveTokens() view returns (address[])',
  'function collectFees(address token)',
  'event MandateItemSkipped(bytes32 indexed itemId, uint8 reason)',
  'event FeesCollected(address indexed token, address indexed treasury, uint256 amount)',
  'error MalformedMandates()',
  'error BelowReserve(address token)',
  'error ReservedTokenCall(address token)',
  'error NothingToCollect(address token)',
  'function isSigner(bytes32 x, bytes32 y) view returns (bool)',
  'function createWallet(bytes32 index, address executor, bytes32 x, bytes32 y) returns (address)',
  // v5 factory and later (audit/INTERNAL_REVIEW.md X-1): the treasury is in the address too.
  'function createWallet(bytes32 index, address executor, address treasury, bytes32 x, bytes32 y) returns (address)',
  // v11 factory and later: the backup executor is in the address too.
  'function createWallet(bytes32 index, address executor, address backup, address treasury, bytes32 x, bytes32 y) returns (address)',
  'function knownRecipient(address recipient) view returns (bool)',
  'function treasury() view returns (address)',
  'function setTreasury(address treasury_)',
  'struct Call { address target; uint256 value; bytes data; }',
  'struct RecoveryRequest { bytes32 requestId; bytes32 newX; bytes32 newY; bytes32 authenticatorIdHash; uint48 validUntil; }',
  'struct Approval { bytes32 x; bytes32 y; WebAuthnAuth webAuthn; }',
  'struct Pending { bytes32 requestId; bytes32 newX; bytes32 newY; uint48 readyAt; }',
  'function executeRoot(Call[] calls, uint48 validUntil, bytes32[] merkleProof, WebAuthnAuth auth)',
  // v10 and later: with the root key (the wallet keeps its hash); the 4-argument form is a wallet before v10's.
  'function executeRoot(Call[] calls, uint48 validUntil, bytes32[] merkleProof, WebAuthnAuth auth, bytes32 x, bytes32 y)',
  'function rootNonce() view returns (uint256)',
  'function rootDigest(uint256 nonce, uint48 validUntil, Call[] calls) view returns (bytes32)',
  'function addSigner(bytes32 x, bytes32 y)',
  'function addKnownOnlySigner(bytes32 x, bytes32 y)',
  'function knownOnly(bytes32 signerId) view returns (bool)',
  'function removeSigner(bytes32 signerId)',
  'function setRootKey(bytes32 x, bytes32 y)',
  'function setRecoveryKeys(uint8 threshold, bytes32[2][] keys, address scopeModule, address scopeAccount)',
  'function removeRecoveryKeys()',
  'function cancelRecovery()',
  'function initiateRecovery(RecoveryRequest request, Approval[] approvals)',
  // v11 and later: recovery ranks above root — the recovery keys cancel; root and the recovery keys decide together.
  'struct CancelRequest { bytes32 requestId; uint48 validUntil; }',
  'struct ResolveRequest { bytes32 requestId; bytes32 newX; bytes32 newY; bytes32 authenticatorIdHash; uint8 threshold; bytes32 keysHash; uint48 validUntil; }',
  'function cancelRecovery(CancelRequest request, Approval[] approvals)',
  'function resolve(ResolveRequest request, bytes32[2][] keys, Approval rootApproval, Approval[] approvals)',
  // v11 and later: the emergency exit address.
  'function proposeSafeAddress(address safe)',
  'function applySafeAddress()',
  'function safeAddress() view returns (address)',
  'function safeProposal() view returns (address safe, uint48 readyAt, uint208 epoch)',
  'function executeRecovery()',
  'function recoveryThreshold() view returns (uint8)',
  'function isRecoveryKey(bytes32 x, bytes32 y) view returns (bool)',
  'function pending() view returns (Pending)',
  'function recoveryScopeModule() view returns (address)',
  'function recoveryScopeAccount() view returns (address)',
  'function VERSION() view returns (uint256)',
  // v7 and later: a registry-approved implementation, at once (`_isImmediate`); the registry the wallet was built with.
  'function upgradeTo(address newImplementation)',
  'function registry() view returns (address)',
  'function schedule(bytes32 callsHash)',
  'function cancelScheduled(bytes32 callsHash)',
  'function executeScheduled(Call[] calls)',
  'function readyAtOf(bytes32 callsHash) view returns (uint48)',
  'function setRootDelay(uint48 delay)',
  'function rootDelay() view returns (uint48)',
  'error MustBeScheduled(uint256 index)',
  'error AlreadyScheduled(bytes32 callsHash)',
  'error NotScheduled(bytes32 callsHash)',
  'error ScheduleNotDue(uint48 readyAt)',
  'error ScheduleExpired(uint48 readyAt)',
  'error InvalidPolicy(uint8 threshold, uint256 keyCount)',
  'error DuplicateKey(bytes32 keyId)',
  'error InvalidNewOwner()',
  'error RequestExpired(bytes32 requestId)',
  'error RequestAlreadyUsed(bytes32 requestId)',
  'error NotEnoughApprovals(uint256 valid, uint8 threshold)',
  'error NoRecoveryKeys()',
  'error NoPendingRecovery()',
  'error TimelockNotElapsed(uint48 readyAt)',
  'error InvalidScope()',
  'error AlreadyInitialized()',
  'error NotExecutor()',
  'error NotSelf()',
  'error InvalidItem()',
  'error ItemExpired()',
  'error ItemAlreadyUsed(bytes32 leaf)',
  'error SignerNotRegistered()',
  'error InvalidSignature()',
  'error OperationExpired()',
  'error CallFailed(uint256 index, bytes result)',
  'error TransferFailed(address token, address to)',
];
export const welsentWalletAbi: Abi = parseAbi(WELSENT_WALLET_ABI);

/** base58 TRON address → the 20-byte hex form contracts see. */
export function tronToHex(address: string): Hex {
  const decoded = base58CheckDecode(address);
  if (!decoded || decoded.length !== 21 || decoded[0] !== 0x41) throw new Error(`Not a TRON address: ${address}`);
  return `0x${decoded.subarray(1).toString('hex')}`;
}

/** 20-byte hex (with or without TRON's 0x41 prefix) → base58 TRON address. */
export function hexToTron(address: string): string {
  const clean = address.replace(/^0x/, '').toLowerCase();
  const body = clean.length === 42 && clean.startsWith('41') ? clean.slice(2) : clean;
  if (!/^[0-9a-f]{40}$/.test(body)) throw new Error(`Not a 20-byte address: ${address}`);
  return base58CheckEncode(Buffer.from(`41${body}`, 'hex'));
}

const word = (value: bigint): Hex => `0x${value.toString(16).padStart(64, '0')}`;
const ZERO: Hex = '0x0000000000000000000000000000000000000000';
const ROOT_TYPEHASH = keccak256(Buffer.from('RootOperation(uint256 chainId,address account,uint256 nonce,uint48 validUntil,bytes32 callsHash)'));
/** How long a TRON root operation (signer changes) stays executable after the owner signs it. */
export const TRON_ROOT_OPERATION_TTL_SECONDS = 24 * 60 * 60;

/** A call the wallet makes as itself in a root operation (`to` — 20-byte hex). */
export interface TronRootCall { to: Hex; value: bigint; data: Hex }

/** What the root Passkey signs for this network (`WelsentWallet.rootDigest`), a leaf of the multi-network Merkle root. */
export function tronRootDigest(chainId: number, wallet: Hex, nonce: bigint, validUntil: number, calls: TronRootCall[]): Hex {
  const callsHash = keccak256(encodeAbiParameters(parseAbiParameters('(address target, uint256 value, bytes data)[]'), [
    calls.map((call) => ({ target: call.to, value: call.value, data: call.data })),
  ]));
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, uint256, address, uint256, uint48, bytes32'), [
    ROOT_TYPEHASH, BigInt(chainId), wallet, nonce, validUntil, callsHash,
  ]));
}

/** `keccak256(abi.encode(calls))` — the key a v4 wallet schedules calls under (as in its `rootDigest`). */
export function tronCallsHash(calls: TronRootCall[]): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('(address target, uint256 value, bytes data)[]'), [
    calls.map((call) => ({ target: call.to, value: call.value, data: call.data })),
  ]));
}

/** `executeScheduled(calls)`: anyone runs what the root key scheduled, once due (v4). */
export function tronExecuteScheduledData(calls: TronRootCall[]): Hex {
  return encodeFunctionData({
    abi: welsentWalletAbi, functionName: 'executeScheduled', args: [calls.map((call) => ({ target: call.to, value: call.value, data: call.data }))],
  });
}

/** The first `WelsentWallet` version with the 24-hour root timelock (audit/INTERNAL_REVIEW.md X-1). */
export const TRON_WALLET_TIMELOCK_VERSION = 4;
/** The first `WelsentWallet` version with known-only signers. */
export const TRON_KNOWN_ONLY_VERSION = 6;
/** The first version with the owner's root delay (`setRootDelay`, `rootDelay`); an implementation the registry approved at once. */
export const TRON_ROOT_DELAY_VERSION = 7;
/** The first version with the fee cap's per-token allowance (`feeAllowance`); earlier wallets refuse a fee leg above a tenth. */
export const TRON_FEE_ALLOWANCE_VERSION = 9;
/** The first version where a known recipient is added by an amount-0 item and forgotten by the sentinel token (skip code 10). */
export const TRON_KNOWN_CHANGE_VERSION = 12;
/** The first version where recovery ranks above root — the recovery keys cancel (`cancelRecovery(request, approvals)`), not the root key. */
export const TRON_RECOVERY_ABOVE_ROOT_VERSION = 11;
/** The first version with the 2-of-2 recovery policy (two keys, both start a recovery, one cancels; factory v15). */
export const TRON_RECOVERY_TWO_OF_TWO_VERSION = 15;
/** The first version of wallets with Welsent's backup executor beside the primary — in the factory's salt (`createWallet` of six). */
export const TRON_BACKUP_EXECUTOR_VERSION = 11;
/**
 * The first version with the executor read from a `WelsentExecutors` registry (adopted at creation,
 * or by `adoptExecutors` after an upgrade); no backup executor — the factory's salt keeps its place, zero.
 */
export const TRON_EXECUTORS_REGISTRY_VERSION = 13;
/**
 * The first version whose factory's salt carries the wallet's `WelsentExecutors` in that place (audit R3-11): the
 * wallet is linked to it at creation, never by matching a registry's current executor.
 */
export const TRON_REGISTRY_IN_ADDRESS_VERSION = 14;

/**
 * How a v4 wallet's timelock splits a root operation: a signature applies at once only to cancellations (`removeSigner`,
 * `cancelRecovery`, `cancelScheduled` — the wallet's own, no TRX), the rest is scheduled. All cancellations — as they
 * are (`scheduled: null`); otherwise every call but the stops (`cancelRecovery`, `cancelScheduled`) is scheduled — a
 * signer removal with it, so a root key change never drops the old key before the new one is in.
 */
export function splitTronRootCalls(wallet: Hex, calls: TronRootCall[], currentDelay?: number): { immediate: TronRootCall[]; scheduled: TronRootCall[] | null } {
  const selector = (call: TronRootCall) => call.data.slice(0, 10).toLowerCase();
  const own = (call: TronRootCall) => call.to.toLowerCase() === wallet.toLowerCase() && call.value === 0n;
  const stops = new Set<string>([toFunctionSelector('cancelRecovery()'), toFunctionSelector('cancelScheduled(bytes32)')]);
  const removeSigner = toFunctionSelector('removeSigner(bytes32)');
  const upgradeTo = toFunctionSelector('upgradeTo(address)');
  const setRootDelay = toFunctionSelector('setRootDelay(uint48)');
  // A registry-approved upgrade applies at once too (the executor offers only an approved one): it is never scheduled.
  const isStop = (call: TronRootCall) => own(call) && (stops.has(selector(call)) || selector(call) === upgradeTo);
  // v7 and later: a delay no shorter than the current one applies at once.
  const isRaise = (call: TronRootCall) => currentDelay !== undefined && own(call) && selector(call) === setRootDelay
    && raisesRootDelay(Number(BigInt(`0x${call.data.slice(10)}`)), currentDelay);
  if (calls.every((call) => isStop(call) || isRaise(call) || (own(call) && selector(call) === removeSigner))) return { immediate: calls, scheduled: null };
  return { immediate: calls.filter(isStop), scheduled: calls.filter((call) => !isStop(call)) };
}

/** The wallet's own calls of a root operation (all to itself). */
export const tronWalletCalls = {
  addSigner: (wallet: Hex, x: Hex, y: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'addSigner', args: [x, y] }) }),
  /** v6 and later: a signer that pays only recipients the wallet has paid (a company's server key). */
  addKnownOnlySigner: (wallet: Hex, x: Hex, y: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'addKnownOnlySigner', args: [x, y] }) }),
  removeSigner: (wallet: Hex, signerId: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'removeSigner', args: [signerId] }) }),
  /** v7 and later: the move to a newer implementation its registry approved — applies at once, under the signature alone. */
  upgradeTo: (wallet: Hex, implementation: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'upgradeTo', args: [implementation] }) }),
  setRecoveryKeys: (wallet: Hex, set: RecoveryKeySet, scope: { module: Hex; account: Hex } | null): TronRootCall => ({
    to: wallet, value: 0n,
    data: encodeFunctionData({
      abi: welsentWalletAbi, functionName: 'setRecoveryKeys',
      args: [set.threshold, canonicalKeySet(set).keys.map((key) => [key.x, key.y] as const), scope?.module ?? ZERO, scope?.account ?? ZERO],
    }),
  }),
  removeRecoveryKeys: (wallet: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'removeRecoveryKeys' }) }),
  cancelRecovery: (wallet: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'cancelRecovery' }) }),
  /** v4: the root operation's calls to run 24 hours later (`tronCallsHash`); and the owner's cancel of it. */
  schedule: (wallet: Hex, callsHash: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'schedule', args: [callsHash] }) }),
  cancelScheduled: (wallet: Hex, callsHash: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'cancelScheduled', args: [callsHash] }) }),
  /** v7 and later: the owner's root delay in seconds. */
  setRootDelay: (wallet: Hex, delay: number): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'setRootDelay', args: [delay] }) }),
  /** v11 and later: the emergency exit address — signed in the signing window, alone, at once (in effect after the delay). */
  proposeSafeAddress: (wallet: Hex, safe: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'proposeSafeAddress', args: [safe] }) }),
  /** v11 and later: the exit — a token's `transfer(safe, amount)`, TRX to `safe` with no data (`token` null); at once. */
  exit: (safe: Hex, token: Hex | null, amount: bigint): TronRootCall => (token === null
    ? { to: safe, value: amount, data: '0x' }
    : { to: token, value: 0n, data: encodeFunctionData({ abi: parseAbi(['function transfer(address to, uint256 amount) returns (bool)']), functionName: 'transfer', args: [safe, amount] }) }),
  /** v3 wallets only. */
  setRootKey: (wallet: Hex, x: Hex, y: Hex): TronRootCall => ({ to: wallet, value: 0n, data: encodeFunctionData({ abi: welsentWalletAbi, functionName: 'setRootKey', args: [x, y] }) }),
};

/** A Passkey assertion as the wallet's `WebAuthnAuth` struct. */
export function authOf(webAuthn: MandateWebAuthn) {
  const { r, s } = p256RS(webAuthn.signatureDer);
  const json = webAuthn.clientDataJSON;
  return {
    authenticatorData: webAuthn.authenticatorData, clientDataJSON: json,
    challengeIndex: BigInt(json.indexOf('"challenge"')), typeIndex: BigInt(json.indexOf('"type"')), r, s,
  };
}

/** v11: `cancelRecovery(request, approvals)` — the recovery keys at the threshold (challenge: `recoveryCancelChallenge` of the scope). */
export function tronCancelRecoveryData(terms: RecoveryCancelTerms, approvals: RecoveryApproval[]): Hex {
  return encodeFunctionData({ abi: welsentWalletAbi, functionName: 'cancelRecovery', args: [terms, sortedApprovals(approvals)] });
}

/** v11: `resolve(request, keys, rootApproval, approvals)` — the root key and the recovery keys together, at once. */
export function tronResolveData(terms: RecoveryResolveTerms, keys: RecoveryKey[], rootApproval: RecoveryApproval, approvals: RecoveryApproval[]): Hex {
  const sortedKeys = [...keys].sort((a, b) => (BigInt(recoveryKeyId(a)) < BigInt(recoveryKeyId(b)) ? -1 : 1)).map((key) => [key.x, key.y] as const);
  return encodeFunctionData({ abi: welsentWalletAbi, functionName: 'resolve', args: [terms, sortedKeys, approvalArg(rootApproval), sortedApprovals(approvals)] });
}

/** `initiateRecovery(request, approvals)` with the approvals sorted by key id, as the wallet requires. */
export function tronInitiateRecoveryData(terms: RecoveryRequestTerms, approvals: RecoveryApproval[]): Hex {
  const sorted = [...approvals].sort((a, b) => (BigInt(recoveryKeyId(a)) < BigInt(recoveryKeyId(b)) ? -1 : 1));
  return encodeFunctionData({
    abi: welsentWalletAbi, functionName: 'initiateRecovery',
    args: [terms, sorted.map((approval) => ({ x: approval.x, y: approval.y, webAuthn: authOf(approval.webAuthn) }))],
  });
}

export function tronExecuteRecoveryData(): Hex {
  return encodeFunctionData({ abi: welsentWalletAbi, functionName: 'executeRecovery' });
}

/** A `WelsentWalletFactory` and the init-code hash its wallets' addresses commit to. */
export interface TronWalletFactory {
  factory: string;
  initCodeHash: Hex;
  /** The wallet version the factory creates (absent — 4 or earlier): from 5 the treasury is in the address. */
  version?: number;
}

/**
 * The wallet's address before it exists: `keccak256(0x41 ‖ factory ‖ salt ‖ initCodeHash)[12:]` with the factory's
 * salt `keccak256(abi.encode(index, executor, x, y))` (`WelsentWalletFactory.saltOf`).
 */
export function tronWalletAddress(input: {
  factory: string; initCodeHash: Hex; executor: Hex; owner: { x: bigint; y: bigint }; index: bigint;
  /** A v5 or later factory's (audit/INTERNAL_REVIEW.md X-1): `saltOf(index, executor, treasury, x, y)`; absent — an earlier factory. */
  treasury?: Hex;
  /** A v11 or later factory's: `saltOf(index, executor, backup, treasury, x, y)` — with the treasury; v11–v12 the backup
   * executor, v13 zero, v14 and later the wallet's executors registry (`TRON_REGISTRY_IN_ADDRESS_VERSION`). */
  backup?: Hex;
}): string {
  const salt = input.backup && input.treasury
    ? keccak256(encodeAbiParameters(parseAbiParameters('bytes32, address, address, address, bytes32, bytes32'), [
      word(input.index), input.executor, input.backup, input.treasury, word(input.owner.x), word(input.owner.y),
    ]))
    : input.treasury
    ? keccak256(encodeAbiParameters(parseAbiParameters('bytes32, address, address, bytes32, bytes32'), [
      word(input.index), input.executor, input.treasury, word(input.owner.x), word(input.owner.y),
    ]))
    : keccak256(encodeAbiParameters(parseAbiParameters('bytes32, address, bytes32, bytes32'), [
      word(input.index), input.executor, word(input.owner.x), word(input.owner.y),
    ]));
  const hash = keccak256(`0x41${tronToHex(input.factory).slice(2)}${salt.slice(2)}${input.initCodeHash.slice(2)}`);
  return hexToTron(`0x${hash.slice(26)}`);
}

