import { Buffer } from 'buffer';
import { concatHex, encodeAbiParameters, encodeFunctionData, keccak256, parseAbiParameters, toHex, type Hex } from 'viem';
import { base64urlDecode } from './encoding.js';
import { p256RS, type MandateWebAuthn } from './mandate.js';

/**
 * Off-chain side of `WelsentRecoveryModule` (src/WelsentRecoveryModule.sol; SECURITY-CRITICAL): the recovery keys the
 * owner installs with a root operation, the challenge recovery Passkeys sign, and the `initiate` / `execute` calls the
 * executor submits. Every encoding here must match the
 * contract byte for byte (checked against its view functions on Base Sepolia).
 */

export const RECOVERY_DOMAIN = keccak256(toHex('Welsent.Recovery.v1'));
const MODULE_TYPE_EXECUTOR = 2n;
const ZERO_ADDRESS: Hex = '0x0000000000000000000000000000000000000000';

export const recoveryModuleAbi = [
  { type: 'function', name: 'setRecoveryKeys', stateMutability: 'nonpayable', inputs: [{ type: 'uint8' }, { type: 'bytes32[2][]' }], outputs: [] },
  { type: 'function', name: 'cancel', stateMutability: 'nonpayable', inputs: [], outputs: [] },
  {
    type: 'function', name: 'initiate', stateMutability: 'nonpayable',
    inputs: [
      { type: 'address', name: 'account' },
      {
        type: 'tuple', name: 'request',
        components: [
          { type: 'bytes32', name: 'requestId' }, { type: 'bytes32', name: 'newX' }, { type: 'bytes32', name: 'newY' },
          { type: 'bytes32', name: 'authenticatorIdHash' }, { type: 'uint48', name: 'validUntil' },
        ],
      },
      {
        type: 'tuple[]', name: 'approvals',
        components: [
          { type: 'bytes32', name: 'x' }, { type: 'bytes32', name: 'y' },
          {
            type: 'tuple', name: 'webAuthn',
            components: [
              { type: 'bytes', name: 'authenticatorData' }, { type: 'string', name: 'clientDataJSON' },
              { type: 'uint256', name: 'challengeIndex' }, { type: 'uint256', name: 'typeIndex' },
              { type: 'bytes32', name: 'r' }, { type: 'bytes32', name: 's' },
            ],
          },
        ],
      },
    ],
    outputs: [],
  },
  { type: 'function', name: 'execute', stateMutability: 'nonpayable', inputs: [{ type: 'address' }], outputs: [] },
  // v11 and later: recovery ranks above root — the recovery keys cancel; root and the recovery keys decide together.
  {
    type: 'function', name: 'cancelRecovery', stateMutability: 'nonpayable',
    inputs: [
      { type: 'address', name: 'account' },
      { type: 'tuple', name: 'request', components: [{ type: 'bytes32', name: 'requestId' }, { type: 'uint48', name: 'validUntil' }] },
      {
        type: 'tuple[]', name: 'approvals',
        components: [
          { type: 'bytes32', name: 'x' }, { type: 'bytes32', name: 'y' },
          {
            type: 'tuple', name: 'webAuthn',
            components: [
              { type: 'bytes', name: 'authenticatorData' }, { type: 'string', name: 'clientDataJSON' },
              { type: 'uint256', name: 'challengeIndex' }, { type: 'uint256', name: 'typeIndex' },
              { type: 'bytes32', name: 'r' }, { type: 'bytes32', name: 's' },
            ],
          },
        ],
      },
    ],
    outputs: [],
  },
  {
    type: 'function', name: 'resolve', stateMutability: 'nonpayable',
    inputs: [
      { type: 'address', name: 'account' },
      {
        type: 'tuple', name: 'request',
        components: [
          { type: 'bytes32', name: 'requestId' }, { type: 'bytes32', name: 'newX' }, { type: 'bytes32', name: 'newY' },
          { type: 'bytes32', name: 'authenticatorIdHash' }, { type: 'uint8', name: 'threshold' }, { type: 'bytes32', name: 'keysHash' },
          { type: 'uint48', name: 'validUntil' },
        ],
      },
      { type: 'bytes32[2][]', name: 'keys' },
      {
        type: 'tuple', name: 'rootApproval',
        components: [
          { type: 'bytes32', name: 'x' }, { type: 'bytes32', name: 'y' },
          {
            type: 'tuple', name: 'webAuthn',
            components: [
              { type: 'bytes', name: 'authenticatorData' }, { type: 'string', name: 'clientDataJSON' },
              { type: 'uint256', name: 'challengeIndex' }, { type: 'uint256', name: 'typeIndex' },
              { type: 'bytes32', name: 'r' }, { type: 'bytes32', name: 's' },
            ],
          },
        ],
      },
      {
        type: 'tuple[]', name: 'approvals',
        components: [
          { type: 'bytes32', name: 'x' }, { type: 'bytes32', name: 'y' },
          {
            type: 'tuple', name: 'webAuthn',
            components: [
              { type: 'bytes', name: 'authenticatorData' }, { type: 'string', name: 'clientDataJSON' },
              { type: 'uint256', name: 'challengeIndex' }, { type: 'uint256', name: 'typeIndex' },
              { type: 'bytes32', name: 'r' }, { type: 'bytes32', name: 's' },
            ],
          },
        ],
      },
    ],
    outputs: [],
  },
  {
    type: 'function', name: 'pending', stateMutability: 'view', inputs: [{ type: 'address' }],
    outputs: [{
      type: 'tuple',
      components: [
        { type: 'bytes32', name: 'requestId' }, { type: 'bytes32', name: 'newX' }, { type: 'bytes32', name: 'newY' },
        { type: 'bytes32', name: 'authenticatorIdHash' }, { type: 'uint48', name: 'readyAt' },
      ],
    }],
  },
  { type: 'function', name: 'thresholdOf', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'uint8' }] },
  { type: 'function', name: 'isRecoveryKey', stateMutability: 'view', inputs: [{ type: 'address' }, { type: 'bytes32' }, { type: 'bytes32' }], outputs: [{ type: 'bool' }] },
  { type: 'function', name: 'requestUsed', stateMutability: 'view', inputs: [{ type: 'address' }, { type: 'bytes32' }], outputs: [{ type: 'bool' }] },
  { type: 'error', name: 'AlreadyInitialized', inputs: [{ type: 'address' }] },
  { type: 'error', name: 'NotInitialized', inputs: [{ type: 'address' }] },
  { type: 'error', name: 'InvalidPolicy', inputs: [{ type: 'uint8' }, { type: 'uint256' }] },
  { type: 'error', name: 'DuplicateKey', inputs: [{ type: 'bytes32' }] },
  { type: 'error', name: 'InvalidNewOwner', inputs: [] },
  { type: 'error', name: 'RequestExpired', inputs: [{ type: 'bytes32' }] },
  { type: 'error', name: 'RequestAlreadyUsed', inputs: [{ type: 'bytes32' }] },
  { type: 'error', name: 'NotEnoughApprovals', inputs: [{ type: 'uint256' }, { type: 'uint8' }] },
  { type: 'error', name: 'NoPendingRecovery', inputs: [{ type: 'address' }] },
  { type: 'error', name: 'TimelockNotElapsed', inputs: [{ type: 'uint48' }] },
  // v1 only: its `execute` refused an account without the mandate module (audit/INTERNAL_REVIEW.md RM-2).
  { type: 'error', name: 'NoMandateExecutor', inputs: [{ type: 'address' }] },
] as const;

/** A P-256 point as the module stores it. */
export interface RecoveryKey {
  x: Hex;
  y: Hex;
}

/** The recovery keys of an account: the fixed policy (1 of 1 or 2 of 3) and the keys' points. */
export interface RecoveryKeySet {
  threshold: 1 | 2;
  keys: RecoveryKey[];
}

/** The new owner Passkey a recovery installs, and the approvals' own id and expiry. */
export interface RecoveryRequestTerms {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  authenticatorIdHash: Hex;
  validUntil: number;
}

export interface RecoveryApproval extends RecoveryKey {
  webAuthn: MandateWebAuthn;
}

/** The module's `keyIdOf(x, y)`. */
export function recoveryKeyId(key: RecoveryKey): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, bytes32'), [key.x, key.y]));
}

/** Keys in a canonical order (by key id): the same set always gives the same calls and the same fingerprint. */
export function canonicalKeySet(set: RecoveryKeySet): RecoveryKeySet {
  return { threshold: set.threshold, keys: [...set.keys].sort((a, b) => (BigInt(recoveryKeyId(a)) < BigInt(recoveryKeyId(b)) ? -1 : 1)) };
}

/** Fingerprint of a key set as the executor records what the chain holds; `NONE` — no recovery module installed. */
export function keySetFingerprint(set: RecoveryKeySet | null): string {
  if (!set) return 'NONE';
  const { threshold, keys } = canonicalKeySet(set);
  return keccak256(encodeAbiParameters(parseAbiParameters('uint8, bytes32[2][]'), [threshold, keys.map((key) => [key.x, key.y] as const)]));
}

/** Request id on chain of the executor's recovery request (its uuid). */
export function recoveryRequestIdOf(uuid: string): Hex {
  return keccak256(toHex(`welsent:recovery-request:${uuid}`));
}

/** keccak256 of the WebAuthn credential id (ZeroDev's `authenticatorIdHash`). */
export function authenticatorIdHash(credentialId: string): Hex {
  return keccak256(base64urlDecode(credentialId));
}

export const RECOVERY_CANCEL_DOMAIN = keccak256(toHex('Welsent.RecoveryCancel.v1'));
export const RECOVERY_RESOLVE_DOMAIN = keccak256(toHex('Welsent.RecoveryResolve.v1'));

/** v11 and later: the recovery keys cancel the pending recovery `requestId`; their approvals count until `validUntil`. */
export interface RecoveryCancelTerms {
  requestId: Hex;
  validUntil: number;
}

/**
 * v11 and later: what the root key and the recovery keys decide together, at once. Zero `newX`/`newY` — the root key stays; zero
 * `threshold` — the recovery keys stay, else `keysHash` of the new ones (`recoveryKeysHash`). The pending recovery
 * `requestId` (zero — none) is cancelled; the request id is then used.
 */
export interface RecoveryResolveTerms {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  authenticatorIdHash: Hex;
  threshold: number;
  keysHash: Hex;
  validUntil: number;
}

/** The challenge each recovery key signs to cancel (the same on every network: the EVM module's scope). */
export function recoveryCancelChallenge(module: Hex, account: Hex, terms: RecoveryCancelTerms): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, address, address, bytes32, uint48'), [RECOVERY_CANCEL_DOMAIN, module, account, terms.requestId, terms.validUntil],
  ));
}

/** The challenge the root key and each recovery key sign to resolve (every network). */
export function recoveryResolveChallenge(module: Hex, account: Hex, terms: RecoveryResolveTerms): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, address, address, bytes32, bytes32, bytes32, bytes32, uint8, bytes32, uint48'),
    [RECOVERY_RESOLVE_DOMAIN, module, account, terms.requestId, terms.newX, terms.newY, terms.authenticatorIdHash, terms.threshold, terms.keysHash, terms.validUntil],
  ));
}

/** `keccak256(abi.encode(bytes32[2][] keys))` of new recovery keys, sorted by key id (every family's convention). */
export function recoveryKeysHash(keys: RecoveryKey[]): Hex {
  const sorted = [...keys].sort((a, b) => (BigInt(recoveryKeyId(a)) < BigInt(recoveryKeyId(b)) ? -1 : 1));
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32[2][]'), [sorted.map((key) => [key.x, key.y] as const)]));
}

/** The WebAuthn challenge each recovery Passkey signs to approve `terms` for `account` (any network). */
export function recoveryChallenge(module: Hex, account: Hex, terms: RecoveryRequestTerms): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, address, address, bytes32, bytes32, bytes32, bytes32, uint48'),
    [RECOVERY_DOMAIN, module, account, terms.requestId, terms.newX, terms.newY, terms.authenticatorIdHash, terms.validUntil],
  ));
}

// ------------------------------------------------------------------ root operations (the account calls these itself)

const kernelModuleAbi = [
  { type: 'function', name: 'installModule', stateMutability: 'payable', inputs: [{ type: 'uint256' }, { type: 'address' }, { type: 'bytes' }], outputs: [] },
  { type: 'function', name: 'uninstallModule', stateMutability: 'payable', inputs: [{ type: 'uint256' }, { type: 'address' }, { type: 'bytes' }], outputs: [] },
] as const;

function keyPairs(set: RecoveryKeySet) {
  return canonicalKeySet(set).keys.map((key) => [key.x, key.y] as const);
}

/** Kernel `installModule(2, module, hook ‖ abi.encode(executorData, hookData))`, no hook — the first recovery keys. */
export function installRecoveryCall(account: Hex, module: Hex, set: RecoveryKeySet) {
  const executorData = encodeAbiParameters(parseAbiParameters('uint8, bytes32[2][]'), [set.threshold, keyPairs(set)]);
  const initData = concatHex([ZERO_ADDRESS, encodeAbiParameters(parseAbiParameters('bytes, bytes'), [executorData, '0x'])]);
  return { to: account, value: 0n, data: encodeFunctionData({ abi: kernelModuleAbi, functionName: 'installModule', args: [MODULE_TYPE_EXECUTOR, module, initData] }) };
}

/** Other keys or another policy: replaces them and cancels a pending recovery. */
export function setRecoveryKeysCall(module: Hex, set: RecoveryKeySet) {
  return { to: module, value: 0n, data: encodeFunctionData({ abi: recoveryModuleAbi, functionName: 'setRecoveryKeys', args: [set.threshold, keyPairs(set)] }) };
}

/** No complete set of recovery keys any more (a key revoked): the module goes, every key with it. */
export function uninstallRecoveryCall(account: Hex, module: Hex) {
  return { to: account, value: 0n, data: encodeFunctionData({ abi: kernelModuleAbi, functionName: 'uninstallModule', args: [MODULE_TYPE_EXECUTOR, module, '0x'] }) };
}

/** The owner stops a recovery during its timelock. */
export function cancelRecoveryCall(module: Hex) {
  return { to: module, value: 0n, data: encodeFunctionData({ abi: recoveryModuleAbi, functionName: 'cancel' }) };
}

// ------------------------------------------------------------------ calls the executor submits (anyone may)

/** An approval as the contracts take it (EVM `RecoveryModule`, TRON `WelsentWallet`). */
export function approvalArg(approval: RecoveryApproval) {
  const { r, s } = p256RS(approval.webAuthn.signatureDer);
  const json = approval.webAuthn.clientDataJSON;
  return {
    x: approval.x,
    y: approval.y,
    webAuthn: {
      authenticatorData: approval.webAuthn.authenticatorData,
      clientDataJSON: json,
      challengeIndex: BigInt(json.indexOf('"challenge"')),
      typeIndex: BigInt(json.indexOf('"type"')),
      r,
      s,
    },
  };
}

/** Approvals sorted by key id, as the contracts require. */
export function sortedApprovals(approvals: RecoveryApproval[]) {
  return [...approvals].sort((a, b) => (BigInt(recoveryKeyId(a)) < BigInt(recoveryKeyId(b)) ? -1 : 1)).map(approvalArg);
}

/** `initiate(account, request, approvals)` with the approvals sorted by key id as the module requires. */
export function initiateRecoveryCallData(account: Hex, terms: RecoveryRequestTerms, approvals: RecoveryApproval[]): Hex {
  return encodeFunctionData({ abi: recoveryModuleAbi, functionName: 'initiate', args: [account, terms, sortedApprovals(approvals)] });
}

/** v11 and later: `cancelRecovery(account, request, approvals)` — the recovery keys at the threshold; anyone submits. */
export function cancelRecoveryByKeysCallData(account: Hex, terms: RecoveryCancelTerms, approvals: RecoveryApproval[]): Hex {
  return encodeFunctionData({ abi: recoveryModuleAbi, functionName: 'cancelRecovery', args: [account, terms, sortedApprovals(approvals)] });
}

/** v11 and later: `resolve(account, request, keys, rootApproval, approvals)` — new keys sorted by key id; anyone submits. */
export function resolveRecoveryCallData(account: Hex, terms: RecoveryResolveTerms, keys: RecoveryKey[], rootApproval: RecoveryApproval, approvals: RecoveryApproval[]): Hex {
  const sortedKeys = [...keys].sort((a, b) => (BigInt(recoveryKeyId(a)) < BigInt(recoveryKeyId(b)) ? -1 : 1)).map((key) => [key.x, key.y] as const);
  return encodeFunctionData({ abi: recoveryModuleAbi, functionName: 'resolve', args: [account, terms, sortedKeys, approvalArg(rootApproval), sortedApprovals(approvals)] });
}

export function executeRecoveryCallData(account: Hex): Hex {
  return encodeFunctionData({ abi: recoveryModuleAbi, functionName: 'execute', args: [account] });
}

/** A recovery waiting on chain for `account` (`readyAt` 0 — none). */
export interface PendingRecovery {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  readyAt: number;
}
