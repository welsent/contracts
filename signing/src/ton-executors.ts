// Off-chain side of the TON executors registry (ton/welsent_executors.tolk; SECURITY-CRITICAL): its initial state, an
// admin's executor change, the admin list, and the sync that sends a wallet its executor. The admin pieces are the
// escrow's (ton-escrow.ts) under the registry's own domain. Must match the contract byte for byte (sandbox tests:
// ton/test/recovery-v11.test.ts).
import { Address, beginCell, Cell, Dictionary } from '@ton/core';
import { adminDigest, adminKeyHash, adminListCell, adminSignatureCell, adminsAction, type TonAdminKey, type TonAdminSignature } from './ton-escrow.js';

export const OP_REGISTRY_SET_EXECUTOR_SIGNED = 0x57e1e021;
export const OP_REGISTRY_SYNC_EXECUTOR = 0x57e1e022;
export const OP_REGISTRY_PROPOSE_ADMINS = 0x57e1e023;
export const OP_REGISTRY_APPLY_ADMINS = 0x57e1e024;
export const OP_REGISTRY_CANCEL_ADMINS = 0x57e1e025;
/** What a registry admin's WebAuthn challenge commits to first. */
export const EXECUTORS_ADMIN_DOMAIN = 0x57e1ad11;
const SET_EXECUTOR_TAG = 0x57e1ad12;
const PROPOSE_ADMINS_TAG = 0x57e1ad03;
const CANCEL_ADMINS_TAG = 0x57e1ad04;

/** The registry's initial state: its owner, executor, and `AdminState` (network id, nonce 0, keys). */
export function executorsRegistryData(owner: Address, executor: Address, chainId: number, admins: TonAdminKey[]): Cell {
  const keys = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool());
  for (const key of admins) keys.set(adminKeyHash(key), true);
  const state = beginCell().storeUint(chainId, 32).storeUint(0, 64).storeDict(keys).storeUint(0, 256).storeUint(0, 32).storeBit(false).endCell();
  return beginCell().storeAddress(owner).storeAddress(executor).storeRef(state).endCell();
}

/** A registry admin's WebAuthn challenge for `action`. */
export function registryAdminDigest(input: { registry: Address; chainId: number; nonce: bigint; validUntil: number; action: bigint }): bigint {
  return adminDigest({ escrow: input.registry, chainId: input.chainId, nonce: input.nonce, validUntil: input.validUntil, action: input.action, domain: EXECUTORS_ADMIN_DOMAIN });
}

export function setExecutorAction(executor: Address): bigint {
  return BigInt(`0x${beginCell().storeUint(SET_EXECUTOR_TAG, 32).storeAddress(executor).endCell().hash().toString('hex')}`);
}

export const proposeRegistryAdminsAction = (keys: TonAdminKey[]) => adminsAction(PROPOSE_ADMINS_TAG, BigInt(`0x${adminListCell(keys).hash().toString('hex')}`));
export const cancelRegistryAdminsAction = (pendingHash: bigint) => adminsAction(CANCEL_ADMINS_TAG, pendingHash);

/** `SetExecutorSigned`: an admin names the registry's executor, at once. */
export function setExecutorSignedBody(executor: Address, signature: TonAdminSignature): Cell {
  return beginCell().storeUint(OP_REGISTRY_SET_EXECUTOR_SIGNED, 32).storeUint(0, 64).storeAddress(executor).storeRef(adminSignatureCell(signature)).endCell();
}

/** `SyncExecutor`: anyone asks the registry to send `wallet` its executor (the call's value carries it). */
export function syncExecutorBody(wallet: Address, queryId = 0n): Cell {
  return beginCell().storeUint(OP_REGISTRY_SYNC_EXECUTOR, 32).storeUint(queryId, 64).storeAddress(wallet).endCell();
}

export function proposeRegistryAdminsBody(keys: TonAdminKey[], signature: TonAdminSignature | null): Cell {
  return beginCell().storeUint(OP_REGISTRY_PROPOSE_ADMINS, 32).storeUint(0, 64).storeRef(adminListCell(keys))
    .storeMaybeRef(signature ? adminSignatureCell(signature) : null).endCell();
}

export function applyRegistryAdminsBody(keys: TonAdminKey[]): Cell {
  return beginCell().storeUint(OP_REGISTRY_APPLY_ADMINS, 32).storeUint(0, 64).storeRef(adminListCell(keys)).endCell();
}

export function cancelRegistryAdminsBody(signature: TonAdminSignature | null): Cell {
  return beginCell().storeUint(OP_REGISTRY_CANCEL_ADMINS, 32).storeUint(0, 64).storeMaybeRef(signature ? adminSignatureCell(signature) : null).endCell();
}
