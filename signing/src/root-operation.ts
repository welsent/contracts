import { concatHex, encodeAbiParameters, encodeFunctionData, hashMessage, keccak256, pad, parseAbi, parseAbiParameters, type Hex, toFunctionSelector, toHex } from 'viem';
import { findQuoteIndices } from '@zerodev/webauthn-key';
import { merkleTree, p256RS, type MandateWebAuthn } from './mandate.js';

/**
 * Operations the smart account executes as itself, authorised by its root key — the owner's Passkey through
 * `WelsentRootValidator` (ZeroDev's multi-chain WebAuthn format): adding or removing a mandate signer, and the other
 * root operations below. One Passkey signature covers the operation on every live network: it signs the userOpHash itself for a
 * single network, else the EIP-191 hash of the sorted-pair Merkle root of all userOpHashes, and each operation
 * carries the root and its proof (the validator's `merkleData`).
 */

const MANDATE_ADMIN_ABI = [
  { type: 'function', name: 'addSigner', stateMutability: 'nonpayable', inputs: [{ type: 'bytes32' }, { type: 'bytes32' }], outputs: [] },
  { type: 'function', name: 'addKnownOnlySigner', stateMutability: 'nonpayable', inputs: [{ type: 'bytes32' }, { type: 'bytes32' }], outputs: [] },
  { type: 'function', name: 'knownOnly', stateMutability: 'view', inputs: [{ type: 'bytes32' }, { type: 'address' }], outputs: [{ type: 'bool' }] },
  { type: 'function', name: 'removeSigner', stateMutability: 'nonpayable', inputs: [{ type: 'bytes32' }], outputs: [] },
  { type: 'function', name: 'signerIdOf', stateMutability: 'pure', inputs: [{ type: 'bytes32' }, { type: 'bytes32' }], outputs: [{ type: 'bytes32' }] },
  { type: 'function', name: 'isSigner', stateMutability: 'view', inputs: [{ type: 'address' }, { type: 'bytes32' }, { type: 'bytes32' }], outputs: [{ type: 'bool' }] },
] as const;
export { MANDATE_ADMIN_ABI };

/** `ADD_KNOWN_ONLY` (`WelsentMandateValidator` v4 and later): a signer that pays only recipients the account has paid. */
export type SignerChange = { action: 'ADD' | 'ADD_KNOWN_ONLY'; x: Hex; y: Hex } | { action: 'REMOVE'; signerId: Hex };

/**
 * `WelsentRootValidator` (src/WelsentRootValidator.sol) — the root (sudo) validator of every Welsent smart account, the
 * same address on every EVM network of a deployment (script/WelsentDeployments.sol; `forge script
 * script/WelsentAddresses.s.sol` prints the testnets' set, `WELSENT_MAINNET=true` the mainnet's). It takes ZeroDev's
 * multi-chain WebAuthn signature format and lets a root operation install only the `WelsentMandateValidator` and
 * `WelsentRecoveryModule` fixed in it at deployment (audit/INTERNAL_REVIEW.md RM-1 / X-1). So the root validator follows
 * the mandate module the deployment uses (`rootValidatorFor`): the testnets' and mainnet's modules differ (the signing
 * window origins), and an account must never be built with the other set's root validator (audit/INTERNAL_REVIEW.md R2-8).
 *
 * One row per deployed version, newest first: the mandate module, its root validator and recovery module, the network
 * set (`environment`) and what the version supports — `v3` the signing window and the treasury in the install data;
 * `knownOnly` known-only signers; `ownerDelay` the owner's delay (`setDelay`, `delayOf`) and moves to a registry-approved
 * version at once (`upgradeCallData`); `feeAllowance` the fee cap's per-token allowance; `backupExecutor` /
 * `executorsRegistry` where the account's executor comes from; `recoveryAboveRoot`; `welsentPaymaster`; `knownChange`
 * known recipients added and forgotten without a transfer; `executorApproval` a due plan or a gas-free root signature
 * through Pimlico's verifying mode with the executor's approval (`withExecutorApproval`). A deployment moving to a newer module moves the accounts
 * built on an earlier one of its set to the new address (`previousMandateValidators`); the earlier rows stay here so
 * those accounts can still be operated.
 */
const ROOT_VALIDATOR_OF: ReadonlyArray<{ mandateValidator: Hex; rootValidator: Hex; recoveryModule?: Hex; feeAllowance?: boolean; backupExecutor?: boolean; executorsRegistry?: boolean; recoveryAboveRoot?: boolean; welsentPaymaster?: boolean; knownChange?: boolean; selfPaid?: boolean; executorApproval?: boolean; recoveryTwoOfTwo?: boolean; v3: boolean; knownOnly: boolean; ownerDelay: boolean; environment: 'TESTNET' | 'MAINNET' }> = [
  // v14 (2026-12-14, deployed on the four testnets 2026-12-15): the recovery policy 2 of 2 — both keys start a recovery,
  // one approval cancels (`recoveryTwoOfTwo`); salts mandate-validator.v14, recovery-module.v16, root-validator.v14
  // (VERSION 14). Testnets only: mainnet stays on v12 until v14 is deployed and proposed there.
  { mandateValidator: '0xd3F6C7106DB78CB1f75BaB71583e335fF75ae587', rootValidator: '0x3d2aF506679c5042885E1C425917F0dE5215852b', recoveryModule: '0x7d3fFEC18877bB9b4269e59ad9570a135a32A06E', feeAllowance: true, executorsRegistry: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, selfPaid: true, executorApproval: true, recoveryTwoOfTwo: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v13 (2026-12-08): a due plan and a gas-free root signature also through Pimlico's verifying mode, with the executor's
  // approval of the userOpHash (`withExecutorApproval`) — Welsent's paymaster unstaked must not stop them (R3-17); salts
  // mandate-validator.v13, recovery-module.v15, root-validator.v13 (VERSION 13). Addresses computed by
  // script/WelsentAddresses.s.sol (the mainnet's with its executors registry and paymaster); deployed on the testnets.
  { mandateValidator: '0xF3adEDcDE5A585EdA60F4938EDad7D3724b02313', rootValidator: '0x75276E229b63745e0E713a0Eda9ea6c4cBdaC727', recoveryModule: '0xb4A44aAaDf8C28AC120EEc860F7e4B5B5bc20068', feeAllowance: true, executorsRegistry: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, selfPaid: true, executorApproval: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'MAINNET' },
  { mandateValidator: '0xf3ae93a0E51a0D394a51fa71E3Dd53aC5Aca0E4d', rootValidator: '0x8868CAC6E9801b96492943f52cb40F6545182cBd', recoveryModule: '0xeeB629212758C5e3c4a9860ADD1D3E10B03a725B', feeAllowance: true, executorsRegistry: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, selfPaid: true, executorApproval: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v12 on mainnet (deployed 2026-11-28 on Base, Arbitrum One, BNB Chain and Polygon at the same addresses): mainnet's
  // signing origin (https://sign.welsent.com), allowances, executors registry and paymaster, 24-hour delays.
  { mandateValidator: '0x71A81C7e0D8BB96fB0436aa50346458249053042', rootValidator: '0x268117a0D87BBF16072435eB0236552e2C75a6CA', recoveryModule: '0xCeDc3E6CF28f529ad10E47D89be1a27322E792f3', feeAllowance: true, executorsRegistry: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, selfPaid: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'MAINNET' },
  // v12 (AI audit rounds 1 and 2): self-paid root operations within a daily gas cap (R3-8), resolve approved by root
  // only from the signing window (R3-9), unsigned plans only through Welsent's paymaster (R3-17), no recovery key in
  // another role (R3-18); the executors registries v2 (an owner-announced admin list only the owner cancels, R3-7);
  // salts mandate-validator.v12, recovery-module.v14, root-validator.v12 (its VERSION is 12, so v11 accounts move to it).
  { mandateValidator: '0xB2D07EF29D54Af9a79BA9e50C14a3ae4ad7c1b07', rootValidator: '0x7Acd02439B590c8F82F3Dbb5F48A74b3d2847384', recoveryModule: '0xbFf019f29F3494E61D4B8cDA614fFDf24B843e76', feeAllowance: true, executorsRegistry: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, selfPaid: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v11 (admin Passkeys): the executor from a WelsentExecutors registry instead of a backup executor; salts
  // mandate-validator.v11, recovery-module.v13, root-validator.v11 (its VERSION is 11, so v10 accounts move to it).
  { mandateValidator: '0x9360E6918aa1c29a1DBBACAfB92495B4394955B9', rootValidator: '0x42890E1c6409CBc1ECFBab3c66262fDEEAe526D0', recoveryModule: '0xF62995A3581B46467E3d71c037f4572A0B372715', feeAllowance: true, executorsRegistry: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v10: a known recipient added without a transfer (an amount-0 item) and forgotten (the sentinel token 0x00…01);
  // salts mandate-validator.v10, recovery-module.v12, root-validator.v10.
  { mandateValidator: '0x0b617E9E27a2D75Ff8973A529236dbEAc0681Df0', rootValidator: '0xe03023CDe2d4F7Ddb04E2409108Ebd6Af07e7356', recoveryModule: '0xc359c5103F1bEcd424c7b92fB5ec720137bD33ef', feeAllowance: true, backupExecutor: true, recoveryAboveRoot: true, welsentPaymaster: true, knownChange: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v9: the backup executor, recovery above root, Welsent's own
  // paymaster beside Pimlico's, the fee allowances in WelsentAllowances `0x264C…2684`, the exit address; salts
  // mandate-validator.v9, recovery-module.v11, root-validator.v9.
  { mandateValidator: '0x96BD70A75044C315666cB085B94a9a155F258096', rootValidator: '0xEA402a991a69bB0a0e0A228efE4684dCf4Be733b', recoveryModule: '0x1784a23DFE500A26528E05478A21EA9B09f54ABD', feeAllowance: true, backupExecutor: true, recoveryAboveRoot: true, welsentPaymaster: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v8: the signing window's origin read only for a new recipient (~14k gas less a payout); salts
  // mandate-validator.v8, recovery-module.v10, root-validator.v8.
  { mandateValidator: '0xEbC11e7794499F37C47a00B7F12a700027A1D1fd', rootValidator: '0xDa5000d36E681363d753DD8d095dBc4FBE6eeD1E', recoveryModule: '0x83b1DD4883180075CB829e956eb32960864440D0', feeAllowance: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v7: the fee cap's allowance per token / native coin; salts mandate-validator.v7, recovery-module.v9,
  // root-validator.v7.
  { mandateValidator: '0xb86d93E0AbFd96a691728b1e5CAD1eBdbEc0AEDe', rootValidator: '0x780113F5a7040823710Ae4932Eae6890B24304B4', recoveryModule: '0xe8f3AD7Fb2eA53628aBba4E22489d88198E31eea', feeAllowance: true, v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v6: a set in one operation, packed, one bit per item (WelsentMandatePayer); salts mandate-validator.v6,
  // recovery-module.v8, root-validator.v6.
  { mandateValidator: '0x02423603e6232Da4B77D087DFABcd02e1CF323C2', rootValidator: '0x59a2Aa8CFbe6cc8f9C204c57B7671CA90Dd893b2', recoveryModule: '0xE297ffb7e39f93275d7008ee8D0E3288936b287F', v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v5 (RecoveryModule v7, RootValidator v5): the owner's delay and moves through WelsentRegistry `0x53c31640…eEf5`;
  // the default and the recovery delay set at deployment (5 minutes on the testnets).
  { mandateValidator: '0xEcdE3fc15468EaDE01D738F35Fece953C6f17FB3', rootValidator: '0x532De56d174aEeBaad34372783B6F7451F180B1F', recoveryModule: '0xe8a32c8d9b7Ce04E90b2b1073FE34E7b05d106cd', v3: true, knownOnly: true, ownerDelay: true, environment: 'TESTNET' },
  // v4 (RecoveryModule v5, RootValidator v3): known-only signers; the testnets', then mainnet's.
  { mandateValidator: '0x3dE6F0B61399c0607BDaf765E8FFD928730894C5', rootValidator: '0x14783a85e19B3E12A526fdF77e7733Aab8a919bE', recoveryModule: '0x11e16da8Cb6F8268FB448572328dA2261f6547Ce', v3: true, knownOnly: true, ownerDelay: false, environment: 'TESTNET' },
  { mandateValidator: '0x8d02f6D853e8Dd2eb593210CB1d134756750e8D3', rootValidator: '0x0faBDA836844213a45Bf8cC8aa1942b06e31E321', recoveryModule: '0xd8253e77862E0864Ee7E0A7Fe5516Eb72fFD1054', v3: true, knownOnly: true, ownerDelay: false, environment: 'MAINNET' },
  // v3 (RecoveryModule v4, RootValidator v2): the signing window and the treasury fee leg (audit/INTERNAL_REVIEW.md
  // X-1); a due scheduled operation only sponsored or owner-signed (audit/INTERNAL_REVIEW.md R2-1). The testnets', then
  // mainnet's.
  { mandateValidator: '0x6305241c95c99b3a6d60266F583D3a76e7365FCf', rootValidator: '0xB9F893d64C9C9E390Bd9049679BA557BA049b228', v3: true, knownOnly: false, ownerDelay: false, environment: 'TESTNET' },
  { mandateValidator: '0x8a1205Bfc98D0E0C4006027594b4e81aa3F2bFB8', rootValidator: '0x2Bb5151bA67078319Bafb4586996525b4FF0d6c2', v3: true, knownOnly: false, ownerDelay: false, environment: 'MAINNET' },
  // v2 (RecoveryModule v3, not recorded; RootValidator v1): before the signing window; the testnets only.
  { mandateValidator: '0xf303D669F379c5C66C462DcB516a5B9274Da999c', rootValidator: '0x96bF4f7FdEF63F2042D8E5678527C17E9EdFAb95', v3: false, knownOnly: false, ownerDelay: false, environment: 'TESTNET' },
];

/** The `RootValidator` whose whitelist names this `MandateValidator`; an unknown module is refused, never guessed. */
export function rootValidatorFor(mandateValidator: Hex): Hex {
  const entry = ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase());
  if (!entry) throw new Error(`No Welsent RootValidator whitelists MandateValidator ${mandateValidator}`);
  return entry.rootValidator;
}

/**
 * The `MandateValidator` of the version whose `RootValidator` is `rootValidator` (what a deployed account runs: Kernel's
 * `rootValidator()`; an in-place upgrade, `upgradeCallData`, moves it with its modules); `null` — not a Welsent version.
 */
export function mandateValidatorOfRoot(rootValidator: Hex): Hex | null {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.rootValidator.toLowerCase() === rootValidator.toLowerCase())?.mandateValidator ?? null;
}

/** The `RecoveryModule` installed with this `MandateValidator` (its version); `null` — not recorded (older than v4). */
export function recoveryModuleFor(mandateValidator: Hex): Hex | null {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.recoveryModule ?? null;
}

/**
 * Every recorded `RecoveryModule` of `mandateValidator`'s environment: an account may run any of them after in-place
 * upgrades — a recovery approval for the account names one of them.
 */
export function environmentRecoveryModules(mandateValidator: Hex): Hex[] {
  const environment = mandateValidatorEnvironment(mandateValidator);
  return ROOT_VALIDATOR_OF.filter((entry) => entry.environment === environment && entry.recoveryModule).map((entry) => entry.recoveryModule!);
}

/** Which environment's deployment a `MandateValidator` is (its signing window origins); `null` — not Welsent's. */
export function mandateValidatorEnvironment(mandateValidator: Hex): 'TESTNET' | 'MAINNET' | null {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.environment ?? null;
}

/** Whether this `MandateValidator` has known-only signers (v4): a server signer in the known-recipients mode needs it. */
export function mandateValidatorHasKnownOnly(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.knownOnly ?? false;
}

/**
 * Whether accounts on this module are created with Welsent's backup executor in their install data
 * (`backupExecutor` in the table: v9 and v10).
 */
export function mandateValidatorHasBackupExecutor(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.backupExecutor ?? false;
}

/**
 * Whether accounts on this module are created with the environment's executors registry in their install data
 * (`executorsRegistry` in the table: v11 and later — admin Passkeys instead of the backup executor).
 */
export function mandateValidatorTakesExecutorsRegistry(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.executorsRegistry ?? false;
}

/**
 * Whether this `RootValidator` takes an operation the account pays itself only in the self-paid form
 * (`encodeSelfPaidRootSignature`, R3-8; the version after v11, `selfPaid` in the table); an earlier one takes the plain
 * form (`encodeRootSignature`) and refuses the self-paid one.
 */
export function rootValidatorTakesSelfPaid(rootValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.rootValidator.toLowerCase() === rootValidator.toLowerCase())?.selfPaid === true;
}

/**
 * Whether this `MandateValidator` (and its RootValidator) takes Welsent's own verifying paymaster beside Pimlico's
 * (`isPaymaster` of both; v9 and later); an earlier module is sponsored by Pimlico's alone.
 */
export function mandateValidatorTakesWelsentPaymaster(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.welsentPaymaster === true;
}

/**
 * Whether this `MandateValidator`'s RootValidator runs a due plan and a gas-free root signature through Pimlico's
 * verifying mode with the executor's approval (v13, `executorApproval` in the table); an earlier one only through
 * Welsent's own paymaster.
 */
export function mandateValidatorTakesExecutorApproval(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.executorApproval === true;
}

/** `WelsentRootValidator.EXECUTOR_SPONSORED_TYPEHASH`. */
export const EXECUTOR_SPONSORED_TYPEHASH = keccak256(toHex('WelsentSponsoredRootOperation(address validator,bytes32 userOpHash)'));

/**
 * What the account's executor signs (EIP-191, `signMessage({ raw })`) to approve a root operation Pimlico sponsors:
 * `WelsentRootValidator.executorSponsoredDigest(userOpHash)` (v13).
 */
export function executorSponsoredDigest(rootValidator: Hex, userOpHash: Hex): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, address, bytes32'), [EXECUTOR_SPONSORED_TYPEHASH, rootValidator, userOpHash]));
}

/** A stand-in for the executor's approval while the gas is estimated (its check costs the same; it fails). */
export const EXECUTOR_APPROVAL_STUB: Hex = `0x${'ff'.repeat(64)}1b`;

/**
 * `0x03 ‖ approval (65 bytes) ‖ rest` — the signature of a root operation with the executor's approval; `rest` is empty
 * for a due plan, else the owner's signature (gas-free `0x01 ‖ …` or the userOpHash form).
 */
export function withExecutorApproval(approval: Hex, rest: Hex = '0x'): Hex {
  if ((approval.length - 2) / 2 !== 65) throw new Error('The executor approval is a 65-byte signature');
  return concatHex(['0x03', approval, rest]);
}

/**
 * Whether this `RecoveryModule` ranks recovery above root (recovery module v11 and later): its recovery keys cancel a recovery
 * (`cancelRecovery`), the root key no longer does; root and the recovery keys decide together (`resolve`).
 */
export function recoveryModuleRanksAboveRoot(recoveryModule: Hex): boolean {
  return ROOT_VALIDATOR_OF.some((candidate) => candidate.recoveryModule?.toLowerCase() === recoveryModule.toLowerCase() && candidate.recoveryAboveRoot === true);
}

/**
 * Whether this `RecoveryModule` takes the 2-of-2 recovery policy (recovery module v16 and later): two keys, both needed to
 * start a recovery, one to cancel. An earlier module refuses a threshold equal to the number of keys above one.
 */
export function recoveryModuleTwoOfTwo(recoveryModule: Hex): boolean {
  return ROOT_VALIDATOR_OF.some((candidate) => candidate.recoveryModule?.toLowerCase() === recoveryModule.toLowerCase() && candidate.recoveryTwoOfTwo === true);
}

/**
 * Whether this `MandateValidator` adds a known recipient without a transfer and forgets one (v10 and later):
 * an earlier one would pay an amount-0 item's fee leg without marking anything, or refuse the sentinel token.
 */
export function mandateValidatorHasKnownChange(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.knownChange === true;
}

/**
 * Whether this `MandateValidator` takes the fee cap's per-token allowance (v7 and later): an earlier one refuses a fee
 * leg above a tenth of the payout.
 */
export function mandateValidatorHasFeeAllowance(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.feeAllowance ?? false;
}

/** Whether this module's RootValidator takes the owner's delay and registry moves (`RootValidator` v4). */
export function mandateValidatorHasOwnerDelay(mandateValidator: Hex): boolean {
  return ROOT_VALIDATOR_OF.find((candidate) => candidate.mandateValidator.toLowerCase() === mandateValidator.toLowerCase())?.ownerDelay ?? false;
}

/**
 * The modules of the same environment that `mandateValidator` replaced, newest first: accounts built on one of them are
 * moved to `mandateValidator`'s address (the account address commits to its module).
 */
export function previousMandateValidators(mandateValidator: Hex): Hex[] {
  const environment = mandateValidatorEnvironment(mandateValidator);
  // Older rows only (the table is newest first): a newer module listed before an environment switches to it (v13 rows
  // land before `prd` moves) is not a module its accounts were built on.
  const index = ROOT_VALIDATOR_OF.findIndex((entry) => entry.mandateValidator.toLowerCase() === mandateValidator.toLowerCase());
  return ROOT_VALIDATOR_OF
    .slice(index + 1)
    .filter((entry) => entry.environment === environment)
    .map((entry) => entry.mandateValidator);
}

/** `MandateValidator` v3 deployments (the signing window, the treasury in the install data). */
export const MANDATE_VALIDATOR_V3_ADDRESSES: readonly Hex[] = ROOT_VALIDATOR_OF.filter((entry) => entry.v3).map((entry) => entry.mandateValidator);

const ROOT_VALIDATOR_ABI = parseAbi([
  // The emergency exit address (v9 and later).
  'function proposeSafeAddress(address safe)',
  'function applySafeAddress(address account)',
  'function safeAddressOf(address account) view returns (address)',
  'function safeProposalOf(address account) view returns (address safe, uint48 readyAt, uint64 epoch)',
  'function onUninstall(bytes data)', 'function onInstall(bytes data)', 'function schedule(bytes32 callDataHash)',
  'function cancel(bytes32 callDataHash)', 'function readyAtOf(address account, bytes32 callDataHash) view returns (uint48)',
  'function setDelay(uint48 delay)', 'function delayOf(address account) view returns (uint48)',
  'function upgradeCallData(address account, address newRoot) view returns (bytes)',
]);

/**
 * The owner's root delay (every network): the delays the owner may choose, in seconds — 1, 3, 24 and 72 hours, and
 * 5 minutes on the testnets (never zero: a stolen root would drain the wallet before any recovery; the contracts refuse
 * less than their minimum). Raising it applies at once; lowering it waits the current delay. The default and the
 * recovery delay are the contracts': 24 hours on mainnet, 5 minutes on the testnets — where 5 minutes is the shortest
 * choice.
 */
export type DelayEnvironment = 'TESTNET' | 'MAINNET';
export const MAX_ROOT_DELAY_SECONDS = 259_200;
const MAINNET_ROOT_DELAY_CHOICES: readonly number[] = [3_600, 10_800, 86_400, 259_200];
const TESTNET_ROOT_DELAY_CHOICES: readonly number[] = [300, 3_600, 10_800, 86_400, 259_200];
/** Every delay some environment offers (request validation); the environment's own list decides. */
export const ANY_ROOT_DELAY_CHOICES: readonly number[] = TESTNET_ROOT_DELAY_CHOICES;

export function rootDelayPolicy(environment: DelayEnvironment): { defaultSeconds: number; recoverySeconds: number; choices: readonly number[] } {
  return environment === 'MAINNET'
    ? { defaultSeconds: 86_400, recoverySeconds: 86_400, choices: MAINNET_ROOT_DELAY_CHOICES }
    : { defaultSeconds: 300, recoverySeconds: 300, choices: TESTNET_ROOT_DELAY_CHOICES };
}
/** A delay change applies at once when it does not shorten the current delay. */
export const raisesRootDelay = (delay: number, current: number) => delay >= current && delay <= MAX_ROOT_DELAY_SECONDS;

/** `RootValidator.setDelay(delay)` (v4) — the account's call to its root validator. */
export function setRootDelayCall(delay: number, rootValidator: Hex): RootCall {
  return { to: rootValidator, value: 0n, data: encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'setDelay', args: [delay] }) };
}
export { ROOT_VALIDATOR_ABI };

/** `RootValidator.WINDOW`: how long after `readyAt` it may still run. */
export const ROOT_TIMELOCK_WINDOW_SECONDS = 7 * 24 * 60 * 60;

type RootCall = { to: Hex; value: bigint; data: Hex };

/** `RootValidator.schedule(keccak256(callData))` — what the owner signs for a root operation that waits. */
export function scheduleCall(callDataHash: Hex, rootValidator: Hex): RootCall {
  return { to: rootValidator, value: 0n, data: encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'schedule', args: [callDataHash] }) };
}

/**
 * The emergency exit address (v9 and later) — proposed by a root operation signed in the signing window (alone, at
 * once; it takes effect the owner's delay later, `applySafeAddressCallData` by anyone).
 */
export function proposeSafeAddressCall(safe: Hex, rootValidator: Hex): RootCall {
  return { to: rootValidator, value: 0n, data: encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'proposeSafeAddress', args: [safe] }) };
}

/** `RootValidator.applySafeAddress(account)` — anyone, once the proposal is due (the executor sends it). */
export function applySafeAddressCallData(account: Hex): Hex {
  return encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'applySafeAddress', args: [account] });
}

/**
 * The exit (v9 and later) — every call a token's `transfer(safe, amount)` or the native coin to `safe` with no data; a root
 * operation of only these runs at once, a recovery in progress too (`token` null — the native coin).
 */
export function exitCalls(safe: Hex, assets: Array<{ token: Hex | null; amount: bigint }>): RootCall[] {
  return assets.filter((asset) => asset.amount > 0n).map((asset) => (asset.token === null
    ? { to: safe, value: asset.amount, data: '0x' as Hex }
    : { to: asset.token, value: 0n, data: encodeFunctionData({ abi: parseAbi(['function transfer(address to, uint256 amount) returns (bool)']), functionName: 'transfer', args: [safe, asset.amount] }) }));
}

/** `RootValidator.cancel(hash)` — the owner stops a scheduled root operation; applies at once. */
export function cancelScheduledCall(callDataHash: Hex, rootValidator: Hex): RootCall {
  return { to: rootValidator, value: 0n, data: encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'cancel', args: [callDataHash] }) };
}

const RECOVERY_CANCEL_SELECTOR: Hex = '0xea8a1af0'; // RecoveryModule.cancel() — modules before recovery ranked above root; later ones refuse it
const REMOVE_SIGNER_SELECTOR: Hex = '0x8cc6f44c'; // MandateValidator.removeSigner(bytes32)
const ROOT_CANCEL_SELECTOR = encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'cancel', args: [`0x${'0'.repeat(64)}`] }).slice(0, 10) as Hex;
const SET_DELAY_SELECTOR = toFunctionSelector('setDelay(uint48)');

/**
 * How the `RootValidator` timelock (audit/INTERNAL_REVIEW.md X-1) splits a root operation's calls: a signature applies
 * at once only to cancellations — a recovery stopped, a scheduled operation cancelled, mandate signers removed — and
 * everything else waits the account's root delay (24 hours on a RootValidator before v4). Calls that are all cancellations go as they are (`scheduled: null`). Otherwise
 * everything but the stops (recovery, scheduled operation) is scheduled — a signer removal with them too, so a root
 * key change's removal of the old key never runs before the new key is in.
 */
export function splitRootCalls(
  calls: RootCall[], modules: { mandateValidator: Hex; recoveryModule?: Hex | null; rootValidator: Hex },
  /** The account's current delay (RootValidator v4): a `setDelay` no shorter than it applies at once too. */
  currentDelay?: number,
): { immediate: RootCall[]; scheduled: RootCall[] | null } {
  const same = (a: Hex, b: Hex | null | undefined) => b != null && a.toLowerCase() === b.toLowerCase();
  const selector = (call: RootCall) => call.data.slice(0, 10).toLowerCase();
  const isStop = (call: RootCall) => (same(call.to, modules.recoveryModule) && selector(call) === RECOVERY_CANCEL_SELECTOR)
    || (same(call.to, modules.rootValidator) && selector(call) === ROOT_CANCEL_SELECTOR);
  const isRaise = (call: RootCall) => currentDelay !== undefined && same(call.to, modules.rootValidator) && selector(call) === SET_DELAY_SELECTOR
    && raisesRootDelay(Number(BigInt(`0x${call.data.slice(10)}`)), currentDelay);
  const isCancellation = (call: RootCall) => isStop(call) || isRaise(call) || (same(call.to, modules.mandateValidator) && selector(call) === REMOVE_SIGNER_SELECTOR);
  if (calls.every(isCancellation)) return { immediate: calls, scheduled: null };
  return { immediate: calls.filter(isStop), scheduled: calls.filter((call) => !isStop(call)) };
}

/**
 * A new root key of the smart account: as the account, the root validator is re-initialised with the new
 * Passkey — the same calls `RecoveryModule.execute` makes, here signed by the current root key and without a timelock.
 * Kernel's module configuration is untouched; mandate signers are separate calls.
 */
export function rootKeyChangeCalls(newRoot: { x: bigint; y: bigint; authenticatorIdHash: Hex }, rootValidator: Hex): Array<{ to: Hex; value: bigint; data: Hex }> {
  const install = encodeAbiParameters(parseAbiParameters('uint256, uint256, bytes32'), [newRoot.x, newRoot.y, newRoot.authenticatorIdHash]);
  return [
    { to: rootValidator, value: 0n, data: encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'onUninstall', args: ['0x'] }) },
    { to: rootValidator, value: 0n, data: encodeFunctionData({ abi: ROOT_VALIDATOR_ABI, functionName: 'onInstall', args: [install] }) },
  ];
}

export function signerChangeCall(module: Hex, change: SignerChange): { to: Hex; value: bigint; data: Hex } {
  const data = change.action === 'REMOVE'
    ? encodeFunctionData({ abi: MANDATE_ADMIN_ABI, functionName: 'removeSigner', args: [change.signerId] })
    : encodeFunctionData({ abi: MANDATE_ADMIN_ABI, functionName: change.action === 'ADD' ? 'addSigner' : 'addKnownOnlySigner', args: [change.x, change.y] });
  return { to: module, value: 0n, data };
}

export interface RootSigningPlan {
  /** 32-byte WebAuthn challenge the owner's Passkey signs. */
  challenge: Hex;
  root: Hex | null;
  /** Merkle proof per operation, in input order (empty for a single network). */
  proofs: Hex[][];
}

export function rootSigningPlan(userOpHashes: Hex[]): RootSigningPlan {
  if (userOpHashes.length === 0) throw new Error('No operations to sign');
  if (userOpHashes.length === 1) return { challenge: userOpHashes[0]!, root: null, proofs: [[]] };
  const { root, proofs } = merkleTree(userOpHashes);
  return { challenge: hashMessage({ raw: root }), root, proofs };
}

/** `userOp.signature` for the root validator from the owner's WebAuthn assertion over `plan.challenge`. */
export function encodeRootSignature(webAuthn: MandateWebAuthn, plan: RootSigningPlan, index: number): Hex {
  const { merkleData, passkeySignature } = rootSignatureParts(webAuthn, plan, index);
  return encodeAbiParameters(parseAbiParameters('bytes, bytes'), [merkleData, passkeySignature]);
}

function rootSignatureParts(webAuthn: MandateWebAuthn, plan: RootSigningPlan, index: number): { merkleData: Hex; passkeySignature: Hex } {
  const { r, s } = p256RS(webAuthn.signatureDer);
  const passkeySignature = encodeAbiParameters(
    parseAbiParameters('bytes, string, uint256, uint256, uint256, bool'),
    [webAuthn.authenticatorData, webAuthn.clientDataJSON, BigInt(findQuoteIndices(webAuthn.clientDataJSON).beforeType), BigInt(r), BigInt(s), false],
  );
  const merkleData: Hex = plan.root === null
    ? '0x'
    : concatHex([plan.root, encodeAbiParameters(parseAbiParameters('bytes32[]'), [plan.proofs[index]!])]);
  return { merkleData, passkeySignature };
}

/**
 * RootValidator v9 and later: what the root key signs for an operation one of the two paymasters (Pimlico's, Welsent's
 * own) sponsors, instead of its userOpHash — no gas fields: the owner signs ahead for a network not running yet. These
 * digests are the leaves of `rootSigningPlan` like userOpHashes.
 */
export const EVM_SPONSORED_ROOT_TYPEHASH = keccak256(
  toHex('EvmRootOperation(uint256 chainId,address validator,address account,uint256 nonce,bytes32 callDataHash,uint48 validUntil)'),
);

export function evmSponsoredRootDigest(input: { chainId: number; rootValidator: Hex; account: Hex; nonce: bigint; callData: Hex; validUntil: number }): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, address, address, uint256, bytes32, uint48'),
    [EVM_SPONSORED_ROOT_TYPEHASH, BigInt(input.chainId), input.rootValidator, input.account, input.nonce, keccak256(input.callData), input.validUntil],
  ));
}

/** `userOp.signature` over `evmSponsoredRootDigest` leaves: `0x01 ‖ abi.encode(validUntil, merkleData, passkeySignature)`. */
export function encodeGasFreeRootSignature(webAuthn: MandateWebAuthn, plan: RootSigningPlan, index: number, validUntil: number): Hex {
  const { merkleData, passkeySignature } = rootSignatureParts(webAuthn, plan, index);
  return concatHex(['0x01', encodeAbiParameters(parseAbiParameters('uint48, bytes, bytes'), [validUntil, merkleData, passkeySignature])]);
}

/**
 * An operation the account pays itself (no paymaster; audit/INTERNAL_REVIEW.md R3-8): `0x02 ‖ abi.encode(uint48 at,
 * merkleData, passkeySignature)` over the userOpHash. It runs only within [at, at + SELF_PAID_WINDOW_SECONDS] (the
 * EntryPoint enforces it), and all such operations of the account cost together at most the chain's cap a day.
 */
export const SELF_PAID_WINDOW_SECONDS = 3600;

export function encodeSelfPaidRootSignature(webAuthn: MandateWebAuthn, plan: RootSigningPlan, index: number, at: number): Hex {
  const { merkleData, passkeySignature } = rootSignatureParts(webAuthn, plan, index);
  return concatHex(['0x02', encodeAbiParameters(parseAbiParameters('uint48, bytes, bytes'), [at, merkleData, passkeySignature])]);
}

/** The module's `signerIdOf(x, y)`. */
export function signerIdOf(x: Hex, y: Hex): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, bytes32'), [x, y]));
}

export function toBytes32(value: bigint): Hex {
  return pad(`0x${value.toString(16)}`, { size: 32 });
}
