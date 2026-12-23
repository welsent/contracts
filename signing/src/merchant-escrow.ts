import {
  concatHex, encodeAbiParameters, getAddress, getContractAddress, keccak256, pad, parseAbi, parseAbiParameters, toHex, type Hex,
} from 'viem';
import { verifyAssertion, type P256Key } from './assertion.js';
import { merkleTree, p256RS, ZERO_ADDRESS, type MandateWebAuthn } from './mandate.js';

/**
 * Off-chain side of `WelsentEscrow` (src/WelsentEscrow.sol; SECURITY-CRITICAL) on EVM networks and TRON: a merchant's
 * template, the address of a receiver, what the merchant and the admins sign, the calls' arguments. The digests of a
 * template, a refund and a certificate are the same on TON (`ton-merchant-escrow`): an address or an account id is 32
 * bytes there. TRON addresses are given and returned as hex (`tronToHex`, `hexToTron`).
 *
 * The contract does not check the merchant's signature of the template: whoever shows or pays an address does, with
 * `verifyTemplateSignature` and the key they know from elsewhere, and recomputes the address with `receiverAddress`.
 * They also refuse a `refundTo` that is neither zero nor the wallet about to pay: an operator refund goes there.
 */

// ---- Terms ----

export const MODE_BATCH = 0;
export const MODE_INSTANT = 1;
export const ZERO_BYTES32: Hex = `0x${'00'.repeat(32)}`;

/** What a merchant signs once per network and token. */
export interface EscrowTemplate {
  /** 0 BATCH — one receiver for many payments; 1 INSTANT — one receiver per payment. */
  mode: 0 | 1;
  /** The zero address — the native coin. */
  token: Hex;
  merchant: Hex;
  /** Who signs refunds (`authorityHash`); `ZERO_BYTES32` — nobody. */
  authority: Hex;
  treasury: Hex;
  welsentBps: number;
  /** The zero address — none, with `platformBps` 0. */
  platform: Hex;
  platformBps: number;
  maxGasPerRelease: bigint;
  /** Cap of the network fee kept from one refund. */
  maxGasPerRefund: bigint;
  holdPeriod: number;
}

export interface EscrowTerms {
  template: EscrowTemplate;
  /** BATCH — the receiver's number; INSTANT — the payment id. */
  index: Hex;
  /** INSTANT only: the payer; the zero address — unknown. */
  refundTo: Hex;
}

export type EscrowEnvironment = 'MAINNET' | 'TESTNET';
/** Seconds. The contracts' constructor arguments; TON reads the network itself. */
export const ESCROW_TIMES: Record<EscrowEnvironment, { minHold: number; bucket: number; upgradeDelay: number }> = {
  MAINNET: { minHold: 259_200, bucket: 3_600, upgradeDelay: 691_200 },
  TESTNET: { minHold: 300, bucket: 60, upgradeDelay: 3_600 },
};
export const MAX_HOLD_SECONDS = 604_800;
export const MAX_WELSENT_BPS = 200;
export const MAX_PLATFORM_BPS = 5_000;
export const MAX_GAS_BPS = 2_000;
export const MAX_CERTIFICATE_SECONDS = 31_536_000;
const BPS = 10_000n;

export type TermsProblem = 'INVALID_TERMS' | 'INVALID_SHARES' | 'INVALID_HOLD' | 'INVALID_REFUND_ADDRESS';
export class EscrowTermsError extends Error {
  constructor(readonly problem: TermsProblem) {
    super(`The escrow refuses these terms: ${problem}`);
    this.name = 'EscrowTermsError';
  }
}

const same = (a: Hex, b: Hex) => BigInt(a) === BigInt(b);
const isZero = (a: Hex) => BigInt(a) === 0n;

/** The checks of both families that do not depend on the kind of address. */
export function checkShares(t: { welsentBps: number; platformBps: number; holdPeriod: number }, hasPlatform: boolean, environment: EscrowEnvironment): void {
  if (t.welsentBps > MAX_WELSENT_BPS || t.platformBps > MAX_PLATFORM_BPS || hasPlatform === (t.platformBps === 0)) throw new EscrowTermsError('INVALID_SHARES');
  if (t.holdPeriod < ESCROW_TIMES[environment].minHold || t.holdPeriod > MAX_HOLD_SECONDS) throw new EscrowTermsError('INVALID_HOLD');
}

/** Throws `EscrowTermsError` for what the contract refuses, so that no address of invalid terms is ever shown. */
export function checkTerms(terms: EscrowTerms, escrow: Hex, environment: EscrowEnvironment): void {
  const t = terms.template;
  const ownOrToken = (account: Hex) => same(account, escrow) || same(account, t.token);
  if (t.mode !== MODE_BATCH && t.mode !== MODE_INSTANT) throw new EscrowTermsError('INVALID_TERMS');
  if (isZero(t.merchant) || isZero(t.treasury) || same(t.merchant, t.treasury)) throw new EscrowTermsError('INVALID_TERMS');
  if (same(t.platform, t.merchant) || same(t.platform, t.treasury)) throw new EscrowTermsError('INVALID_TERMS');
  if (ownOrToken(t.merchant) || ownOrToken(t.treasury) || (!isZero(t.platform) && ownOrToken(t.platform))) throw new EscrowTermsError('INVALID_TERMS');
  checkShares(t, !isZero(t.platform), environment);
  if (!isZero(terms.refundTo)) {
    if (t.mode !== MODE_INSTANT || [t.merchant, t.treasury, t.platform].some((account) => same(account, terms.refundTo)) || ownOrToken(terms.refundTo)) {
      throw new EscrowTermsError('INVALID_REFUND_ADDRESS');
    }
  }
}

/** The structs as the contract takes them (`version` 1, `ext` 0). */
export function termsArg(terms: EscrowTerms) {
  return { template: { version: 1, ...terms.template, ext: ZERO_BYTES32 }, index: terms.index, refundTo: terms.refundTo };
}

export function templateHash(t: EscrowTemplate): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('uint8, uint8, address, address, bytes32, address, uint16, address, uint16, uint128, uint128, uint32, bytes32'),
    [1, t.mode, t.token, t.merchant, t.authority, t.treasury, t.welsentBps, t.platform, t.platformBps, t.maxGasPerRelease, t.maxGasPerRefund, t.holdPeriod, ZERO_BYTES32],
  ));
}

export function saltOf(terms: EscrowTerms): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, bytes32, address'), [templateHash(terms.template), terms.index, terms.refundTo]));
}

/** Where the escrow is. `receiverImplementation` — `receiverImplementation()`, what the receivers are clones of; it never changes. */
export interface EscrowDeployment {
  family: 'EVM' | 'TRON';
  environment: EscrowEnvironment;
  escrow: Hex;
  receiverImplementation: Hex;
}

/**
 * EVM only: the escrow's constructor deploys what its receivers are clones of, as its first contract. On TRON such an
 * address depends on the transaction: it is read from the escrow once and kept in the configuration.
 */
export function evmReceiverImplementation(escrow: Hex): Hex {
  return getContractAddress({ from: escrow, nonce: 1n });
}

/** The address a buyer pays to, before anything is deployed there. Throws for terms the contract refuses. */
export function receiverAddress(deployment: EscrowDeployment, terms: EscrowTerms): Hex {
  checkTerms(terms, deployment.escrow, deployment.environment);
  // solady LibClone: the init code of a minimal clone.
  const initCodeHash = keccak256(concatHex(['0x602c3d8160093d39f33d3d3d3d363d3d37363d73', deployment.receiverImplementation, '0x5af43d3d93803e602a57fd5bf3']));
  const prefix = deployment.family === 'TRON' ? '0x41' : '0xff';
  return getAddress(`0x${keccak256(concatHex([prefix, deployment.escrow, saltOf(terms), initCodeHash])).slice(-40)}`);
}

// ---- Money ----

type Shares = Pick<EscrowTemplate, 'welsentBps' | 'platformBps' | 'maxGasPerRelease'>;

/** Rounded down, as the contract's cap: a fee rounded up is refused on small amounts. */
export const welsentFeeCap = (t: Shares, amount: bigint) => (amount * BigInt(t.welsentBps)) / BPS;

export function gasSurchargeCap(t: Shares, amount: bigint): bigint {
  const share = (amount * BigInt(MAX_GAS_BPS)) / BPS;
  return share < t.maxGasPerRelease ? share : t.maxGasPerRelease;
}

/** Who gets what of a release of the terms' token; the merchant gets the rest. Throws above a cap. */
export function releaseParts(t: Shares, amount: bigint, welsentFee: bigint, gasSurcharge: bigint) {
  if (amount <= 0n || welsentFee < 0n || gasSurcharge < 0n) throw new Error('A release is of a positive amount');
  if (welsentFee > welsentFeeCap(t, amount)) throw new Error('The fee is above its cap');
  if (gasSurcharge > gasSurchargeCap(t, amount)) throw new Error('The gas surcharge is above its cap');
  const toPlatform = (amount * BigInt(t.platformBps)) / BPS;
  return { toMerchant: amount - toPlatform - welsentFee - gasSurcharge, toPlatform, toTreasury: welsentFee + gasSurcharge };
}

/** The most a refund of `amount` of the terms' token may leave for the network fee. A refund of another token has none: its cap is 0. */
export function refundGasCap(t: Pick<EscrowTemplate, 'maxGasPerRefund'>, amount: bigint): bigint {
  const share = (amount * BigInt(MAX_GAS_BPS)) / BPS;
  return share < t.maxGasPerRefund ? share : t.maxGasPerRefund;
}

/** Who gets what of a refund of the terms' token. Throws above the cap. */
export function refundParts(t: Pick<EscrowTemplate, 'maxGasPerRefund'>, amount: bigint, gas: bigint) {
  if (amount <= 0n || gas < 0n) throw new Error('A refund is of a positive amount');
  if (gas > refundGasCap(t, amount)) throw new Error('The network fee of the refund is above its cap');
  return { toPayer: amount - gas, toTreasury: gas };
}

/** The number of the notice given at `at` (unix seconds). */
export const noticeBucket = (at: number, environment: EscrowEnvironment) => Math.floor(at / ESCROW_TIMES[environment].bucket);
/** When anyone may release by the notice of `bucket`. */
export const noticeReadyAt = (bucket: number, holdPeriod: number, environment: EscrowEnvironment) => (bucket + 1) * ESCROW_TIMES[environment].bucket + holdPeriod;

// ---- What the merchant signs (EVM, TRON and TON alike) ----

/** An address (20 bytes) or a TON account id (32 bytes) as 32 bytes. */
export const word = (account: Hex): Hex => pad(account, { size: 32 });

/** `authority` of a template, also the fingerprint a platform keeps: the hash of a P-256 key with its scheme number. */
export function authorityHash(key: P256Key): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('uint8, bytes'), [1, encodeAbiParameters(parseAbiParameters('bytes32, bytes32'), [key.x, key.y])]));
}

const TEMPLATE_TYPE = keccak256(toHex('Welsent.EscrowTemplate.v1'));
const TEMPLATES_TYPE = keccak256(toHex('Welsent.EscrowTemplates.v1'));
export const REFUND_TYPE = keccak256(toHex('Welsent.EscrowRefund.v2'));
export const CERTIFICATE_TYPE = keccak256(toHex('Welsent.EscrowDelegate.v1'));

/** A template on one network. `templateHash` — on TON the hash of the template's cell. */
export interface TemplateLeafInput { chainId: number; escrow: Hex; templateHash: Hex }

export function templateLeaf(input: TemplateLeafInput): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, bytes32, bytes32'), [TEMPLATE_TYPE, BigInt(input.chainId), word(input.escrow), input.templateHash],
  ));
}

/** The challenge of one Passkey touch for templates of any networks, and each template's proof, in input order. */
export function templatesChallenge(leaves: Hex[]): { challenge: Hex; proofs: Hex[][] } {
  const { root, proofs } = merkleTree(leaves);
  return { challenge: challengeOfRoot(root), proofs };
}

/** Not the bare root: that is what a payout mandate is signed as, perhaps by the same Passkey in the same window. */
function challengeOfRoot(root: Hex): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, bytes32'), [TEMPLATES_TYPE, root]));
}

/** The merchant's signature of one template, as it is stored and handed out with the template. */
export interface TemplateSignature { key: P256Key; proof: Hex[]; webAuthn: MandateWebAuthn }

/**
 * True — the template is signed by the key it names, in the signing window. It does not say whose key that is: compare
 * `expectedAuthority` — the fingerprint known from elsewhere (the platform's record, the payment link) — or a hacked
 * backend passes with a template and a key of its own.
 */
export function verifyTemplateSignature(input: {
  leaf: TemplateLeafInput; authority: Hex; expectedAuthority: Hex; signature: TemplateSignature; origins: readonly string[];
}): boolean {
  const { signature } = input;
  if (isZero(input.authority) || !same(input.authority, input.expectedAuthority)) return false;
  if (!same(authorityHash(signature.key), input.authority)) return false;
  const root = signature.proof.reduce<Hex>((node, sibling) => merkleTree([node, sibling]).root, templateLeaf(input.leaf));
  return verifyAssertion({ challenge: challengeOfRoot(root), key: signature.key, webAuthn: signature.webAuthn, origins: input.origins });
}

/** A refund: `amount` leaves the receiver, `to` gets it less `gas` — the network fee, to the treasury; `token` zero — the native coin or TON. `refundId` is never reused. */
export interface RefundInput {
  chainId: number; escrow: Hex; receiver: Hex; token: Hex; to: Hex; amount: bigint; gas: bigint; refundId: Hex; validUntil: number;
}

export function refundDigest(input: RefundInput): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, bytes32, bytes32, bytes32, bytes32, uint256, uint256, bytes32, uint48'),
    [REFUND_TYPE, BigInt(input.chainId), word(input.escrow), word(input.receiver), word(input.token), word(input.to), input.amount, input.gas, input.refundId, input.validUntil],
  ));
}

/** What the authority signs, in the signing window, so that `delegate` signs refunds of this template until `validUntil`. */
export function certificateDigest(input: TemplateLeafInput & { delegate: P256Key; validUntil: number }): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, bytes32, bytes32, bytes32, uint48'),
    [CERTIFICATE_TYPE, BigInt(input.chainId), word(input.escrow), input.templateHash, authorityHash(input.delegate), input.validUntil],
  ));
}

/** Who signed a refund: the authority (no `certificate`), or a key with the authority's certificate. */
export interface RefundSignature {
  key: P256Key;
  webAuthn: MandateWebAuthn;
  certificate?: { validUntil: number; authority: P256Key; webAuthn: MandateWebAuthn } | undefined;
}

/** The contract's check of a refund signature at `now` (unix seconds), before a transaction is paid for. `gasCap` — `refundGasCap`, 0 for another token than the terms'. */
export function verifyRefundSignature(input: {
  refund: RefundInput; gasCap: bigint; templateHash: Hex; authority: Hex; signature: RefundSignature; origins: readonly string[]; now: number;
}): boolean {
  const { refund, signature, origins, now } = input;
  const digest = refundDigest(refund);
  if (isZero(input.authority) || now > refund.validUntil || refund.gas < 0n || refund.gas > input.gasCap) return false;
  if (!signature.certificate) {
    return same(authorityHash(signature.key), input.authority) && verifyAssertion({ challenge: digest, key: signature.key, webAuthn: signature.webAuthn, origins });
  }
  const { validUntil, authority, webAuthn } = signature.certificate;
  if (!same(authorityHash(authority), input.authority) || now > validUntil || validUntil > now + MAX_CERTIFICATE_SECONDS) return false;
  const certificate = certificateDigest({ chainId: refund.chainId, escrow: refund.escrow, templateHash: input.templateHash, delegate: signature.key, validUntil });
  return verifyAssertion({ challenge: certificate, key: authority, webAuthn, origins })
    && verifyAssertion({ challenge: digest, key: signature.key, webAuthn: signature.webAuthn });
}

// ---- Arguments of the calls ----

const WEBAUTHN = 'struct WebAuthnAuth { bytes authenticatorData; string clientDataJSON; uint256 challengeIndex; uint256 typeIndex; bytes32 r; bytes32 s; }';

export const merchantEscrowAbi = parseAbi([
  'struct Template { uint8 version; uint8 mode; address token; address merchant; bytes32 authority; address treasury; uint16 welsentBps; address platform; uint16 platformBps; uint128 maxGasPerRelease; uint128 maxGasPerRefund; uint32 holdPeriod; bytes32 ext; }',
  'struct Terms { Template template; bytes32 index; address refundTo; }',
  'struct KeySignature { uint8 scheme; bytes key; bytes signature; }',
  'struct RefundProof { KeySignature signer; uint48 certifiedUntil; KeySignature authority; }',
  WEBAUTHN,
  'struct AdminKey { bytes32 x; bytes32 y; }',
  'struct AdminSignature { bytes32 x; bytes32 y; uint48 validUntil; WebAuthnAuth webAuthn; }',
  'function release(Terms terms, address token, uint256 amount, uint256 welsentFee, uint256 gasSurcharge, uint256 seq)',
  'function giveNotice(Terms terms, address token) returns (uint256 bucket)',
  'function releaseNoticed(Terms terms, address token, uint256 bucket)',
  'function payOwed(address receiver, address token, address recipient)',
  'function refundPayer(Terms terms, address token, uint256 amount, uint256 gas, uint256 seq)',
  'function refundSigned(Terms terms, address token, address to, uint256 amount, uint256 gas, bytes32 refundId, uint48 validUntil, RefundProof proof)',
  'function freeze(Terms terms, address token, uint256 amount, bytes32 reasonHash, AdminSignature[] signatures)',
  'function releaseFrozen(Terms terms, address token, uint256 amount, bytes32 reasonHash, AdminSignature[] signatures)',
  'function setOperator(address operator, AdminSignature[] signatures)',
  'function disableOperator()',
  'function proposeAdmins(AdminKey[] admins, uint256 threshold, AdminSignature[] signatures)',
  'function proposeAdminsByOwner(AdminKey[] admins, uint256 threshold)',
  'function applyAdmins(AdminKey[] admins, uint256 threshold)',
  'function cancelAdmins(AdminSignature[] signatures)',
  'function cancelAdminsByOwner()',
  'function transferOwnership(address owner)',
  'function acceptOwnership()',
  'function cancelOwnerChange()',
  'function proposeUpgrade(address implementation, bytes32 codeHash, bytes32 migrationHash)',
  'function cancelUpgradeByOwner()',
  'function cancelUpgrade(AdminSignature[] signatures)',
  'function applyUpgrade(bytes migration)',
  'function receiverOf(Terms terms) view returns (address)',
  'function receiverImplementation() view returns (address)',
  'function accountOf(address receiver, address token) view returns (uint256 out, uint256 frozen, uint256 seq, uint256 owedTotal, uint256 available)',
  'function owedTo(address receiver, address token, address recipient) view returns (uint256)',
  'function noticeOf(address receiver, address token, uint256 bucket) view returns (uint256)',
  'function refundUsed(bytes32 digest) view returns (bool)',
  'function operator() view returns (address)',
  'function owner() view returns (address)',
  'function pendingOwner() view returns (address)',
  'function ownerReadyAt() view returns (uint256)',
  'function implementation() view returns (address)',
  'function admins() view returns (bytes32[])',
  'function isAdmin(bytes32 keyHash) view returns (bool)',
  'function adminNonce() view returns (uint256)',
  'function adminThreshold() view returns (uint256)',
  'function pendingAdminsHash() view returns (bytes32)',
  'function adminsReadyAt() view returns (uint256)',
  'function adminsByOwner() view returns (bool)',
  'function pendingImplementation() view returns (address)',
  'function pendingMigrationHash() view returns (bytes32)',
  'function upgradeReadyAt() view returns (uint256)',
  'event Released(address indexed receiver, bytes32 indexed index, address token, uint256 seq, uint256 toMerchant, uint256 toPlatform, uint256 welsentFee, uint256 gasSurcharge, bool byNotice)',
  'event Refunded(address indexed receiver, bytes32 indexed index, address token, uint256 seq, address to, uint256 toPayer, uint256 gas, bytes32 refundId)',
  'event NoticeGiven(address indexed receiver, bytes32 indexed index, address token, uint256 bucket, uint256 amount, uint256 readyAt, address by)',
  'event Owed(address indexed receiver, address token, address indexed recipient, uint256 amount)',
  'event OwedPaid(address indexed receiver, address token, address indexed recipient, uint256 amount)',
  'event Frozen(address indexed receiver, bytes32 indexed index, address token, uint256 amount, bytes32 reasonHash)',
  'event FrozenReleased(address indexed receiver, bytes32 indexed index, address token, uint256 amount, bytes32 reasonHash)',
  'event OperatorChanged(address operator)',
  'event OperatorDisabled(address operator)',
  'event UpgradeProposed(address implementation, bytes32 codeHash, bytes32 migrationHash, uint256 readyAt)',
  'event UpgradeCancelled(address implementation)',
  'event Upgraded(address indexed implementation)',
  'event OwnerChanged(address owner)',
  'event OwnerChangeScheduled(address owner, uint256 readyAt)',
  'event OwnerChangeCancelled(address owner)',
  'event AdminAdded(bytes32 indexed keyHash, bytes32 x, bytes32 y)',
  'event AdminRemoved(bytes32 indexed keyHash)',
  'event AdminsChangeScheduled(bytes32 adminsHash, uint256 readyAt, bool byOwner)',
  'event AdminsChangeCancelled(bytes32 adminsHash)',
  'event AdminActionSigned(bytes32 indexed keyHash, uint256 nonce)',
  'event AdminThresholdChanged(uint256 threshold)',
  'error AlreadyInitialized()', 'error InvalidConfig()', 'error InvalidTerms()', 'error InvalidShares()', 'error InvalidHoldPeriod()',
  'error InvalidRefundAddress()', 'error OnlyOperator()', 'error OnlyOwnerOrOperator()', 'error UnexpectedSequence(uint256 seq)',
  'error InvalidAmount(uint256 available)', 'error AmountTooLarge()', 'error FeeAboveCap()', 'error GasSurchargeAboveCap()', 'error RefundGasAboveCap()',
  'error FeeInOtherToken()', 'error TransferRefused(address to)', 'error NotEnoughGas()', 'error NothingToNotice()',
  'error NoticeNotDue(uint256 readyAt)', 'error NoticeUsedUp()', 'error NothingOwed()', 'error NoBoundPayer()', 'error RefundExpired()',
  'error RefundAlreadyUsed()', 'error NotTheAuthority()', 'error CertificateExpired()', 'error CertificateTooLong()',
  'error NotFromSigningWindow()', 'error UnknownScheme(uint8 scheme)', 'error InvalidRefundSignature()', 'error UpgradePending(uint256 readyAt)',
  'error NotAnEscrow()', 'error CodeMismatch()', 'error MigrationMismatch()', 'error MigrationFailed()', 'error ReceiverImplementationChanged()',
  'error OnlyOwner()', 'error NothingPending()', 'error ChangeNotDue(uint256 readyAt)', 'error ChangeExpired(uint256 readyAt)',
  'error OnlyPendingOwner()', 'error InvalidAddress()', 'error NotAnAdmin()', 'error InvalidAdminSignature()', 'error AdminSignatureExpired()',
  'error InvalidAdmins()', 'error WrongNumberOfSignatures(uint256 needed)', 'error SameAdminTwice()', 'error AdminsMismatch()',
  'error OwnerAdminsPending()', 'error OnlyEscrow()', 'error MovedAnotherAmount()', 'error Reentrancy()',
]);

/** `WebAuthnAuth` of an assertion. */
export function webAuthnArg(webAuthn: MandateWebAuthn) {
  const { r, s } = p256RS(webAuthn.signatureDer);
  const json = webAuthn.clientDataJSON;
  return {
    authenticatorData: webAuthn.authenticatorData, clientDataJSON: json,
    challengeIndex: BigInt(json.indexOf('"challenge"')), typeIndex: BigInt(json.indexOf('"type"')), r, s,
  };
}

const EMPTY_SIGNATURE = { scheme: 0, key: '0x' as Hex, signature: '0x' as Hex };

function keySignatureArg(key: P256Key, webAuthn: MandateWebAuthn) {
  return {
    scheme: 1,
    key: encodeAbiParameters(parseAbiParameters('bytes32, bytes32'), [key.x, key.y]),
    signature: encodeAbiParameters(parseAbiParameters(['WebAuthnAuth auth', WEBAUTHN]), [webAuthnArg(webAuthn)]),
  };
}

/** `proof` of `refundSigned`. */
export function refundProofArg(signature: RefundSignature) {
  const { certificate } = signature;
  return {
    signer: keySignatureArg(signature.key, signature.webAuthn),
    certifiedUntil: certificate?.validUntil ?? 0,
    authority: certificate ? keySignatureArg(certificate.authority, certificate.webAuthn) : EMPTY_SIGNATURE,
  };
}

// ---- The admins ----

export const ESCROW_ADMIN_DOMAIN = keccak256(toHex('WelsentEscrowAdmin.v1'));

const action = (name: string, types: string, values: readonly unknown[]): Hex =>
  keccak256(encodeAbiParameters(parseAbiParameters(`string, ${types}`) as never, [name, ...values] as never));

export function escrowAdminsHash(keys: P256Key[], threshold: number): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters(['AdminKey[] keys, uint256 threshold', 'struct AdminKey { bytes32 x; bytes32 y; }']), [keys.map(({ x, y }) => ({ x, y })), BigInt(threshold)],
  ));
}

/** What an admin action is, inside `escrowAdminDigest`. */
export const escrowAdminActions = {
  freeze: (receiver: Hex, token: Hex, amount: bigint, reasonHash: Hex) => action('FREEZE', 'address, address, uint256, bytes32', [receiver, token, amount, reasonHash]),
  releaseFrozen: (receiver: Hex, token: Hex, amount: bigint, reasonHash: Hex) => action('RELEASE_FROZEN', 'address, address, uint256, bytes32', [receiver, token, amount, reasonHash]),
  setOperator: (operator: Hex) => action('SET_OPERATOR', 'address', [operator]),
  cancelUpgrade: (implementation: Hex, readyAt: bigint) => action('CANCEL_UPGRADE', 'address, uint256', [implementation, readyAt]),
  proposeAdmins: (keys: P256Key[], threshold: number) => action('PROPOSE_ADMINS', 'bytes32', [escrowAdminsHash(keys, threshold)]),
  cancelAdmins: (pendingAdminsHash: Hex) => action('CANCEL_ADMINS', 'bytes32', [pendingAdminsHash]),
};

/** The challenge an admin's Passkey signs; every admin of one action signs the same `nonce`. */
export function escrowAdminDigest(input: { chainId: number; escrow: Hex; nonce: bigint; validUntil: number; action: Hex }): Hex {
  return keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, uint256, address, uint256, uint48, bytes32'),
    [ESCROW_ADMIN_DOMAIN, BigInt(input.chainId), input.escrow, input.nonce, input.validUntil, input.action],
  ));
}

export interface EscrowAdminSignature { key: P256Key; validUntil: number; webAuthn: MandateWebAuthn }

export function adminSignaturesArg(signatures: EscrowAdminSignature[]) {
  return signatures.map(({ key, validUntil, webAuthn }) => ({ x: key.x, y: key.y, validUntil, webAuthn: webAuthnArg(webAuthn) }));
}

/** No platform, no payer, the native coin. */
export { ZERO_ADDRESS };
