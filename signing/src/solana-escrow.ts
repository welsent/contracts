import { sha256 } from '@noble/hashes/sha2.js';
import { Buffer } from 'buffer';
import { PublicKey, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { concatHex, keccak256, type Hex } from 'viem';
import { ASSOCIATED_TOKEN_PROGRAM, associatedTokenAddress, secp256r1Instruction, TOKEN_PROGRAM, type SolanaWebAuthn } from './solana.js';

/** SHA-256 of a text as a Buffer (Anchor discriminators) — the browser has no node:crypto. */
const sha256Of = (text: string) => Buffer.from(sha256(new TextEncoder().encode(text)));

/**
 * Off-chain side of the Solana `welsent_escrow` program (solana/programs/welsent_escrow; SECURITY-CRITICAL): the
 * payment's receiver (a PDA of the terms' hash), release and refund instructions (each with the executor's operation
 * id — the program runs it once), the unbound refund timelock (schedule, execute, cancel) and the events.
 * Must match the program byte for byte (tests: solana/test/escrow.test.ts).
 */

/** Terms of one invoice payment (base58 keys; `refundTo` = the default key when unbound). */
export interface SolanaPaymentTerms {
  paymentId: Hex;
  mint: PublicKey;
  company: PublicKey;
  treasury: PublicKey;
  maxFee: bigint;
  refundTo: PublicKey;
}

const bytes32 = (value: Hex) => Buffer.from(value.slice(2).padStart(64, '0'), 'hex');
const u64 = (value: bigint) => { const out = Buffer.alloc(8); out.writeBigUInt64LE(value); return out; };
const discriminator = (name: string) => sha256Of(`global:${name}`).subarray(0, 8);
const hexOf = (key: PublicKey): Hex => `0x${key.toBuffer().toString('hex')}`;

/** `keccak256(paymentId ‖ mint ‖ company ‖ treasury ‖ maxFee (u256) ‖ refundTo)` — the receiver's seed. */
export function solanaTermsHash(terms: SolanaPaymentTerms): Hex {
  return keccak256(concatHex([
    terms.paymentId, hexOf(terms.mint), hexOf(terms.company), hexOf(terms.treasury), `0x${terms.maxFee.toString(16).padStart(64, '0')}`, hexOf(terms.refundTo),
  ]));
}

/** The payment's receiving address: PDA `["receiver", termsHash]` — the payer sends to its token account. */
export function solanaReceiverAddress(program: PublicKey, terms: SolanaPaymentTerms): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('receiver'), bytes32(solanaTermsHash(terms))], program)[0];
}

const configAddress = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from('config')], program)[0];
/** The mark of an executed release / refund (`["op", operationId]`). */
export const solanaEscrowOpAddress = (program: PublicKey, operationId: Hex) => PublicKey.findProgramAddressSync([Buffer.from('op'), bytes32(operationId)], program)[0];

function termsArgs(terms: SolanaPaymentTerms): Buffer {
  return Buffer.concat([bytes32(terms.paymentId), terms.mint.toBuffer(), terms.company.toBuffer(), terms.treasury.toBuffer(), u64(terms.maxFee), terms.refundTo.toBuffer()]);
}

const UPGRADEABLE_LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');

/**
 * `initialize(owner, operator)` once, by the program's upgrade authority (`payer`; the program checks it against its
 * ProgramData — audit/INTERNAL_REVIEW.md SE-1).
 */
export function escrowInitializeInstruction(program: PublicKey, payer: PublicKey, owner: PublicKey, operator: PublicKey): TransactionInstruction {
  const programData = PublicKey.findProgramAddressSync([program.toBuffer()], UPGRADEABLE_LOADER)[0];
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: configAddress(program), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: false },
      { pubkey: programData, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('initialize'), owner.toBuffer(), operator.toBuffer()]),
  });
}

const adminChangeAddress = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from('admin-change')], program)[0];

/** `set_owner(owner)`: the config's owner names another owner, who accepts 24 hours later. */
export function escrowSetOwnerInstruction(program: PublicKey, owner: PublicKey, newOwner: PublicKey): TransactionInstruction {
  return adminChangeInstruction(program, owner, Buffer.concat([discriminator('set_owner'), newOwner.toBuffer()]));
}

function adminChangeInstruction(program: PublicKey, owner: PublicKey, data: Buffer): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: true },
      { pubkey: configAddress(program), isSigner: false, isWritable: false },
      { pubkey: adminChangeAddress(program), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data,
  });
}

/**
 * When the operator was last disabled (`["operator-since"]`): a scheduled refund made before it never runs.
 * Appended to the scheduled refunds (an earlier program ignores it).
 */
export function operatorSinceAddress(program: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('operator-since')], program)[0];
}

/** `disable_operator()`: the owner or the operator itself (`signer`, pays the rent once) — at once. */
export function escrowDisableOperatorInstruction(program: PublicKey, signer: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: signer, isSigner: true, isWritable: true },
      { pubkey: configAddress(program), isSigner: false, isWritable: true },
      { pubkey: operatorSinceAddress(program), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: discriminator('disable_operator'),
  });
}

/** `accept_owner()`: the announced owner takes the escrow over once due. */
export function escrowAcceptOwnerInstruction(program: PublicKey, newOwner: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: newOwner, isSigner: true, isWritable: false },
      { pubkey: configAddress(program), isSigner: false, isWritable: true },
      { pubkey: adminChangeAddress(program), isSigner: false, isWritable: true },
    ],
    data: discriminator('accept_owner'),
  });
}

/** `cancel_change(operator)`: the owner stops an announced change of the operator (`true`) or of the owner. */
export function escrowCancelChangeInstruction(program: PublicKey, owner: PublicKey, operator: boolean): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: false },
      { pubkey: configAddress(program), isSigner: false, isWritable: false },
      { pubkey: adminChangeAddress(program), isSigner: false, isWritable: true },
    ],
    data: Buffer.concat([discriminator('cancel_change'), Buffer.from([operator ? 1 : 0])]),
  });
}

/** The announced changes (`["admin-change"]`): a zero `…ReadyAt` — none. */
export function decodeEscrowAdminChange(data: Buffer): { operator: PublicKey; operatorReadyAt: number; owner: PublicKey; ownerReadyAt: number } {
  const body = data.subarray(8);
  return {
    operator: new PublicKey(body.subarray(0, 32)), operatorReadyAt: Number(body.readBigInt64LE(32)),
    owner: new PublicKey(body.subarray(40, 72)), ownerReadyAt: Number(body.readBigInt64LE(72)),
  };
}
export const solanaEscrowAdminChangeAddress = adminChangeAddress;

/**
 * `release(terms, fee, opId)`: the receiver's whole balance — `fee` to the Treasury, the rest to the company; the emptied
 * token account closes, its rent to the operator.
 */
export function escrowReleaseInstruction(program: PublicKey, operator: PublicKey, terms: SolanaPaymentTerms, fee: bigint, operationId: Hex): TransactionInstruction {
  const receiver = solanaReceiverAddress(program, terms);
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(operator, true, true), account(configAddress(program)), account(solanaEscrowOpAddress(program, operationId), true), account(receiver),
      account(terms.mint),
      account(associatedTokenAddress(receiver, terms.mint), true), account(terms.company), account(associatedTokenAddress(terms.company, terms.mint), true),
      account(terms.treasury), account(associatedTokenAddress(terms.treasury, terms.mint), true),
      account(TOKEN_PROGRAM), account(ASSOCIATED_TOKEN_PROGRAM), account(SystemProgram.programId),
    ],
    data: Buffer.concat([discriminator('release'), termsArgs(terms), u64(fee), bytes32(operationId)]),
  });
}

/**
 * `refund(terms, amount, fee, opId)` of `mint` (any token the receiver holds) to the bound payer `to`, and `fee` (only of
 * the invoice mint, within `maxFee`) to the Treasury in the same instruction; unbound — scheduled.
 */
export function escrowRefundInstruction(
  program: PublicKey, operator: PublicKey, terms: SolanaPaymentTerms, mint: PublicKey, to: PublicKey, amount: bigint, fee: bigint, operationId: Hex,
): TransactionInstruction {
  const receiver = solanaReceiverAddress(program, terms);
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(operator, true, true), account(configAddress(program)), account(solanaEscrowOpAddress(program, operationId), true), account(receiver),
      account(mint), account(associatedTokenAddress(receiver, mint), true), account(to), account(associatedTokenAddress(to, mint), true),
      account(TOKEN_PROGRAM), account(ASSOCIATED_TOKEN_PROGRAM), account(SystemProgram.programId),
      account(terms.treasury), account(associatedTokenAddress(terms.treasury, mint), true),
    ],
    data: Buffer.concat([discriminator('refund'), termsArgs(terms), u64(amount), u64(fee), bytes32(operationId)]),
  });
}

// ------------------------------------------------------------------ SOL invoices (the mint the default pubkey)

/** `release_sol(terms, fee, opId)`: the receiver's whole SOL — `fee` to the Treasury, the rest to the company. */
export function escrowReleaseSolInstruction(program: PublicKey, operator: PublicKey, terms: SolanaPaymentTerms, fee: bigint, operationId: Hex): TransactionInstruction {
  const receiver = solanaReceiverAddress(program, terms);
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(operator, true, true), account(configAddress(program)), account(solanaEscrowOpAddress(program, operationId), true), account(receiver, true),
      account(terms.company, true), account(terms.treasury, true), account(SystemProgram.programId),
    ],
    data: Buffer.concat([discriminator('release_sol'), termsArgs(terms), u64(fee), bytes32(operationId)]),
  });
}

/**
 * `refund_sol(terms, amount, fee, opId)`: the receiver's SOL to the bound payer `to` (any invoice: SOL sent by mistake
 * too), `fee` (a SOL invoice only) to the Treasury.
 */
export function escrowRefundSolInstruction(
  program: PublicKey, operator: PublicKey, terms: SolanaPaymentTerms, to: PublicKey, amount: bigint, fee: bigint, operationId: Hex,
): TransactionInstruction {
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(operator, true, true), account(configAddress(program)), account(solanaEscrowOpAddress(program, operationId), true),
      account(solanaReceiverAddress(program, terms), true), account(to, true), account(SystemProgram.programId), account(terms.treasury, true),
    ],
    data: Buffer.concat([discriminator('refund_sol'), termsArgs(terms), u64(amount), u64(fee), bytes32(operationId)]),
  });
}

/**
 * `close_operations(opIds)`: the operator closes the `op` marks of finished calls, their rent back to it. Only
 * once no copy of a call can land any more — the open mark is what refuses a replay.
 */
export function escrowCloseOperationsInstruction(program: PublicKey, operator: PublicKey, operationIds: Hex[]): TransactionInstruction {
  const count = Buffer.alloc(4);
  count.writeUInt32LE(operationIds.length);
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: operator, isSigner: true, isWritable: true },
      { pubkey: configAddress(program), isSigner: false, isWritable: false },
      ...operationIds.map((operationId) => ({ pubkey: solanaEscrowOpAddress(program, operationId), isSigner: false, isWritable: true })),
    ],
    data: Buffer.concat([discriminator('close_operations'), count, ...operationIds.map(bytes32)]),
  });
}

/** `Released` / `Refunded` from a transaction's logs (Anchor events: `Program data: base64(discriminator ‖ borsh)`). */
export function escrowEvents(logs: string[]): { released: { toCompany: bigint; fee: bigint } | null; refunded: { amount: bigint } | null } {
  const event = (name: string) => sha256Of(`event:${name}`).subarray(0, 8);
  let released: { toCompany: bigint; fee: bigint } | null = null;
  let refunded: { amount: bigint } | null = null;
  for (const line of logs) {
    if (!line.startsWith('Program data: ')) continue;
    const data = Buffer.from(line.slice('Program data: '.length), 'base64');
    // Released: payment_id 32, receiver 32, mint 32, to_company u64, fee u64. Refunded: …, mint 32, to 32, amount u64.
    if (data.subarray(0, 8).equals(event('Released'))) released = { toCompany: data.readBigUInt64LE(8 + 96), fee: data.readBigUInt64LE(8 + 104) };
    // The payer's comes first; a second one is the fee to the Treasury.
    if (data.subarray(0, 8).equals(event('Refunded')) && !refunded) refunded = { amount: data.readBigUInt64LE(8 + 128) };
  }
  return { released, refunded };
}

// ---- admin Passkeys (the program's `initialize_admins`, `refund_signed`, `set_operator_signed`, …) ----

/** An admin's P-256 public key (32-byte x and y). */
export interface SolanaAdminKey { x: Hex; y: Hex }
/** An admin's signature of one action: the key, the deadline (unix seconds), the browser's assertion. */
export interface SolanaAdminSignature { key: SolanaAdminKey; validUntil: number; webAuthn: SolanaWebAuthn }

const ADMIN_DOMAIN = Buffer.from('WelsentAcquiringEscrowAdmin.v1');
const INSTRUCTIONS_SYSVAR = new PublicKey('Sysvar1nstructions1111111111111111111111111');
const u32 = (value: number) => { const out = Buffer.alloc(4); out.writeUInt32LE(value); return out; };
const vec = (data: Buffer) => Buffer.concat([u32(data.length), data]);
const be64 = (value: bigint) => { const out = Buffer.alloc(8); out.writeBigInt64BE(value); return out; };

/** The admins (`["admins"]`): their keys, the nonce, an announced list. */
export const solanaEscrowAdminsAddress = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from('admins')], program)[0];

const keysArgs = (keys: SolanaAdminKey[]) => Buffer.concat([u32(keys.length), ...keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)])]);
const signatureArgs = (signature: SolanaAdminSignature) => {
  const validUntil = Buffer.alloc(8);
  validUntil.writeBigInt64LE(BigInt(signature.validUntil));
  return Buffer.concat([bytes32(signature.key.x), bytes32(signature.key.y), validUntil, vec(signature.webAuthn.authenticatorData), vec(signature.webAuthn.clientDataJSON)]);
};
/** The precompile's check of the admin's assertion, then the program's instruction (the program reads the one before). */
const signed = (signature: SolanaAdminSignature, instruction: TransactionInstruction): TransactionInstruction[] => [
  secp256r1Instruction({ x: signature.key.x, y: signature.key.y }, signature.webAuthn), instruction,
];

/** `keccak256(ADMIN_DOMAIN ‖ chainId (u64) ‖ program ‖ nonce (u64) ‖ validUntil (i64) ‖ action)` — the WebAuthn challenge. */
export function solanaAdminDigest(program: PublicKey, chainId: number, nonce: bigint, validUntil: number, action: Hex): Hex {
  return keccak256(Buffer.concat([ADMIN_DOMAIN, be64(BigInt(chainId)), program.toBuffer(), be64(nonce), be64(BigInt(validUntil)), bytes32(action)]));
}

/** What an admin signs to refund: `keccak256("REFUND" ‖ receiver ‖ mint ‖ to ‖ amount (u256) ‖ fee (u256))` (SOL: the default mint). */
export function solanaRefundAction(program: PublicKey, terms: SolanaPaymentTerms, mint: PublicKey, to: PublicKey, amount: bigint, fee: bigint): Hex {
  const word = (value: bigint) => bytes32(`0x${value.toString(16)}`);
  return keccak256(Buffer.concat([Buffer.from('REFUND'), solanaReceiverAddress(program, terms).toBuffer(), mint.toBuffer(), to.toBuffer(), word(amount), word(fee)]));
}

export const solanaSetOperatorAction = (operator: PublicKey): Hex => keccak256(Buffer.concat([Buffer.from('SET_OPERATOR'), operator.toBuffer()]));
/** `keccak256` of the keys, each `x ‖ y`, in order. */
export const solanaAdminsHash = (keys: SolanaAdminKey[]): Hex => keccak256(Buffer.concat(keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)])));
export const solanaProposeAdminsAction = (keys: SolanaAdminKey[]): Hex => keccak256(Buffer.concat([Buffer.from('PROPOSE_ADMINS'), bytes32(solanaAdminsHash(keys))]));
export const solanaCancelAdminsAction = (pendingHash: Hex): Hex => keccak256(Buffer.concat([Buffer.from('CANCEL_ADMINS'), bytes32(pendingHash)]));

/** `initialize_admins(keys)` once, by the program's upgrade authority, after `initialize`. */
export function escrowInitializeAdminsInstruction(program: PublicKey, payer: PublicKey, keys: SolanaAdminKey[]): TransactionInstruction {
  const programData = PublicKey.findProgramAddressSync([program.toBuffer()], UPGRADEABLE_LOADER)[0];
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: configAddress(program), isSigner: false, isWritable: false },
      { pubkey: solanaEscrowAdminsAddress(program), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: false },
      { pubkey: programData, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('initialize_admins'), keysArgs(keys)]),
  });
}

/** An admin's approval of one refund (`["approval", action]`), spent by the refund. */
export const solanaRefundApprovalAddress = (program: PublicKey, action: Hex) => PublicKey.findProgramAddressSync([Buffer.from('approval'), bytes32(action)], program)[0];

/**
 * `approve_refund(action, signature)`: an admin's Passkey approval of one refund (`solanaRefundAction`), in a transaction
 * of its own — the Passkey check and the refund together exceed Solana's 1 232 bytes; `payer` pays the approval's rent,
 * the refund returns it.
 */
export function escrowApproveRefundInstructions(
  program: PublicKey, payer: PublicKey, refund: { terms: SolanaPaymentTerms; mint: PublicKey; to: PublicKey; amount: bigint; fee: bigint }, signature: SolanaAdminSignature,
): TransactionInstruction[] {
  // The program computes the action from these fields (audit R3-15): the approval account is that action's.
  const action = solanaRefundAction(program, refund.terms, refund.mint, refund.to, refund.amount, refund.fee);
  return signed(signature, new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: solanaEscrowAdminsAddress(program), isSigner: false, isWritable: true },
      { pubkey: INSTRUCTIONS_SYSVAR, isSigner: false, isWritable: false },
      { pubkey: solanaRefundApprovalAddress(program, action), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('approve_refund'), solanaReceiverAddress(program, refund.terms).toBuffer(), refund.mint.toBuffer(), refund.to.toBuffer(),
      u64(refund.amount), u64(refund.fee), signatureArgs(signature),
    ]),
  }));
}

/** `refund_signed(terms, amount, fee, opId)` of `mint` to `to`, as an admin approved it — at once; `payer` sends it. */
export function escrowRefundSignedInstruction(
  program: PublicKey, payer: PublicKey, terms: SolanaPaymentTerms, mint: PublicKey, to: PublicKey, amount: bigint, fee: bigint, operationId: Hex,
): TransactionInstruction {
  const receiver = solanaReceiverAddress(program, terms);
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(payer, true, true), account(solanaEscrowOpAddress(program, operationId), true), account(receiver),
      account(mint), account(associatedTokenAddress(receiver, mint), true), account(to),
      account(solanaRefundApprovalAddress(program, solanaRefundAction(program, terms, mint, to, amount, fee)), true),
      // The escrow's admins: the approval's admin must still be one (audit R3-17).
      account(solanaEscrowAdminsAddress(program)), account(associatedTokenAddress(to, mint), true),
      account(TOKEN_PROGRAM), account(ASSOCIATED_TOKEN_PROGRAM), account(SystemProgram.programId),
      account(terms.treasury), account(associatedTokenAddress(terms.treasury, mint), true),
    ],
    data: Buffer.concat([discriminator('refund_signed'), termsArgs(terms), u64(amount), u64(fee), bytes32(operationId)]),
  });
}

/** `refund_signed_sol(terms, amount, fee, opId)`: the receiver's SOL to `to`, as an admin approved it. */
export function escrowRefundSignedSolInstruction(
  program: PublicKey, payer: PublicKey, terms: SolanaPaymentTerms, to: PublicKey, amount: bigint, fee: bigint, operationId: Hex,
): TransactionInstruction {
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(payer, true, true), account(solanaEscrowOpAddress(program, operationId), true), account(solanaReceiverAddress(program, terms), true), account(to, true),
      account(solanaRefundApprovalAddress(program, solanaRefundAction(program, terms, PublicKey.default, to, amount, fee)), true),
      account(solanaEscrowAdminsAddress(program)), account(SystemProgram.programId), account(terms.treasury, true),
    ],
    data: Buffer.concat([discriminator('refund_signed_sol'), termsArgs(terms), u64(amount), u64(fee), bytes32(operationId)]),
  });
}

/** `set_operator_signed(operator, signature)`: an admin names the operator, at once. */
export function escrowSetOperatorSignedInstructions(program: PublicKey, payer: PublicKey, operator: PublicKey, signature: SolanaAdminSignature): TransactionInstruction[] {
  return signed(signature, new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: configAddress(program), isSigner: false, isWritable: true },
      { pubkey: solanaEscrowAdminsAddress(program), isSigner: false, isWritable: true },
      { pubkey: operatorSinceAddress(program), isSigner: false, isWritable: true },
      { pubkey: INSTRUCTIONS_SYSVAR, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('set_operator_signed'), operator.toBuffer(), signatureArgs(signature)]),
  }));
}

const adminSignedKeys = (program: PublicKey, payer: PublicKey) => [
  { pubkey: payer, isSigner: true, isWritable: false },
  { pubkey: solanaEscrowAdminsAddress(program), isSigner: false, isWritable: true },
  { pubkey: INSTRUCTIONS_SYSVAR, isSigner: false, isWritable: false },
];
const ownerKeys = (program: PublicKey, owner: PublicKey) => [
  { pubkey: owner, isSigner: true, isWritable: false },
  { pubkey: configAddress(program), isSigner: false, isWritable: false },
  { pubkey: solanaEscrowAdminsAddress(program), isSigner: false, isWritable: true },
];

/** `propose_admins_signed(keys, signature)`: an admin announces a new list (applied 24 hours later). */
export function escrowProposeAdminsSignedInstructions(program: PublicKey, payer: PublicKey, keys: SolanaAdminKey[], signature: SolanaAdminSignature): TransactionInstruction[] {
  return signed(signature, new TransactionInstruction({
    programId: program, keys: adminSignedKeys(program, payer),
    data: Buffer.concat([discriminator('propose_admins_signed'), keysArgs(keys), signatureArgs(signature)]),
  }));
}

/** `propose_admins_by_owner(keys)`: the owner's reserve — the same announcement. */
export function escrowProposeAdminsByOwnerInstruction(program: PublicKey, owner: PublicKey, keys: SolanaAdminKey[]): TransactionInstruction {
  return new TransactionInstruction({ programId: program, keys: ownerKeys(program, owner), data: Buffer.concat([discriminator('propose_admins_by_owner'), keysArgs(keys)]) });
}

/** `apply_admins(keys)`: anyone, once due. */
export function escrowApplyAdminsInstruction(program: PublicKey, keys: SolanaAdminKey[]): TransactionInstruction {
  return new TransactionInstruction({
    programId: program, keys: [{ pubkey: solanaEscrowAdminsAddress(program), isSigner: false, isWritable: true }],
    data: Buffer.concat([discriminator('apply_admins'), keysArgs(keys)]),
  });
}

/** `cancel_admins_signed(signature)` / `cancel_admins_by_owner()`: stops the announced list. */
export function escrowCancelAdminsSignedInstructions(program: PublicKey, payer: PublicKey, signature: SolanaAdminSignature): TransactionInstruction[] {
  return signed(signature, new TransactionInstruction({
    programId: program, keys: adminSignedKeys(program, payer), data: Buffer.concat([discriminator('cancel_admins_signed'), signatureArgs(signature)]),
  }));
}

export function escrowCancelAdminsByOwnerInstruction(program: PublicKey, owner: PublicKey): TransactionInstruction {
  return new TransactionInstruction({ programId: program, keys: ownerKeys(program, owner), data: discriminator('cancel_admins_by_owner') });
}

/** The admins account: keys, nonce, the announced list's hash and when it can be applied (0 — none). */
export function decodeEscrowAdmins(data: Buffer): { keys: SolanaAdminKey[]; nonce: bigint; pendingHash: Hex; pendingReadyAt: number } {
  const body = data.subarray(8);
  const count = body.readUInt32LE(0);
  const keys: SolanaAdminKey[] = [];
  for (let index = 0; index < count; index += 1) {
    const offset = 4 + index * 64;
    keys.push({ x: `0x${body.subarray(offset, offset + 32).toString('hex')}`, y: `0x${body.subarray(offset + 32, offset + 64).toString('hex')}` });
  }
  const after = 4 + count * 64;
  return {
    keys, nonce: body.readBigUInt64LE(after), pendingHash: `0x${body.subarray(after + 8, after + 40).toString('hex')}`,
    pendingReadyAt: Number(body.readBigInt64LE(after + 40)),
  };
}
