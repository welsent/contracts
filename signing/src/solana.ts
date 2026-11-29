import { memoBytes, memoLeaf } from './memo.js';
import { raisesRootDelay } from './root-operation.js';
import { Buffer } from 'buffer';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { concatHex, keccak256, toHex, type Hex } from 'viem';

/**
 * Off-chain side of the Solana `welsent_wallet` program (solana/programs/welsent_wallet; SECURITY-
 * CRITICAL): wallet and vault addresses, the mandate item leaf and the root digest the Passkey signs, the secp256r1
 * verification instruction and the program's instructions. Every encoding here must match the program byte for byte
 * (tests: solana/test/wallet.test.ts).
 */

export const SECP256R1_PROGRAM = new PublicKey('Secp256r1SigVerify1111111111111111111111111');
export const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
/** Token-2022 (PYUSD, USDG): a mint's owner is its token program; its token accounts derive with it. */
export const TOKEN_2022_PROGRAM = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
export const ASSOCIATED_TOKEN_PROGRAM = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
/** The leaf's `chainId` for a cluster (Solana has none): devnet 103, mainnet-beta 101 — the program's build feature. */
export const SOLANA_CHAIN_IDS = { devnet: 103, mainnet: 101 } as const;

const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const ITEM_TYPEHASH = keccak256(toHex('SolanaMandateItem(uint256 chainId,bytes32 program,bytes32 wallet,bytes32 mint,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)'));
const ROOT_TYPEHASH = keccak256(toHex('SolanaRootOperation(uint256 chainId,bytes32 program,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)'));

const hex = (key: PublicKey): Hex => `0x${key.toBuffer().toString('hex')}`;
const word = (value: bigint | number): Hex => `0x${BigInt(value).toString(16).padStart(64, '0')}`;
const bytes32 = (value: Hex): Buffer => Buffer.from(value.slice(2).padStart(64, '0'), 'hex');

/** A P-256 public key as the program stores it (x, y — 32 bytes each). */
export interface P256Point { x: Hex; y: Hex }

/** The wallet PDA of (index, executor, treasury, root key): seeds `["wallet", keccak256(index ‖ executor ‖ treasury ‖ x ‖ y)]`. */
export function solanaWalletAddress(program: PublicKey, index: bigint, executor: PublicKey, treasury: PublicKey, owner: P256Point): PublicKey {
  // The treasury is part of the address (audit/INTERNAL_REVIEW.md R2-2): `create_wallet` writes it, no key sets it.
  const seed = keccak256(concatHex([word(index), hex(executor), hex(treasury), owner.x, owner.y]));
  return PublicKey.findProgramAddressSync([Buffer.from('wallet'), bytes32(seed)], program)[0];
}

/** The wallet's vault (holds SOL, owns the token accounts): seeds `["vault", wallet]`. Its address receives deposits. */
export function solanaVaultAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('vault'), wallet.toBuffer()], program)[0];
}

export function associatedTokenAddress(owner: PublicKey, mint: PublicKey, tokenProgram: PublicKey = TOKEN_PROGRAM): PublicKey {
  return PublicKey.findProgramAddressSync([owner.toBuffer(), tokenProgram.toBuffer(), mint.toBuffer()], ASSOCIATED_TOKEN_PROGRAM)[0];
}

/** A Token-2022 mint's transfer hook accounts (resolved by the caller, e.g. `@solana/spl-token`), appended as given. */
export type SolanaExtraAccount = { pubkey: PublicKey; isSigner: false; isWritable: boolean };

/** One payout of a Solana mandate. `mint` = `null` for SOL; `feeAmount` 0 = no fee leg. */
export interface SolanaMandateItem {
  mint: PublicKey | null;
  recipient: PublicKey;
  amount: bigint;
  feeRecipient: PublicKey;
  feeAmount: bigint;
  validUntil: number;
  itemId: Hex;
  /** The recipient's memo (an exchange's deposit tag), part of the signature; paid with a Memo instruction. */
  memo?: string | null | undefined;
}

/** The item's leaf (32-byte words, so `abi.encode` is plain concatenation); it joins the same Merkle tree as EVM/TRON. */
export function solanaItemLeaf(program: PublicKey, chainId: number, wallet: PublicKey, item: SolanaMandateItem): Hex {
  const leaf = keccak256(concatHex([
    ITEM_TYPEHASH, word(chainId), hex(program), hex(wallet), hex(item.mint ?? PublicKey.default), hex(item.recipient),
    word(item.amount), hex(item.feeRecipient), word(item.feeAmount), word(item.validUntil), item.itemId,
  ]));
  return item.memo ? memoLeaf(leaf, item.memo) : leaf;
}

/** The SPL Memo program (v2): exchanges read a deposit's memo from its instruction. */
export const MEMO_PROGRAM = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');

/** The Memo instruction an item signed with a memo is paid with (the program checks it is in the transaction). */
export function memoInstruction(memo: string): TransactionInstruction {
  return new TransactionInstruction({ programId: MEMO_PROGRAM, keys: [], data: memoBytes(memo) });
}

export type SolanaRootAction =
  | { kind: 'AddSigner'; key: P256Point }
  | { kind: 'RemoveSigner'; key: P256Point }
  | { kind: 'SetRootKey'; key: P256Point }
  | { kind: 'SetExecutor'; executor: PublicKey }
  /** Scheduled (`executeRootScheduleInstruction`, then `executeScheduledInstruction`): the recovery keys and their approvals' scope (EVM addresses as 32-byte words; 0 — none). */
  | { kind: 'SetRecoveryKeys'; threshold: 1 | 2; keys: P256Point[]; scopeModule: Hex; scopeAccount: Hex }
  | { kind: 'RemoveRecoveryKeys' }
  /** Programs before recovery ranked above root only; the current one refuses it (`RootCannotCancelRecovery`). */
  | { kind: 'CancelRecovery' }
  /** Alone, and only scheduled under the timelock (`executeScheduledTransferInstruction`): `amount` of `mint` (`PublicKey.default` — SOL) from the vault to `to`. */
  | { kind: 'Transfer'; mint: PublicKey; to: PublicKey; amount: bigint }
  /** The timelock (audit/INTERNAL_REVIEW.md X-1; `executeRootScheduleInstruction` only): the actions with this hash run after the root delay. */
  | { kind: 'Schedule'; actionsHash: Hex }
  /** (`executeRootCancelScheduledInstruction` only): the owner stops a scheduled operation. */
  | { kind: 'CancelScheduled'; actionsHash: Hex }
  /** Where the fee legs go (audit/INTERNAL_REVIEW.md X-1): scheduled, run by `executeScheduledInstruction`. */
  | { kind: 'SetTreasury'; treasury: PublicKey }
  /** A signer that pays only recipients the wallet has paid (a company's server key): scheduled, run by `executeScheduledInstruction`. */
  | { kind: 'AddKnownOnlySigner'; key: P256Point }
  /** The owner's root delay in seconds (at most 72 hours): raised at once (`executeRootSetDelayInstruction`), lowered scheduled. */
  | { kind: 'SetRootDelay'; delay: number }
  /** A move to an approved newer program (`executeRootMigrateInstruction` only, alone; it runs the owner's delay later). */
  | { kind: 'MigrateTo'; program: PublicKey }
  /** The emergency exit address (`executeRootProposeSafeInstruction` only, alone, signed in the signing window). */
  | { kind: 'ProposeSafeAddress'; safe: PublicKey }
  /** `exitToSafeInstruction` only, alone, at once: `amount` of `mint` (`PublicKey.default` — SOL) to the exit address. */
  | { kind: 'Exit'; mint: PublicKey; amount: bigint }
  /** Refused wherever it appears (`ExecutorByAdmins`): the executor comes from the executor registry. */
  | { kind: 'SetBackupExecutor'; backup: PublicKey }
  /** (`executeRootCancelMigrationInstruction` only, alone, at once): the owner stops an approved move (audit R3-15). */
  | { kind: 'CancelMigration' };

const ROOT_ACTION_VARIANT = {
  AddSigner: 0, RemoveSigner: 1, SetRootKey: 2, SetExecutor: 3, SetRecoveryKeys: 4, RemoveRecoveryKeys: 5, CancelRecovery: 6, Transfer: 7,
  Schedule: 8, CancelScheduled: 9, SetTreasury: 10, AddKnownOnlySigner: 11, SetRootDelay: 12, MigrateTo: 13, ProposeSafeAddress: 14, Exit: 15, SetBackupExecutor: 16,
  CancelMigration: 17,
} as const;

function encodeAction(action: SolanaRootAction): Buffer[] {
  switch (action.kind) {
    case 'SetExecutor': return [action.executor.toBuffer()];
    case 'SetRecoveryKeys': return [
      Buffer.from([action.threshold]), u32(action.keys.length), ...action.keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)]),
      bytes32(action.scopeModule), bytes32(action.scopeAccount),
    ];
    case 'RemoveRecoveryKeys':
    case 'CancelRecovery':
    case 'CancelMigration': return [];
    case 'Transfer': return [action.mint.toBuffer(), action.to.toBuffer(), u64(action.amount)];
    case 'Schedule':
    case 'CancelScheduled': return [bytes32(action.actionsHash)];
    case 'SetTreasury': return [action.treasury.toBuffer()];
    case 'SetRootDelay': return [u32(action.delay)];
    case 'MigrateTo': return [action.program.toBuffer()];
    case 'ProposeSafeAddress': return [action.safe.toBuffer()];
    case 'Exit': return [action.mint.toBuffer(), u64(action.amount)];
    case 'SetBackupExecutor': return [action.backup.toBuffer()];
    default: return [bytes32(action.key.x), bytes32(action.key.y)];
  }
}

function encodeActions(actions: SolanaRootAction[]): Buffer {
  return Buffer.concat([u32(actions.length), ...actions.map((action) => Buffer.concat([Buffer.from([ROOT_ACTION_VARIANT[action.kind]]), ...encodeAction(action)]))]);
}

/** `keccak256(borsh(actions))` — what a schedule commits to (the program's `actions_hash`). */
export function solanaActionsHash(actions: SolanaRootAction[]): Hex {
  return keccak256(encodeActions(actions));
}

/** The schedule account of a wallet's scheduled actions (`["scheduled", wallet, actions_hash]`). */
export function solanaScheduledAddress(program: PublicKey, wallet: PublicKey, actionsHash: Hex): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('scheduled'), wallet.toBuffer(), bytes32(actionsHash)], program)[0];
}

/** A schedule account: the root key it was scheduled under, when it may run (unix seconds) and its guard epoch (0 on an earlier program). */
export function decodeScheduledAccount(data: Buffer): { wallet: PublicKey; rootX: Hex; rootY: Hex; readyAt: number; epoch: bigint } {
  const body = data.subarray(8);
  return {
    wallet: new PublicKey(body.subarray(0, 32)), rootX: `0x${body.subarray(32, 64).toString('hex')}`, rootY: `0x${body.subarray(64, 96).toString('hex')}`,
    readyAt: Number(body.readBigInt64LE(96)), epoch: body.length >= 112 ? body.readBigUInt64LE(104) : 0n,
  };
}

/**
 * How the timelock splits a root operation's actions: a signature applies at once only to `RemoveSigner` and
 * `CancelRecovery`. All of them cancellations — as they are (`scheduled: null`). Otherwise everything but the recovery
 * stop is scheduled — a signer removal with it, so a root key change never drops the old key before the new one is in.
 * `CancelRecovery` is for the programs before recovery ranked above root: the current one refuses it everywhere
 * (`RootCannotCancelRecovery`; its recovery keys cancel), so Wallet sends it only to wallets of an earlier program.
 */
export function splitSolanaRootActions(actions: SolanaRootAction[], currentDelay?: number): { immediate: SolanaRootAction[]; scheduled: SolanaRootAction[] | null } {
  // A delay no shorter than the current one, alone, applies at once (`executeRootSetDelayInstruction`).
  const [only] = actions;
  if (actions.length === 1 && only?.kind === 'SetRootDelay' && currentDelay !== undefined && raisesRootDelay(only.delay, currentDelay)) {
    return { immediate: actions, scheduled: null };
  }
  // A move to an approved newer program, alone (`execute_root_migrate`): signed as it is, the program runs it the owner's delay later.
  if (actions.length === 1 && only?.kind === 'MigrateTo') return { immediate: actions, scheduled: null };
  if (actions.every((action) => action.kind === 'RemoveSigner' || action.kind === 'CancelRecovery')) return { immediate: actions, scheduled: null };
  return { immediate: actions.filter((action) => action.kind === 'CancelRecovery'), scheduled: actions.filter((action) => action.kind !== 'CancelRecovery') };
}

/** `keccak256(abi.encode(ROOT_TYPEHASH, chainId, program, wallet, nonce, validUntil, keccak256(borsh(actions))))`. */
export function solanaRootDigest(program: PublicKey, chainId: number, wallet: PublicKey, nonce: bigint, validUntil: number, actions: SolanaRootAction[]): Hex {
  return keccak256(concatHex([ROOT_TYPEHASH, word(chainId), hex(program), hex(wallet), word(nonce), word(validUntil), keccak256(encodeActions(actions))]));
}

/** A WebAuthn assertion as the program takes it, with the authenticator's DER signature. */
export interface SolanaWebAuthn {
  authenticatorData: Buffer;
  clientDataJSON: Buffer;
  signatureDer: Buffer;
}

/** DER → r ‖ s; the precompile accepts only low S, so s > n/2 becomes n − s (the same signature). */
export function lowSSignature(der: Buffer): Buffer {
  let offset = 3;
  const rLength = der[offset]!; offset += 1;
  const r = BigInt(`0x${der.subarray(offset, offset + rLength).toString('hex')}`); offset += rLength + 1;
  const sLength = der[offset]!; offset += 1;
  let s = BigInt(`0x${der.subarray(offset, offset + sLength).toString('hex')}`);
  if (s > P256_N / 2n) s = P256_N - s;
  return Buffer.from(r.toString(16).padStart(64, '0') + s.toString(16).padStart(64, '0'), 'hex');
}

/** The secp256r1 precompile instruction verifying `key` over `authenticatorData ‖ SHA-256(clientDataJSON)`. */
export function secp256r1Instruction(key: P256Point, webAuthn: SolanaWebAuthn): TransactionInstruction {
  const y = bytes32(key.y);
  const compressed = Buffer.concat([Buffer.from([y[31]! & 1 ? 3 : 2]), bytes32(key.x)]);
  const message = Buffer.concat([webAuthn.authenticatorData, Buffer.from(nobleSha256(webAuthn.clientDataJSON))]);
  const keyOffset = 16;
  const signatureOffset = keyOffset + 33;
  const messageOffset = signatureOffset + 64;
  const data = Buffer.alloc(messageOffset + message.length);
  data.writeUInt8(1, 0);
  [signatureOffset, 0xffff, keyOffset, 0xffff, messageOffset, message.length, 0xffff].forEach((value, index) => data.writeUInt16LE(value, 2 + index * 2));
  compressed.copy(data, keyOffset);
  lowSSignature(webAuthn.signatureDer).copy(data, signatureOffset);
  message.copy(data, messageOffset);
  return new TransactionInstruction({ programId: SECP256R1_PROGRAM, keys: [], data });
}

function u32(value: number): Buffer { const out = Buffer.alloc(4); out.writeUInt32LE(value); return out; }
function u64(value: bigint | number): Buffer { const out = Buffer.alloc(8); out.writeBigUInt64LE(BigInt(value)); return out; }
const vec = (data: Buffer) => Buffer.concat([u32(data.length), data]);
const discriminator = (name: string) => Buffer.from(nobleSha256(`global:${name}`)).subarray(0, 8);
const webAuthnArgs = (webAuthn: SolanaWebAuthn) => Buffer.concat([vec(webAuthn.authenticatorData), vec(webAuthn.clientDataJSON)]);
const proofArgs = (proof: Hex[]) => Buffer.concat([u32(proof.length), ...proof.map(bytes32)]);

export function createWalletInstruction(program: PublicKey, payer: PublicKey, index: bigint, executor: PublicKey, treasury: PublicKey, owner: P256Point): TransactionInstruction {
  const wallet = solanaWalletAddress(program, index, executor, treasury, owner);
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: wallet, isSigner: false, isWritable: true },
      { pubkey: solanaSettingsAddress(program, wallet), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('create_wallet'), bytes32(word(index)), executor.toBuffer(), treasury.toBuffer(), bytes32(owner.x), bytes32(owner.y)]),
  });
}

/** The wallet's settings — its treasury (seeds `["settings", wallet]`, audit/INTERNAL_REVIEW.md X-1). */
export function solanaSettingsAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('settings'), wallet.toBuffer()], program)[0];
}

/** The wallet's known-only signers (seeds `["signer-policy", wallet]`): every mandate payout and scheduled operation passes it. */
export function solanaSignerPolicyAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('signer-policy'), wallet.toBuffer()], program)[0];
}

/** The owner's root delay (seeds `["root-delay", wallet]`); absent — 24 hours. */
export function solanaRootDelayAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('root-delay'), wallet.toBuffer()], program)[0];
}

/** A `root-delay` account's delay in seconds. */
export function decodeRootDelayAccount(data: Buffer): number {
  return Number(data.subarray(8).readBigInt64LE(32));
}

/** Exists once the wallet has paid `recipient` (seeds `["known", wallet, recipient]`): no signing window needed for it. */
export function solanaKnownRecipientAddress(program: PublicKey, wallet: PublicKey, recipient: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('known'), wallet.toBuffer(), recipient.toBuffer()], program)[0];
}

/** The wallet's registered mandate root (seeds `["mandate", wallet, root]`). */
export function solanaMandateAddress(program: PublicKey, wallet: PublicKey, root: Hex): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('mandate'), wallet.toBuffer(), bytes32(root)], program)[0];
}

/**
 * The executor's `register_mandate` (after the signer's secp256r1 instruction): verifies the Passkey signed the root
 * and keeps it, so the items pay in small transactions afterwards. Once per wallet and mandate.
 */
export function registerMandateInstruction(input: {
  program: PublicKey; executor: PublicKey; wallet: PublicKey; root: Hex; signer: P256Point; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.executor, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaMandateAddress(input.program, input.wallet, input.root), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaExecutorsAddress(input.program, input.wallet), isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('register_mandate'), bytes32(input.root), bytes32(input.signer.x), bytes32(input.signer.y), webAuthnArgs(input.webAuthn)]),
  });
}

/** An item's used mark (`["used", wallet, leaf]`, the leaf without the memo): what replays are refused by. */
export function solanaUsedItemAddress(program: PublicKey, chainId: number, wallet: PublicKey, item: SolanaMandateItem): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('used'), wallet.toBuffer(), bytes32(solanaItemLeaf(program, chainId, wallet, { ...item, memo: null }))], program)[0];
}

/**
 * The executor's `close_used_item`: an item's used mark closed once the item expired (`validUntil` passed,
 * the program checks it), its rent back to the executor.
 */
export function closeUsedItemInstruction(input: { program: PublicKey; chainId: number; executor: PublicKey; wallet: PublicKey; item: SolanaMandateItem }): TransactionInstruction {
  const { program, executor, wallet, item } = input;
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: executor, isSigner: true, isWritable: true },
      { pubkey: wallet, isSigner: false, isWritable: false },
      { pubkey: solanaUsedItemAddress(program, input.chainId, wallet, item), isSigner: false, isWritable: true },
      { pubkey: solanaExecutorsAddress(program, wallet), isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('close_used_item'), (item.mint ?? PublicKey.default).toBuffer(),
      item.recipient.toBuffer(), u64(item.amount), item.feeRecipient.toBuffer(), u64(item.feeAmount), u64(item.validUntil), bytes32(item.itemId),
      proofArgs([]),
    ]),
  });
}

/** The executor's `close_mandate`: a registered mandate closed once its items are done, its rent back. */
export function closeMandateInstruction(input: { program: PublicKey; executor: PublicKey; wallet: PublicKey; root: Hex }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.executor, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaMandateAddress(input.program, input.wallet, input.root), isSigner: false, isWritable: true },
      { pubkey: solanaExecutorsAddress(input.program, input.wallet), isSigner: false, isWritable: false },
    ],
    data: discriminator('close_mandate'),
  });
}

/**
 * The executor's `execute_token_mandate` / `execute_sol_mandate` of one item of a registered mandate (`root`) with its
 * proof. The recipient's token account is created by the program if missing; the executor pays it and the fee.
 */
export function mandateInstruction(input: {
  program: PublicKey; chainId: number; executor: PublicKey; wallet: PublicKey; item: SolanaMandateItem; root: Hex; proof: Hex[];
  /** The mint's token program (default Token; Token-2022 for its mints). */
  tokenProgram?: PublicKey;
}): TransactionInstruction {
  const { program, executor, wallet, item } = input;
  const tokenProgram = input.tokenProgram ?? TOKEN_PROGRAM;
  // The fee cap's allowances (an earlier program ignores the extra account).
  const allowances = solanaAllowancesAddress(program);
  const vault = solanaVaultAddress(program, wallet);
  const mandate = solanaMandateAddress(program, wallet, input.root);
  // The `used` mark is the leaf without the memo (the program's seeds); the memo only changes what was signed.
  const leaf = solanaItemLeaf(program, input.chainId, wallet, { ...item, memo: null });
  const used = PublicKey.findProgramAddressSync([Buffer.from('used'), wallet.toBuffer(), bytes32(leaf)], program)[0];
  const settings = solanaSettingsAddress(program, wallet);
  const known = solanaKnownRecipientAddress(program, wallet, item.recipient);
  const signerPolicy = solanaSignerPolicyAddress(program, wallet);
  // No payout while a recovery is pending (an earlier program takes it as a remaining account).
  const recovery = solanaRecoveryAddress(program, wallet);
  // The primary or the backup executor (absent account — the primary only).
  const executors = solanaExecutorsAddress(program, wallet);
  const memo = item.memo ? memoBytes(item.memo) : null;
  const args = Buffer.concat([
    item.recipient.toBuffer(), u64(item.amount), item.feeRecipient.toBuffer(), u64(item.feeAmount), u64(item.validUntil), bytes32(item.itemId),
    proofArgs(input.proof),
    // `*_mandate_memo`: the memo (borsh bytes) after the args; the instructions sysvar is the last account.
    ...(memo ? [u32(memo.length), memo] : []),
  ]);
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  const withMemo = (keys: Array<ReturnType<typeof account>>) => (memo ? [...keys, account(SYSVAR_INSTRUCTIONS_PUBKEY)] : keys);
  const name = (base: string) => (memo ? `${base}_memo` : base);
  if (!item.mint) {
    return new TransactionInstruction({
      programId: program,
      keys: withMemo([
        account(executor, true, true), account(wallet), account(mandate), account(vault, true), account(used, true),
        account(item.recipient, true), account(item.feeRecipient, true), account(settings), account(known, true), account(SystemProgram.programId),
        account(signerPolicy), account(recovery), account(executors), account(allowances),
      ]),
      data: Buffer.concat([discriminator(name('execute_sol_mandate')), args]),
    });
  }
  return new TransactionInstruction({
    programId: program,
    keys: withMemo([
      account(executor, true, true), account(wallet), account(mandate), account(vault), account(used, true), account(item.mint),
      account(associatedTokenAddress(vault, item.mint, tokenProgram), true), account(item.recipient),
      account(associatedTokenAddress(item.recipient, item.mint, tokenProgram), true), account(item.feeRecipient),
      account(associatedTokenAddress(item.feeRecipient, item.mint, tokenProgram), true), account(settings), account(known, true),
      account(tokenProgram), account(ASSOCIATED_TOKEN_PROGRAM), account(SystemProgram.programId), account(signerPolicy), account(recovery),
      account(executors), account(allowances),
    ]),
    data: Buffer.concat([discriminator(name('execute_token_mandate')), args]),
  });
}

/** The mint of an item that forgets its recipient (`0x00…01`, the program's `FORGET_MINT`). */
export const FORGET_MINT = new PublicKey(Buffer.from(`${'00'.repeat(31)}01`, 'hex'));

/**
 * The executor's `forget_known_recipient` of one item of a registered mandate (`root`): an item of
 * `FORGET_MINT`, amount and fee 0, signed by any signer of the wallet, no signing window. The recipient's known account
 * closes (its rent back to the executor); an unknown one — only the item used. Refused while a recovery is pending.
 */
export function forgetKnownRecipientInstruction(input: {
  program: PublicKey; chainId: number; executor: PublicKey; wallet: PublicKey; item: Omit<SolanaMandateItem, 'mint'>; root: Hex; proof: Hex[];
}): TransactionInstruction {
  const { program, executor, wallet } = input;
  const item: SolanaMandateItem = { ...input.item, mint: FORGET_MINT, memo: null };
  const account = (pubkey: PublicKey, isWritable = false, isSigner = false) => ({ pubkey, isSigner, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      account(executor, true, true), account(wallet), account(solanaMandateAddress(program, wallet, input.root)),
      account(solanaUsedItemAddress(program, input.chainId, wallet, item), true),
      account(solanaKnownRecipientAddress(program, wallet, item.recipient), true), account(SystemProgram.programId),
      account(solanaExecutorsAddress(program, wallet)), account(solanaRecoveryAddress(program, wallet)),
    ],
    data: Buffer.concat([
      discriminator('forget_known_recipient'),
      item.recipient.toBuffer(), u64(item.amount), item.feeRecipient.toBuffer(), u64(item.feeAmount), u64(item.validUntil), bytes32(item.itemId),
      proofArgs(input.proof),
    ]),
  });
}

/** `execute_root` of the root Passkey's actions (after its secp256r1 instruction); `merkleProof` empty for one network. */
export function rootInstruction(input: {
  program: PublicKey; wallet: PublicKey; actions: SolanaRootAction[]; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root'), encodeActions(input.actions), u64(input.validUntil), proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `execute_root_v2`: every root action, with the wallet's `recovery` account (the payer — Welsent's executor — pays its rent). */
export function rootInstructionV2(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; actions: SolanaRootAction[]; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_v2'), encodeActions(input.actions), u64(input.validUntil), proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/**
 * `execute_root_transfer`: the root Passkey's `Transfer` — its only action — from the vault. Anyone pays
 * (`payer`; for a token also the recipient's token account if missing). Absent optional accounts are the program id.
 */
export function rootTransferInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; transfer: Extract<SolanaRootAction, { kind: 'Transfer' }>;
  validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  const { program, transfer } = input;
  const vault = solanaVaultAddress(program, input.wallet);
  const sol = transfer.mint.equals(PublicKey.default);
  const optional = (key: PublicKey, isWritable = false) => (sol ? { pubkey: program, isSigner: false, isWritable: false } : { pubkey: key, isSigner: false, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: transfer.to, isSigner: false, isWritable: true },
      optional(transfer.mint),
      optional(associatedTokenAddress(vault, transfer.mint), true),
      optional(associatedTokenAddress(transfer.to, transfer.mint), true),
      optional(TOKEN_PROGRAM),
      optional(ASSOCIATED_TOKEN_PROGRAM),
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_transfer'), encodeActions([transfer]), u64(input.validUntil), proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

// ------------------------------------------------------------------ the root timelock (audit/INTERNAL_REVIEW.md X-1)

/** `execute_root_schedule`: the root Passkey's `Schedule { actionsHash }` (alone); the payer pays the schedule account's rent. */
export function executeRootScheduleInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; actionsHash: Hex; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaScheduledAddress(input.program, input.wallet, input.actionsHash), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaRootDelayAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      // No plan while a recovery is pending; the guard epoch it is made in.
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_schedule'), encodeActions([{ kind: 'Schedule', actionsHash: input.actionsHash }]), u64(input.validUntil),
      proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `execute_root_set_delay`: the root Passkey raises its delay (`SetRootDelay`, alone) — at once; the payer pays the `root-delay` account's rent once. */
export function executeRootSetDelayInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; delay: number; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaRootDelayAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_set_delay'), encodeActions([{ kind: 'SetRootDelay', delay: input.delay }]), u64(input.validUntil),
      proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `execute_root_cancel_scheduled`: the root Passkey's `CancelScheduled { actionsHash }` (alone); the rent goes to the payer. */
export function executeRootCancelScheduledInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; actionsHash: Hex; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaScheduledAddress(input.program, input.wallet, input.actionsHash), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_cancel_scheduled'), encodeActions([{ kind: 'CancelScheduled', actionsHash: input.actionsHash }]), u64(input.validUntil),
      proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `execute_scheduled`: runs the scheduled actions (no Transfer) once due — no signature; anyone pays. */
export function executeScheduledInstruction(input: { program: PublicKey; payer: PublicKey; wallet: PublicKey; actions: SolanaRootAction[] }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaScheduledAddress(input.program, input.wallet, solanaActionsHash(input.actions)), isSigner: false, isWritable: true },
      { pubkey: solanaSettingsAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaSignerPolicyAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaRootDelayAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaExecutorsAddress(input.program, input.wallet), isSigner: false, isWritable: true },
    ],
    data: Buffer.concat([discriminator('execute_scheduled'), encodeActions(input.actions)]),
  });
}

/** `execute_scheduled_transfer`: runs a scheduled `Transfer` (alone) out of the vault once due — no signature; anyone pays. */
export function executeScheduledTransferInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; transfer: Extract<SolanaRootAction, { kind: 'Transfer' }>;
  /** The mint's token program and, for a Token-2022 mint with a transfer hook, its accounts. */
  tokenProgram?: PublicKey; hookAccounts?: SolanaExtraAccount[];
}): TransactionInstruction {
  const { program, transfer } = input;
  const tokenProgram = input.tokenProgram ?? TOKEN_PROGRAM;
  const vault = solanaVaultAddress(program, input.wallet);
  const sol = transfer.mint.equals(PublicKey.default);
  const optional = (key: PublicKey, isWritable = false) => (sol ? { pubkey: program, isSigner: false, isWritable: false } : { pubkey: key, isSigner: false, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: transfer.to, isSigner: false, isWritable: true },
      optional(transfer.mint),
      optional(associatedTokenAddress(vault, transfer.mint, tokenProgram), true),
      optional(associatedTokenAddress(transfer.to, transfer.mint, tokenProgram), true),
      optional(tokenProgram),
      optional(ASSOCIATED_TOKEN_PROGRAM),
      { pubkey: solanaScheduledAddress(program, input.wallet, solanaActionsHash([transfer])), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaGuardAddress(program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(program, input.wallet), isSigner: false, isWritable: false },
      ...(input.hookAccounts ?? []),
    ],
    data: Buffer.concat([discriminator('execute_scheduled_transfer'), encodeActions([transfer])]),
  });
}

// ------------------------------------------------------------------ recovery

export interface SolanaRecoveryRequest {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  authenticatorIdHash: Hex;
  validUntil: number;
}

export function solanaRecoveryAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('recovery'), wallet.toBuffer()], program)[0];
}

/**
 * The approvals of one exact request (seeds `["recovery-approvals", wallet, keccak256(requestId ‖ newX ‖ newY ‖
 * authenticatorIdHash ‖ validUntil)]`): another request under the same id collects its own and cannot wipe
 * these (audit/INTERNAL_REVIEW.md SW-4).
 */
export function solanaRecoveryApprovalsAddress(program: PublicKey, wallet: PublicKey, request: SolanaRecoveryRequest): PublicKey {
  const hash = keccak256(concatHex([request.requestId, request.newX, request.newY, request.authenticatorIdHash, word(request.validUntil)]));
  return PublicKey.findProgramAddressSync([Buffer.from('recovery-approvals'), wallet.toBuffer(), bytes32(hash)], program)[0];
}

export function solanaUsedRecoveryRequestAddress(program: PublicKey, wallet: PublicKey, requestId: Hex): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('recovery-request'), wallet.toBuffer(), bytes32(requestId)], program)[0];
}

const RECOVERY_DOMAIN = keccak256(toHex('Welsent.Recovery.v1'));

/**
 * What a recovery key signs: the EVM RecoveryModule's challenge for the scope (its module and the owner's smart
 * account as 32-byte words) — one approval covers every network; without a scope, the wallet PDA as both.
 */
export function solanaRecoveryChallenge(scope: { module: Hex; account: Hex } | null, wallet: PublicKey, request: SolanaRecoveryRequest): Hex {
  const self = hex(wallet);
  return keccak256(concatHex([
    RECOVERY_DOMAIN, scope ? word(BigInt(scope.module)) : self, scope ? word(BigInt(scope.account)) : self,
    request.requestId, request.newX, request.newY, request.authenticatorIdHash, word(request.validUntil),
  ]));
}

const requestArgs = (request: SolanaRecoveryRequest) => Buffer.concat([
  bytes32(request.requestId), bytes32(request.newX), bytes32(request.newY), bytes32(request.authenticatorIdHash), u64(request.validUntil),
]);

/** One recovery key's approval (after its secp256r1 instruction). */
export function approveRecoveryInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; request: SolanaRecoveryRequest; key: P256Point; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryApprovalsAddress(input.program, input.wallet, input.request), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('approve_recovery'), requestArgs(input.request), bytes32(input.key.x), bytes32(input.key.y), webAuthnArgs(input.webAuthn)]),
  });
}

/** Starts the 24-hour timelock once enough keys approved. */
export function initiateRecoveryInstruction(input: { program: PublicKey; payer: PublicKey; wallet: PublicKey; request: SolanaRecoveryRequest }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaRecoveryApprovalsAddress(input.program, input.wallet, input.request), isSigner: false, isWritable: true },
      { pubkey: solanaUsedRecoveryRequestAddress(input.program, input.wallet, input.request.requestId), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      // The recovery voids every root plan (the guard, created on first use; the payer pays its rent).
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: true },
    ],
    data: Buffer.concat([discriminator('initiate_recovery'), requestArgs(input.request)]),
  });
}

/** After the timelock: the new Passkey is the root key and the only signer. */
export function executeRecoveryInstruction(input: { program: PublicKey; wallet: PublicKey }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: true },
    ],
    data: discriminator('execute_recovery'),
  });
}

/** The wallet's recovery account, decoded (null — not created yet: no recovery keys). */
export function decodeRecoveryAccount(data: Buffer): {
  threshold: number; keys: P256Point[]; scopeModule: Hex; scopeAccount: Hex; epoch: bigint;
  pending: { requestId: Hex; newX: Hex; newY: Hex; readyAt: number } | null;
} {
  let offset = 8 + 32; // discriminator, wallet
  const threshold = data[offset]!; offset += 1;
  const count = data.readUInt32LE(offset); offset += 4;
  const keys: P256Point[] = [];
  for (let i = 0; i < count; i += 1) {
    keys.push({ x: `0x${data.subarray(offset, offset + 32).toString('hex')}`, y: `0x${data.subarray(offset + 32, offset + 64).toString('hex')}` });
    offset += 64;
  }
  const scopeModule = `0x${data.subarray(offset, offset + 32).toString('hex')}` as Hex; offset += 32;
  const scopeAccount = `0x${data.subarray(offset, offset + 32).toString('hex')}` as Hex; offset += 32;
  const epoch = data.readBigUInt64LE(offset); offset += 8;
  const pending = data[offset] === 1
    ? {
      requestId: `0x${data.subarray(offset + 1, offset + 33).toString('hex')}` as Hex,
      newX: `0x${data.subarray(offset + 33, offset + 65).toString('hex')}` as Hex,
      newY: `0x${data.subarray(offset + 65, offset + 97).toString('hex')}` as Hex,
      readyAt: Number(data.readBigInt64LE(offset + 97)),
    }
    : null;
  return { threshold, keys, scopeModule, scopeAccount, epoch, pending };
}

// ------------------------------------------------------------------ the version registry and the move

const BPF_UPGRADEABLE_LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');

/** The program's registry of newer versions (`["registry"]`). */
export function solanaRegistryAddress(program: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('registry')], program)[0];
}

/** Where the owner pointed the wallet (`["migration", wallet]`). */
/** The version registry (`["registry"]`): its owner and the programs it approves from `approvedAt`. */
export function decodeRegistryAccount(data: Buffer): { owner: PublicKey; versions: Array<{ program: PublicKey; approvedAt: number }> } {
  // discriminator 8, owner 32, delay 8, pending owner 32, owner ready at 8, then the versions (u32 count, 40 bytes each).
  const at = 8 + 32 + 8 + 32 + 8;
  const count = data.readUInt32LE(at);
  return {
    owner: new PublicKey(data.subarray(8, 40)),
    versions: Array.from({ length: count }, (_, index) => {
      const entry = at + 4 + index * 40;
      return { program: new PublicKey(data.subarray(entry, entry + 32)), approvedAt: Number(data.readBigInt64LE(entry + 32)) };
    }),
  };
}

/** A wallet's move (`["migration", wallet]`): the newer program, the vault there funds go to, from when (and its guard epoch). */
export function decodeMigrationAccount(data: Buffer): { wallet: PublicKey; program: PublicKey; destination: PublicKey; readyAt: number; epoch: bigint } {
  const body = data.subarray(8);
  return {
    wallet: new PublicKey(body.subarray(0, 32)), program: new PublicKey(body.subarray(32, 64)), destination: new PublicKey(body.subarray(64, 96)),
    readyAt: body.length >= 104 ? Number(body.readBigInt64LE(96)) : 0, epoch: body.length >= 112 ? body.readBigUInt64LE(104) : 0n,
  };
}

export function solanaMigrationAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('migration'), wallet.toBuffer()], program)[0];
}

/** `registry_initialize(owner, delay)` — the program's upgrade authority, once, before the program is made immutable. */
export function registryInitializeInstruction(program: PublicKey, authority: PublicKey, owner: PublicKey, delay: number): TransactionInstruction {
  const delayBytes = Buffer.alloc(8);
  delayBytes.writeBigInt64LE(BigInt(delay));
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: authority, isSigner: true, isWritable: true },
      { pubkey: solanaRegistryAddress(program), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: false },
      { pubkey: PublicKey.findProgramAddressSync([program.toBuffer()], BPF_UPGRADEABLE_LOADER)[0], isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('registry_initialize'), owner.toBuffer(), delayBytes]),
  });
}

/** `registry_propose(version)` / `registry_cancel(version)` / `registry_transfer_owner(owner)` — the registry's owner. */
export function registryAdminInstruction(
  program: PublicKey, owner: PublicKey, name: 'registry_propose' | 'registry_cancel' | 'registry_transfer_owner', key: PublicKey,
): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: false },
      { pubkey: solanaRegistryAddress(program), isSigner: false, isWritable: true },
    ],
    data: Buffer.concat([discriminator(name), key.toBuffer()]),
  });
}

/** `registry_accept_owner()` — the named owner, once due. */
export function registryAcceptOwnerInstruction(program: PublicKey, newOwner: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: newOwner, isSigner: true, isWritable: false },
      { pubkey: solanaRegistryAddress(program), isSigner: false, isWritable: true },
    ],
    data: discriminator('registry_accept_owner'),
  });
}

/** `execute_root_migrate`: the root Passkey's `MigrateTo { program }` (alone) — at once; the payer pays the `migration` account's rent once. */
export function executeRootMigrateInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; newProgram: PublicKey; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaSettingsAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRegistryAddress(input.program), isSigner: false, isWritable: false },
      { pubkey: solanaMigrationAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      // The move runs the owner's delay later, never while a recovery is pending, voided by one.
      { pubkey: solanaRootDelayAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaExecutorsAddress(input.program, input.wallet), isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_migrate'), encodeActions([{ kind: 'MigrateTo', program: input.newProgram }]), u64(input.validUntil),
      proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `execute_root_cancel_migration`: the root Passkey stops the approved move at once (its account closes to `payer`). */
export function executeRootCancelMigrationInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaMigrationAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_cancel_migration'), encodeActions([{ kind: 'CancelMigration' }]), u64(input.validUntil),
      proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `migrate_sol`: anyone — the vault's whole SOL to `destination` (the new wallet's vault the move recorded). */
export function migrateSolInstruction(input: { program: PublicKey; wallet: PublicKey; destination: PublicKey }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaVaultAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaMigrationAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRegistryAddress(input.program), isSigner: false, isWritable: false },
      { pubkey: input.destination, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
    ],
    data: discriminator('migrate_sol'),
  });
}

/** `migrate_token`: anyone — the vault's whole balance of `mint` to `destination`'s token account (opened if missing; `payer` pays). */
export function migrateTokenInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; mint: PublicKey; destination: PublicKey;
  /** The mint's token program and, for a Token-2022 mint with a transfer hook, its accounts. */
  tokenProgram?: PublicKey; hookAccounts?: SolanaExtraAccount[];
}): TransactionInstruction {
  const vault = solanaVaultAddress(input.program, input.wallet);
  const tokenProgram = input.tokenProgram ?? TOKEN_PROGRAM;
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: vault, isSigner: false, isWritable: false },
      { pubkey: solanaMigrationAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRegistryAddress(input.program), isSigner: false, isWritable: false },
      { pubkey: input.mint, isSigner: false, isWritable: false },
      { pubkey: associatedTokenAddress(vault, input.mint, tokenProgram), isSigner: false, isWritable: true },
      { pubkey: input.destination, isSigner: false, isWritable: false },
      { pubkey: associatedTokenAddress(input.destination, input.mint, tokenProgram), isSigner: false, isWritable: true },
      { pubkey: tokenProgram, isSigner: false, isWritable: false },
      { pubkey: ASSOCIATED_TOKEN_PROGRAM, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      ...(input.hookAccounts ?? []),
    ],
    data: discriminator('migrate_token'),
  });
}

/**
 * The vault a wallet moves to in `newProgram`: that program's wallet of the same index, executor, backup
 * executor, treasury and root key.
 */
export function solanaMigrationDestination(newProgram: PublicKey, index: bigint, executor: PublicKey, treasury: PublicKey, root: P256Point, backup?: PublicKey): PublicKey {
  const wallet = backup && !backup.equals(PublicKey.default)
    ? solanaWalletAddressV2(newProgram, index, executor, backup, treasury, root)
    : solanaWalletAddress(newProgram, index, executor, treasury, root);
  return solanaVaultAddress(newProgram, wallet);
}

// ------------------------------------------------------------------ recovery above root, the exit address

/** The wallet's guard (`["guard", wallet]`): the epoch a recovery bumps (voiding plans, exit address proposals, moves) and the exit address. */
export function solanaGuardAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('guard'), wallet.toBuffer()], program)[0];
}

/** A guard account, decoded: the plans epoch, the exit address (`null` — none) and a proposed one. */
export function decodeGuardAccount(data: Buffer): {
  plansEpoch: bigint; safe: PublicKey | null; proposal: { safe: PublicKey; readyAt: number; epoch: bigint } | null;
} {
  let offset = 8 + 32; // discriminator, wallet
  const plansEpoch = data.readBigUInt64LE(offset); offset += 8;
  const safeKey = new PublicKey(data.subarray(offset, offset + 32)); offset += 32;
  const proposal = data[offset] === 1
    ? { safe: new PublicKey(data.subarray(offset + 1, offset + 33)), readyAt: Number(data.readBigInt64LE(offset + 33)), epoch: data.readBigUInt64LE(offset + 41) }
    : null;
  return { plansEpoch, safe: safeKey.equals(PublicKey.default) ? null : safeKey, proposal };
}

/** The recovery keys cancel the pending recovery `requestId` (approvals usable until `validUntil`). */
export interface SolanaCancelRequest {
  requestId: Hex;
  validUntil: number;
}

/** What the root key and the recovery keys decide together: zero `newX`/`newY` keeps the root key; `threshold` 0 keeps the recovery keys. */
export interface SolanaResolveRequest {
  requestId: Hex;
  newX: Hex;
  newY: Hex;
  authenticatorIdHash: Hex;
  threshold: 0 | 1 | 2;
  keysHash: Hex;
  validUntil: number;
}

const CANCEL_DOMAIN = keccak256(toHex('Welsent.RecoveryCancel.v1'));
const RESOLVE_DOMAIN = keccak256(toHex('Welsent.RecoveryResolve.v1'));
const scopeWords = (scope: { module: Hex; account: Hex } | null, wallet: PublicKey): [Hex, Hex] => {
  const self = hex(wallet);
  return [scope ? word(BigInt(scope.module)) : self, scope ? word(BigInt(scope.account)) : self];
};

/** The EVM RecoveryModule's cancel challenge for the scope (one approval covers every network). */
export function solanaCancelChallenge(scope: { module: Hex; account: Hex } | null, wallet: PublicKey, request: SolanaCancelRequest): Hex {
  return keccak256(concatHex([CANCEL_DOMAIN, ...scopeWords(scope, wallet), request.requestId, word(request.validUntil)]));
}

/** The EVM RecoveryModule's resolve challenge for the scope (one approval covers every network). */
export function solanaResolveChallenge(scope: { module: Hex; account: Hex } | null, wallet: PublicKey, request: SolanaResolveRequest): Hex {
  return keccak256(concatHex([
    RESOLVE_DOMAIN, ...scopeWords(scope, wallet), request.requestId, request.newX, request.newY, request.authenticatorIdHash,
    word(request.threshold), request.keysHash, word(request.validUntil),
  ]));
}

/** `keccak256(abi.encode(bytes32[2][] keys))` — the EVM module's `keysHash` of new recovery keys. */
export function recoveryKeysHash(keys: P256Point[]): Hex {
  return keccak256(concatHex([word(32), word(keys.length), ...keys.flatMap((key) => [key.x, key.y])]));
}

export function solanaCancelApprovalsAddress(program: PublicKey, wallet: PublicKey, requestId: Hex): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('recovery-cancel'), wallet.toBuffer(), bytes32(requestId)], program)[0];
}

export function solanaResolveApprovalsAddress(program: PublicKey, wallet: PublicKey, request: SolanaResolveRequest): PublicKey {
  const hash = keccak256(concatHex([
    request.requestId, request.newX, request.newY, request.authenticatorIdHash, word(request.threshold), request.keysHash, word(request.validUntil),
  ]));
  return PublicKey.findProgramAddressSync([Buffer.from('recovery-resolve'), wallet.toBuffer(), bytes32(hash)], program)[0];
}

const cancelArgs = (request: SolanaCancelRequest) => Buffer.concat([bytes32(request.requestId), u64(request.validUntil)]);
const resolveArgs = (request: SolanaResolveRequest) => Buffer.concat([
  bytes32(request.requestId), bytes32(request.newX), bytes32(request.newY), bytes32(request.authenticatorIdHash), Buffer.from([request.threshold]),
  bytes32(request.keysHash), u64(request.validUntil),
]);

/** One recovery key's approval of cancelling the pending recovery (after its secp256r1 instruction). */
export function approveCancelInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; request: SolanaCancelRequest; key: P256Point; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaCancelApprovalsAddress(input.program, input.wallet, input.request.requestId), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('approve_cancel'), cancelArgs(input.request), bytes32(input.key.x), bytes32(input.key.y), webAuthnArgs(input.webAuthn)]),
  });
}

/** The recovery keys (enough approved) cancel the pending recovery; the approvals' rent goes to the payer. */
export function cancelRecoveryInstruction(input: { program: PublicKey; payer: PublicKey; wallet: PublicKey; request: SolanaCancelRequest }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaCancelApprovalsAddress(input.program, input.wallet, input.request.requestId), isSigner: false, isWritable: true },
    ],
    data: Buffer.concat([discriminator('cancel_recovery'), cancelArgs(input.request)]),
  });
}

/** One key's approval of a decision of the root key and the recovery keys — a recovery key or the root key (after its secp256r1 instruction). */
export function approveResolveInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; request: SolanaResolveRequest; key: P256Point; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaResolveApprovalsAddress(input.program, input.wallet, input.request), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('approve_resolve'), resolveArgs(input.request), bytes32(input.key.x), bytes32(input.key.y), webAuthnArgs(input.webAuthn)]),
  });
}

/** The decision, once the root key and enough recovery keys approved it: `keys` — the new recovery keys (empty when kept). */
export function resolveInstruction(input: { program: PublicKey; payer: PublicKey; wallet: PublicKey; request: SolanaResolveRequest; keys: P256Point[] }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaResolveApprovalsAddress(input.program, input.wallet, input.request), isSigner: false, isWritable: true },
      { pubkey: solanaUsedRecoveryRequestAddress(input.program, input.wallet, input.request.requestId), isSigner: false, isWritable: true },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('resolve'), resolveArgs(input.request), u32(input.keys.length), ...input.keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)]),
    ]),
  });
}

/** `execute_root_propose_safe`: the root Passkey's `ProposeSafeAddress` (alone, signed in the signing window); the payer pays the guard's rent once. */
export function executeRootProposeSafeInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; safe: PublicKey; validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: true },
      { pubkey: solanaRootDelayAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: solanaRecoveryAddress(input.program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('execute_root_propose_safe'), encodeActions([{ kind: 'ProposeSafeAddress', safe: input.safe }]), u64(input.validUntil),
      proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

/** `apply_safe_address`: anyone — the proposed exit address takes effect once due. */
export function applySafeAddressInstruction(input: { program: PublicKey; wallet: PublicKey }): TransactionInstruction {
  return new TransactionInstruction({
    programId: input.program,
    keys: [
      { pubkey: input.wallet, isSigner: false, isWritable: false },
      { pubkey: solanaGuardAddress(input.program, input.wallet), isSigner: false, isWritable: true },
    ],
    data: discriminator('apply_safe_address'),
  });
}

/**
 * `exit_to_safe`: the root Passkey's `Exit` (alone) — SOL or a token from the vault to the exit address `safe`, at once.
 * Anyone pays (for a token also the exit address's token account if missing). Absent optional accounts are the program id.
 */
export function exitToSafeInstruction(input: {
  program: PublicKey; payer: PublicKey; wallet: PublicKey; safe: PublicKey; exit: Extract<SolanaRootAction, { kind: 'Exit' }>;
  validUntil: number; merkleProof: Hex[]; webAuthn: SolanaWebAuthn;
  /** The mint's token program and, for a Token-2022 mint with a transfer hook, its accounts. */
  tokenProgram?: PublicKey; hookAccounts?: SolanaExtraAccount[];
}): TransactionInstruction {
  const { program, exit } = input;
  const tokenProgram = input.tokenProgram ?? TOKEN_PROGRAM;
  const vault = solanaVaultAddress(program, input.wallet);
  const sol = exit.mint.equals(PublicKey.default);
  const optional = (key: PublicKey, isWritable = false) => (sol ? { pubkey: program, isSigner: false, isWritable: false } : { pubkey: key, isSigner: false, isWritable });
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: input.payer, isSigner: true, isWritable: true },
      { pubkey: input.wallet, isSigner: false, isWritable: true },
      { pubkey: solanaGuardAddress(program, input.wallet), isSigner: false, isWritable: false },
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: input.safe, isSigner: false, isWritable: true },
      optional(exit.mint),
      optional(associatedTokenAddress(vault, exit.mint, tokenProgram), true),
      optional(associatedTokenAddress(input.safe, exit.mint, tokenProgram), true),
      optional(tokenProgram),
      optional(ASSOCIATED_TOKEN_PROGRAM),
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      ...(input.hookAccounts ?? []),
    ],
    data: Buffer.concat([
      discriminator('exit_to_safe'), encodeActions([exit]), u64(input.validUntil), proofArgs(input.merkleProof), webAuthnArgs(input.webAuthn),
    ]),
  });
}

// ------------------------------------------------------------------ two executors

/** The wallet's executors (`["executors", wallet]`): its backup executor and whether it revoked the primary. */
export function solanaExecutorsAddress(program: PublicKey, wallet: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('executors'), wallet.toBuffer()], program)[0];
}

/** An executors account, decoded. */
export function decodeExecutorsAccount(data: Buffer): { backup: PublicKey; primaryRevoked: boolean } {
  return { backup: new PublicKey(data.subarray(8 + 32, 8 + 64)), primaryRevoked: data[8 + 64] === 1 };
}

/** A wallet with a backup executor (`create_wallet_v2`): its address commits to `keccak256(index ‖ executor ‖ backup ‖ treasury ‖ x ‖ y)`. */
export function solanaWalletAddressV2(program: PublicKey, index: bigint, executor: PublicKey, backup: PublicKey, treasury: PublicKey, owner: P256Point): PublicKey {
  const seed = keccak256(concatHex([word(index), hex(executor), hex(backup), hex(treasury), owner.x, owner.y]));
  return PublicKey.findProgramAddressSync([Buffer.from('wallet'), bytes32(seed)], program)[0];
}

export function createWalletV2Instruction(
  program: PublicKey, payer: PublicKey, index: bigint, executor: PublicKey, backup: PublicKey, treasury: PublicKey, owner: P256Point,
): TransactionInstruction {
  const wallet = solanaWalletAddressV2(program, index, executor, backup, treasury, owner);
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: wallet, isSigner: false, isWritable: true },
      { pubkey: solanaSettingsAddress(program, wallet), isSigner: false, isWritable: true },
      { pubkey: solanaExecutorsAddress(program, wallet), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('create_wallet_v2'), bytes32(word(index)), executor.toBuffer(), backup.toBuffer(), treasury.toBuffer(), bytes32(owner.x), bytes32(owner.y),
    ]),
  });
}

// ------------------------------------------------------------------ the executors registry (admin Passkeys)

/** An executors registry (`["executor-registry", id]`, one per `id`): the executor of its wallets. */
export function solanaExecutorRegistryAddress(program: PublicKey, id: number): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('executor-registry'), Buffer.from([id])], program)[0];
}

/** A registry admin's signature of one action: the key, the deadline (unix seconds), the browser's assertion. */
export interface SolanaRegistryAdminSignature { key: P256Point; validUntil: number; webAuthn: SolanaWebAuthn }

const i64le = (value: number) => { const out = Buffer.alloc(8); out.writeBigInt64LE(BigInt(value)); return out; };
const be64 = (value: bigint) => { const out = Buffer.alloc(8); out.writeBigInt64BE(value); return out; };
const keysArgs = (keys: P256Point[]) => Buffer.concat([u32(keys.length), ...keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)])]);
const registrySignatureArgs = (signature: SolanaRegistryAdminSignature) =>
  Buffer.concat([bytes32(signature.key.x), bytes32(signature.key.y), i64le(signature.validUntil), webAuthnArgs(signature.webAuthn)]);

/** `keccak256("WelsentExecutorsAdmin.v1" ‖ chainId (u64) ‖ program ‖ registry ‖ nonce (u64) ‖ validUntil (i64) ‖ action)`. */
export function solanaRegistryAdminDigest(program: PublicKey, chainId: number, registry: PublicKey, nonce: bigint, validUntil: number, action: Hex): Hex {
  return keccak256(Buffer.concat([
    Buffer.from('WelsentExecutorsAdmin.v1'), be64(BigInt(chainId)), program.toBuffer(), registry.toBuffer(), be64(nonce), be64(BigInt(validUntil)), bytes32(action),
  ]));
}

export const solanaSetExecutorAction = (executor: PublicKey): Hex => keccak256(Buffer.concat([Buffer.from('SET_EXECUTOR'), executor.toBuffer()]));
export const solanaAdminKeysHash = (keys: P256Point[]): Hex => keccak256(Buffer.concat(keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)])));
export const solanaProposeRegistryAdminsAction = (keys: P256Point[]): Hex => keccak256(Buffer.concat([Buffer.from('PROPOSE_ADMINS'), bytes32(solanaAdminKeysHash(keys))]));
export const solanaCancelRegistryAdminsAction = (pendingHash: Hex): Hex => keccak256(Buffer.concat([Buffer.from('CANCEL_ADMINS'), bytes32(pendingHash)]));

/** `initialize_executor_registry(id, owner, executor, admins)` — the program's upgrade authority, once per registry. */
export function initializeExecutorRegistryInstruction(
  program: PublicKey, payer: PublicKey, id: number, owner: PublicKey, executor: PublicKey, admins: P256Point[],
): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: solanaExecutorRegistryAddress(program, id), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: false },
      { pubkey: PublicKey.findProgramAddressSync([program.toBuffer()], BPF_UPGRADEABLE_LOADER)[0], isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([discriminator('initialize_executor_registry'), Buffer.from([id]), owner.toBuffer(), executor.toBuffer(), keysArgs(admins)]),
  });
}

const registrySigned = (program: PublicKey, payer: PublicKey, id: number, signature: SolanaRegistryAdminSignature, data: Buffer): TransactionInstruction[] => [
  secp256r1Instruction(signature.key, signature.webAuthn),
  new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: false },
      { pubkey: solanaExecutorRegistryAddress(program, id), isSigner: false, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
    ],
    data,
  }),
];

/** `set_registry_executor(executor, signature)`: an admin names the registry's executor, at once. */
export function setRegistryExecutorInstructions(program: PublicKey, payer: PublicKey, id: number, executor: PublicKey, signature: SolanaRegistryAdminSignature): TransactionInstruction[] {
  return registrySigned(program, payer, id, signature, Buffer.concat([discriminator('set_registry_executor'), executor.toBuffer(), registrySignatureArgs(signature)]));
}

export function proposeRegistryAdminsSignedInstructions(program: PublicKey, payer: PublicKey, id: number, admins: P256Point[], signature: SolanaRegistryAdminSignature): TransactionInstruction[] {
  return registrySigned(program, payer, id, signature, Buffer.concat([discriminator('propose_registry_admins_signed'), keysArgs(admins), registrySignatureArgs(signature)]));
}

export function cancelRegistryAdminsSignedInstructions(program: PublicKey, payer: PublicKey, id: number, signature: SolanaRegistryAdminSignature): TransactionInstruction[] {
  return registrySigned(program, payer, id, signature, Buffer.concat([discriminator('cancel_registry_admins_signed'), registrySignatureArgs(signature)]));
}

const registryByOwnerKeys = (program: PublicKey, owner: PublicKey, id: number) => [
  { pubkey: owner, isSigner: true, isWritable: false },
  { pubkey: solanaExecutorRegistryAddress(program, id), isSigner: false, isWritable: true },
];

/** The registry's owner announces or cancels an admin list. */
export function proposeRegistryAdminsByOwnerInstruction(program: PublicKey, owner: PublicKey, id: number, admins: P256Point[]): TransactionInstruction {
  return new TransactionInstruction({ programId: program, keys: registryByOwnerKeys(program, owner, id), data: Buffer.concat([discriminator('propose_registry_admins_by_owner'), keysArgs(admins)]) });
}

export function cancelRegistryAdminsByOwnerInstruction(program: PublicKey, owner: PublicKey, id: number): TransactionInstruction {
  return new TransactionInstruction({ programId: program, keys: registryByOwnerKeys(program, owner, id), data: discriminator('cancel_registry_admins_by_owner') });
}

/** `apply_registry_admins(admins)`: anyone, once the announced list is due. */
export function applyRegistryAdminsInstruction(program: PublicKey, id: number, admins: P256Point[]): TransactionInstruction {
  return new TransactionInstruction({
    programId: program, keys: [{ pubkey: solanaExecutorRegistryAddress(program, id), isSigner: false, isWritable: true }],
    data: Buffer.concat([discriminator('apply_registry_admins'), keysArgs(admins)]),
  });
}

/**
 * `sync_executor()`: anyone copies the registry's executor to `wallet` (linking it to the registry the first time).
 * `linked` is the account the wallet's link names now — its `executors` account's `backup`, the default key when it has
 * none; a wallet linked to another registry is never moved.
 */
export function syncExecutorInstruction(program: PublicKey, payer: PublicKey, wallet: PublicKey, id: number, linked: PublicKey = PublicKey.default): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: wallet, isSigner: false, isWritable: true },
      { pubkey: solanaExecutorsAddress(program, wallet), isSigner: false, isWritable: true },
      { pubkey: solanaExecutorRegistryAddress(program, id), isSigner: false, isWritable: false },
      { pubkey: linked, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: discriminator('sync_executor'),
  });
}

/** An executors registry, decoded. */
export function decodeExecutorRegistry(data: Buffer): { id: number; owner: PublicKey; executor: PublicKey; admins: P256Point[]; nonce: bigint; pendingHash: Hex; pendingReadyAt: number } {
  const body = data.subarray(8);
  const count = body.readUInt32LE(65);
  const admins: P256Point[] = [];
  for (let index = 0; index < count; index += 1) {
    const offset = 69 + index * 64;
    admins.push({ x: `0x${body.subarray(offset, offset + 32).toString('hex')}`, y: `0x${body.subarray(offset + 32, offset + 64).toString('hex')}` });
  }
  const after = 69 + count * 64;
  return {
    id: body[0]!, owner: new PublicKey(body.subarray(1, 33)), executor: new PublicKey(body.subarray(33, 65)), admins,
    nonce: body.readBigUInt64LE(after), pendingHash: `0x${body.subarray(after + 8, after + 40).toString('hex')}`, pendingReadyAt: Number(body.readBigInt64LE(after + 40)),
  };
}

// ------------------------------------------------------------------ the fee cap's allowances

/** The fee cap's allowance per mint (`["allowances"]`): set by the registry's owner, in effect after its delay. */
export function solanaAllowancesAddress(program: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from('allowances')], program)[0];
}

/** `allowance_propose(mint, amount)` — the registry's owner; SOL's key is the default key. */
export function allowanceProposeInstruction(program: PublicKey, owner: PublicKey, mint: PublicKey, amount: bigint): TransactionInstruction {
  return allowanceAdminInstruction(program, owner, Buffer.concat([discriminator('allowance_propose'), mint.toBuffer(), u64(amount)]));
}

/** `allowance_cancel(mint)` — the registry's owner. */
export function allowanceCancelInstruction(program: PublicKey, owner: PublicKey, mint: PublicKey): TransactionInstruction {
  return allowanceAdminInstruction(program, owner, Buffer.concat([discriminator('allowance_cancel'), mint.toBuffer()]));
}

function allowanceAdminInstruction(program: PublicKey, owner: PublicKey, data: Buffer): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: true },
      { pubkey: solanaRegistryAddress(program), isSigner: false, isWritable: false },
      { pubkey: solanaAllowancesAddress(program), isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data,
  });
}

/** `allowance_apply(mint)` — anyone: a due proposal takes effect. */
export function allowanceApplyInstruction(program: PublicKey, mint: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: program,
    keys: [{ pubkey: solanaAllowancesAddress(program), isSigner: false, isWritable: true }],
    data: Buffer.concat([discriminator('allowance_apply'), mint.toBuffer()]),
  });
}

export function decodeAllowancesAccount(data: Buffer): Array<{ mint: PublicKey; amount: bigint; proposed: bigint; readyAt: number }> {
  const count = data.readUInt32LE(8);
  return Array.from({ length: count }, (_, i) => {
    const at = 12 + i * 56;
    return {
      mint: new PublicKey(data.subarray(at, at + 32)), amount: data.readBigUInt64LE(at + 32), proposed: data.readBigUInt64LE(at + 40),
      readyAt: Number(data.readBigInt64LE(at + 48)),
    };
  });
}
