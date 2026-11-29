// LiteSVM bench for the Solana programs: the built programs (solana/target/deploy), transactions built by the off-chain
// encodings in signing/ (@welsent/signing/solana, so a mismatch with the program fails here), software Passkeys that sign
// WebAuthn assertions the way a browser does, SPL token accounts written directly, and a clock to move.
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { address, getTransactionDecoder, lamports } from '@solana/kit';
import { Keypair, PublicKey, Transaction, TransactionInstruction } from '@solana/web3.js';
import { Clock, FailedTransactionMetadata, LiteSVM } from 'litesvm';
import type { Hex } from 'viem';

export const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
export const UPGRADEABLE_LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
export const CHAIN_ID = 103; // default (non-mainnet) build
const deployDir = fileURLToPath(new URL('../target/deploy/', import.meta.url));

/**
 * The id a built program accepts (Anchor refuses to run anywhere but its `declare_id!`). `anchor build` keeps it in step
 * with the program keypair in target/deploy (git-ignored: the deployment keypairs, or freshly generated ones), so the
 * candidates are that keypair's key and the known deployment ids; each is probed with an unknown instruction — the
 * program answers `InstructionFallbackNotFound` at its id and `DeclaredProgramIdMismatch` anywhere else.
 */
function builtProgramId(name: string, known: string[]): PublicKey {
  const keypair = `${deployDir}${name}-keypair.json`;
  const candidates = [
    ...(existsSync(keypair) ? [Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(keypair, 'utf8')) as number[])).publicKey] : []),
    ...known.map((id) => new PublicKey(id)),
  ];
  for (const candidate of candidates) {
    const svm = new LiteSVM();
    svm.addProgramFromFile(address(candidate.toBase58()), `${deployDir}${name}.so`);
    const payer = Keypair.generate();
    svm.airdrop(address(payer.publicKey.toBase58()), lamports(1_000_000_000n));
    const transaction = new Transaction({ feePayer: payer.publicKey, recentBlockhash: svm.latestBlockhash() })
      .add(new TransactionInstruction({ programId: candidate, keys: [], data: Buffer.alloc(8, 0xff) }));
    transaction.sign(payer);
    const result = svm.sendTransaction(getTransactionDecoder().decode(transaction.serialize()));
    const logs = result instanceof FailedTransactionMetadata ? result.meta().logs() : result.logs();
    if (!logs.some((line) => line.includes('DeclaredProgramIdMismatch'))) return candidate;
  }
  throw new Error(`${name}.so accepts none of ${candidates.map((id) => id.toBase58()).join(', ')}`);
}

export const WALLET_PROGRAM = builtProgramId('welsent_wallet', ['Gvpc6y36EFfeQR3MwtEbLA5FBV4W2nUs4gFix661N1SY']);
export const ESCROW_PROGRAM_IDS = [builtProgramId('welsent_escrow', ['4QeuP7M4hfFHmYJeYa1ARiJUzqLLAEbnCZ2zJv6Ykf9B', '3Ne6ndpPUSmh8s5stv3vaXG19o9JKEsXctj5vR44uqGT'])];

let failed = 0;
/** One check: ✅/❌ and the count the suite exits with. */
export const ok = (label: string, value: unknown) => {
  if (!value) failed += 1;
  console.log(`${value ? '✅' : '❌'} ${label}`);
};
export const finish = () => {
  console.log(failed === 0 ? 'all passed' : `${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
};

export class Bench {
  readonly svm = new LiteSVM();
  readonly payer = Keypair.generate();

  constructor(programs: Array<{ id: PublicKey; file: string }>) {
    for (const program of programs) this.svm.addProgramFromFile(address(program.id.toBase58()), `${deployDir}${program.file}`);
    this.fund(this.payer.publicKey, 100_000_000_000n);
  }

  fund(account: PublicKey, amount: bigint) {
    this.svm.airdrop(address(account.toBase58()), lamports(amount));
  }

  /**
   * Sets the program's upgrade authority in its ProgramData (LiteSVM loads programs as upgradeable with none):
   * ProgramData = tag 3 (u32) ‖ slot (u64) ‖ Option<Pubkey> authority ‖ ELF.
   */
  setUpgradeAuthority(program: PublicKey, authority: PublicKey) {
    const programData = PublicKey.findProgramAddressSync([program.toBuffer()], UPGRADEABLE_LOADER)[0];
    const entry = this.svm.getAccount(address(programData.toBase58()));
    if (!entry.exists) throw new Error(`${program.toBase58()} has no ProgramData`);
    const data = Buffer.from(entry.data);
    data.writeUInt8(1, 12);
    authority.toBuffer().copy(data, 13);
    this.svm.setAccount({ ...entry, data: new Uint8Array(data) } as never);
  }

  balance(account: PublicKey): bigint {
    return BigInt(this.svm.getBalance(address(account.toBase58())) ?? 0n);
  }

  exists(account: PublicKey): boolean {
    return this.svm.getAccount(address(account.toBase58())).exists;
  }

  data(account: PublicKey): Buffer {
    const entry = this.svm.getAccount(address(account.toBase58()));
    return entry.exists ? Buffer.from(entry.data) : Buffer.alloc(0);
  }

  /** Signs with `signers` (the first pays) and sends; `{ ok, logs }`. Each call gets a fresh blockhash. */
  send(instructions: TransactionInstruction[], signers: Keypair[] = [this.payer]): { ok: boolean; logs: string[]; error?: string } {
    this.svm.expireBlockhash();
    const transaction = new Transaction({ feePayer: signers[0]!.publicKey, recentBlockhash: this.svm.latestBlockhash() }).add(...instructions);
    transaction.sign(...signers);
    const decoded = getTransactionDecoder().decode(transaction.serialize());
    const result = this.svm.sendTransaction(decoded);
    if (result instanceof FailedTransactionMetadata) {
      const logs = result.meta().logs();
      return { ok: false, logs, error: result.toString() };
    }
    return { ok: true, logs: result.logs() };
  }

  now(): bigint {
    return this.svm.getClock().unixTimestamp;
  }

  /** Moves the cluster clock forward by `seconds`. */
  warp(seconds: number) {
    const clock = this.svm.getClock();
    this.svm.setClock(new Clock(clock.slot + 1n, clock.epochStartTimestamp, clock.epoch, clock.leaderScheduleEpoch, clock.unixTimestamp + BigInt(seconds)));
  }

  /**
   * An SPL mint (decimals 6) written directly, owned by `program` (SPL Token or Token-2022) with its `extensions` — TLV
   * entries after the base padded to 165 bytes and the account type.
   */
  mint(mint: PublicKey, decimals = 6, program = TOKEN_PROGRAM, extensions: Buffer[] = []) {
    const data = Buffer.alloc(82);
    data.writeUInt32LE(0, 0); // no mint authority
    data.writeBigUInt64LE(10n ** 15n, 36); // supply
    data.writeUInt8(decimals, 44);
    data.writeUInt8(1, 45); // initialized
    this.setTokenProgramAccount(mint, withExtensions(data, 1, extensions), program);
  }

  /** An SPL token account of `owner` for `mint` holding `amount`, written directly at `account`, owned by `program`. */
  tokenAccount(account: PublicKey, mint: PublicKey, owner: PublicKey, amount: bigint, program = TOKEN_PROGRAM, extensions: Buffer[] = []) {
    const data = Buffer.alloc(165);
    mint.toBuffer().copy(data, 0);
    owner.toBuffer().copy(data, 32);
    data.writeBigUInt64LE(amount, 64);
    data.writeUInt8(1, 108); // initialized
    this.setTokenProgramAccount(account, withExtensions(data, 2, extensions), program);
  }

  /** An account of `owner` (a program) holding `data`, written directly. */
  programAccount(account: PublicKey, owner: PublicKey, data: Buffer) {
    this.svm.setAccount({
      address: address(account.toBase58()), data: new Uint8Array(data), executable: false,
      lamports: lamports(this.svm.minimumBalanceForRentExemption(BigInt(data.length))), programAddress: address(owner.toBase58()), space: BigInt(data.length),
    } as never);
  }

  tokenBalance(account: PublicKey): bigint {
    const data = this.data(account);
    return data.length >= 72 ? data.readBigUInt64LE(64) : 0n;
  }

  private setTokenProgramAccount(account: PublicKey, data: Buffer, program = TOKEN_PROGRAM) {
    this.svm.setAccount({
      address: address(account.toBase58()),
      data: new Uint8Array(data),
      executable: false,
      lamports: lamports(this.svm.minimumBalanceForRentExemption(BigInt(data.length))),
      programAddress: address(program.toBase58()),
      space: BigInt(data.length),
    } as never);
  }
}

/** A software Passkey (P-256) that signs WebAuthn assertions as a browser authenticator would. */
export class Passkey {
  readonly key: KeyObject;
  readonly x: Hex;
  readonly y: Hex;

  constructor() {
    this.key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const jwk = this.key.export({ format: "jwk" });
    this.x = `0x${Buffer.from(jwk.x!, 'base64url').toString('hex')}`;
    this.y = `0x${Buffer.from(jwk.y!, 'base64url').toString('hex')}`;
  }

  get point() {
    return { x: this.x, y: this.y };
  }

  /**
   * The assertion of `challenge` (32 bytes, hex): UP+UV unless `flags` says otherwise; made in the signing window
   * (`https://sign.welsent.com`) unless `origin` says otherwise; `crossOrigin` — absent (Safari) or true (a framed page).
   */
  assert(challenge: Hex, options: { flags?: number; type?: string; origin?: string; crossOrigin?: boolean | null; extra?: Record<string, string> } = {}) {
    const authenticatorData = Buffer.concat([createHash('sha256').update('welsent.com').digest(), Buffer.from([options.flags ?? 0x05]), Buffer.from([0, 0, 0, 1])]);
    const clientDataJSON = Buffer.from(JSON.stringify({
      type: options.type ?? 'webauthn.get',
      challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'),
      origin: options.origin ?? 'https://sign.welsent.com',
      ...(options.crossOrigin === null ? {} : { crossOrigin: options.crossOrigin ?? false }),
      ...options.extra,
    }));
    const message = Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]);
    return { authenticatorData, clientDataJSON, signatureDer: sign('sha256', message, this.key) };
  }
}

/** The program error (Anchor's error code), or the failing log line, of a refused transaction. */
export function reasonOf(logs: string[], fallback = ''): string {
  const code = logs.map((line) => /Error Code: (\w+)/.exec(line)?.[1]).find(Boolean);
  if (code) return code;
  const failed = [...logs].reverse().find((line) => /failed|error|already in use/i.test(line));
  return failed ?? fallback.slice(0, 160);
}

/** Refused, and for `reason` (an Anchor error code, or text of the failing log / error). */
export function refused(result: { ok: boolean; logs: string[]; error?: string }, reason: string): boolean {
  if (result.ok) return false;
  const why = reasonOf(result.logs, result.error ?? '');
  // An Anchor error code must be the program's error; anything else may be any line (e.g. the System Program's
  // "already in use" of an account `init` would create a second time).
  const matches = /^[A-Z]\w+$/.test(reason) ? why === reason : `${result.logs.join('\n')}\n${result.error ?? ''}`.includes(reason);
  if (!matches) console.log(`   ↳ refused for ${why}, expected ${reason}`);
  return matches;
}

export const hex32 = (value: bigint) => `0x${value.toString(16).padStart(64, '0')}` as Hex;

/** A Token-2022 extension entry: type u16, length u16, value. */
export function extension(type: number, value: Buffer): Buffer {
  const head = Buffer.alloc(4);
  head.writeUInt16LE(type, 0);
  head.writeUInt16LE(value.length, 2);
  return Buffer.concat([head, value]);
}

/** Base data padded to 165 bytes, the account type (1 — mint, 2 — account), the extensions; none — the base as is. */
function withExtensions(base: Buffer, accountType: number, extensions: Buffer[]): Buffer {
  if (extensions.length === 0) return base;
  const padded = Buffer.alloc(166);
  base.copy(padded, 0);
  padded.writeUInt8(accountType, 165);
  return Buffer.concat([padded, ...extensions]);
}
