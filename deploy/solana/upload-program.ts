// Upgrades a program in place (SOLANA_RPC, devnet by default) through a slow, resumable buffer upload: the Solana CLI
// floods a public RPC (429) and stalls. Writes only the chunks the buffer does not hold yet, about two a second, then
// sends the loader's Upgrade, signed by the upgrade authority (AUTHORITY_KEYPAIR — a JSON byte array — else
// keys/payer.json). BUFFER — one the authority already owns (a stalled `solana program deploy` leaves one); else the
// buffer this script created for the program before (its address is kept in keys/buffer-<program>.json from the moment
// it is created, so a run stopped halfway goes on with it instead of locking the rent of another), else a new one. The
// program's data account is grown first, by what the build lacks (at least the loader's minimum, 10 240 bytes), only when it no longer fits (a second run
// grows nothing). Nothing is sent unless the authority holds the buffer's rent, the growth's and the fees. Prints the
// signatures and whether the program's data on chain equals the build:
//   AUTHORITY_KEYPAIR=<json> PROGRAM=<id> [BUFFER=<address>] SO=<path to .so> npx tsx deploy/solana/upload-program.ts
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { Connection, Keypair, PublicKey, SystemProgram, SYSVAR_CLOCK_PUBKEY, SYSVAR_RENT_PUBKEY, Transaction, TransactionInstruction } from '@solana/web3.js';

const LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
const connection = new Connection(process.env.SOLANA_RPC ?? 'https://api.devnet.solana.com', 'confirmed');
const authority = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(process.env.AUTHORITY_KEYPAIR ?? readFileSync(new URL('./keys/payer.json', import.meta.url), 'utf8')) as number[]));
const program = new PublicKey(process.env.PROGRAM!.trim());
const so = readFileSync(process.env.SO!);
const CHUNK = 950;
const HEADER = 37; // Buffer: tag u32, Option<Pubkey> authority.
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const programData = PublicKey.findProgramAddressSync([program.toBuffer()], LOADER)[0];

async function sendAndConfirm(instructions: TransactionInstruction[], signers: Keypair[] = []) {
  const transaction = new Transaction({ feePayer: authority.publicKey, recentBlockhash: (await connection.getLatestBlockhash()).blockhash }).add(...instructions);
  transaction.sign(authority, ...signers);
  const signature = await connection.sendRawTransaction(transaction.serialize());
  for (let attempt = 0; attempt < 40 && !(await connection.getSignatureStatus(signature)).value?.confirmationStatus; attempt += 1) await sleep(1500);
  const error = (await connection.getSignatureStatus(signature)).value?.err;
  if (error) throw new Error(`${signature}: ${JSON.stringify(error)}`);
  return signature;
}

const PROGRAM_DATA_HEADER = 45; // ProgramData: tag u32, slot u64, Option<Pubkey> upgrade authority.
const bufferFile = new URL(`./keys/buffer-${program.toBase58()}.json`, import.meta.url);
const savedBuffer = existsSync(bufferFile) ? (JSON.parse(readFileSync(bufferFile, 'utf8')) as { buffer: string }).buffer : null;
// The loader grows a program by at least 10 240 bytes (ExtendProgram's minimum).
const MIN_EXTEND = 10_240;
const missingBytes = Math.max(0, so.length - ((await connection.getAccountInfo(programData))!.data.length - PROGRAM_DATA_HEADER));
const lacking = missingBytes > 0 ? Math.max(missingBytes, MIN_EXTEND) : 0;
const needed = (process.env.BUFFER || savedBuffer ? 0 : await connection.getMinimumBalanceForRentExemption(HEADER + so.length))
  + (lacking > 0 ? await connection.getMinimumBalanceForRentExemption(lacking) : 0) + Math.ceil(so.length / CHUNK) * 2 * 5_000;
const balance = await connection.getBalance(authority.publicKey);
console.log(JSON.stringify({ program: program.toBase58(), build: so.length, grow: lacking, buffer: process.env.BUFFER ?? savedBuffer ?? 'new', neededSol: needed / 1e9, balanceSol: balance / 1e9 }));
if (balance < needed) throw new Error(`the authority holds ${balance / 1e9} SOL, the upload needs about ${needed / 1e9}`);
if (process.env.ESTIMATE === '1') process.exit(0);

if (lacking > 0) {
  const data = Buffer.alloc(8);
  data.writeUInt32LE(6, 0); data.writeUInt32LE(lacking, 4);
  console.log('extend', await sendAndConfirm([new TransactionInstruction({
    programId: LOADER,
    keys: [
      { pubkey: programData, isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: authority.publicKey, isSigner: true, isWritable: true },
    ],
    data,
  })]));
}

let buffer: PublicKey;
if (process.env.BUFFER || savedBuffer) {
  buffer = new PublicKey((process.env.BUFFER ?? savedBuffer!).trim());
} else {
  const account = Keypair.generate();
  writeFileSync(bufferFile, `${JSON.stringify({ buffer: account.publicKey.toBase58(), createdAt: new Date().toISOString() })}\n`);
  const space = HEADER + so.length;
  console.log('buffer', account.publicKey.toBase58(), await sendAndConfirm([
    SystemProgram.createAccount({ fromPubkey: authority.publicKey, newAccountPubkey: account.publicKey, space, lamports: await connection.getMinimumBalanceForRentExemption(space), programId: LOADER }),
    new TransactionInstruction({ programId: LOADER, keys: [{ pubkey: account.publicKey, isSigner: false, isWritable: true }, { pubkey: authority.publicKey, isSigner: false, isWritable: false }], data: Buffer.from([0, 0, 0, 0]) }),
  ], [account]));
  buffer = account.publicKey;
}

async function retry<T>(run: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try { return await run(); } catch (error) { if (attempt > 20) throw error; await sleep(3000 + attempt * 1000); }
  }
}

async function missing(): Promise<number[]> {
  const account = await retry(() => connection.getAccountInfo(buffer));
  if (!account) throw new Error('no buffer');
  if (account.data.length < HEADER + so.length) throw new Error(`buffer holds ${account.data.length - HEADER} bytes, the build is ${so.length}`);
  const data = account.data.subarray(HEADER);
  const out: number[] = [];
  for (let offset = 0; offset < so.length; offset += CHUNK) if (!data.subarray(offset, offset + CHUNK).equals(so.subarray(offset, offset + CHUNK))) out.push(offset);
  return out;
}

const write = (offset: number) => {
  const bytes = so.subarray(offset, offset + CHUNK);
  const data = Buffer.alloc(4 + 4 + 8 + bytes.length);
  data.writeUInt32LE(1, 0); data.writeUInt32LE(offset, 4); data.writeBigUInt64LE(BigInt(bytes.length), 8); bytes.copy(data, 16);
  return new TransactionInstruction({ programId: LOADER, keys: [{ pubkey: buffer, isSigner: false, isWritable: true }, { pubkey: authority.publicKey, isSigner: true, isWritable: false }], data });
};

async function send(instruction: TransactionInstruction, blockhash: string) {
  const transaction = new Transaction({ feePayer: authority.publicKey, recentBlockhash: blockhash }).add(instruction);
  transaction.sign(authority);
  return connection.sendRawTransaction(transaction.serialize(), { skipPreflight: true });
}

for (let pass = 0; pass < 10; pass += 1) {
  const todo = await missing();
  console.log(`pass ${pass}: ${todo.length} of ${Math.ceil(so.length / CHUNK)} chunks to write`);
  if (todo.length === 0) break;
  let blockhash = (await retry(() => connection.getLatestBlockhash())).blockhash;
  for (const [index, offset] of todo.entries()) {
    if (index % 100 === 99) blockhash = (await retry(() => connection.getLatestBlockhash())).blockhash;
    await retry(() => send(write(offset), blockhash));
    await sleep(450);
  }
  await sleep(15_000);
}
if ((await missing()).length > 0) throw new Error('the buffer is still incomplete');

const upgrade = new TransactionInstruction({
  programId: LOADER,
  keys: [
    { pubkey: programData, isSigner: false, isWritable: true },
    { pubkey: program, isSigner: false, isWritable: true },
    { pubkey: buffer, isSigner: false, isWritable: true },
    { pubkey: authority.publicKey, isSigner: false, isWritable: true },
    { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
    { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
    { pubkey: authority.publicKey, isSigner: true, isWritable: false },
  ],
  data: Buffer.from([3, 0, 0, 0]),
});
const transaction = new Transaction({ feePayer: authority.publicKey, recentBlockhash: (await connection.getLatestBlockhash()).blockhash }).add(upgrade);
transaction.sign(authority);
const signature = await connection.sendRawTransaction(transaction.serialize());
for (let attempt = 0; attempt < 40 && !(await connection.getSignatureStatus(signature)).value?.confirmationStatus; attempt += 1) await sleep(1500);
const upgradeError = (await connection.getSignatureStatus(signature)).value?.err;
console.log('upgrade', signature, JSON.stringify(upgradeError ?? 'ok'));
// The Upgrade consumes the buffer (its rent back to the authority): the next upload starts a new one.
if (!upgradeError && existsSync(bufferFile)) unlinkSync(bufferFile);
const deployed = (await connection.getAccountInfo(programData))!.data.subarray(45);
console.log('on chain = build:', deployed.subarray(0, so.length).equals(so) && deployed.subarray(so.length).every((byte) => byte === 0));
