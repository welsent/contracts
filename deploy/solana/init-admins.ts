// One-time setup of the admin Passkeys on Solana (SOLANA_RPC, devnet by default), signed and paid by the program's
// upgrade authority (AUTHORITY_KEYPAIR — a JSON byte array — else keys/payer.json); ADMIN_X / ADMIN_Y: the Passkeys'
// P-256 `x` and `y` (comma-separated, the same order). Prints the accounts and the signatures as JSON:
//   registry — welsent_wallet's `initialize_executor_registry(id, owner, executor, admins)`: one executor registry
//     (does nothing when it exists);
//     PROGRAM=<welsent_wallet id> REGISTRY_ID=<registry id, u8> REGISTRY_OWNER=<owner pubkey> EXECUTOR=<executor pubkey>
//   escrow — welsent_escrow's `initialize(owner, operator)` and `initialize_admins(admins)`, each unless done:
//     PROGRAM=<welsent_escrow id> ESCROW_OWNER=<owner pubkey> ESCROW_OPERATOR=<operator pubkey>
//   ADMIN_X=… ADMIN_Y=… … npx tsx deploy/solana/init-admins.ts <registry|escrow>
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { escrowInitializeAdminsInstruction, escrowInitializeInstruction, solanaEscrowAdminsAddress } from '@welsent/signing/solana-escrow';

const UPGRADEABLE_LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
const connection = new Connection(process.env.SOLANA_RPC ?? 'https://api.devnet.solana.com', 'confirmed');
const authority = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(process.env.AUTHORITY_KEYPAIR ?? readFileSync(new URL('./keys/payer.json', import.meta.url), 'utf8')) as number[]));
const program = new PublicKey(process.env.PROGRAM!.trim());
const xs = process.env.ADMIN_X!.split(',').map((value) => value.trim() as `0x${string}`);
const ys = process.env.ADMIN_Y!.split(',').map((value) => value.trim() as `0x${string}`);
if (xs.length !== ys.length || xs.length === 0) throw new Error('ADMIN_X and ADMIN_Y must list the same number of keys');
const keys = xs.map((x, index) => ({ x, y: ys[index]! }));
const bytes32 = (hex: string) => Buffer.from(hex.replace(/^0x/, '').padStart(64, '0'), 'hex');
const discriminator = (name: string) => createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);
const u32 = (value: number) => { const buffer = Buffer.alloc(4); buffer.writeUInt32LE(value); return buffer; };

async function send(...instructions: TransactionInstruction[]) {
  const transaction = new Transaction().add(...instructions);
  transaction.feePayer = authority.publicKey;
  transaction.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
  transaction.sign(authority);
  const signature = await connection.sendRawTransaction(transaction.serialize());
  for (let attempt = 0; attempt < 40 && !(await connection.getSignatureStatus(signature)).value?.confirmationStatus; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 1000));
  const status = (await connection.getSignatureStatus(signature)).value;
  if (status?.err) throw new Error(`${signature} failed: ${JSON.stringify(status.err)}`);
  return signature;
}

const mode = process.argv[2];
if (mode === 'registry') {
  const id = Number(process.env.REGISTRY_ID);
  const registry = PublicKey.findProgramAddressSync([Buffer.from('executor-registry'), Buffer.from([id])], program)[0];
  if (await connection.getAccountInfo(registry)) { console.log('registry', id, 'already at', registry.toBase58()); process.exit(0); }
  const programData = PublicKey.findProgramAddressSync([program.toBuffer()], UPGRADEABLE_LOADER)[0];
  const signature = await send(new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: authority.publicKey, isSigner: true, isWritable: true },
      { pubkey: registry, isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: false },
      { pubkey: programData, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      discriminator('initialize_executor_registry'), Buffer.from([id]), new PublicKey(process.env.REGISTRY_OWNER!.trim()).toBuffer(),
      new PublicKey(process.env.EXECUTOR!.trim()).toBuffer(), u32(keys.length), ...keys.flatMap((key) => [bytes32(key.x), bytes32(key.y)]),
    ]),
  }));
  console.log(JSON.stringify({ registryId: id, registry: registry.toBase58(), signature }, null, 2));
} else if (mode === 'escrow') {
  const config = PublicKey.findProgramAddressSync([Buffer.from('config')], program)[0];
  const signatures: string[] = [];
  if (!(await connection.getAccountInfo(config))) {
    signatures.push(await send(escrowInitializeInstruction(program, authority.publicKey, new PublicKey(process.env.ESCROW_OWNER!.trim()), new PublicKey(process.env.ESCROW_OPERATOR!.trim()))));
  }
  if (!(await connection.getAccountInfo(solanaEscrowAdminsAddress(program)))) signatures.push(await send(escrowInitializeAdminsInstruction(program, authority.publicKey, keys)));
  console.log(JSON.stringify({ escrow: program.toBase58(), config: config.toBase58(), admins: solanaEscrowAdminsAddress(program).toBase58(), signatures }, null, 2));
} else {
  throw new Error('usage: init-admins.ts <registry|escrow>');
}
