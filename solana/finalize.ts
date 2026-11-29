// Makes a deployed Solana program immutable: its upgrade authority becomes none, so nobody can ever replace the code
// that signs for every wallet vault and escrow receiver (audit/INTERNAL_REVIEW.md SW-1 / SE-3). Irreversible: a later
// version is a new program, and the owners move their funds to it with one root signature.
//
// It refuses unless the signer is the current upgrade authority, the program on chain is byte for byte the local build
// (solana/target/deploy/<name>.so, built for that network) and, for welsent_wallet, its version `registry` or, for
// welsent_escrow, its `config` is already initialized (only the upgrade authority may initialize it — SE-1 — so a
// finalized uninitialized program could never be set up), and the program's own `CHAIN_ID` (its `chain_id`
// instruction, simulated) is the cluster the RPC serves, by its genesis hash — a default (devnet) build finalized on
// mainnet-beta would keep 5-minute delays and testnet signing origins for good (audit/INTERNAL_REVIEW.md R3-13). Without
// --apply it only checks. Also what only the upgrade authority sets up must exist first (audit/INTERNAL_REVIEW.md
// R3-20): the escrow's `["admins"]` (else no admin ever, and after a `disable_operator` no operator again), the wallet's
// executor registries `--registries <id,id>` (else no wallet links to one, every executor fixed for good):
//   npx tsx solana/finalize.ts --program <welsent_wallet|welsent_escrow> --id <program id> \
//     --authority-env <NAME> --rpc <url> [--registries <id,…>] [--apply]
// where the environment variable <NAME> holds the upgrade authority's keypair as a JSON array of secret-key bytes.
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Connection, Keypair, PublicKey, Transaction, TransactionInstruction } from '@solana/web3.js';

export const UPGRADEABLE_LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');

export const programDataAddress = (program: PublicKey) => PublicKey.findProgramAddressSync([program.toBuffer()], UPGRADEABLE_LOADER)[0];

/** ProgramData = tag 3 (u32) ‖ slot (u64) ‖ Option<Pubkey> upgrade authority ‖ ELF. */
export function parseProgramData(data: Buffer): { authority: PublicKey | null; elf: Buffer } {
  if (data.readUInt32LE(0) !== 3) throw new Error('Not a ProgramData account');
  return { authority: data[12] ? new PublicKey(data.subarray(13, 45)) : null, elf: data.subarray(45) };
}

/** The deployed ELF is the build plus zero padding (ProgramData is sized for the largest version deployed). */
export const deployedIsBuild = (elf: Buffer, build: Buffer) =>
  elf.length >= build.length && elf.subarray(0, build.length).equals(build) && elf.subarray(build.length).every((byte) => byte === 0);

/** The `CHAIN_ID` of each cluster by its genesis hash (the programs' constants: 101 with the `mainnet` feature, else 103). */
export const CLUSTER_CHAIN_IDS: Record<string, bigint> = {
  '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d': 101n, // mainnet-beta
  '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY': 102n, // testnet
  'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG': 103n, // devnet
};

/** The program's `chain_id` instruction (Anchor discriminator, no accounts): its return data is its `CHAIN_ID`. */
export const chainIdInstruction = (program: PublicKey) =>
  new TransactionInstruction({ programId: program, keys: [], data: createHash('sha256').update('global:chain_id').digest().subarray(0, 8) });

/** Upgradeable loader `SetAuthority` (4) with no new authority: the program becomes immutable. */
export const finalizeInstruction = (program: PublicKey, authority: PublicKey) =>
  new TransactionInstruction({
    programId: UPGRADEABLE_LOADER,
    keys: [
      { pubkey: programDataAddress(program), isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: true, isWritable: false },
    ],
    data: Buffer.from([4, 0, 0, 0]),
  });

async function main() {
  const args = process.argv.slice(2);
  const arg = (name: string) => {
    const index = args.indexOf(`--${name}`);
    if (index < 0 || !args[index + 1]) throw new Error(`--${name} is required`);
    return args[index + 1]!;
  };
  const name = arg('program');
  if (name !== 'welsent_wallet' && name !== 'welsent_escrow') throw new Error('--program: welsent_wallet or welsent_escrow');
  const program = new PublicKey(arg('id'));
  const authorityEnv = arg('authority-env');
  const authority = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(process.env[authorityEnv] ?? 'null') as number[]));
  const connection = new Connection(arg('rpc'), 'confirmed');
  const build = readFileSync(fileURLToPath(new URL(`target/deploy/${name}.so`, import.meta.url)));

  const programAccount = await connection.getAccountInfo(program);
  if (!programAccount?.executable || !programAccount.owner.equals(UPGRADEABLE_LOADER)) throw new Error(`${program.toBase58()} is not an upgradeable program`);
  const read = async () => parseProgramData((await connection.getAccountInfo(programDataAddress(program)))!.data);
  const before = await read();
  console.log(`${name} ${program.toBase58()}, upgrade authority ${before.authority?.toBase58() ?? 'none'}`);
  if (!before.authority) {
    console.log('✅ already immutable');
    return;
  }
  const genesis = await connection.getGenesisHash();
  const simulated = await connection.simulateTransaction(new Transaction({ feePayer: authority.publicKey, ...(await connection.getLatestBlockhash()) }).add(chainIdInstruction(program)), [authority]);
  const returned = simulated.value.returnData?.data[0];
  const builtFor = returned ? Buffer.from(returned, 'base64').readBigUInt64LE(0) : null;
  const checks: Array<[string, boolean]> = [
    [`the program's CHAIN_ID (${builtFor ?? 'none'}) is the RPC's cluster (genesis ${genesis}: ${CLUSTER_CHAIN_IDS[genesis] ?? 'unknown'})`,
      builtFor !== null && CLUSTER_CHAIN_IDS[genesis] === builtFor],
    [`${authorityEnv} is the upgrade authority`, before.authority.equals(authority.publicKey)],
    [`the code on chain is the local build (solana/target/deploy/${name}.so)`, deployedIsBuild(before.elf, build)],
  ];
  if (name === 'welsent_wallet') {
    // The version registry is set up only by the upgrade authority: finalized without it, no wallet could ever move to
    // a newer program.
    const registry = PublicKey.findProgramAddressSync([Buffer.from('registry')], program)[0];
    checks.push(['the version registry is initialized', Boolean(await connection.getAccountInfo(registry))]);
    const ids = arg('registries').split(',').map((id) => Number(id.trim()));
    for (const id of ids) {
      const executorRegistry = PublicKey.findProgramAddressSync([Buffer.from('executor-registry'), Buffer.from([id])], program)[0];
      checks.push([`executor registry ${id} is initialized`, Number.isInteger(id) && id >= 0 && id < 256 && Boolean(await connection.getAccountInfo(executorRegistry))]);
    }
  }
  if (name === 'welsent_escrow') {
    const config = PublicKey.findProgramAddressSync([Buffer.from('config')], program)[0];
    checks.push(['the escrow config is initialized', Boolean(await connection.getAccountInfo(config))]);
    const admins = PublicKey.findProgramAddressSync([Buffer.from('admins')], program)[0];
    checks.push(['the escrow admins are initialized', Boolean(await connection.getAccountInfo(admins))]);
  }
  for (const [label, passed] of checks) console.log(`${passed ? '✅' : '❌'} ${label}`);
  if (checks.some(([, passed]) => !passed)) throw new Error('Not finalized: a check failed');
  if (!args.includes('--apply')) {
    console.log('Checks passed. Run again with --apply to make the program immutable (irreversible).');
    return;
  }

  const transaction = new Transaction().add(finalizeInstruction(program, authority.publicKey));
  transaction.feePayer = authority.publicKey;
  transaction.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
  transaction.sign(authority);
  const signature = await connection.sendRawTransaction(transaction.serialize());
  // Alchemy has no websocket: poll the signature.
  for (let attempt = 0; attempt < 40 && !(await connection.getSignatureStatus(signature)).value?.confirmationStatus; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  console.log('set authority none', signature);
  const after = await read();
  console.log(`${after.authority ? '❌' : '✅'} upgrade authority ${after.authority?.toBase58() ?? 'none'}`);
  if (after.authority) process.exit(1);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  });
}
