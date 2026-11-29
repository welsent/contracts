#!/usr/bin/env node
// Fills artifacts/ (@welsent/contracts) for a release, beside the TON code kept in git: abi/<Contract>.json from forge's
// out/ (every contract of src/), the Solana programs and their ids from solana/target/deploy, COMMIT. Build first:
//   forge build && solana/build.sh && node scripts/pack.mjs
// A missing build fails, nothing is packed half.
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Keypair } from '@solana/web3.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const out = `${root}artifacts/`;
const fail = (message) => { console.error(message); process.exit(1); };

const contracts = readdirSync(`${root}src`).filter((name) => name.endsWith('.sol')).flatMap((file) => {
  const dir = `${root}out/${file}`;
  if (!existsSync(dir)) fail(`out/${file} missing: run forge build first`);
  return readdirSync(dir).filter((name) => name.endsWith('.json')).map((name) => ({ file, name }));
});
const programs = ['welsent_wallet', 'welsent_escrow'];
for (const program of programs) {
  if (!existsSync(`${root}solana/target/deploy/${program}.so`)) fail(`solana/target/deploy/${program}.so missing: run solana/build.sh first`);
}

for (const dir of ['abi', 'solana']) rmSync(`${out}${dir}`, { recursive: true, force: true });
mkdirSync(`${out}abi`, { recursive: true });
mkdirSync(`${out}solana`, { recursive: true });
for (const { file, name } of contracts) {
  const built = JSON.parse(readFileSync(`${root}out/${file}/${name}`, 'utf8'));
  // Libraries and interfaces without code are packed too: their ABI is what the executor decodes with.
  writeFileSync(`${out}abi/${name}`, `${JSON.stringify({ abi: built.abi, bytecode: built.bytecode?.object ?? '0x' })}\n`);
}
const ids = {};
for (const program of programs) {
  copyFileSync(`${root}solana/target/deploy/${program}.so`, `${out}solana/${program}.so`);
  // Only the public id leaves the keypair file.
  const secret = Uint8Array.from(JSON.parse(readFileSync(`${root}solana/target/deploy/${program}-keypair.json`, 'utf8')));
  ids[program] = Keypair.fromSecretKey(secret).publicKey.toBase58();
}
writeFileSync(`${out}solana/programs.json`, `${JSON.stringify(ids, null, 2)}\n`);
writeFileSync(`${out}COMMIT`, `${execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()}\n`);
console.log(`packed ${contracts.length} ABIs, ${programs.length} Solana programs, ${readdirSync(`${out}ton`).length} TON codes`);
