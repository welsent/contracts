#!/usr/bin/env node
// Runs every contract test script (each exits non-zero on a failed check), one at a time:
//  - TON: ton/test/*.test.ts in the @ton/sandbox emulator, contracts compiled by tolk-js (no toolchain needed);
//  - Solana: solana/test/*.test.ts in LiteSVM, against the built programs solana/target/deploy/*.so. Without them the
//    Solana tests are skipped locally; CI builds them first and sets SOLANA_TESTS=required.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const suites = (dir) => (existsSync(`${root}${dir}`) ? readdirSync(`${root}${dir}`).filter((name) => name.endsWith('.test.ts')).sort().map((name) => `${dir}/${name}`) : []);

const programs = ['welsent_wallet', 'welsent_escrow'].every((name) => existsSync(`${root}solana/target/deploy/${name}.so`));
if (!programs && process.env.SOLANA_TESTS === 'required') {
  console.error('solana/target/deploy/*.so missing: build the programs first (solana/build.sh)');
  process.exit(1);
}
const run = [...suites('ton/test'), ...(programs ? suites('solana/test') : [])];
if (!programs) console.log('Solana programs not built (solana/target/deploy): Solana tests skipped');

let failed = 0;
for (const suite of run) {
  console.log(`\n=== ${suite}`);
  try {
    execFileSync(process.execPath, ['--import', 'tsx', suite], { cwd: root, stdio: 'inherit' });
  } catch {
    failed += 1;
  }
}
console.log(`\n${run.length - failed}/${run.length} suites passed`);
process.exit(failed === 0 ? 0 : 1);
