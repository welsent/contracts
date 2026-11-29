// Shows that Welsent's TRON and TON mainnet contracts run the code of these sources — for the networks whose explorers
// cannot verify it (Tronscan accepts only the TRON fork of solc, and the TON verifier only the Tolk its CLI bundles; the
// contracts were built with upstream solc 0.8.28 and Tolk 1.4.2). The EVM contracts are verified on the explorers.
//
//   forge build                                  # upstream solc 0.8.28, foundry.toml: cancun, optimizer 200
//   npx tsx scripts/reproduce-mainnet.ts
//
// TRON: the runtime code each contract holds (TronGrid getcontractinfo) against `out/`'s deployedBytecode — byte for
// byte, metadata included (it commits to every source file's hash); only immutables (set by the constructor) are masked.
// TON: the code hash each contract holds (toncenter) against the code hash Tolk 1.4.2 (@ton/tolk-js) compiles to.
// Read-only: public GET/POST requests to api.trongrid.io and toncenter.com, nothing is signed or sent.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { compile } from '../deploy/ton/compile.ts';

const root = fileURLToPath(new URL('../', import.meta.url));

// The addresses: artifacts/deployments/mainnet.json.
const deployed = JSON.parse(readFileSync(`${root}artifacts/deployments/mainnet.json`, 'utf8'));
// The Solidity file each TRON contract is in (the wallet factory sits beside the wallet it creates).
const tronSource = (name: string) => (name === 'WelsentWalletFactory' ? 'WelsentWallet' : name);
const TRON: Array<[source: string, name: string, address: string]> = Object.entries(deployed.tron.contracts as Record<string, string>)
  .map(([name, address]) => [tronSource(name), name, address]);
const TON: Array<[source: string, address: string, recorded: string]> = Object.entries(deployed.ton.contracts as Record<string, { address: string; codeHash: string }>)
  .map(([name, { address, codeHash }]) => [`${name}.tolk`, address, codeHash]);

const pause = () => new Promise((resolve) => setTimeout(resolve, 1_200)); // the public endpoints' rate limit without a key

async function tronRuntime(address: string): Promise<string> {
  const response = await fetch('https://api.trongrid.io/wallet/getcontractinfo', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ value: address, visible: true }),
  });
  const info = (await response.json()) as { runtimecode?: string };
  if (!info.runtimecode) throw new Error(`${address}: no contract code on TRON mainnet`);
  return info.runtimecode.toLowerCase();
}

function tronBuild(source: string, name: string) {
  const artifact = JSON.parse(readFileSync(`${root}out/${source}.sol/${name}.json`, 'utf8'));
  const code: string = artifact.deployedBytecode.object.replace(/^0x/, '').toLowerCase();
  const refs = Object.values((artifact.deployedBytecode.immutableReferences ?? {}) as Record<string, Array<{ start: number; length: number }>>).flat();
  return { code, refs };
}

function mask(code: string, refs: Array<{ start: number; length: number }>): string {
  const chars = code.split('');
  for (const { start, length } of refs) chars.fill('0', start * 2, (start + length) * 2);
  return chars.join('');
}

async function tonCodeHash(address: string): Promise<string> {
  const response = await fetch(`https://toncenter.com/api/v3/accountStates?address=${encodeURIComponent(address)}&include_boc=false`);
  const { accounts } = (await response.json()) as { accounts?: Array<{ status: string; code_hash?: string }> };
  const account = accounts?.[0];
  if (account?.status !== 'active' || !account.code_hash) throw new Error(`${address}: not an active contract on TON mainnet`);
  return Buffer.from(account.code_hash, 'base64').toString('hex');
}

let failed = 0;
const report = (ok: boolean, line: string) => {
  if (!ok) failed += 1;
  console.log(`${ok ? 'MATCH   ' : 'MISMATCH'} ${line}`);
};

console.log('TRON mainnet — runtime code against out/ (upstream solc 0.8.28):');
for (const [source, name, address] of TRON) {
  const onchain = await tronRuntime(address);
  const { code, refs } = tronBuild(source, name);
  report(onchain.length === code.length && mask(onchain, refs) === mask(code, refs),
    `${name.padEnd(24)} ${address}  ${code.length / 2} bytes${refs.length ? `, ${refs.length} immutable(s) masked` : ''}`);
  await pause();
}

console.log('TON mainnet — code hash against Tolk 1.4.2:');
for (const [source, address, recorded] of TON) {
  const onchain = await tonCodeHash(address);
  const compiled = (await compile(source)).codeHashHex.toLowerCase();
  report(onchain === compiled && compiled === recorded, `${source.padEnd(24)} ${address}  ${compiled}${compiled === recorded ? '' : ` (mainnet.json says ${recorded})`}`);
  await pause();
}

if (failed) {
  console.error(`${failed} contract(s) do not match.`);
  process.exit(1);
}
console.log('Every contract runs the code of these sources.');
