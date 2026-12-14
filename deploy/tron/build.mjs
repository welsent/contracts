// Builds the TRON contracts with TRON's own solc (tronprotocol/solidity, release tv_0.8.28): Tronscan compiles only with
// it, so only code deployed from this build can be verified there. Each source is flattened into one file — the form
// Tronscan takes — and compiled from that file: the metadata at the end of the code commits to the flattened file, so
// the file to upload is exactly the one the deployed code was built from.
// Writes out-tron/<Source>.sol (the file to upload) and out-tron/<Contract>.json (ABI, creation and runtime code, the
// file it comes from). The deploy scripts read them (tronArtifact, network.mjs).
// Tronscan's form: compiler tron_v0.8.28+commit.9c4253d2, optimization on, 200 runs, VM version cancun, ViaIR no.
//   TRON_SOLC=<path to TRON's solc> node deploy/tron/build.mjs
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const VERSION = '0.8.28+commit.9c4253d2';
const SOURCES = {
  WelsentEscrow: ['WelsentEscrow', 'WelsentEscrowProxy', 'WelsentEscrowReceiver'],
  WelsentAcquiringEscrow: ['WelsentAcquiringEscrow'],
  WelsentWallet: ['WelsentWalletFactory', 'WelsentWallet', 'WelsentWalletProxy'],
  WelsentExecutors: ['WelsentExecutors'],
  WelsentRegistry: ['WelsentRegistry'],
  WelsentAllowances: ['WelsentAllowances'],
};

const root = fileURLToPath(new URL('../..', import.meta.url));
const out = `${root}out-tron/`;
const solc = process.env.TRON_SOLC?.trim();
if (!solc) throw new Error('TRON_SOLC: the path to solc of github.com/tronprotocol/solidity, release tv_0.8.28');
const version = execFileSync(solc, ['--version'], { encoding: 'utf8' });
if (!version.includes(VERSION)) throw new Error(`TRON_SOLC is not ${VERSION}:\n${version}`);

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
for (const [source, contracts] of Object.entries(SOURCES)) {
  const file = `${source}.sol`;
  const content = execFileSync('forge', ['flatten', `src/${file}`], { cwd: root, encoding: 'utf8' });
  const result = JSON.parse(execFileSync(solc, ['--standard-json'], {
    encoding: 'utf8', maxBuffer: 1 << 28,
    input: JSON.stringify({
      language: 'Solidity', sources: { [file]: { content } },
      settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: 'cancun', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } },
    }),
  }));
  const errors = (result.errors ?? []).filter((entry) => entry.severity === 'error');
  if (errors.length > 0) throw new Error(errors.map((entry) => entry.formattedMessage).join('\n'));
  writeFileSync(`${out}${file}`, content);
  for (const name of contracts) {
    const built = result.contracts[file][name];
    if (!built?.evm.bytecode.object) throw new Error(`${name}: no code in ${file}`);
    writeFileSync(`${out}${name}.json`, `${JSON.stringify({ abi: built.abi, bytecode: built.evm.bytecode.object, deployedBytecode: built.evm.deployedBytecode.object, source: file, compiler: VERSION }, null, 2)}\n`);
    console.log(`${name}: ${built.evm.deployedBytecode.object.length / 2} bytes`);
  }
}
