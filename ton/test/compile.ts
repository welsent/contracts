// Compiles a Tolk contract of ton/ (and its imports; earlier wallet versions `vN_welsent_wallet.tolk` from ton/legacy/).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { runTolkCompiler } from '@ton/tolk-js';

const tonDir = fileURLToPath(new URL('..', import.meta.url));

export async function compile(entry: string) {
  const result = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (path) => readFileSync(/^v\d+_welsent_wallet\.tolk$/.test(path) ? `${tonDir}legacy/${path}` : `${tonDir}${path}`, 'utf8'),
  });
  if (result.status !== 'ok') throw new Error(result.message);
  return result;
}

/** The current wallet code under another version number (e.g. a newer version for the registry's forward-only move). */
export async function compileWalletVersion(version: number) {
  const result = await runTolkCompiler({
    entrypointFileName: 'welsent_wallet.tolk',
    fsReadCallback: (path) => {
      const source = readFileSync(/^v\d+_welsent_wallet\.tolk$/.test(path) ? `${tonDir}legacy/${path}` : `${tonDir}${path}`, 'utf8');
      return path === 'welsent_wallet.tolk' ? source.replace(/^const VERSION = \d+$/m, `const VERSION = ${version}`) : source;
    },
  });
  if (result.status !== 'ok') throw new Error(result.message);
  return result;
}
