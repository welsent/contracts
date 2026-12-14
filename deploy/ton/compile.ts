// Compiles a Tolk contract of ton/ (and its imports): npx tsx deploy/ton/compile.ts welsent_wallet.tolk
// Paths are found from this file, so it runs from any directory; a previous wallet version (v<N>_welsent_wallet.tolk) is
// read from ton/legacy/, and a name outside ton/ is read from contracts/ of the current directory.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { runTolkCompiler } from '@ton/tolk-js';
const ton = fileURLToPath(new URL('../../ton/', import.meta.url));
export async function compile(entry: string) {
  const result = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (path) => readFileSync(path.startsWith('jetton/') || /^(welsent_|merchant|escrow-|admins|quorum-|signing-window)/.test(path) ? `${ton}${path}` : /^v\d+_welsent_wallet\.tolk$/.test(path) ? `${ton}legacy/${path}` : `contracts/${path}`, 'utf8'),
  });
  if (result.status !== 'ok') throw new Error(result.message);
  return result;
}
if (process.argv[1] === fileURLToPath(import.meta.url) && process.argv[2]) {
  const result = await compile(process.argv[2]);
  console.log(process.argv[2], 'compiled,', Buffer.from(result.codeBoc64, 'base64').length, 'bytes BoC, hash', result.codeHashHex);
}
