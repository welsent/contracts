// Compiles ton/welsent_wallet.tolk, the escrow (ton/welsent_escrow.tolk) and its receiver
// (ton/welsent_escrow_receiver.tolk) and writes their code (BoC + hash) into this repository's artifacts —
// artifacts/ton/<contract>[-v<VERSION>].json (@welsent/contracts), which is what tools and wallets read the code from.
// A new wallet version: raise VERSION; the previous version's file stays as it is (older wallets move from it by
// SetCode).
//   npx tsx deploy/ton/build-wallet-code.ts
import { writeFileSync } from 'node:fs';
import { compile } from './compile.ts';
const VERSION = 14;
const artifact = (name: string, value: object) =>
  writeFileSync(new URL(`../../artifacts/ton/${name}.json`, import.meta.url), `${JSON.stringify(value, null, 2)}\n`);

const result = await compile('welsent_wallet.tolk');
artifact(`welsent_wallet-v${VERSION}`, { contract: 'welsent_wallet', version: VERSION, codeBoc64: result.codeBoc64, codeHash: result.codeHashHex.toLowerCase() });
console.log(`welsent_wallet-v${VERSION} written, hash`, result.codeHashHex);

// The acquiring escrow and its receiver: a receiver's address is derived from the receiver code.
const escrow = await compile('welsent_escrow.tolk');
const receiver = await compile('welsent_escrow_receiver.tolk');
artifact('welsent_escrow', { contract: 'welsent_escrow', codeBoc64: escrow.codeBoc64 });
artifact('welsent_escrow_receiver', { contract: 'welsent_escrow_receiver', codeBoc64: receiver.codeBoc64, codeHash: receiver.codeHashHex.toLowerCase() });
console.log('escrow written, receiver hash', receiver.codeHashHex);
