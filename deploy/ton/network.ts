// The network a TON deploy script runs on and the profile it deploys, from one switch (as deploy/tron/network.mjs,
// audit/INTERNAL_REVIEW.md R3-13): WELSENT_MAINNET=true — TON mainnet (toncenter.com, global id −239, addresses without
// the testnet flag), otherwise the testnet. The endpoint is never set apart from the profile.
//
// The paying wallet: TON_DEPLOYER_MNEMONIC (24 words) — required on mainnet; on the testnet, without it, the wallet of
// keys/spike.json (a JSON array of words), as before (2026-11-24).
import { readFileSync } from 'node:fs';
import type { Address } from '@ton/core';
import { TonClient } from '@ton/ton';

export const MAINNET = process.env.WELSENT_MAINNET === 'true';
/** W5's network id: the wallet's address depends on it — a testnet one on mainnet would be another wallet. */
export const NETWORK_GLOBAL_ID = MAINNET ? -239 : -3;

export function tonClient(): TonClient {
  console.log(`TON ${MAINNET ? 'mainnet' : 'testnet'}, the ${MAINNET ? 'mainnet' : 'testnet'} profile`);
  const endpoint = MAINNET ? 'https://toncenter.com/api/v2/jsonRPC' : 'https://testnet.toncenter.com/api/v2/jsonRPC';
  // WALLET__TONCENTER_API_KEY, or TONCENTER_API_KEY (Wallet's environment under scripts/env/run.mjs WALLET).
  const apiKey = (process.env.WALLET__TONCENTER_API_KEY || process.env.TONCENTER_API_KEY || '').trim();
  return new TonClient({ endpoint, ...(apiKey ? { apiKey } : {}) });
}

/** An address as the network shows it: user-friendly, non-bounceable unless asked, with the testnet flag only there. */
export function friendly(address: Address, bounceable = false): string {
  return address.toString({ testOnly: !MAINNET, bounceable });
}

export function deployerMnemonic(): string[] {
  const words = process.env.TON_DEPLOYER_MNEMONIC?.trim();
  if (words) return words.split(/\s+/);
  if (MAINNET) throw new Error('TON_DEPLOYER_MNEMONIC is required on mainnet (the testnet spike wallet never pays there)');
  return JSON.parse(readFileSync(new URL('./keys/spike.json', import.meta.url), 'utf8')) as string[];
}
