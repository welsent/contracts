import { Buffer } from 'buffer';
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { Hex } from 'viem';
import { base64urlEncode } from './encoding.js';
import { p256RS, type MandateWebAuthn } from './mandate.js';

/**
 * Checks a Passkey's (or a server signer's) assertion off chain by the contracts' rules, for what is verified before any
 * transaction: a merchant's template (`merchant-escrow`), a refund signature before the operator sends it.
 */

export interface P256Key { x: Hex; y: Hex }

const PREFIX = '{"type":"webauthn.get","challenge":"';
const CHALLENGE_LENGTH = 43;
const USER_PRESENT_AND_VERIFIED = 0x05;

const bytes = (hex: Hex) => Buffer.from(hex.slice(2), 'hex');

/**
 * The page the signature was made on, by the rule of `WelsentSigningWindow`: the field right after the challenge, closed by
 * `}` or `,"crossOrigin":false`; null — malformed or made in a frame of another site.
 */
export function assertionOrigin(clientDataJSON: string): string | null {
  const rest = clientDataJSON.slice(PREFIX.length + CHALLENGE_LENGTH);
  const found = /^","origin":"([^"]+)"(?:\}|,"crossOrigin":false)/.exec(rest);
  return clientDataJSON.startsWith(PREFIX) && found ? found[1]! : null;
}

/**
 * True — `key` signed `challenge` with the user verified. `origins` — the signature must also come from one of these pages
 * (Welsent's signing window); absent — from anywhere (a server signer has no page).
 */
export function verifyAssertion(input: { challenge: Hex; key: P256Key; webAuthn: MandateWebAuthn; origins?: readonly string[] }): boolean {
  const { challenge, key, webAuthn } = input;
  if (!/^0x[0-9a-fA-F]{64}$/.test(challenge)) return false;
  const json = webAuthn.clientDataJSON;
  // The TON contracts rebuild the start of clientDataJSON, so the challenge stands only there.
  if (!json.startsWith(`${PREFIX}${base64urlEncode(bytes(challenge))}"`)) return false;
  if (input.origins) {
    const origin = assertionOrigin(json);
    if (origin === null || !input.origins.includes(origin)) return false;
  }
  const authenticatorData = bytes(webAuthn.authenticatorData);
  if (authenticatorData.length <= 32 || (authenticatorData[32]! & USER_PRESENT_AND_VERIFIED) !== USER_PRESENT_AND_VERIFIED) return false;
  try {
    const { r, s } = p256RS(webAuthn.signatureDer);
    const message = sha256(Buffer.concat([authenticatorData, Buffer.from(sha256(Buffer.from(json, 'utf8')))]));
    return p256.verify(Buffer.concat([bytes(r), bytes(s)]), message, Buffer.concat([Buffer.from([4]), bytes(key.x), bytes(key.y)]), { prehash: false });
  } catch {
    return false; // Not a DER signature, not a point of the curve.
  }
}
