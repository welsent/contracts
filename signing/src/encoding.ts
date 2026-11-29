import { Buffer } from 'buffer';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';

/** Encodings the wallets' addresses use, for Node and the browser: SHA-256, base58 and TRON's base58check. */

/*
 * base64url (WebAuthn credential ids, challenges). Not through `Buffer`: the browser's `buffer` package does not know
 * the 'base64url' encoding ("Unknown encoding: base64url"), Node's Buffer does.
 */
export function base64urlDecode(text: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
}

export function base64urlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function sha256(data: Uint8Array | string): Buffer {
  return Buffer.from(nobleSha256(typeof data === 'string' ? Buffer.from(data, 'utf8') : data));
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_INDEX = new Map([...BASE58_ALPHABET].map((char, index) => [char, BigInt(index)]));

export function base58Encode(bytes: Uint8Array): string {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  let encoded = '';
  while (value > 0n) {
    encoded = BASE58_ALPHABET[Number(value % 58n)]! + encoded;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    encoded = `1${encoded}`;
  }
  return encoded;
}

export function base58Decode(text: string): Buffer | null {
  if (text.length === 0) return null;
  let value = 0n;
  for (const char of text) {
    const digit = BASE58_INDEX.get(char);
    if (digit === undefined) return null;
    value = value * 58n + digit;
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const char of text) {
    if (char !== '1') break;
    bytes.unshift(0);
  }
  return Buffer.from(bytes);
}

/** base58check: payload + first 4 bytes of double SHA-256 (TRON addresses). */
export function base58CheckEncode(payload: Uint8Array): string {
  const checksum = sha256(sha256(payload)).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

export function base58CheckDecode(text: string): Buffer | null {
  const decoded = base58Decode(text);
  if (!decoded || decoded.length < 5) return null;
  const payload = decoded.subarray(0, decoded.length - 4);
  const checksum = decoded.subarray(decoded.length - 4);
  return sha256(sha256(payload)).subarray(0, 4).equals(checksum) ? payload : null;
}

