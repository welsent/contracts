import { Buffer } from 'buffer';
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { encodeAbiParameters, keccak256, parseAbiParameters, toHex, type Hex } from 'viem';

/**
 * A company's server signer: a P-256 key the Welsent SDK keeps on the company's server — Welsent
 * never sees it. It signs a mandate exactly as a Passkey does, so every contract and the executor verify it the same way:
 * `SHA-256(authenticatorData ‖ SHA-256(clientDataJSON))`, the user presence and verification flags set, the challenge
 * `mandateChallenge(root)` right after `"challenge":"` (TON rebuilds clientDataJSON from that prefix). The origin is
 * the server signer's own, never the signing window's: on chain it is a known-only signer and pays only recipients the
 * wallet has paid, whatever its clientDataJSON says.
 */

/** The `origin` a server signer writes into its clientDataJSON — not a web origin, never a signing window. */
export const SERVER_SIGNER_ORIGIN = 'welsent:server-signer';
/** What its authenticatorData starts with (the "RP id hash"): no RP checks it, it only marks the signer kind. */
export const SERVER_SIGNER_RP_ID = 'server-signer.welsent.com';
/** User present (0x01) and user verified (0x04): the contracts and the executor require both. */
const FLAGS = 0x05;

export interface ServerSignerKey {
  /** 32-byte private scalar, hex. Stays on the company's server. */
  privateKey: Hex;
  /** The public point — what the owner adds as a known-only signer. */
  publicKey: { x: Hex; y: Hex };
}

/** A mandate signature in the form a Passkey assertion has: the raw bytes (contract encodings take these)… */
export interface ServerAssertion {
  authenticatorData: Buffer;
  clientDataJSON: Buffer;
  /** DER, low S (Solana's precompile accepts only low S; the others accept both). */
  signatureDer: Buffer;
}

/** …and as Welsent's API carries an assertion (base64url fields). */
export interface ServerAssertionWire {
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

const hex32 = (value: bigint): Hex => `0x${value.toString(16).padStart(64, '0')}`;

/**
 * What a server signer signs to prove it holds its key when it is paired with a company: binds the
 * company and the key, so a signature can neither pair another key nor the same key with another company.
 */
export function serverSignerPairingChallenge(companyId: string, publicKey: { x: Hex; y: Hex }): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, string, bytes32, bytes32'), [
    keccak256(toHex('Welsent.ServerSignerPairing.v1')), companyId.toLowerCase(), publicKey.x, publicKey.y,
  ]));
}

/** The public point of a private key. */
export function serverSignerPublicKey(privateKey: Hex): { x: Hex; y: Hex } {
  const point = p256.ProjectivePoint.fromPrivateKey(Buffer.from(privateKey.slice(2), 'hex')).toAffine();
  return { x: hex32(point.x), y: hex32(point.y) };
}

/** A new server signer key (the SDK's `keygen`). */
export function generateServerSignerKey(): ServerSignerKey {
  const privateKey: Hex = `0x${Buffer.from(p256.utils.randomPrivateKey()).toString('hex')}`;
  return { privateKey, publicKey: serverSignerPublicKey(privateKey) };
}

/** Signs `challenge` (32 bytes, hex — `mandateChallenge(root)`) as the server signer. */
export function signServerAssertion(privateKey: Hex, challenge: Hex, counter = 0): ServerAssertion {
  if (!/^0x[0-9a-fA-F]{64}$/.test(challenge)) throw new Error('The challenge is 32 bytes of hex');
  const counterBytes = Buffer.alloc(4);
  counterBytes.writeUInt32BE(counter >>> 0);
  const authenticatorData = Buffer.concat([Buffer.from(sha256(Buffer.from(SERVER_SIGNER_RP_ID, 'utf8'))), Buffer.from([FLAGS]), counterBytes]);
  // Key order as a browser writes it: type, challenge, origin, crossOrigin.
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.get', challenge: Buffer.from(challenge.slice(2), 'hex').toString('base64url'), origin: SERVER_SIGNER_ORIGIN, crossOrigin: false,
  }), 'utf8');
  const digest = sha256(Buffer.concat([authenticatorData, Buffer.from(sha256(clientDataJSON))]));
  const signature = p256.sign(digest, Buffer.from(privateKey.slice(2), 'hex'), { lowS: true, prehash: false });
  return { authenticatorData, clientDataJSON, signatureDer: Buffer.from(signature.toDERRawBytes()) };
}

/** The assertion as Welsent's API takes it. */
export function serverAssertionWire(assertion: ServerAssertion): ServerAssertionWire {
  return {
    authenticatorData: assertion.authenticatorData.toString('base64url'),
    clientDataJSON: assertion.clientDataJSON.toString('base64url'),
    signature: assertion.signatureDer.toString('base64url'),
  };
}
