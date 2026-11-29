import { Buffer } from 'buffer';
import { encodeAbiParameters, keccak256, parseAbiParameters, toHex, type Hex } from 'viem';
import { privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';

/**
 * The wallet access keys' backup on chain (contract `WelsentAccessKeyBackup`, src/WelsentAccessKeyBackup.sol). A Passkey's WebAuthn PRF secret (the same for the Passkey on every device)
 * gives two keys: AES-256-GCM for the backup, and a secp256k1 key whose address names it in the registry and signs its
 * writes. Nothing else is needed to find and read it — no Welsent server, no account id. Welsent relays the writes and
 * pays their gas; it never holds the secret.
 */

/** Where the registry lives (CREATE2: the same address on every EVM network); one network per profile. */
export const ACCESS_KEY_BACKUP_REGISTRY = {
  testnet: { network: 'base:sepolia', chainId: 84532, address: '0x23eFe72f8713c1f1236DFBf664814f293E5556B2' as Hex },
} as const;

/** The PRF input the app always asks the Passkey for: one secret per Passkey, only for this backup. */
export const ACCESS_KEY_BACKUP_PRF_SALT: Uint8Array = new Uint8Array(
  Buffer.from(keccak256(toHex('Welsent.AccessKeyBackup.prf.v1')).slice(2), 'hex'),
);

const DOMAIN = keccak256(toHex('Welsent.AccessKeyBackup.v1'));
const SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const FORMAT = 1;

export const accessKeyBackupAbi = [
  { type: 'function', name: 'store', stateMutability: 'nonpayable', inputs: [{ name: 'owner', type: 'address' }, { name: 'blob', type: 'bytes' }, { name: 'signature', type: 'bytes' }], outputs: [] },
  { type: 'function', name: 'backupOf', stateMutability: 'view', inputs: [{ name: 'owner', type: 'address' }], outputs: [{ type: 'bytes' }] },
  { type: 'function', name: 'nonces', stateMutability: 'view', inputs: [{ name: 'owner', type: 'address' }], outputs: [{ type: 'uint256' }] },
] as const;

export interface BackupKeys {
  /** The registry entry's owner (and the signer of its writes). */
  account: PrivateKeyAccount;
  encryption: CryptoKey;
}

async function hkdf(secret: Uint8Array, info: string, length: number): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey('raw', secret as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode(info) }, base, length * 8);
  return new Uint8Array(bits);
}

/** The backup's keys from the Passkey's PRF secret (32 bytes). */
export async function backupKeysOf(prfSecret: Uint8Array): Promise<BackupKeys> {
  if (prfSecret.length < 32) throw new Error('A PRF secret has 32 bytes');
  const scalar = BigInt(toHex(await hkdf(prfSecret, 'Welsent.AccessKeyBackup.signer.v1', 32))) % (SECP256K1_N - 1n) + 1n;
  const account = privateKeyToAccount(`0x${scalar.toString(16).padStart(64, '0')}`);
  const raw = await hkdf(prfSecret, 'Welsent.AccessKeyBackup.encryption.v1', 32);
  const encryption = await crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { account, encryption };
}

async function transform(data: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  return new Uint8Array(await new Response(new Blob([data as BlobPart]).stream().pipeThrough(stream)).arrayBuffer());
}

/** `plaintext` (the access keys' JSON) compressed and encrypted: format ‖ IV (12) ‖ AES-GCM ciphertext. */
export async function encryptBackup(keys: BackupKeys, plaintext: string): Promise<Hex> {
  const compressed = await transform(new TextEncoder().encode(plaintext), new CompressionStream('deflate-raw'));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, keys.encryption, compressed as BufferSource));
  const blob = new Uint8Array(1 + iv.length + sealed.length);
  blob.set([FORMAT]);
  blob.set(iv, 1);
  blob.set(sealed, 1 + iv.length);
  return toHex(blob);
}

/** The plaintext of a blob these keys wrote; throws when it is not theirs or was altered. */
export async function decryptBackup(keys: BackupKeys, blob: Hex): Promise<string> {
  const bytes = new Uint8Array(Buffer.from(blob.slice(2), 'hex'));
  if (bytes[0] !== FORMAT || bytes.length < 1 + 12 + 16) throw new Error('Not a wallet access key backup');
  const opened = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(1, 13) }, keys.encryption, bytes.subarray(13)));
  return new TextDecoder().decode(await transform(opened, new DecompressionStream('deflate-raw')));
}

/** `AccessKeyBackup.digestOf`: what the owner signs (EIP-191) to store `blob` as its write `nonce`. */
export function backupDigest(input: { chainId: number; registry: Hex; owner: Hex; nonce: bigint; blob: Hex }): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters('bytes32, uint256, address, address, uint256, bytes32'), [
    DOMAIN, BigInt(input.chainId), input.registry, input.owner, input.nonce, keccak256(input.blob),
  ]));
}

/** The owner's signature of a write, as `store` takes it. */
export function signBackupWrite(keys: BackupKeys, input: { chainId: number; registry: Hex; nonce: bigint; blob: Hex }): Promise<Hex> {
  return keys.account.signMessage({ message: { raw: backupDigest({ ...input, owner: keys.account.address }) } });
}
