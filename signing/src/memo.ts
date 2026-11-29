import { Buffer } from 'buffer';
import { concatHex, keccak256, toHex, type Hex } from 'viem';

/**
 * A payout's memo: what an exchange needs to credit a deposit — a TON comment, a Solana Memo. It is part
 * of the signature: the item's leaf becomes `keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo))` (the TON wallet from v14, the
 * Solana program's `*_mandate_memo`); an item without one keeps its leaf. The tag makes the preimage 96 bytes, so a memo
 * leaf is never a Merkle node (audit/INTERNAL_REVIEW.md R3-6). At most `MAX_MEMO_BYTES` bytes of UTF-8, printable.
 */
export const MAX_MEMO_BYTES = 120;

/** The memo as its contracts read it: UTF-8 bytes, 1 to 120 of them, no control characters (else throws). */
export function memoBytes(memo: string): Buffer {
  const bytes = Buffer.from(memo, 'utf8');
  if (bytes.length === 0 || bytes.length > MAX_MEMO_BYTES || /[\u0000-\u001f\u007f]/.test(memo)) {
    throw new Error(`A memo is 1 to ${MAX_MEMO_BYTES} bytes of printable text`);
  }
  return bytes;
}

/** `keccak256("Welsent.MandateItemMemo.v1")`: the memo leaf's domain. */
export const MEMO_TAG: Hex = '0xfc3916cd033885d7370f5cec7000678ab8a315fe2ddeeb4062e26713b740e48f';

/** The leaf of an item signed with a memo. */
export function memoLeaf(leaf: Hex, memo: string): Hex {
  return keccak256(concatHex([MEMO_TAG, leaf, keccak256(toHex(memoBytes(memo)))]));
}
