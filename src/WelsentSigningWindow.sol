// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title WelsentSigningWindow — where a Passkey signature was made (audit/INTERNAL_REVIEW.md X-1)
/// @notice A payout to an address the wallet has never paid is accepted only with a signature made in Welsent's
/// signing window (`https://sign.welsent.com`, its own small app and deployment): a tampered cabinet page then cannot
/// get a usable signature for a payout to the attacker. The browser writes the page's origin into clientDataJSON,
/// which the Passkey signs; the WebAuthn spec fixes its serialization:
///   {"type":"webauthn.get","challenge":"<base64url>","origin":"<origin>"[,"crossOrigin":false|true,…]}
/// so the origin is exactly the field after the challenge. Accepted: that origin, closed by its quote, then `}` or
/// `,"crossOrigin":false` — never a window embedded in another page (`crossOrigin":true`).
library WelsentSigningWindow {
    /// keccak256 of the origin of `clientDataJSON` whose 32-byte challenge (43 base64url characters) starts at
    /// `challengeIndex` (`"challenge":"…` as WebAuthn verified it); `bytes32(0)` — malformed or a cross-origin frame.
    function originHash(string memory clientDataJSON, uint256 challengeIndex) internal pure returns (bytes32 hash) {
        // In assembly — the byte loops of Solidity cost ~14.5k gas (TRON energy) a call.
        assembly ("memory-safe") {
            let length := mload(clientDataJSON)
            let data := add(clientDataJSON, 0x20)
            // `"challenge":"` (13) + 43 + the closing quote, then `,"origin":"` (11).
            let cursor := add(challengeIndex, 57)
            if and(iszero(gt(challengeIndex, length)), iszero(gt(add(cursor, 11), length))) {
                if eq(shr(168, mload(add(data, cursor))), shr(168, ',"origin":"')) {
                    let start := add(cursor, 11)
                    let end := start
                    for {} and(lt(end, length), iszero(eq(byte(0, mload(add(data, end))), 0x22))) {} { end := add(end, 1) }
                    if and(gt(end, start), lt(end, length)) {
                        let after := add(end, 1)
                        // `}` or `,"crossOrigin":false` (20 bytes) after the closing quote.
                        let closed := and(lt(after, length), eq(byte(0, mload(add(data, after))), 0x7d))
                        if iszero(closed) {
                            closed := and(
                                iszero(gt(add(after, 20), length)),
                                eq(shr(96, mload(add(data, after))), shr(96, ',"crossOrigin":false'))
                            )
                        }
                        if closed { hash := keccak256(add(data, start), sub(end, start)) }
                    }
                }
            }
        }
    }
}
