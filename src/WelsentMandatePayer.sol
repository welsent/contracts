// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title WelsentMandatePayer — pays a validated set of mandate items for a Kernel account (SECURITY-CRITICAL)
/// @notice `WelsentMandateValidator` validates every item of a UserOperation and its
/// Passkey signature once; the operation's only call is the account's DELEGATECALL of `payItems` here, so the transfers
/// run as the account. Each item: its payout, then its fee leg to the treasury; an item the account cannot pay now (short
/// of funds, a transfer that fails or moves other than the amount) is skipped with `MandateItemSkipped` — emitted by the
/// account — and the others are paid. A skipped item stays used (it was marked in validation): paying it takes a new
/// signature. Stateless — no storage is read or written in the account's context — and only through DELEGATECALL.
/// The fee cap is checked here, where it may read other contracts: an item's fee leg is at most a twentieth of it plus
/// its token's allowance — what `WelsentAllowances` sets (Welsent's cold key, a public delay), never more than ten whole
/// tokens (by the token's own `decimals`) or, for the native coin, this network's fixed maximum (`nativeMax`, set at
/// deployment per chain). An item above it is skipped (`SKIP_INVALID_FEE`): its validation
/// let it through with a coarse bound only (ERC-7562 keeps validation off the allowances and the token).
/// An item that forgets its recipient (`token` = `FORGET_TOKEN`) moves nothing; an item with a zero
/// amount (it only made its recipient known, in validation) sends nothing to the recipient, only its fee leg.
contract WelsentMandatePayer {
    /// The same reason codes as the TRON wallet's `executeMandates`.
    uint8 public constant SKIP_INVALID_FEE = 5;
    uint8 public constant SKIP_INSUFFICIENT_FUNDS = 8;
    /// The fee leg is at most amount / FEE_CAP_DIVISOR (5%) plus the token's allowance.
    uint256 public constant FEE_CAP_DIVISOR = 20;
    /// A token's allowance is at most this many whole tokens.
    uint256 public constant MAX_ALLOWANCE_TOKENS = 10;
    uint8 public constant SKIP_TRANSFER_FAILED = 9;
    /// Bytes of an item in `items`: token 20 | recipient 20 | amount 16 | feeAmount 16 | validUntil 6 | itemId 32.
    uint256 public constant PACKED_ITEM = 110;
    /// `WelsentMandateValidator.FORGET_TOKEN` — an item that only forgets its recipient (validated with nothing to move).
    address public constant FORGET_TOKEN = address(1);
    /// The gas a payout's transfer may use — the native coin's call (a contract recipient's `receive`) and a token's
    /// `transfer`: a recipient or token that burns it fails its own item, not the batch (audit/INTERNAL_REVIEW.md R3-14).
    uint256 public constant NATIVE_SEND_GAS = 100_000;
    uint256 public constant TOKEN_SEND_GAS = 300_000;

    address private immutable self = address(this);
    /// The allowances (`WelsentAllowances`) and, per chain, the native coin's maximum allowance: two entries a word, each
    /// `chainId (32 bits) ‖ amount (96 bits)` — up to 24 chains; a chain not listed — none.
    address public immutable allowances;
    uint256 internal immutable natives0;
    uint256 internal immutable natives1;
    uint256 internal immutable natives2;
    uint256 internal immutable natives3;
    uint256 internal immutable natives4;
    uint256 internal immutable natives5;
    uint256 internal immutable natives6;
    uint256 internal immutable natives7;
    uint256 internal immutable natives8;
    uint256 internal immutable natives9;
    uint256 internal immutable natives10;
    uint256 internal immutable natives11;

    error NativeMaxes();

    /// @param nativeMaxes per chain `chainId << 96 | max` (wei), at most 24.
    constructor(address allowances_, uint256[] memory nativeMaxes) {
        if (nativeMaxes.length > 24) revert NativeMaxes();
        uint256[24] memory entries;
        for (uint256 i = 0; i < nativeMaxes.length; i++) {
            if (nativeMaxes[i] >> 128 != 0) revert NativeMaxes();
            entries[i] = nativeMaxes[i];
        }
        allowances = allowances_;
        (natives0, natives1, natives2, natives3) = (entries[0] << 128 | entries[1], entries[2] << 128 | entries[3], entries[4] << 128 | entries[5], entries[6] << 128 | entries[7]);
        (natives4, natives5, natives6, natives7) = (entries[8] << 128 | entries[9], entries[10] << 128 | entries[11], entries[12] << 128 | entries[13], entries[14] << 128 | entries[15]);
        (natives8, natives9, natives10, natives11) = (entries[16] << 128 | entries[17], entries[18] << 128 | entries[19], entries[20] << 128 | entries[21], entries[22] << 128 | entries[23]);
    }

    event MandateItemSkipped(bytes32 indexed itemId, uint8 reason);
    /// The payout went, its fee leg did not (a token refusing the treasury): the fee is owed.
    event MandateFeeNotSent(bytes32 indexed itemId);

    error OnlyDelegateCall();

    /// `items`: a count byte, then each item packed. Run by the account (DELEGATECALL) only.
    function payItems(address treasury, bytes calldata items) external {
        if (address(this) == self) revert OnlyDelegateCall();
        uint256 count = uint8(items[0]);
        for (uint256 i = 0; i < count; i++) {
            uint256 at = 1 + i * PACKED_ITEM;
            address token = address(bytes20(items[at:at + 20]));
            address recipient = address(bytes20(items[at + 20:at + 40]));
            uint256 amount = uint128(bytes16(items[at + 40:at + 56]));
            uint256 feeAmount = uint128(bytes16(items[at + 56:at + 72]));
            bytes32 itemId = bytes32(items[at + 78:at + 110]);
            // A forget, or an add without a fee — nothing to move (validation did all of it).
            if (token == FORGET_TOKEN || amount | feeAmount == 0) continue;
            if (feeAmount != 0 && feeAmount > amount / FEE_CAP_DIVISOR + allowanceOf(token)) {
                emit MandateItemSkipped(itemId, SKIP_INVALID_FEE);
                continue;
            }
            (bool read, uint256 balance) = _balance(token);
            if (!read) {
                emit MandateItemSkipped(itemId, SKIP_TRANSFER_FAILED);
            } else if (balance < amount + feeAmount) {
                emit MandateItemSkipped(itemId, SKIP_INSUFFICIENT_FUNDS);
            } else if (amount != 0 && !_send(token, recipient, amount, balance)) { // an add sends only its fee
                emit MandateItemSkipped(itemId, SKIP_TRANSFER_FAILED);
            } else if (feeAmount != 0 && !_send(token, treasury, feeAmount, balance - amount)) {
                emit MandateFeeNotSent(itemId);
            }
        }
    }

    /// What an item's fee may be above a twentieth of it, in `token` (`address(0)` — the native coin): the allowance
    /// set in `WelsentAllowances`, at most ten whole tokens / this chain's native maximum.
    function allowanceOf(address token) public view returns (uint256) {
        uint256 set;
        if (allowances != address(0)) {
            (bool ok, uint256 word) = _readWord(allowances, abi.encodeWithSignature("allowanceOf(address)", token));
            if (ok) set = word;
        }
        uint256 max = token == address(0) ? nativeMax() : _tokenMax(token);
        return set < max ? set : max;
    }

    /// This chain's maximum allowance of the native coin (0 — not listed).
    function nativeMax() public view returns (uint256) {
        uint256[12] memory words = [natives0, natives1, natives2, natives3, natives4, natives5, natives6, natives7, natives8, natives9, natives10, natives11];
        for (uint256 i = 0; i < 12; i++) {
            uint256 word = words[i];
            if (word == 0) break;
            uint256 first = word >> 128;
            if (first >> 96 == block.chainid) return uint96(first);
            uint256 second = uint128(word);
            if (second == 0) break;
            if (second >> 96 == block.chainid) return uint96(second);
        }
        return 0;
    }

    /// Ten whole tokens by the token's own `decimals` (none readable, or absurd — 0).
    function _tokenMax(address token) internal view returns (uint256) {
        (bool ok, uint256 decimals) = _readWord(token, abi.encodeWithSelector(0x313ce567));
        if (!ok || decimals > 36) return 0;
        return MAX_ALLOWANCE_TOKENS * 10 ** decimals;
    }

    /// A view call's first word, with `TOKEN_SEND_GAS` and at most one word copied: a token whose `decimals()` burns gas
    /// or returns a megabyte fails only its own item's fee check, not the batch (audit/INTERNAL_REVIEW.md R3-19).
    function _readWord(address target, bytes memory data) internal view returns (bool ok, uint256 word) {
        assembly {
            let success := staticcall(TOKEN_SEND_GAS, target, add(data, 0x20), mload(data), 0, 32)
            ok := and(success, gt(returndatasize(), 31))
            word := mul(mload(0), ok)
        }
    }

    function _balance(address token) internal view returns (bool read, uint256 held) {
        if (token == address(0)) return (true, address(this).balance);
        // As `_send`: a gas cap and at most one word copied (R3-14).
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x70a08231))
            mstore(add(ptr, 4), address())
            let success := staticcall(TOKEN_SEND_GAS, token, ptr, 36, ptr, 32)
            read := and(success, gt(returndatasize(), 31))
            held := mul(mload(ptr), read)
        }
    }

    /// Whether exactly `amount` left the account (`balance` before). Each call has a gas cap and copies no more than 32
    /// bytes of return data, and a token's answer is read as is — none, or a word equal to 1 — so a hostile recipient
    /// or token fails only its own item (R3-14: unbounded gas, a huge return or a non-bool word reverted the batch, and
    /// its other items stayed used unpaid).
    function _send(address token, address to, uint256 amount, uint256 balance) internal returns (bool) {
        if (token == address(0)) {
            bool sent;
            assembly {
                sent := call(NATIVE_SEND_GAS, to, amount, 0, 0, 0, 0)
            }
            return sent;
        }
        bool ok;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0xa9059cbb))
            mstore(add(ptr, 4), to)
            mstore(add(ptr, 36), amount)
            ok := call(TOKEN_SEND_GAS, token, 0, ptr, 68, ptr, 32)
            if ok {
                switch returndatasize()
                case 0 {}
                default { ok := and(gt(returndatasize(), 31), eq(mload(ptr), 1)) }
            }
        }
        if (!ok) return false;
        (bool read, uint256 after_) = _balance(token);
        return read && after_ == balance - amount;
    }
}
