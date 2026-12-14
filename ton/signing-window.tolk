// Where a Passkey signature was made, for merchant_escrow_receiver.tolk: Welsent's signing window (the same check as in
// welsent_wallet.tolk). The WebAuthn spec fixes the serialization, so the origin is exactly the field after the challenge.
import "admins"
import "merchant-escrow-types"

/// The next byte of `first`, then of `second` (clientDataRest and its continuation); -1 — none left.
fun takeByte(mutate first: slice, mutate second: slice): int {
    if (first.remainingBitsCount() >= 8) {
        return first.loadUint(8);
    }
    if (second.remainingBitsCount() >= 8) {
        return second.loadUint(8);
    }
    return -1;
}

/// Whether the bytes of `first` ‖ `second` start with `expected` (consumed as they match).
fun startsWith(mutate first: slice, mutate second: slice, expected: slice): bool {
    var want = expected;
    while (want.remainingBitsCount() >= 8) {
        if (takeByte(mutate first, mutate second) != want.loadUint(8)) {
            return false;
        }
    }
    return true;
}

/// Right after the challenge `","origin":"<origin>"`, then `}` or `,"crossOrigin":false`.
fun afterChallengeIs(webauthn: AdminWebAuthn, origin: slice): bool {
    var rest = webauthn.clientDataRest.beginParse();
    var more = rest.remainingRefsCount() > 0 ? rest.preloadRef().beginParse() : beginCell().endCell().beginParse();
    val field = beginCell().storeUint(0x222c226f726967696e223a22, 96).storeSlice(origin).storeUint(0x22, 8).endCell().beginParse();
    if (!startsWith(mutate rest, mutate more, field)) {
        return false;
    }
    var restB = rest;
    var moreB = more;
    return startsWith(mutate rest, mutate more, beginCell().storeUint(0x7d, 8).endCell().beginParse())
        | startsWith(mutate restB, mutate moreB, beginCell().storeUint(0x2c2263726f73734f726967696e223a66616c7365, 160).endCell().beginParse());
}

/// https://sign.welsent.com; on the testnet also the staging and local windows.
fun signedInWindow(chainId: uint32, webauthn: AdminWebAuthn): bool {
    if (afterChallengeIs(webauthn, beginCell().storeUint(0x68747470733a2f2f7369676e2e77656c73656e742e636f6d, 192).endCell().beginParse())) {
        return true;
    }
    if ((chainId == 239) | !onTestnet()) {
        return false;
    }
    return afterChallengeIs(webauthn, beginCell().storeUint(0x68747470733a2f2f7369676e2e77656c73656e742e646576, 192).endCell().beginParse())   // https://sign.welsent.dev
        | afterChallengeIs(webauthn, beginCell().storeUint(0x687474703a2f2f6c6f63616c686f73743a35313930, 168).endCell().beginParse());          // http://localhost:5190
}
