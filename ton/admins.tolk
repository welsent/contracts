// Admin Passkeys: a contract's admins — 1 to 8 P-256 Passkeys — sign its rare actions. The admin list changes 24 hours
// after an admin or the owner (the reserve key) announced it, unless one of them cancels it first. Shared by the escrow
// (welsent_escrow.tolk) and the executors registry (welsent_executors.tolk). Each signature commits to the contract kind
// (`domain`), the network, the contract, the admins' nonce, a deadline and the action; the nonce makes it single-use.
// No origin check applies to admin assertions.

const ERR_ADMINS_ONLY_OWNER = 511
const ERR_NOT_ADMIN = 522
const ERR_ADMIN_SIGNATURE = 523
const ERR_ADMIN_EXPIRED = 524
const ERR_INVALID_ADMINS = 525
const ERR_ADMINS_MISMATCH = 526
const ERR_OWNER_ADMINS_PENDING = 527    // the owner announced the list: no admin cancels or replaces it (R3-7)
const MAX_ADMINS = 8
const PROPOSE_ADMINS_TAG = 0x57e1ad03
const CANCEL_ADMINS_TAG = 0x57e1ad04


/// An admin's P-256 public key (a Passkey).
struct P256Key {
    x: uint256
    y: uint256
}

/// A browser's WebAuthn assertion, as the wallet's: clientDataJSON is rebuilt as the WebAuthn prefix ‖
/// base64url(challenge) ‖ `clientDataRest` (whole bytes; at most one ref continues it, with no refs of its own).
struct AdminWebAuthn {
    signature: bits512               // r ‖ s
    authenticatorData: cell          // rpIdHash ‖ flags ‖ signCount (‖ extensions)
    clientDataRest: cell
}

/// An admin's signature of one action: its key, its deadline (unix seconds), the assertion.
struct AdminSignature {
    key: P256Key
    validUntil: uint32
    webauthn: Cell<AdminWebAuthn>
}

/// What an admin's WebAuthn challenge is: the hash of this cell.
struct AdminDigest {
    domain: uint32                  // the contract kind: an escrow's 0x57e1ad01, an executors registry's 0x57e1ad11
    chainId: uint32                 // the network's global id (239 mainnet, 3 testnet; as the wallets')
    escrow: address                 // the contract the signature is for (an escrow or an executors registry)
    nonce: uint64
    validUntil: uint32
    action: uint256
}


/// The admins: their keys (by the hash of each `P256Key` cell), the next signed action's nonce, an announced list (the
/// hash of its `AdminList` cell) and when it can be applied (0 — none).
struct AdminState {
    chainId: uint32
    nonce: uint64
    keys: map<uint256, bool>
    pendingHash: uint256
    pendingReadyAt: uint32
    pendingByOwner: bool             // the announced list is the owner's: only the owner cancels or replaces it (R3-7)
}

/// A whole admin list (1..8 keys), as proposed and applied.
struct AdminList {
    keys: map<uint8, P256Key>
}

/// What an admin signs to propose or cancel a list: the tag and the list's hash.
struct AdminsAction {
    tag: uint32                     // 0x57e1ad03 propose, 0x57e1ad04 cancel
    adminsHash: uint256
}

@pure
fun p256CheckSliceSignature(data: slice, signature: slice, publicKey: slice): bool
    asm "P256_CHKSIGNS";

@pure
fun sha256Of4(a: slice, b: slice, c: slice, d: slice): uint256
    asm "4 PUSHINT" "HASHEXT_SHA256";

/// base64url without padding of 32 bytes (43 characters), as browsers write the challenge (the wallet's).
fun base64url(value: uint256): builder {
    var out = beginCell();
    var i = 0;
    while (i < 43) {
        val group = i < 42 ? (value >> (250 - 6 * i)) & 63 : (value & 15) << 2;
        val char = group < 26 ? 65 + group : group < 52 ? 71 + group : group < 62 ? group - 4 : group == 62 ? 45 : 95;
        out.storeUint(char, 8);
        i += 1;
    }
    return out;
}

/// `key` signed a WebAuthn assertion of `challenge` with user presence and verification (the wallet's verifyWebAuthn).
fun verifyWebAuthn(key: P256Key, challenge: uint256, webauthn: AdminWebAuthn) {
    val auth = webauthn.authenticatorData.beginParse();
    val flags = auth.getMiddleBits(256, 8).loadUint(8);
    assert ((flags & 5) == 5) throw ERR_ADMIN_SIGNATURE;
    // {"type":"webauthn.get","challenge":"
    val prefix = beginCell()
        .storeUint(0x7b2274797065223a22776562617574686e2e676574222c, 184)
        .storeUint(0x226368616c6c656e6765223a22, 104)
        .endCell().beginParse();
    val rest = webauthn.clientDataRest.beginParse();
    val more = rest.remainingRefsCount() > 0 ? rest.preloadRef().beginParse() : beginCell().endCell().beginParse();
    assert (((rest.remainingBitsCount() % 8) == 0) & (rest.remainingRefsCount() <= 1)
        & ((more.remainingBitsCount() % 8) == 0) & (more.remainingRefsCount() == 0)) throw ERR_ADMIN_SIGNATURE;
    val clientHash = sha256Of4(prefix, base64url(challenge).endCell().beginParse(), rest, more);
    val message = beginCell().storeSlice(auth).storeUint(clientHash, 256).endCell().beginParse();
    val compressed = beginCell().storeUint(2 + (key.y & 1), 8).storeUint(key.x, 256).endCell().beginParse();
    assert (p256CheckSliceSignature(message, webauthn.signature as slice, compressed)) throw ERR_ADMIN_SIGNATURE;
}

/// An admin's signature of `action`, used once: an admin's key (522), not expired (524), a WebAuthn assertion over the
/// `AdminDigest` hash (523); then the nonce is incremented: one nonce per contract, so a signature is valid only for the next admin action.
fun useAdminSignature(mutate admins: AdminState, domain: uint32, action: uint256, signature: AdminSignature) {
    assert (admins.keys.get(signature.key.toCell().hash()).isFound) throw ERR_NOT_ADMIN;
    assert (blockchain.now() <= signature.validUntil) throw ERR_ADMIN_EXPIRED;
    val digest = AdminDigest {
        domain, chainId: admins.chainId, escrow: contract.getAddress(), nonce: admins.nonce,
        validUntil: signature.validUntil, action,
    }.toCell().hash();
    verifyWebAuthn(signature.key, digest, signature.webauthn.load());
    admins.nonce += 1;
}

/// The keys of a list (1..MAX_ADMINS, none twice, none zero) as the admins map.
fun adminKeysOf(list: AdminList): map<uint256, bool> {
    var keys = createEmptyMap<uint256, bool>();
    var count = 0;
    var entry = list.keys.findFirst();
    while (entry.isFound) {
        val key = entry.loadValue();
        assert ((key.x != 0) | (key.y != 0)) throw ERR_INVALID_ADMINS;
        val keyHash = key.toCell().hash();
        assert (!keys.get(keyHash).isFound) throw ERR_INVALID_ADMINS;
        keys.set(keyHash, true);
        count += 1;
        entry = list.keys.iterateNext(entry);
    }
    assert ((count > 0) & (count <= MAX_ADMINS)) throw ERR_INVALID_ADMINS;
    return keys;
}

/// Who may announce or cancel a list: the owner without a signature, anyone else with an admin's signature of it (511
/// for a non-owner without one).
fun authorizeAdminsChange(mutate admins: AdminState, domain: uint32, sender: address, owner: address, tag: uint32, adminsHash: uint256, signature: Cell<AdminSignature>?) {
    if (signature == null) {
        assert (sender == owner) throw ERR_ADMINS_ONLY_OWNER;
        return;
    }
    // A stolen admin key cannot keep itself in the list: the owner's announced list is neither cancelled nor replaced by
    // an admin (audit/INTERNAL_REVIEW.md R3-7).
    assert (!((admins.pendingReadyAt != 0) & admins.pendingByOwner)) throw ERR_OWNER_ADMINS_PENDING;
    useAdminSignature(mutate admins, domain, AdminsAction { tag, adminsHash }.toCell().hash(), signature!.load());
}

