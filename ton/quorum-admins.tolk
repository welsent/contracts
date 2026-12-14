// Admin Passkeys with a threshold, for merchant_escrow.tolk (SECURITY-CRITICAL): an action is signed by `threshold`
// different admins over one nonce (each signature as in admins.tolk: the contract kind, the network, the contract, the
// nonce, a deadline, the action). The list (1..8 keys and the threshold, replaced whole) changes 24 hours after the admins
// announced it, or as long as an upgrade waits after the owner did: otherwise a stolen owner key would replace the admins
// who can cancel its upgrade. A new list starts a new nonce: what was signed under the earlier list is void.
import "admins"

const ERR_SIGNATURE_COUNT = 529
const ERR_SAME_ADMIN_TWICE = 530

struct QuorumState {
    chainId: uint32
    nonce: uint64
    threshold: uint8
    keys: map<uint256, bool>         // by the hash of each `P256Key` cell
    pendingHash: uint256             // the hash of the announced `QuorumList` cell
    pendingReadyAt: uint32           // 0 — none
    pendingByOwner: bool             // only the owner cancels or replaces it
}

struct QuorumList {
    threshold: uint8
    list: Cell<AdminList>
}

/// Several admins' signatures of one action.
struct QuorumSignatures {
    signature: Cell<AdminSignature>
    next: Cell<QuorumSignatures>?
}

/// Exactly `threshold` different admins' signatures of `action` over the current nonce, used once.
fun useQuorum(mutate admins: QuorumState, domain: uint32, action: uint256, signatures: Cell<QuorumSignatures>) {
    var used = createEmptyMap<uint256, bool>();
    var count = 0;
    var next: Cell<QuorumSignatures>? = signatures;
    while (next != null) {
        assert (count < admins.threshold) throw ERR_SIGNATURE_COUNT;
        val item = next!.load();
        val signature = item.signature.load();
        val keyHash = signature.key.toCell().hash();
        assert (admins.keys.get(keyHash).isFound) throw ERR_NOT_ADMIN;
        assert (used.addIfNotExists(keyHash, true)) throw ERR_SAME_ADMIN_TWICE;
        assert (blockchain.now() <= signature.validUntil) throw ERR_ADMIN_EXPIRED;
        val digest = AdminDigest {
            domain, chainId: admins.chainId, escrow: contract.getAddress(), nonce: admins.nonce,
            validUntil: signature.validUntil, action,
        }.toCell().hash();
        verifyWebAuthn(signature.key, digest, signature.webauthn.load());
        count += 1;
        next = item.next;
    }
    assert (count == admins.threshold) throw ERR_SIGNATURE_COUNT;
    admins.nonce += 1;
}

/// The keys of a list as the admins map, its threshold checked: 1..the number of keys. No `x` twice: a signature is
/// checked by `x` and the parity of `y`, so one Passkey would take two places.
fun quorumKeysOf(quorum: QuorumList): map<uint256, bool> {
    val list = quorum.list.load();
    val keys = adminKeysOf(list);
    var holders = createEmptyMap<uint256, bool>();
    var count = 0;
    var entry = list.keys.findFirst();
    while (entry.isFound) {
        assert (holders.addIfNotExists(entry.loadValue().x, true)) throw ERR_INVALID_ADMINS;
        count += 1;
        entry = list.keys.iterateNext(entry);
    }
    assert ((quorum.threshold > 0) & (quorum.threshold <= count)) throw ERR_INVALID_ADMINS;
    return keys;
}
