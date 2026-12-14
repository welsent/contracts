tolk 1.4.2

// The code every receiver of merchant_escrow.tolk is born with (SECURITY-CRITICAL): the receiver's address is made of it,
// so it never changes. It only takes the real code (merchant_escrow_receiver.tolk) from the escrow; everything else the
// escrow sends is refused until then, and TON is accepted.
import "admins"
import "merchant-escrow-types"

fun onInternalMessage(in: InMessage) {
    if (in.body.remainingBitsCount() < 32) {
        return;
    }
    var storage = ReceiverStorage.fromCell(contract.getData());
    if (in.senderAddress != storage.escrow) {
        return;
    }
    val msg = ReceiverUpgrade.fromSlice(in.body);
    storage.version = msg.version;
    contract.setData(storage.toCell());
    contract.setCodePostponed(msg.code);
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: msg.excessesTo }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE + SEND_MODE_IGNORE_ERRORS);
}
