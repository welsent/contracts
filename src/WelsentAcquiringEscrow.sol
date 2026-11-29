// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LibClone} from "solady/utils/LibClone.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {WelsentAdmins} from "./WelsentAdmins.sol";

/// Terms of one invoice payment. Their hash is the CREATE2 salt of the payment's receiver, so the receiver address
/// commits to all of them before anything is deployed: whoever controls the operator key cannot change where a
/// release goes, raise the fee, or refund elsewhere than a bound payer address.
struct PaymentTerms {
    /// Wallet payment intent (unique per payment).
    bytes32 paymentId;
    /// The asset the invoice is paid in; `address(0)` = native coin. Only it can be released.
    address token;
    /// Release destination: the company's Welsent Wallet on this network.
    address company;
    /// Fee destination: the Welsent Treasury on this network.
    address treasury;
    /// Welsent fee cap for the whole payment, in `token` atomic units (the quoted fee).
    uint256 maxFee;
    /// Refund destination bound at payment creation (a connected payer wallet); `address(0)` = chosen at refund
    /// time by an admin's signature (a manual or exchange payment).
    address refundTo;
}

/// @title WelsentAcquiringReceiver — one payment's receiving address (SECURITY-CRITICAL)
/// @notice A minimal clone deployed by `WelsentAcquiringEscrow` only when funds leave it. It holds whatever was sent to its
/// address and moves funds only on the escrow's call.
contract WelsentAcquiringReceiver {
    error OnlyEscrow();
    error TransferFailed();

    /// The escrow that deployed the implementation; clones share this code, so the value is the same for all.
    address public immutable escrow;

    constructor() {
        escrow = msg.sender;
    }

    receive() external payable {}

    function send(address token, address to, uint256 amount) external {
        if (msg.sender != escrow) revert OnlyEscrow();
        if (token == address(0)) return SafeTransferLib.safeTransferETH(to, amount);
        // Checked by balance, not by the return value: USDT on TRON returns `false` even after moving the funds. The
        // balance must drop by exactly `amount` (a fee-on-transfer token is refused).
        uint256 before = SafeTransferLib.balanceOf(token, address(this));
        (bool success,) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!success || before < amount || SafeTransferLib.balanceOf(token, address(this)) != before - amount) revert TransferFailed();
    }
}

/// @title WelsentAcquiringEscrow — invoice payments held until AML (SECURITY-CRITICAL)
/// @notice A payer sends the invoice amount to `receiverOf(terms)` — a counterfactual address, a plain transfer from any
/// wallet or exchange. After confirmations and AML the Welsent operator either
///  - `release`s it: the whole balance of `terms.token`, the fee (≤ what is left of `terms.maxFee`) to the
///    Treasury and the rest to the company, in one transaction; or, after an AML hold and an admin decision,
///  - `refund`s any token held to `terms.refundTo` when it was bound — at once. A payment with no bound refund
///    address is refunded only with an admin's Passkey signature (`refundSigned`), at once, to the address the admin
///    chose: a leaked operator key refunds no unbound payment at all (audit/INTERNAL_REVIEW.md AE-1).
/// A refund pays its own network fee in the same call — `amount` to the payer, `fee` to `terms.treasury`, within what is
/// left of `terms.maxFee` (shared with releases) and only in the invoice token. A bound payer is still the only
/// destination of a bound payment; a leaked operator key can move at most the fee cap to Welsent's own Treasury.
/// The operator is named by an admin's signature (`setOperator`), at once. The owner or the operator itself
/// `disableOperator`s at once — no releases or refunds from then on (`operatorSince` records the change).
/// Admins are Passkeys (P-256 WebAuthn, see `WelsentAdmins`); a signed action is sent by anyone (the operator pays the
/// gas). The admin list changes `ADMIN_DELAY` after an admin or the owner proposed it, unless an admin or the owner
/// cancels it; the owner (a cold key, never on a server) is only the reserve for the day every admin key is lost.
/// The receiver is deployed by the first release or refund; Welsent pays the gas.
contract WelsentAcquiringEscrow is WelsentAdmins {
    error OnlyOperator();
    error NothingToRelease();
    error FeeAboveCap();
    error RefundDestinationBound();
    error AmountAboveBalance();
    error OnlyOwnerOrOperator();
    error FeeInOtherToken();

    event Released(bytes32 indexed paymentId, address indexed receiver, address token, uint256 toCompany, uint256 fee);
    event Refunded(bytes32 indexed paymentId, address indexed receiver, address token, address to, uint256 amount);
    event OperatorChanged(address operator);
    event OperatorDisabled(address operator);

    address public immutable implementation;
    /// First byte of the chain's CREATE2 address preimage: `0xff` on EVM networks, `0x41` on TRON.
    bytes1 public immutable create2Prefix;
    address public operator;
    /// Fee taken so far per receiver: several releases (a payment in parts) share one `maxFee`.
    mapping(address receiver => uint256) public feeTaken;
    /// When the current operator took over or the last one was disabled (0 — never an operator).
    uint256 public operatorSince;
    /// What an admin's WebAuthn challenge commits to first: an escrow's.
    bytes32 public constant ADMIN_DOMAIN = keccak256("WelsentAcquiringEscrowAdmin.v1");

    /// @param owner_ the cold reserve key (only proposes or cancels an admin list, disables the operator, and hands
    /// ownership over).
    /// @param operator_ the first operator; `address(0)` — an admin names it.
    /// @param admins_ the first admins (1..`MAX_ADMINS` Passkeys), at once.
    constructor(address owner_, address operator_, bytes1 create2Prefix_, AdminKey[] memory admins_) WelsentAdmins(owner_, admins_) {
        if (create2Prefix_ != 0xff && create2Prefix_ != 0x41) revert InvalidAddress();
        implementation = address(new WelsentAcquiringReceiver());
        create2Prefix = create2Prefix_;
        operator = operator_;
        if (operator_ != address(0)) {
            operatorSince = block.timestamp;
            emit OperatorChanged(operator_);
        }
    }

    function _adminDomain() internal pure override returns (bytes32) {
        return ADMIN_DOMAIN;
    }

    modifier onlyOperator() {
        if (msg.sender != operator) revert OnlyOperator();
        _;
    }

    /// The payment's receiving address, before or after deployment.
    function receiverOf(PaymentTerms calldata terms) public view returns (address) {
        bytes32 hash = keccak256(
            abi.encodePacked(create2Prefix, address(this), keccak256(abi.encode(terms)), LibClone.initCodeHash(implementation))
        );
        return address(uint160(uint256(hash)));
    }

    function release(PaymentTerms calldata terms, uint256 fee) external onlyOperator {
        if (terms.company == address(0) || (fee > 0 && terms.treasury == address(0))) revert InvalidAddress();
        address receiver = _receiver(terms);
        uint256 balance = _balance(terms.token, receiver);
        if (balance == 0) revert NothingToRelease();
        uint256 taken = feeTaken[receiver] + fee;
        if (fee > balance || taken > terms.maxFee) revert FeeAboveCap();
        feeTaken[receiver] = taken;
        if (fee > 0) WelsentAcquiringReceiver(payable(receiver)).send(terms.token, terms.treasury, fee);
        if (balance > fee) WelsentAcquiringReceiver(payable(receiver)).send(terms.token, terms.company, balance - fee);
        emit Released(terms.paymentId, receiver, terms.token, balance - fee, fee);
    }

    /// Any token the receiver holds (the invoice asset, or one sent by mistake) back to the bound payer — `amount` to
    /// `terms.refundTo`, the refund's network fee `fee` to the Treasury in the same call. The operator alone; an
    /// unbound payment is refunded only with an admin's signature (`refundSigned`).
    function refund(PaymentTerms calldata terms, address token, address to, uint256 amount, uint256 fee) external onlyOperator {
        if (terms.refundTo == address(0) || to != terms.refundTo) revert RefundDestinationBound();
        _refund(terms, token, to, amount, fee);
    }

    /// A refund an admin signed (`refundAction`) — at once, to the address the admin chose (a bound payment: only its
    /// payer). Anyone sends it; the signature is the authority.
    function refundSigned(
        PaymentTerms calldata terms,
        address token,
        address to,
        uint256 amount,
        uint256 fee,
        AdminSignature calldata signature
    ) external {
        if (to == address(0)) revert InvalidAddress();
        if (terms.refundTo != address(0) && to != terms.refundTo) revert RefundDestinationBound();
        _useAdminSignature(refundAction(terms, token, to, amount, fee), signature);
        _refund(terms, token, to, amount, fee);
    }

    /// What an admin signs to refund: the receiver, the token, the destination, the amount and the fee.
    function refundAction(PaymentTerms calldata terms, address token, address to, uint256 amount, uint256 fee) public view returns (bytes32) {
        return keccak256(abi.encode("REFUND", receiverOf(terms), token, to, amount, fee));
    }

    function _refund(PaymentTerms calldata terms, address token, address to, uint256 amount, uint256 fee) private {
        address receiver = _receiver(terms);
        _checkRefund(terms, receiver, token, amount, fee);
        if (fee > 0) feeTaken[receiver] += fee;
        WelsentAcquiringReceiver(payable(receiver)).send(token, to, amount);
        emit Refunded(terms.paymentId, receiver, token, to, amount);
        if (fee > 0) {
            WelsentAcquiringReceiver(payable(receiver)).send(token, terms.treasury, fee);
            emit Refunded(terms.paymentId, receiver, token, terms.treasury, fee);
        }
    }

    /// An admin names the operator — at once (`address(0)` — none). The new operator starts clean (`operatorSince`).
    function setOperator(address operator_, AdminSignature calldata signature) external {
        _useAdminSignature(keccak256(abi.encode("SET_OPERATOR", operator_)), signature);
        operator = operator_;
        operatorSince = block.timestamp;
        emit OperatorChanged(operator_);
    }

    /// The owner or the operator itself — at once: no operator until an admin names one (an admin can also disable it
    /// with `setOperator(address(0))`).
    function disableOperator() external {
        address current = operator;
        if (msg.sender != owner && (msg.sender != current || current == address(0))) revert OnlyOwnerOrOperator();
        if (current == address(0)) revert NothingPending();
        operator = address(0);
        operatorSince = block.timestamp;
        emit OperatorDisabled(current);
    }

    function _receiver(PaymentTerms calldata terms) private returns (address receiver) {
        receiver = receiverOf(terms);
        if (receiver.code.length == 0) LibClone.cloneDeterministic(implementation, keccak256(abi.encode(terms)));
    }

    /// A refund's amounts: something to the payer, and both parts within the balance; a fee only in the invoice
    /// token, to a Treasury, within what is left of the payment's fee cap.
    function _checkRefund(PaymentTerms calldata terms, address receiver, address token, uint256 amount, uint256 fee) private view {
        if (amount == 0 || amount + fee > _balance(token, receiver)) revert AmountAboveBalance();
        if (fee == 0) return;
        if (token != terms.token) revert FeeInOtherToken();
        if (terms.treasury == address(0)) revert InvalidAddress();
        if (feeTaken[receiver] + fee > terms.maxFee) revert FeeAboveCap();
    }

    function _balance(address token, address account) private view returns (uint256) {
        return token == address(0) ? account.balance : SafeTransferLib.balanceOf(token, account);
    }
}
