// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LibClone} from "solady/utils/LibClone.sol";
import {ReentrancyGuard} from "solady/utils/ReentrancyGuard.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentQuorumAdmins} from "./WelsentQuorumAdmins.sol";
import {WelsentSigningWindow} from "./WelsentSigningWindow.sol";

/// What a merchant signs once per network and token: where every release of their receivers goes, and at most at what
/// price. The same for all receivers of the merchant.
struct Template {
    /// 1.
    uint8 version;
    /// 0 BATCH — one receiver for many payments; 1 INSTANT — one receiver per payment.
    uint8 mode;
    /// The token whose releases are shared; `address(0)` — the native coin. Any other token goes whole to the merchant.
    address token;
    address merchant;
    /// Who signs refunds: `keccak256(abi.encode(uint8 scheme, bytes key))`; 0 — nobody.
    bytes32 authority;
    address treasury;
    /// Cap of Welsent's fee.
    uint16 welsentBps;
    /// `address(0)` — no platform.
    address platform;
    /// Exactly this share of every release.
    uint16 platformBps;
    /// Cap of the gas surcharge of one release, in token units.
    uint128 maxGasPerRelease;
    /// Cap of the network fee kept from one refund, in token units.
    uint128 maxGasPerRefund;
    /// Seconds from a notice to the release by anyone.
    uint32 holdPeriod;
    /// 0; a later version may put the hash of an extension here.
    bytes32 ext;
}

struct Terms {
    Template template;
    /// BATCH — the receiver's number; INSTANT — the payment id.
    bytes32 index;
    /// INSTANT only: the payer, when known; `address(0)` — not.
    address refundTo;
}

/// A key and its signature. Scheme 1 — a P-256 Passkey: `key = abi.encode(bytes32 x, bytes32 y)`,
/// `signature = abi.encode(WebAuthn.WebAuthnAuth)`.
struct KeySignature {
    uint8 scheme;
    bytes key;
    bytes signature;
}

/// Who allowed a refund: the template's authority itself (`certifiedUntil` = 0, `authority` empty), or another key —
/// `signer` — with the authority's certificate valid until `certifiedUntil`.
struct RefundProof {
    KeySignature signer;
    uint48 certifiedUntil;
    KeySignature authority;
}

/// @title WelsentEscrowReceiver — the address payers send to (SECURITY-CRITICAL)
/// @notice A minimal clone deployed by `WelsentEscrow` when funds first leave it. It moves funds only on the escrow's
/// call and has no rules of its own; it is never replaced, because every receiver address depends on it.
contract WelsentEscrowReceiver {
    error OnlyEscrow();
    error MovedAnotherAmount();

    /// Gas a native transfer may spend at the recipient.
    uint256 internal constant NATIVE_GAS = 100_000;

    /// The escrow that deployed the implementation; clones share this code, so the value is the same for all.
    address public immutable escrow;

    constructor() {
        escrow = msg.sender;
    }

    receive() external payable {}

    /// Sends `amount`; false — nothing moved (the recipient or the token refused). Checked by balance, not by the return
    /// value: USDT on TRON returns `false` even after moving the funds.
    function send(address token, address to, uint256 amount) external returns (bool) {
        if (msg.sender != escrow) revert OnlyEscrow();
        if (token == address(0)) return SafeTransferLib.trySafeTransferETH(to, amount, NATIVE_GAS);
        uint256 before = SafeTransferLib.balanceOf(token, address(this));
        (bool success,) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        uint256 left = SafeTransferLib.balanceOf(token, address(this));
        if (!success || left == before) return false;
        if (before < amount || left != before - amount) revert MovedAnotherAmount();
        return true;
    }
}

/// @title WelsentEscrow — payments held until AML, paid out only to the recipients of their terms (SECURITY-CRITICAL)
/// @notice A buyer sends money to `receiverOf(terms)` — a counterfactual address, a plain transfer from any wallet or
/// exchange. It leaves the receiver only
///  - by `release` — Welsent's operator, after AML: the platform's share, Welsent's fee and gas surcharge within the caps
///    of the terms, the rest to the merchant;
///  - by `refundPayer` — the operator, to the payer bound in the terms, less the network fee within the caps of the terms;
///  - by `refundSigned` — to an address, for an amount and less a network fee the merchant's key signed, sent by the operator;
///  - by `releaseNoticed` — anyone, `holdPeriod` after a notice (`giveNotice`, also anyone), as much as had arrived by then;
///  - by `releaseFrozen` — the admins, what they froze, only to the merchant.
/// No key of Welsent chooses another destination. The contract cannot know when money arrived nor which payment is which,
/// so a notice records a running total: everything that has ever arrived at the receiver (`out` + what is free now).
/// Behind an ERC-1967 proxy (`WelsentEscrowProxy`); an upgrade is announced by the owner `UPGRADE_DELAY` ahead, and the
/// owner or the admins may cancel it. Only for networks whose native coin is not also an ERC-20 token: one balance under
/// two token addresses would be counted twice.
contract WelsentEscrow is WelsentQuorumAdmins, ReentrancyGuard {
    error AlreadyInitialized();
    error InvalidConfig();
    error InvalidTerms();
    error InvalidShares();
    error InvalidHoldPeriod();
    error InvalidRefundAddress();
    error OnlyOperator();
    error OnlyOwnerOrOperator();
    error UnexpectedSequence(uint256 seq);
    error InvalidAmount(uint256 available);
    error AmountTooLarge();
    error FeeAboveCap();
    error GasSurchargeAboveCap();
    error RefundGasAboveCap();
    error FeeInOtherToken();
    error TransferRefused(address to);
    error NotEnoughGas();
    error NothingToNotice();
    error NoticeNotDue(uint256 readyAt);
    error NoticeUsedUp();
    error NothingOwed();
    error NoBoundPayer();
    error RefundExpired();
    error RefundAlreadyUsed();
    error NotTheAuthority();
    error CertificateExpired();
    error CertificateTooLong();
    error NotFromSigningWindow();
    error UnknownScheme(uint8 scheme);
    error InvalidRefundSignature();
    error UpgradePending(uint256 readyAt);
    error NotAnEscrow();
    error CodeMismatch();
    error MigrationMismatch();
    error MigrationFailed();
    error ReceiverImplementationChanged();

    /// One release with its whole breakdown; `seq` — the receiver's movement number in this token. A part in `Owed` is
    /// counted here and paid later.
    event Released(
        address indexed receiver, bytes32 indexed index, address token, uint256 seq,
        uint256 toMerchant, uint256 toPlatform, uint256 welsentFee, uint256 gasSurcharge, bool byNotice
    );
    /// `toPayer` + `gas` left the receiver; `gas` — the network fee, to the treasury. `refundId` is 0 for the bound payer.
    event Refunded(
        address indexed receiver, bytes32 indexed index, address token, uint256 seq,
        address to, uint256 toPayer, uint256 gas, bytes32 refundId
    );
    event NoticeGiven(address indexed receiver, bytes32 indexed index, address token, uint256 bucket, uint256 amount, uint256 readyAt, address by);
    event Owed(address indexed receiver, address token, address indexed recipient, uint256 amount);
    event OwedPaid(address indexed receiver, address token, address indexed recipient, uint256 amount);
    event Frozen(address indexed receiver, bytes32 indexed index, address token, uint256 amount, bytes32 reasonHash);
    event FrozenReleased(address indexed receiver, bytes32 indexed index, address token, uint256 amount, bytes32 reasonHash);
    event OperatorChanged(address operator);
    event OperatorDisabled(address operator);
    event UpgradeProposed(address implementation, bytes32 codeHash, bytes32 migrationHash, uint256 readyAt);
    event UpgradeCancelled(address implementation);
    event Upgraded(address indexed implementation);

    uint256 internal constant BPS = 10_000;
    uint256 public constant MAX_WELSENT_BPS = 200;
    uint256 public constant MAX_PLATFORM_BPS = 5_000;
    /// The gas surcharge is at most this share of the released amount, besides `maxGasPerRelease`; the network fee of a
    /// refund — of the refunded amount, besides `maxGasPerRefund`.
    uint256 public constant MAX_GAS_BPS = 2_000;
    uint256 public constant MAX_HOLD = 7 days;
    uint256 public constant MAX_CERTIFICATE = 365 days;
    /// A due upgrade can be applied for this long.
    uint256 public constant UPGRADE_WINDOW = 7 days;
    uint8 public constant SCHEME_P256 = 1;
    bytes32 public constant ADMIN_DOMAIN = keccak256("WelsentEscrowAdmin.v1");
    bytes32 public constant REFUND_TYPE = keccak256("Welsent.EscrowRefund.v2");
    bytes32 public constant CERTIFICATE_TYPE = keccak256("Welsent.EscrowDelegate.v1");
    /// keccak256("eip1967.proxy.implementation") - 1
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    /// First byte of the chain's CREATE2 address preimage: `0xff` on EVM networks, `0x41` on TRON.
    bytes1 public immutable create2Prefix;
    uint256 public immutable MIN_HOLD;
    /// Notices are counted per this many seconds.
    uint256 public immutable BUCKET;
    uint256 public immutable UPGRADE_DELAY;
    bytes32 internal immutable ORIGIN_0;
    bytes32 internal immutable ORIGIN_1;
    bytes32 internal immutable ORIGIN_2;

    /// One token at one receiver.
    struct Account {
        /// Everything that has left or was frozen or owed, ever.
        uint112 out;
        uint112 frozen;
        uint32 seq;
        uint256 owedTotal;
        mapping(address recipient => uint256) owed;
        mapping(uint256 bucket => uint256) notices;
    }

    struct Split {
        address receiver;
        address token;
        uint256 amount;
        uint256 welsentFee;
        uint256 gasSurcharge;
        bool byNotice;
    }

    struct Refund {
        address receiver;
        address token;
        address to;
        uint256 amount;
        uint256 gas;
        bytes32 id;
    }

    /// What receivers are clones of. Set once: no upgrade may change it, every receiver address depends on it.
    address public receiverImplementation;
    address public operator;
    /// When the current operator took over or the last one was disabled (0 — never an operator).
    uint256 public operatorSince;
    mapping(address receiver => mapping(address token => Account)) internal accounts;
    mapping(bytes32 digest => bool) public refundUsed;
    address public pendingImplementation;
    bytes32 public pendingCodeHash;
    /// keccak256 of the migration call of the announced upgrade; 0 — none.
    bytes32 public pendingMigrationHash;
    /// 0 — no announced upgrade.
    uint256 public upgradeReadyAt;

    /// @param origins the signing window's origins (1..3) a refund or certificate signature must come from.
    constructor(bytes1 create2Prefix_, uint256 minHold, uint256 bucket, uint256 upgradeDelay, string[] memory origins) {
        if (create2Prefix_ != 0xff && create2Prefix_ != 0x41) revert InvalidConfig();
        if (minHold == 0 || minHold > MAX_HOLD || bucket == 0 || upgradeDelay == 0) revert InvalidConfig();
        if (origins.length == 0 || origins.length > 3) revert InvalidConfig();
        create2Prefix = create2Prefix_;
        MIN_HOLD = minHold;
        BUCKET = bucket;
        UPGRADE_DELAY = upgradeDelay;
        ORIGIN_0 = keccak256(bytes(origins[0]));
        ORIGIN_1 = origins.length > 1 ? keccak256(bytes(origins[1])) : bytes32(0);
        ORIGIN_2 = origins.length > 2 ? keccak256(bytes(origins[2])) : bytes32(0);
        // The implementation is never an escrow itself: nobody initializes it.
        receiverImplementation = address(0xdead);
    }

    /// Called by the proxy's constructor.
    /// @param owner_ the cold key: upgrades, the reserve for lost admin keys, disabling the operator.
    /// @param operator_ the first operator; `address(0)` — the admins name it.
    function initialize(address owner_, address operator_, AdminKey[] calldata admins_, uint256 threshold) external {
        if (receiverImplementation != address(0)) revert AlreadyInitialized();
        receiverImplementation = address(new WelsentEscrowReceiver());
        _initializeAdmins(owner_, admins_, threshold);
        if (operator_ != address(0)) _setOperator(operator_);
    }

    function _adminDomain() internal pure override returns (bytes32) {
        return ADMIN_DOMAIN;
    }

    /// As long as an upgrade: the admins can cancel a stolen owner key's upgrade all that time.
    function _ownerAdminsDelay() internal view override returns (uint256) {
        return UPGRADE_DELAY;
    }

    modifier onlyOperator() {
        if (msg.sender != operator) revert OnlyOperator();
        _;
    }

    // ── Terms and addresses ─────────────────────────────────────────────────────────────────────────────────────────

    function templateHash(Template calldata template) public pure returns (bytes32) {
        return keccak256(abi.encode(template));
    }

    /// The receiver's CREATE2 salt: it commits to every field of the terms.
    function saltOf(Terms calldata terms) public pure returns (bytes32) {
        return keccak256(abi.encode(templateHash(terms.template), terms.index, terms.refundTo));
    }

    /// The receiver's address, before or after its deployment. Reverts for invalid terms, so their address is never shown.
    function receiverOf(Terms calldata terms) public view returns (address) {
        _checkTerms(terms);
        return address(uint160(uint256(keccak256(
            abi.encodePacked(create2Prefix, address(this), saltOf(terms), LibClone.initCodeHash(receiverImplementation))
        ))));
    }

    function _checkTerms(Terms calldata terms) private view {
        Template calldata t = terms.template;
        if (t.version != 1 || t.ext != 0 || t.mode > 1) revert InvalidTerms();
        if (t.merchant == address(0) || t.treasury == address(0) || t.merchant == t.treasury) revert InvalidTerms();
        if (t.platform == t.merchant || t.platform == t.treasury) revert InvalidTerms();
        if (_isSelfOrToken(t, t.merchant) || _isSelfOrToken(t, t.treasury)) revert InvalidTerms();
        if (t.platform != address(0) && _isSelfOrToken(t, t.platform)) revert InvalidTerms();
        if (t.welsentBps > MAX_WELSENT_BPS || t.platformBps > MAX_PLATFORM_BPS) revert InvalidShares();
        if ((t.platform == address(0)) != (t.platformBps == 0)) revert InvalidShares();
        if (t.holdPeriod < MIN_HOLD || t.holdPeriod > MAX_HOLD) revert InvalidHoldPeriod();
        if (terms.refundTo != address(0) && (t.mode == 0 || !_refundable(t, terms.refundTo))) revert InvalidRefundAddress();
    }

    function _isSelfOrToken(Template calldata t, address account) private view returns (bool) {
        return account == address(this) || account == t.token;
    }

    /// A refund never goes to a recipient of releases: that would be a release without its shares.
    function _refundable(Template calldata t, address to) private view returns (bool) {
        return to != address(0) && to != t.merchant && to != t.treasury && to != t.platform && !_isSelfOrToken(t, to);
    }

    // ── Accounting ──────────────────────────────────────────────────────────────────────────────────────────────────

    function accountOf(address receiver, address token)
        external
        view
        returns (uint256 out, uint256 frozen, uint256 seq, uint256 owedTotal, uint256 available)
    {
        Account storage account = accounts[receiver][token];
        return (account.out, account.frozen, account.seq, account.owedTotal, _free(account, receiver, token));
    }

    function owedTo(address receiver, address token, address recipient) external view returns (uint256) {
        return accounts[receiver][token].owed[recipient];
    }

    /// Everything that had arrived at the receiver by the notice of this bucket; 0 — no notice.
    function noticeOf(address receiver, address token, uint256 bucket) external view returns (uint256) {
        return accounts[receiver][token].notices[bucket];
    }

    /// When the notice of `bucket` is due for these terms: never earlier than `holdPeriod` after it was given.
    function noticeReadyAt(Terms calldata terms, uint256 bucket) public view returns (uint256) {
        return (bucket + 1) * BUCKET + terms.template.holdPeriod;
    }

    function _free(Account storage account, address receiver, address token) private view returns (uint256) {
        uint256 balance = token == address(0) ? receiver.balance : SafeTransferLib.balanceOf(token, receiver);
        uint256 kept = uint256(account.frozen) + account.owedTotal;
        return balance > kept ? balance - kept : 0;
    }

    /// Takes `amount` out of what is free; every movement of money gets its number.
    function _take(address receiver, address token, uint256 amount) private returns (uint256 seq) {
        Account storage account = accounts[receiver][token];
        uint256 available = _free(account, receiver, token);
        if (amount == 0 || amount > available) revert InvalidAmount(available);
        account.out = _toUint112(account.out + amount);
        seq = ++account.seq;
    }

    function _checkSequence(address receiver, address token, uint256 seq) private view {
        uint256 current = accounts[receiver][token].seq;
        if (current != seq) revert UnexpectedSequence(current);
    }

    function _toUint112(uint256 value) private pure returns (uint112) {
        if (value > type(uint112).max) revert AmountTooLarge();
        return uint112(value);
    }

    // ── Release ─────────────────────────────────────────────────────────────────────────────────────────────────────

    /// The operator releases `amount` (a part or everything free). `seq` is the number of movements so far
    /// (`accountOf`): a call sent twice moves money once.
    function release(Terms calldata terms, address token, uint256 amount, uint256 welsentFee, uint256 gasSurcharge, uint256 seq)
        external
        onlyOperator
        nonReentrant
    {
        address receiver = receiverOf(terms);
        _checkSequence(receiver, token, seq);
        if (token == terms.template.token) {
            if (welsentFee > amount * terms.template.welsentBps / BPS) revert FeeAboveCap();
            if (gasSurcharge > terms.template.maxGasPerRelease || gasSurcharge > amount * MAX_GAS_BPS / BPS) revert GasSurchargeAboveCap();
        } else if (welsentFee != 0 || gasSurcharge != 0) {
            revert FeeInOtherToken();
        }
        _split(terms, Split(receiver, token, amount, welsentFee, gasSurcharge, false), _take(receiver, token, amount));
    }

    /// Anyone records that everything at the receiver now may be released by anyone `holdPeriod` later. Nobody can
    /// remove or delay a notice; a second one in the same bucket only raises it.
    function giveNotice(Terms calldata terms, address token) external nonReentrant returns (uint256 bucket) {
        address receiver = receiverOf(terms);
        Account storage account = accounts[receiver][token];
        uint256 available = _free(account, receiver, token);
        if (available == 0) revert NothingToNotice();
        bucket = block.timestamp / BUCKET;
        uint256 arrived = account.out + available;
        if (arrived > account.notices[bucket]) account.notices[bucket] = arrived;
        emit NoticeGiven(receiver, terms.index, token, bucket, available, noticeReadyAt(terms, bucket), msg.sender);
    }

    /// Anyone, once the notice of `bucket` is due: what had arrived by then and has not left. To the bound payer whole,
    /// (the caller pays the network), otherwise the usual shares with Welsent's fee at its cap and no gas surcharge.
    function releaseNoticed(Terms calldata terms, address token, uint256 bucket) external nonReentrant {
        address receiver = receiverOf(terms);
        Account storage account = accounts[receiver][token];
        uint256 arrived = account.notices[bucket];
        if (arrived == 0) revert NothingToNotice();
        uint256 readyAt = noticeReadyAt(terms, bucket);
        if (block.timestamp < readyAt) revert NoticeNotDue(readyAt);
        uint256 out = account.out;
        if (arrived <= out) revert NoticeUsedUp();
        uint256 amount = arrived - out;
        uint256 available = _free(account, receiver, token);
        if (amount > available) amount = available;
        uint256 seq = _take(receiver, token, amount);
        if (terms.refundTo != address(0)) return _refund(terms, Refund(receiver, token, terms.refundTo, amount, 0, 0), seq);
        _split(terms, Split(receiver, token, amount, _welsentCap(terms, token, amount), 0, true), seq);
    }

    function _welsentCap(Terms calldata terms, address token, uint256 amount) private pure returns (uint256) {
        return token == terms.template.token ? amount * terms.template.welsentBps / BPS : 0;
    }

    /// The merchant must be paid; a platform or treasury that cannot be is owed its part and does not stop the rest.
    function _split(Terms calldata terms, Split memory s, uint256 seq) private {
        Template calldata t = terms.template;
        uint256 toPlatform = s.token == t.token ? s.amount * t.platformBps / BPS : 0;
        uint256 toMerchant = s.amount - toPlatform - s.welsentFee - s.gasSurcharge;
        _deploy(terms, s.receiver);
        if (!_send(s.receiver, s.token, t.merchant, toMerchant)) revert TransferRefused(t.merchant);
        _sendOrOwe(s.receiver, s.token, t.platform, toPlatform);
        _sendOrOwe(s.receiver, s.token, t.treasury, s.welsentFee + s.gasSurcharge);
        emit Released(s.receiver, terms.index, s.token, seq, toMerchant, toPlatform, s.welsentFee, s.gasSurcharge, s.byNotice);
    }

    function _deploy(Terms calldata terms, address receiver) private {
        if (receiver.code.length == 0) LibClone.cloneDeterministic(receiverImplementation, saltOf(terms));
    }

    function _send(address receiver, address token, address to, uint256 amount) private returns (bool) {
        return WelsentEscrowReceiver(payable(receiver)).send(token, to, amount);
    }

    function _sendOrOwe(address receiver, address token, address to, uint256 amount) private {
        if (amount == 0 || _send(receiver, token, to, amount)) return;
        // A caller who gives too little gas must not turn a payable part into an owed one: a transfer that ran out of gas
        // leaves at most 1/64 of it at each of the two calls, so with this much left it was refused, not starved (transfers
        // of up to ~3M gas).
        if (gasleft() < 100_000) revert NotEnoughGas();
        Account storage account = accounts[receiver][token];
        account.owedTotal += amount;
        account.owed[to] += amount;
        emit Owed(receiver, token, to, amount);
    }

    /// Anyone retries a part that could not be delivered, to the same recipient.
    function payOwed(address receiver, address token, address recipient) external nonReentrant {
        Account storage account = accounts[receiver][token];
        uint256 amount = account.owed[recipient];
        if (amount == 0) revert NothingOwed();
        delete account.owed[recipient];
        account.owedTotal -= amount;
        if (!_send(receiver, token, recipient, amount)) revert TransferRefused(recipient);
        emit OwedPaid(receiver, token, recipient, amount);
    }

    // ── Refunds ─────────────────────────────────────────────────────────────────────────────────────────────────────

    /// The operator returns `amount` to the payer bound in the terms, less `gas` — the network fee, to the treasury. No
    /// fee of Welsent's or the platform's.
    function refundPayer(Terms calldata terms, address token, uint256 amount, uint256 gas, uint256 seq) external onlyOperator nonReentrant {
        if (terms.refundTo == address(0)) revert NoBoundPayer();
        address receiver = receiverOf(terms);
        _checkSequence(receiver, token, seq);
        _refund(terms, Refund(receiver, token, terms.refundTo, amount, gas, 0), _take(receiver, token, amount));
    }

    /// The operator sends a refund whose address, amount and network fee the merchant signed. The signature alone is not enough, so
    /// that a merchant cannot take unscreened money as a "refund", nor a thief with a replaced key empty old receivers.
    function refundSigned(
        Terms calldata terms,
        address token,
        address to,
        uint256 amount,
        uint256 gas,
        bytes32 refundId,
        uint48 validUntil,
        RefundProof calldata proof
    ) external onlyOperator nonReentrant {
        address receiver = receiverOf(terms);
        if (!_refundable(terms.template, to) || to == receiver || (terms.refundTo != address(0) && to != terms.refundTo)) revert InvalidRefundAddress();
        if (block.timestamp > validUntil) revert RefundExpired();
        bytes32 digest = refundDigest(receiver, token, to, amount, gas, refundId, validUntil);
        if (refundUsed[digest]) revert RefundAlreadyUsed();
        refundUsed[digest] = true;
        _checkProof(terms.template, digest, proof);
        _refund(terms, Refund(receiver, token, to, amount, gas, refundId), _take(receiver, token, amount));
    }

    /// What the merchant's key signs to refund: `to` gets `amount - gas`.
    function refundDigest(address receiver, address token, address to, uint256 amount, uint256 gas, bytes32 refundId, uint48 validUntil)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(REFUND_TYPE, block.chainid, address(this), receiver, token, to, amount, gas, refundId, validUntil));
    }

    /// What the authority signs once so that another key (`keyHash`, as `authority` is computed) signs refunds.
    function certificateDigest(bytes32 templateHash_, bytes32 keyHash_, uint48 validUntil) public view returns (bytes32) {
        return keccak256(abi.encode(CERTIFICATE_TYPE, block.chainid, address(this), templateHash_, keyHash_, validUntil));
    }

    /// The payer must be paid; a treasury that cannot be is owed the network fee and does not stop the refund.
    function _refund(Terms calldata terms, Refund memory r, uint256 seq) private {
        if (r.token != terms.template.token) {
            if (r.gas != 0) revert FeeInOtherToken();
        } else if (r.gas > terms.template.maxGasPerRefund || r.gas > r.amount * MAX_GAS_BPS / BPS) {
            revert RefundGasAboveCap();
        }
        _deploy(terms, r.receiver);
        uint256 toPayer = r.amount - r.gas;
        if (!_send(r.receiver, r.token, r.to, toPayer)) revert TransferRefused(r.to);
        _sendOrOwe(r.receiver, r.token, terms.template.treasury, r.gas);
        emit Refunded(r.receiver, terms.index, r.token, seq, r.to, toPayer, r.gas, r.id);
    }

    function _checkProof(Template calldata t, bytes32 digest, RefundProof calldata proof) private view {
        bytes32 signerHash = _keyHash(proof.signer);
        if (proof.certifiedUntil == 0) {
            if (t.authority == 0 || signerHash != t.authority) revert NotTheAuthority();
            _checkSignature(proof.signer, digest, true);
            return;
        }
        if (t.authority == 0 || _keyHash(proof.authority) != t.authority) revert NotTheAuthority();
        if (block.timestamp > proof.certifiedUntil) revert CertificateExpired();
        if (proof.certifiedUntil > block.timestamp + MAX_CERTIFICATE) revert CertificateTooLong();
        _checkSignature(proof.authority, certificateDigest(templateHash(t), signerHash, proof.certifiedUntil), true);
        // A server key signs without a window.
        _checkSignature(proof.signer, digest, false);
    }

    function _keyHash(KeySignature calldata k) private pure returns (bytes32) {
        return keccak256(abi.encode(k.scheme, k.key));
    }

    /// `inWindow`: the signature must come from Welsent's signing window, which shows what is signed.
    function _checkSignature(KeySignature calldata k, bytes32 digest, bool inWindow) private view {
        if (k.scheme != SCHEME_P256) revert UnknownScheme(k.scheme);
        (bytes32 x, bytes32 y) = abi.decode(k.key, (bytes32, bytes32));
        WebAuthn.WebAuthnAuth memory auth = abi.decode(k.signature, (WebAuthn.WebAuthnAuth));
        if (!WebAuthn.verify(abi.encodePacked(digest), true, auth, x, y)) revert InvalidRefundSignature();
        if (inWindow && !isSigningOrigin(WelsentSigningWindow.originHash(auth.clientDataJSON, auth.challengeIndex))) revert NotFromSigningWindow();
    }

    function isSigningOrigin(bytes32 originHash) public view returns (bool) {
        return originHash != 0 && (originHash == ORIGIN_0 || originHash == ORIGIN_1 || originHash == ORIGIN_2);
    }

    // ── Freeze (the admins) ─────────────────────────────────────────────────────────────────────────────────────────

    /// The admins set `amount` aside: only they release it, and only to the merchant.
    function freeze(Terms calldata terms, address token, uint256 amount, bytes32 reasonHash, AdminSignature[] calldata signatures)
        external
        nonReentrant
    {
        address receiver = receiverOf(terms);
        _useAdminSignatures(freezeAction(receiver, token, amount, reasonHash), signatures);
        Account storage account = accounts[receiver][token];
        uint256 available = _free(account, receiver, token);
        if (amount == 0 || amount > available) revert InvalidAmount(available);
        account.out = _toUint112(account.out + amount);
        account.frozen = _toUint112(account.frozen + amount);
        emit Frozen(receiver, terms.index, token, amount, reasonHash);
    }

    /// To the merchant with the usual shares (Welsent's fee at its cap, no gas surcharge), a bound payer or not.
    function releaseFrozen(Terms calldata terms, address token, uint256 amount, bytes32 reasonHash, AdminSignature[] calldata signatures)
        external
        nonReentrant
    {
        address receiver = receiverOf(terms);
        _useAdminSignatures(releaseFrozenAction(receiver, token, amount, reasonHash), signatures);
        Account storage account = accounts[receiver][token];
        if (amount == 0 || amount > account.frozen) revert InvalidAmount(account.frozen);
        account.frozen -= uint112(amount);
        emit FrozenReleased(receiver, terms.index, token, amount, reasonHash);
        _split(terms, Split(receiver, token, amount, _welsentCap(terms, token, amount), 0, false), ++account.seq);
    }

    function freezeAction(address receiver, address token, uint256 amount, bytes32 reasonHash) public pure returns (bytes32) {
        return keccak256(abi.encode("FREEZE", receiver, token, amount, reasonHash));
    }

    function releaseFrozenAction(address receiver, address token, uint256 amount, bytes32 reasonHash) public pure returns (bytes32) {
        return keccak256(abi.encode("RELEASE_FROZEN", receiver, token, amount, reasonHash));
    }

    // ── Operator ────────────────────────────────────────────────────────────────────────────────────────────────────

    /// The admins name the operator — at once (`address(0)` — none).
    function setOperator(address operator_, AdminSignature[] calldata signatures) external {
        _useAdminSignatures(keccak256(abi.encode("SET_OPERATOR", operator_)), signatures);
        _setOperator(operator_);
    }

    function _setOperator(address operator_) private {
        operator = operator_;
        operatorSince = block.timestamp;
        emit OperatorChanged(operator_);
    }

    /// The owner or the operator itself — at once: no operator until the admins name one.
    function disableOperator() external {
        address current = operator;
        if (msg.sender != owner && (msg.sender != current || current == address(0))) revert OnlyOwnerOrOperator();
        if (current == address(0)) revert NothingPending();
        operator = address(0);
        operatorSince = block.timestamp;
        emit OperatorDisabled(current);
    }

    // ── Upgrade ─────────────────────────────────────────────────────────────────────────────────────────────────────

    function implementation() public view returns (address current) {
        assembly {
            current := sload(IMPLEMENTATION_SLOT)
        }
    }

    /// The owner announces a new implementation, `UPGRADE_DELAY` ahead: long enough for everything with a notice to leave.
    /// @param codeHash the implementation's code hash, checked now and when it is applied.
    /// @param migrationHash keccak256 of the call the new code makes on itself when applied; 0 — none.
    function proposeUpgrade(address implementation_, bytes32 codeHash, bytes32 migrationHash) external {
        if (msg.sender != owner) revert OnlyOwner();
        if (upgradeReadyAt != 0 && block.timestamp <= upgradeReadyAt + UPGRADE_WINDOW) revert UpgradePending(upgradeReadyAt);
        if (implementation_.code.length == 0 || implementation_.codehash != codeHash) revert CodeMismatch();
        // Another prefix would move every receiver address; a contract that has none is not an escrow.
        (bool ok, bytes memory prefix) = implementation_.staticcall(abi.encodeWithSignature("create2Prefix()"));
        if (!ok || prefix.length != 32 || bytes32(prefix) != bytes32(create2Prefix)) revert NotAnEscrow();
        pendingImplementation = implementation_;
        pendingCodeHash = codeHash;
        pendingMigrationHash = migrationHash;
        upgradeReadyAt = block.timestamp + UPGRADE_DELAY;
        emit UpgradeProposed(implementation_, codeHash, migrationHash, upgradeReadyAt);
    }

    function cancelUpgradeByOwner() external {
        if (msg.sender != owner) revert OnlyOwner();
        _cancelUpgrade();
    }

    function cancelUpgrade(AdminSignature[] calldata signatures) external {
        _useAdminSignatures(keccak256(abi.encode("CANCEL_UPGRADE", pendingImplementation, upgradeReadyAt)), signatures);
        _cancelUpgrade();
    }

    function _cancelUpgrade() private {
        if (upgradeReadyAt == 0) revert NothingPending();
        emit UpgradeCancelled(pendingImplementation);
        _clearUpgrade();
    }

    /// Anyone, when due and for `UPGRADE_WINDOW` after that.
    function applyUpgrade(bytes calldata migration) external nonReentrant {
        uint256 readyAt = upgradeReadyAt;
        if (readyAt == 0) revert NothingPending();
        if (block.timestamp < readyAt) revert ChangeNotDue(readyAt);
        if (block.timestamp > readyAt + UPGRADE_WINDOW) revert ChangeExpired(readyAt);
        address next = pendingImplementation;
        if (next.codehash != pendingCodeHash) revert CodeMismatch();
        if ((migration.length == 0 ? bytes32(0) : keccak256(migration)) != pendingMigrationHash) revert MigrationMismatch();
        _clearUpgrade();
        address receivers = receiverImplementation;
        assembly {
            sstore(IMPLEMENTATION_SLOT, next)
        }
        if (migration.length != 0) {
            (bool ok,) = next.delegatecall(migration);
            if (!ok) revert MigrationFailed();
        }
        if (receiverImplementation != receivers) revert ReceiverImplementationChanged();
        emit Upgraded(next);
    }

    function _clearUpgrade() private {
        delete pendingImplementation;
        delete pendingCodeHash;
        delete pendingMigrationHash;
        delete upgradeReadyAt;
    }
}

/// ERC-1967 proxy of `WelsentEscrow`, initialized in its constructor (nobody can initialize it first): its address
/// commits to the implementation, the owner, the first operator and the admins.
contract WelsentEscrowProxy {
    error NoCode();

    /// keccak256("eip1967.proxy.implementation") - 1
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    /// @param initialization the call of `WelsentEscrow.initialize`.
    constructor(address implementation, bytes memory initialization) {
        if (implementation.code.length == 0) revert NoCode();
        assembly {
            sstore(IMPLEMENTATION_SLOT, implementation)
        }
        (bool ok, bytes memory reason) = implementation.delegatecall(initialization);
        if (!ok) {
            assembly {
                revert(add(reason, 32), mload(reason))
            }
        }
    }

    fallback() external payable {
        assembly {
            let implementation := sload(IMPLEMENTATION_SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}
