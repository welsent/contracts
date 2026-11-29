// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title WelsentAllowances — the fee cap's allowance per token (SECURITY-CRITICAL)
/// @notice EVM and TRON. A payout's fee leg (Welsent's fee and the network fee surcharge)
/// may be at most a twentieth of the payout plus its token's allowance: a small payout carries its whole network fee — its
/// wallet's creation on the first one included — with no minimum amount. The allowance per token lives here, not in each
/// wallet's code, so a token or a network gets one without a new wallet version:
///  - Welsent's cold key (the owner) proposes an allowance; it takes effect `DELAY` later (set at deployment), in public;
///    the owner cancels a proposal meanwhile. Anyone applies a due one. The owner changes with the same delay.
///  - What the wallets take is bounded by their own code, whatever is set here: a token's allowance is at most ten whole
///    tokens (by its own `decimals`), the native coin's at most its network's fixed maximum.
/// The native coin is `address(0)`.
contract WelsentAllowances {
    /// How long a proposal (or a new owner) waits, set at deployment (`script/WelsentDeployments.sol`).
    uint256 public immutable DELAY;

    address public owner;
    address public pendingOwner;
    uint256 public ownerReadyAt;

    struct Proposal {
        uint256 amount;
        uint256 readyAt; // 0 — none
    }

    /// The allowance in effect per token (0 — none).
    mapping(address token => uint256) public allowanceOf;
    mapping(address token => Proposal) public proposalOf;

    event AllowanceProposed(address indexed token, uint256 amount, uint256 readyAt);
    event AllowanceCancelled(address indexed token);
    event AllowanceSet(address indexed token, uint256 amount);
    event OwnerProposed(address indexed owner, uint256 readyAt);
    event OwnerChanged(address indexed owner);

    error OnlyOwner();
    error InvalidAddress();
    error NothingPending();
    error NotDue(uint256 readyAt);

    constructor(address owner_, uint256 delay) {
        if (owner_ == address(0) || delay == 0) revert InvalidAddress();
        owner = owner_;
        DELAY = delay;
        emit OwnerChanged(owner_);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    /// Proposes `amount` (base units of `token`) as its allowance: in effect `DELAY` later. A new proposal replaces one
    /// still pending and restarts its delay.
    function propose(address token, uint256 amount) external onlyOwner {
        uint256 readyAt = block.timestamp + DELAY;
        proposalOf[token] = Proposal({amount: amount, readyAt: readyAt});
        emit AllowanceProposed(token, amount, readyAt);
    }

    function cancel(address token) external onlyOwner {
        if (proposalOf[token].readyAt == 0) revert NothingPending();
        delete proposalOf[token];
        emit AllowanceCancelled(token);
    }

    /// A due proposal takes effect (anyone may submit).
    function applyProposal(address token) external {
        Proposal memory proposal = proposalOf[token];
        if (proposal.readyAt == 0) revert NothingPending();
        if (block.timestamp < proposal.readyAt) revert NotDue(proposal.readyAt);
        delete proposalOf[token];
        allowanceOf[token] = proposal.amount;
        emit AllowanceSet(token, proposal.amount);
    }

    function transferOwnership(address owner_) external onlyOwner {
        if (owner_ == address(0)) revert InvalidAddress();
        pendingOwner = owner_;
        ownerReadyAt = block.timestamp + DELAY;
        emit OwnerProposed(owner_, ownerReadyAt);
    }

    function cancelOwnershipTransfer() external onlyOwner {
        if (ownerReadyAt == 0) revert NothingPending();
        delete pendingOwner;
        delete ownerReadyAt;
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner || ownerReadyAt == 0) revert OnlyOwner();
        if (block.timestamp < ownerReadyAt) revert NotDue(ownerReadyAt);
        owner = msg.sender;
        delete pendingOwner;
        delete ownerReadyAt;
        emit OwnerChanged(msg.sender);
    }
}
