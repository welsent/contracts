// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {Base64} from "solady/utils/Base64.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentAcquiringEscrow, WelsentAcquiringReceiver, PaymentTerms} from "../src/WelsentAcquiringEscrow.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";

contract TestToken is ERC20 {
    function name() public pure override returns (string memory) { return "Test USDT"; }
    function symbol() public pure override returns (string memory) { return "tUSDT"; }
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}

/// TRON USDT's quirk: `transfer` moves the funds and returns `false`.
contract FalseReturnUsdt {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return false;
    }
}

/// Moves less than asked and says it succeeded.
contract ShortTransferToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount - 1;
        balanceOf[to] += amount - 1;
        return true;
    }
}

/// RIP-7212's P-256 precompile at 0x100, for a test without a fork: it answers «valid» for exactly the signatures the
/// test made with `vm.signP256` and recorded here (a real precompile would recompute them).
contract P256PrecompileMock {
    mapping(bytes32 => bool) public valid;

    function record(bytes32 hash, bytes32 r, bytes32 s, bytes32 x, bytes32 y) external {
        valid[keccak256(abi.encodePacked(hash, r, s, x, y))] = true;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        return valid[keccak256(input)] ? abi.encode(uint256(1)) : bytes("");
    }
}

contract AcquiringEscrowTest is Test {
    WelsentAcquiringEscrow escrow;
    TestToken usdt;
    TestToken other;
    P256PrecompileMock p256;
    address owner = makeAddr("owner");
    address operator = makeAddr("operator");
    address company = makeAddr("company");
    address treasury = makeAddr("treasury");
    address payer = makeAddr("payer");
    /// The admins' Passkeys (P-256 private keys of the test).
    uint256 adminA = 0xA11CE;
    uint256 adminB = 0xB0B;
    uint256 stranger = 0x5EED;
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    function setUp() public {
        P256PrecompileMock mock = new P256PrecompileMock();
        vm.etch(address(0x100), address(mock).code);
        p256 = P256PrecompileMock(address(0x100));
        escrow = new WelsentAcquiringEscrow(owner, operator, 0xff, adminList());
        usdt = new TestToken();
        other = new TestToken();
    }

    function terms(bytes32 id, address refundTo) internal view returns (PaymentTerms memory) {
        return PaymentTerms({paymentId: id, token: address(usdt), company: company, treasury: treasury, maxFee: 5e4, refundTo: refundTo});
    }

    function key(uint256 privateKey) internal pure returns (WelsentAdmins.AdminKey memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(privateKey);
        return WelsentAdmins.AdminKey(bytes32(x), bytes32(y));
    }

    function adminList() internal view returns (WelsentAdmins.AdminKey[] memory keys) {
        keys = new WelsentAdmins.AdminKey[](1);
        keys[0] = key(adminA);
    }

    /// `privateKey`'s WebAuthn assertion of `action` with the escrow's next nonce, as a browser makes it.
    function signed(uint256 privateKey, bytes32 action) internal returns (WelsentAdmins.AdminSignature memory signature) {
        return signedAt(privateKey, action, escrow.adminNonce());
    }

    function signedAt(uint256 privateKey, bytes32 action, uint256 nonce) internal returns (WelsentAdmins.AdminSignature memory signature) {
        uint48 validUntil = uint48(block.timestamp + 1 hours);
        bytes32 challenge = escrow.adminDigest(nonce, validUntil, action);
        bytes memory authenticatorData = abi.encodePacked(sha256("admin.welsent.test"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true),
            '","origin":"https://admin.welsent.test","crossOrigin":false}'
        );
        bytes32 hash = sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(privateKey, hash);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        WelsentAdmins.AdminKey memory k = key(privateKey);
        p256.record(hash, r, s, k.x, k.y);
        signature = WelsentAdmins.AdminSignature({
            x: k.x, y: k.y, validUntil: validUntil,
            webAuthn: WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: s})
        });
    }

    /// An unbound refund: an admin signs it, anyone sends it.
    function adminRefund(PaymentTerms memory t, address token, address to, uint256 amount, uint256 fee) internal {
        escrow.refundSigned(t, token, to, amount, fee, signed(adminA, escrow.refundAction(t, token, to, amount, fee)));
    }

    function test_releaseSplitsTheWholeBalanceAtTheCounterfactualAddress() public {
        PaymentTerms memory t = terms("p1", address(0));
        address receiver = escrow.receiverOf(t);
        assertEq(receiver.code.length, 0);
        usdt.mint(receiver, 10e6); // a plain transfer from any wallet or exchange
        vm.prank(operator);
        escrow.release(t, 5e4);
        assertGt(receiver.code.length, 0);
        assertEq(usdt.balanceOf(company), 10e6 - 5e4);
        assertEq(usdt.balanceOf(treasury), 5e4);
        assertEq(usdt.balanceOf(receiver), 0);
    }

    function test_termsAreBoundToTheAddress() public {
        PaymentTerms memory t = terms("p1", address(0));
        address receiver = escrow.receiverOf(t);
        usdt.mint(receiver, 10e6);
        // Other terms (another company, a higher fee cap) are another address with nothing in it.
        PaymentTerms memory forged = t;
        forged.company = makeAddr("attacker");
        assertTrue(escrow.receiverOf(forged) != receiver);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.NothingToRelease.selector);
        escrow.release(forged, 0);
        forged = t;
        forged.maxFee = 10e6;
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.NothingToRelease.selector);
        escrow.release(forged, 10e6);
    }

    function test_feeCapCoversAllReleasesOfOnePayment() public {
        PaymentTerms memory t = terms("p1", address(0));
        address receiver = escrow.receiverOf(t);
        usdt.mint(receiver, 5e6);
        vm.prank(operator);
        escrow.release(t, 3e4);
        usdt.mint(receiver, 5e6); // the rest of the invoice later
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.FeeAboveCap.selector);
        escrow.release(t, 3e4);
        vm.prank(operator);
        escrow.release(t, 2e4);
        assertEq(usdt.balanceOf(treasury), 5e4);
        assertEq(usdt.balanceOf(company), 10e6 - 5e4);
    }

    function test_onlyTheInvoiceTokenIsReleased() public {
        PaymentTerms memory t = terms("p1", address(0));
        address receiver = escrow.receiverOf(t);
        other.mint(receiver, 1e6); // a wrong token: it can only go back
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.NothingToRelease.selector);
        escrow.release(t, 0);
        adminRefund(t, address(other), payer, 1e6, 0);
        assertEq(other.balanceOf(payer), 1e6);
    }

    function test_boundRefundGoesOnlyToThePayer() public {
        PaymentTerms memory t = terms("p1", payer);
        address receiver = escrow.receiverOf(t);
        usdt.mint(receiver, 10e6);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.RefundDestinationBound.selector);
        escrow.refund(t, address(usdt), makeAddr("elsewhere"), 10e6, 0);
        // Not even an admin sends a bound payment elsewhere.
        bytes32 action = escrow.refundAction(t, address(usdt), makeAddr("elsewhere"), 10e6, 0);
        WelsentAdmins.AdminSignature memory signature = signed(adminA, action);
        vm.expectRevert(WelsentAcquiringEscrow.RefundDestinationBound.selector);
        escrow.refundSigned(t, address(usdt), makeAddr("elsewhere"), 10e6, 0, signature);
        vm.prank(operator);
        escrow.refund(t, address(usdt), payer, 10e6, 0);
        assertEq(usdt.balanceOf(payer), 10e6);
    }

    /// An unbound payment goes back only with an admin's signature — at once, no queue; the operator alone cannot.
    function test_unboundRefundNeedsAnAdminSignatureAndRunsAtOnce() public {
        PaymentTerms memory t = terms("p1", address(0));
        usdt.mint(escrow.receiverOf(t), 10e6);
        address supplied = makeAddr("payer-supplied");
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.RefundDestinationBound.selector);
        escrow.refund(t, address(usdt), supplied, 2e6, 0);
        // Partial: an overpayment back, the invoice amount released.
        adminRefund(t, address(usdt), supplied, 2e6, 0);
        vm.prank(operator);
        escrow.release(t, 5e4);
        assertEq(usdt.balanceOf(supplied), 2e6);
        assertEq(usdt.balanceOf(company), 8e6 - 5e4);
    }

    /// The signature is for exactly that refund, once, before its deadline, by an admin.
    function test_anAdminSignatureCoversOneRefundOnce() public {
        PaymentTerms memory t = terms("p1", address(0));
        usdt.mint(escrow.receiverOf(t), 10e6);
        address to = makeAddr("supplied");
        WelsentAdmins.AdminSignature memory signature = signed(adminA, escrow.refundAction(t, address(usdt), to, 1e6, 0));
        // Another destination, amount or fee under the same signature: refused.
        address attacker = makeAddr("attacker");
        vm.expectRevert(WelsentAdmins.InvalidAdminSignature.selector);
        escrow.refundSigned(t, address(usdt), attacker, 1e6, 0, signature);
        vm.expectRevert(WelsentAdmins.InvalidAdminSignature.selector);
        escrow.refundSigned(t, address(usdt), to, 2e6, 0, signature);
        vm.expectRevert(WelsentAdmins.InvalidAdminSignature.selector);
        escrow.refundSigned(t, address(usdt), to, 1e6 - 1e4, 1e4, signature);
        escrow.refundSigned(t, address(usdt), to, 1e6, 0, signature);
        // Used once: the nonce moved on.
        vm.expectRevert(WelsentAdmins.InvalidAdminSignature.selector);
        escrow.refundSigned(t, address(usdt), to, 1e6, 0, signature);
        assertEq(escrow.adminNonce(), 1);
        // Expired.
        WelsentAdmins.AdminSignature memory late = signed(adminA, escrow.refundAction(t, address(usdt), to, 1e6, 0));
        vm.warp(block.timestamp + 1 hours + 1);
        vm.expectRevert(WelsentAdmins.AdminSignatureExpired.selector);
        escrow.refundSigned(t, address(usdt), to, 1e6, 0, late);
        // Not an admin's key.
        WelsentAdmins.AdminSignature memory foreign = signed(stranger, escrow.refundAction(t, address(usdt), attacker, 9e6, 0));
        vm.expectRevert(WelsentAdmins.NotAnAdmin.selector);
        escrow.refundSigned(t, address(usdt), attacker, 9e6, 0, foreign);
        assertEq(usdt.balanceOf(to), 1e6);
        assertEq(usdt.balanceOf(attacker), 0);
    }

    /// A signature made for another escrow (or chain) does not work here.
    function test_anAdminSignatureIsBoundToItsEscrow() public {
        WelsentAcquiringEscrow twin = new WelsentAcquiringEscrow(owner, operator, 0xff, adminList());
        PaymentTerms memory t = terms("p1", address(0));
        usdt.mint(twin.receiverOf(t), 1e6);
        address to = makeAddr("supplied");
        WelsentAdmins.AdminSignature memory signature = signed(adminA, twin.refundAction(t, address(usdt), to, 1e6, 0));
        vm.expectRevert(WelsentAdmins.InvalidAdminSignature.selector);
        twin.refundSigned(t, address(usdt), to, 1e6, 0, signature);
    }

    function test_nativeCoin() public {
        PaymentTerms memory t = terms("p1", address(0));
        t.token = address(0);
        t.maxFee = 1e15;
        address receiver = escrow.receiverOf(t);
        vm.deal(address(this), 1 ether);
        (bool ok,) = payable(receiver).call{value: 1 ether}(""); // before deployment: just an address
        assertTrue(ok);
        vm.prank(operator);
        escrow.release(t, 1e15);
        assertEq(company.balance, 1 ether - 1e15);
        assertEq(treasury.balance, 1e15);
        // After deployment the receiver still accepts native coin.
        (ok,) = payable(receiver).call{value: 0}("");
        assertTrue(ok);
    }

    function test_onlyTheOperatorMovesFunds_onlyAnAdminChangesIt() public {
        PaymentTerms memory t = terms("p1", address(0));
        address receiver = escrow.receiverOf(t);
        usdt.mint(receiver, 10e6);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOperator.selector);
        escrow.release(t, 0);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOperator.selector);
        escrow.refund(t, address(usdt), payer, 1, 0);
        WelsentAdmins.AdminSignature memory foreign = signed(stranger, keccak256(abi.encode("SET_OPERATOR", address(this))));
        vm.expectRevert(WelsentAdmins.NotAnAdmin.selector);
        escrow.setOperator(address(this), foreign);
        // The receiver itself obeys only the escrow.
        vm.prank(operator);
        escrow.release(t, 0); // deploys it
        usdt.mint(receiver, 1e6);
        vm.expectRevert(WelsentAcquiringReceiver.OnlyEscrow.selector);
        WelsentAcquiringReceiver(payable(receiver)).send(address(usdt), address(this), 1e6);
    }

    function test_rejectsFeeAboveBalanceAndMissingAddresses() public {
        PaymentTerms memory t = terms("p1", address(0));
        usdt.mint(escrow.receiverOf(t), 1e4);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.FeeAboveCap.selector);
        escrow.release(t, 2e4);
        WelsentAdmins.AdminSignature memory signature = signed(adminA, escrow.refundAction(t, address(usdt), payer, 2e4, 0));
        vm.expectRevert(WelsentAcquiringEscrow.AmountAboveBalance.selector);
        escrow.refundSigned(t, address(usdt), payer, 2e4, 0, signature);
        signature = signed(adminA, escrow.refundAction(t, address(usdt), payer, 0, 0));
        vm.expectRevert(WelsentAcquiringEscrow.AmountAboveBalance.selector);
        escrow.refundSigned(t, address(usdt), payer, 0, 0, signature);
        signature = signed(adminA, escrow.refundAction(t, address(usdt), address(0), 1, 0));
        vm.expectRevert(WelsentAdmins.InvalidAddress.selector);
        escrow.refundSigned(t, address(usdt), address(0), 1, 0, signature);
    }

    /// An admin replaces the operator at once (no 24 hours, no backup operator); the old key moves nothing more.
    function test_anAdminChangesTheOperatorAtOnce() public {
        PaymentTerms memory t = terms("p1", address(0));
        usdt.mint(escrow.receiverOf(t), 10e6);
        address next = makeAddr("next operator");
        escrow.setOperator(next, signed(adminA, keccak256(abi.encode("SET_OPERATOR", next))));
        assertEq(escrow.operator(), next);
        assertEq(escrow.operatorSince(), block.timestamp);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOperator.selector);
        escrow.release(t, 0);
        vm.prank(next);
        escrow.release(t, 5e4);
        assertEq(usdt.balanceOf(company), 10e6 - 5e4);
        // An admin disables it too: no operator at all.
        escrow.setOperator(address(0), signed(adminA, keccak256(abi.encode("SET_OPERATOR", address(0)))));
        assertEq(escrow.operator(), address(0));
    }

    /// The owner or the operator itself disables the operator at once; an admin names a new one.
    function test_disableOperatorAtOnce() public {
        PaymentTerms memory t = terms("p1", address(0));
        usdt.mint(escrow.receiverOf(t), 10e6);
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOwnerOrOperator.selector);
        escrow.disableOperator();
        vm.prank(operator); // the operator disables itself (e.g. on a suspected compromise)
        escrow.disableOperator();
        assertEq(escrow.operator(), address(0));
        vm.prank(owner);
        vm.expectRevert(WelsentAdmins.NothingPending.selector);
        escrow.disableOperator();
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOperator.selector);
        escrow.release(t, 0);
        escrow.setOperator(operator, signed(adminA, keccak256(abi.encode("SET_OPERATOR", operator))));
        vm.prank(owner);
        escrow.disableOperator();
        assertEq(escrow.operator(), address(0));
    }

    /// The admin list changes 24 hours after an admin or the owner announced it, unless cancelled; the owner (the
    /// cold reserve) cannot sign refunds or name the operator itself.
    /// R3-21 (EVM2-5): the owner's announced list, once past its window (it can never apply), no longer holds the admins
    /// back — they announce their own.
    function test_anExpiredOwnerListNoLongerBlocksTheAdmins() public {
        WelsentAdmins.AdminKey[] memory onlyB = new WelsentAdmins.AdminKey[](1);
        onlyB[0] = key(adminB);
        vm.prank(owner);
        escrow.proposeAdminsByOwner(onlyB);
        vm.warp(block.timestamp + 24 hours + escrow.ADMIN_WINDOW() + 1);
        bytes32 onlyBHash = keccak256(abi.encode(onlyB));
        escrow.cancelAdmins(signed(adminA, keccak256(abi.encode("CANCEL_ADMINS", onlyBHash))));
        assertEq(escrow.adminsReadyAt(), 0);
    }

    function test_theAdminListChangesAfter24Hours() public {
        WelsentAdmins.AdminKey[] memory both = new WelsentAdmins.AdminKey[](2);
        (both[0], both[1]) = (key(adminA), key(adminB));
        bytes32 bothHash = keccak256(abi.encode(both));
        escrow.proposeAdmins(both, signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", bothHash))));
        assertEq(escrow.pendingAdminsHash(), bothHash);
        vm.expectRevert(abi.encodeWithSelector(WelsentAdmins.ChangeNotDue.selector, block.timestamp + 24 hours));
        escrow.applyAdmins(both);
        // B is no admin yet.
        WelsentAdmins.AdminSignature memory early = signed(adminB, keccak256(abi.encode("SET_OPERATOR", address(1))));
        vm.expectRevert(WelsentAdmins.NotAnAdmin.selector);
        escrow.setOperator(address(1), early);
        vm.warp(block.timestamp + 24 hours);
        WelsentAdmins.AdminKey[] memory onlyB = new WelsentAdmins.AdminKey[](1);
        onlyB[0] = key(adminB);
        vm.expectRevert(WelsentAdmins.AdminsMismatch.selector);
        escrow.applyAdmins(onlyB);
        escrow.applyAdmins(both); // anyone applies it
        assertEq(escrow.admins().length, 2);
        assertTrue(escrow.isAdmin(keccak256(abi.encodePacked(both[1].x, both[1].y))));

        // An announced list, cancelled by an admin.
        bytes32 onlyBHash = keccak256(abi.encode(onlyB));
        escrow.proposeAdmins(onlyB, signed(adminB, keccak256(abi.encode("PROPOSE_ADMINS", onlyBHash))));
        escrow.cancelAdmins(signed(adminA, keccak256(abi.encode("CANCEL_ADMINS", onlyBHash))));
        assertEq(escrow.adminsReadyAt(), 0);

        // The owner's reserve: every admin key lost — a new list, 24 hours later.
        vm.prank(operator);
        vm.expectRevert(WelsentAdmins.OnlyOwner.selector);
        escrow.proposeAdminsByOwner(onlyB);
        vm.prank(owner);
        escrow.proposeAdminsByOwner(onlyB);
        // A stolen admin key (A) neither cancels nor replaces the owner's list that removes it (R3-7).
        WelsentAdmins.AdminSignature memory cancelByA = signed(adminA, keccak256(abi.encode("CANCEL_ADMINS", onlyBHash)));
        vm.expectRevert(WelsentAdmins.OwnerAdminsPending.selector);
        escrow.cancelAdmins(cancelByA);
        WelsentAdmins.AdminSignature memory replaceByA = signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", bothHash)));
        vm.expectRevert(WelsentAdmins.OwnerAdminsPending.selector);
        escrow.proposeAdmins(both, replaceByA);
        assertTrue(escrow.adminsByOwner());
        vm.warp(block.timestamp + 24 hours);
        escrow.applyAdmins(onlyB);
        assertFalse(escrow.adminsByOwner());
        assertEq(escrow.admins().length, 1);
        assertFalse(escrow.isAdmin(keccak256(abi.encodePacked(both[0].x, both[0].y))));
        WelsentAdmins.AdminSignature memory removed = signed(adminA, keccak256(abi.encode("SET_OPERATOR", address(1))));
        vm.expectRevert(WelsentAdmins.NotAnAdmin.selector);
        escrow.setOperator(address(1), removed);
        // An empty, oversized or repeating list is refused.
        WelsentAdmins.AdminKey[] memory none = new WelsentAdmins.AdminKey[](0);
        vm.prank(owner);
        vm.expectRevert(WelsentAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(none);
        WelsentAdmins.AdminKey[] memory twice = new WelsentAdmins.AdminKey[](2);
        (twice[0], twice[1]) = (key(adminB), key(adminB));
        vm.prank(owner);
        vm.expectRevert(WelsentAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(twice);
        vm.expectRevert(WelsentAdmins.InvalidAdmins.selector);
        new WelsentAcquiringEscrow(owner, operator, 0xff, twice);
    }

    function test_theOwnerHandsOwnershipOverAfter24Hours() public {
        address cold = makeAddr("new owner");
        vm.prank(owner);
        escrow.transferOwnership(cold);
        vm.prank(cold);
        vm.expectRevert(abi.encodeWithSelector(WelsentAdmins.ChangeNotDue.selector, block.timestamp + 24 hours));
        escrow.acceptOwnership();
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(WelsentAdmins.OnlyPendingOwner.selector);
        escrow.acceptOwnership();
        vm.prank(cold);
        escrow.acceptOwnership();
        assertEq(escrow.owner(), cold);
    }

    /// A refund pays its network fee to the Treasury in the same call — a bound payer's at once, both parts.
    function test_aBoundRefundPaysItsFeeToTheTreasuryAtOnce() public {
        PaymentTerms memory t = terms("p1", payer);
        address receiver = escrow.receiverOf(t);
        usdt.mint(receiver, 10e6);
        vm.prank(operator);
        vm.expectEmit(true, true, false, true, address(escrow));
        emit WelsentAcquiringEscrow.Refunded("p1", receiver, address(usdt), payer, 10e6 - 1e4);
        vm.expectEmit(true, true, false, true, address(escrow));
        emit WelsentAcquiringEscrow.Refunded("p1", receiver, address(usdt), treasury, 1e4);
        escrow.refund(t, address(usdt), payer, 10e6 - 1e4, 1e4);
        assertEq(usdt.balanceOf(payer), 10e6 - 1e4);
        assertEq(usdt.balanceOf(treasury), 1e4);
        assertEq(usdt.balanceOf(receiver), 0);
        assertEq(escrow.feeTaken(receiver), 1e4);
    }

    /// The fee shares the payment's cap with its releases, only in the invoice token, within the balance.
    function test_aRefundsFeeStaysWithinTheCapAndTheInvoiceToken() public {
        PaymentTerms memory t = terms("p1", payer);
        address receiver = escrow.receiverOf(t);
        usdt.mint(receiver, 4e6);
        vm.startPrank(operator);
        escrow.release(t, 4e4); // a part released, 1e4 of the 5e4 cap left
        usdt.mint(receiver, 6e6);
        vm.expectRevert(WelsentAcquiringEscrow.FeeAboveCap.selector);
        escrow.refund(t, address(usdt), payer, 5e6, 1e4 + 1);
        vm.expectRevert(WelsentAcquiringEscrow.AmountAboveBalance.selector);
        escrow.refund(t, address(usdt), payer, 6e6, 1);
        other.mint(receiver, 1e6);
        vm.expectRevert(WelsentAcquiringEscrow.FeeInOtherToken.selector);
        escrow.refund(t, address(other), payer, 9e5, 1e4);
        escrow.refund(t, address(other), payer, 1e6, 0);
        escrow.refund(t, address(usdt), payer, 6e6 - 1e4, 1e4);
        vm.stopPrank();
        assertEq(usdt.balanceOf(treasury), 5e4);
        assertEq(escrow.feeTaken(receiver), 5e4);
    }

    function test_tronUsdtReturningFalseIsReleasedByBalance() public {
        FalseReturnUsdt tronUsdt = new FalseReturnUsdt();
        PaymentTerms memory t = terms("p-tron", address(0));
        t.token = address(tronUsdt);
        address receiver = escrow.receiverOf(t);
        tronUsdt.mint(receiver, 10e6);
        vm.prank(operator);
        escrow.release(t, 5e4);
        assertEq(tronUsdt.balanceOf(company), 10e6 - 5e4);
        assertEq(tronUsdt.balanceOf(treasury), 5e4);
    }

    function test_aTransferThatMovesLessIsRefused() public {
        ShortTransferToken short = new ShortTransferToken();
        PaymentTerms memory t = terms("p-short", address(0));
        t.token = address(short);
        short.mint(escrow.receiverOf(t), 10e6);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringReceiver.TransferFailed.selector);
        escrow.release(t, 0);
    }

    function test_tronCreate2Prefix() public {
        WelsentAcquiringEscrow tron = new WelsentAcquiringEscrow(owner, operator, 0x41, adminList());
        PaymentTerms memory t = terms("p1", address(0));
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(hex"602c3d8160093d39f33d3d3d3d363d3d37363d73", tron.implementation(), hex"5af43d3d93803e602a57fd5bf3")
        );
        bytes32 expected = keccak256(abi.encodePacked(bytes1(0x41), address(tron), keccak256(abi.encode(t)), initCodeHash));
        assertEq(tron.receiverOf(t), address(uint160(uint256(expected))));
        vm.expectRevert(WelsentAdmins.InvalidAddress.selector);
        new WelsentAcquiringEscrow(owner, operator, 0x00, adminList());
    }

    // ------------------------------------------------------------------ invariants (audit/INTERNAL_REVIEW.md)

    /// Whatever arrives in however many parts and whatever fees the operator asks: the Treasury never gets more than
    /// `maxFee`, the company gets everything else of the invoice token, and nothing goes anywhere else.
    function testFuzz_releasesNeverExceedTheFeeCapAndPayTheCompanyTheRest(uint96[4] memory parts, uint96[4] memory fees) public {
        PaymentTerms memory t = terms("fuzz", address(0));
        address receiver = escrow.receiverOf(t);
        uint256 paid;
        for (uint256 i = 0; i < parts.length; i++) {
            uint256 part = bound(parts[i], 1, 1e12);
            usdt.mint(receiver, part);
            paid += part;
            vm.prank(operator);
            try escrow.release(t, bound(fees[i], 0, 1e5)) {} catch {}
        }
        uint256 left = usdt.balanceOf(receiver);
        assertLe(usdt.balanceOf(treasury), t.maxFee);
        assertEq(usdt.balanceOf(treasury) + usdt.balanceOf(company) + left, paid);
        assertEq(escrow.feeTaken(receiver), usdt.balanceOf(treasury));
    }

    /// Nobody but the operator moves anything without an admin's signature — not the owner, not the company, not the payer.
    function testFuzz_onlyTheOperatorMovesFunds(address caller) public {
        vm.assume(caller != operator);
        PaymentTerms memory t = terms("who", address(0));
        usdt.mint(escrow.receiverOf(t), 1e6);
        vm.startPrank(caller);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOperator.selector);
        escrow.release(t, 0);
        vm.expectRevert(WelsentAcquiringEscrow.OnlyOperator.selector);
        escrow.refund(t, address(usdt), caller, 1e6, 0);
        vm.stopPrank();
        assertEq(usdt.balanceOf(escrow.receiverOf(t)), 1e6);
    }

    /// E3: a bound payment goes back only to its payer — the operator alone, or with an admin's signature, whatever the
    /// destination and amount; an unbound one never by the operator alone.
    function testFuzz_aRefundGoesOnlyWhereTheTermsAllow(address destination, uint256 amount) public {
        vm.assume(destination != payer && destination != address(0));
        amount = bound(amount, 1, 10e6);
        PaymentTerms memory bound_ = terms("fuzz bound", payer);
        usdt.mint(escrow.receiverOf(bound_), 10e6);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.RefundDestinationBound.selector);
        escrow.refund(bound_, address(usdt), destination, amount, 0);
        WelsentAdmins.AdminSignature memory signature = signed(adminA, escrow.refundAction(bound_, address(usdt), destination, amount, 0));
        vm.expectRevert(WelsentAcquiringEscrow.RefundDestinationBound.selector);
        escrow.refundSigned(bound_, address(usdt), destination, amount, 0, signature);
        PaymentTerms memory unbound = terms("fuzz unbound", address(0));
        usdt.mint(escrow.receiverOf(unbound), 10e6);
        vm.prank(operator);
        vm.expectRevert(WelsentAcquiringEscrow.RefundDestinationBound.selector);
        escrow.refund(unbound, address(usdt), destination, amount, 0);
        assertEq(usdt.balanceOf(destination), 0);
        assertEq(usdt.balanceOf(escrow.receiverOf(bound_)), 10e6);
        assertEq(usdt.balanceOf(escrow.receiverOf(unbound)), 10e6);
    }
}
