// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {Base64} from "solady/utils/Base64.sol";
import {ReentrancyGuard} from "solady/utils/ReentrancyGuard.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentEscrow, WelsentEscrowProxy, WelsentEscrowReceiver, Template, Terms, KeySignature, RefundProof} from "../src/WelsentEscrow.sol";
import {WelsentQuorumAdmins} from "../src/WelsentQuorumAdmins.sol";
import {WelsentEscrowConfig} from "../script/DeployWelsentEscrow.s.sol";
import {P256PrecompileMock, FalseReturnUsdt, ShortTransferToken} from "./WelsentAcquiringEscrow.t.sol";

/// A stablecoin whose issuer can block an address.
contract BlockingUsd is ERC20 {
    mapping(address => bool) public blocked;
    function name() public pure override returns (string memory) { return "Test USD"; }
    function symbol() public pure override returns (string memory) { return "tUSD"; }
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint256 amount) external { _mint(to, amount); }
    function setBlocked(address account, bool value) external { blocked[account] = value; }
    function _beforeTokenTransfer(address from, address to, uint256) internal view virtual override { require(!blocked[to] && !blocked[from], "blocked"); }
}

/// Says «yes» and moves nothing.
contract LyingToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address, uint256) external pure returns (bool) { return true; }
}

/// A token whose transfer to one address takes a lot of gas.
contract HeavyToken is BlockingUsd {
    address public heavy;
    function setHeavy(address account) external { heavy = account; }
    function _beforeTokenTransfer(address from, address to, uint256 amount) internal view override {
        super._beforeTokenTransfer(from, to, amount);
        if (to != heavy) return;
        uint256 start = gasleft();
        while (start - gasleft() < 900_000) {}
    }
}

/// A recipient that calls the escrow back when it is paid in the native coin.
contract CallsBack {
    address target;
    bytes data;
    bytes public reason;
    bool public called;
    function arm(address target_, bytes calldata data_) external { (target, data) = (target_, data_); }
    receive() external payable {
        called = true;
        (bool ok, bytes memory returned) = target.call(data);
        require(!ok, "entered");
        reason = returned;
    }
}

contract RefusesNative {
    bool public open;
    function setOpen(bool value) external { open = value; }
    receive() external payable { require(open, "closed"); }
}

/// The next version: a new variable after the old ones and a migration.
contract WelsentEscrowNext is WelsentEscrow {
    uint256 public added;
    constructor(string[] memory origins) WelsentEscrow(0xff, 3 days, 1 hours, 8 days, origins) {}
    function migrate(uint256 value) external { added = value; }
    function breakReceivers() external { receiverImplementation = address(1); }
}

contract WelsentEscrowOtherPrefix is WelsentEscrow {
    constructor(string[] memory origins) WelsentEscrow(0x41, 3 days, 1 hours, 8 days, origins) {}
}

abstract contract EscrowFixture is Test {
    WelsentEscrow escrow;
    BlockingUsd usd;
    BlockingUsd other;
    P256PrecompileMock p256;
    address owner = makeAddr("owner");
    address operator = makeAddr("operator");
    address merchant = makeAddr("merchant");
    address treasury = makeAddr("treasury");
    address platform = makeAddr("platform");
    address payer = makeAddr("payer");
    address anyone = makeAddr("anyone");
    uint256 constant adminA = 0xA11CE;
    uint256 constant adminB = 0xB0B;
    uint256 constant adminC = 0xCAFE;
    uint256 constant merchantKey = 0x3E5C;
    uint256 constant serverKey = 0x5E52;
    uint256 constant stranger = 0x5EED;
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    string constant WINDOW = "https://sign.welsent.com";
    string constant CABINET = "https://app.welsent.com";
    bytes32 constant REASON = keccak256("order 17");

    function setUp() public virtual {
        vm.warp(1_800_000_000 + 1234); // inside a bucket, not at its start
        vm.etch(address(0x100), address(new P256PrecompileMock()).code);
        p256 = P256PrecompileMock(address(0x100));
        escrow = deploy(0xff, keys(adminA), 1);
        usd = new BlockingUsd();
        other = new BlockingUsd();
    }

    function origins() internal pure returns (string[] memory list) {
        list = new string[](1);
        list[0] = WINDOW;
    }

    function deploy(bytes1 prefix, WelsentQuorumAdmins.AdminKey[] memory admins, uint256 threshold) internal returns (WelsentEscrow) {
        WelsentEscrow implementation = new WelsentEscrow(prefix, 3 days, 1 hours, 8 days, origins());
        return WelsentEscrow(address(new WelsentEscrowProxy(
            address(implementation), abi.encodeCall(WelsentEscrow.initialize, (owner, operator, admins, threshold))
        )));
    }

    function key(uint256 privateKey) internal pure returns (WelsentQuorumAdmins.AdminKey memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(privateKey);
        return WelsentQuorumAdmins.AdminKey(bytes32(x), bytes32(y));
    }

    function keys(uint256 a) internal pure returns (WelsentQuorumAdmins.AdminKey[] memory list) {
        list = new WelsentQuorumAdmins.AdminKey[](1);
        list[0] = key(a);
    }

    function keys(uint256 a, uint256 b, uint256 c) internal pure returns (WelsentQuorumAdmins.AdminKey[] memory list) {
        list = new WelsentQuorumAdmins.AdminKey[](3);
        (list[0], list[1], list[2]) = (key(a), key(b), key(c));
    }

    function authorityOf(uint256 privateKey) internal pure returns (bytes32) {
        WelsentQuorumAdmins.AdminKey memory k = key(privateKey);
        return keccak256(abi.encode(uint8(1), abi.encode(k.x, k.y)));
    }

    function template() internal view returns (Template memory) {
        return Template({
            version: 1, mode: 0, token: address(usd), merchant: merchant, authority: authorityOf(merchantKey), treasury: treasury,
            welsentBps: 100, platform: platform, platformBps: 250, maxGasPerRelease: 5e6, maxGasPerRefund: 3e6, holdPeriod: 7 days, ext: 0
        });
    }

    function batch(uint256 index) internal view returns (Terms memory) {
        return Terms(template(), bytes32(index), address(0));
    }

    function bound() internal view returns (Terms memory terms) {
        terms = Terms(template(), keccak256("payment"), payer);
        terms.template.mode = 1;
    }

    function assertion(uint256 privateKey, bytes32 challenge, string memory origin) internal returns (WebAuthn.WebAuthnAuth memory) {
        bytes memory authenticatorData = abi.encodePacked(sha256("welsent.test"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true),
            '","origin":"', origin, '","crossOrigin":false}'
        );
        bytes32 hash = sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(privateKey, hash);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        WelsentQuorumAdmins.AdminKey memory k = key(privateKey);
        p256.record(hash, r, s, k.x, k.y);
        return WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: s});
    }

    function adminSignature(uint256 privateKey, bytes32 action) internal returns (WelsentQuorumAdmins.AdminSignature memory) {
        uint48 until = uint48(block.timestamp + 1 hours);
        WelsentQuorumAdmins.AdminKey memory k = key(privateKey);
        return WelsentQuorumAdmins.AdminSignature(k.x, k.y, until, assertion(privateKey, escrow.adminDigest(escrow.adminNonce(), until, action), "https://admin.welsent.com"));
    }

    function signed(uint256 a, bytes32 action) internal returns (WelsentQuorumAdmins.AdminSignature[] memory list) {
        list = new WelsentQuorumAdmins.AdminSignature[](1);
        list[0] = adminSignature(a, action);
    }

    function signed(uint256 a, uint256 b, bytes32 action) internal returns (WelsentQuorumAdmins.AdminSignature[] memory list) {
        list = new WelsentQuorumAdmins.AdminSignature[](2);
        (list[0], list[1]) = (adminSignature(a, action), adminSignature(b, action));
    }

    function fund(Terms memory terms, uint256 amount) internal returns (address receiver) {
        receiver = escrow.receiverOf(terms);
        usd.mint(receiver, amount);
    }

    function available(address receiver, address token) internal view returns (uint256 free) {
        (,,,, free) = escrow.accountOf(receiver, token);
    }

    function seqOf(address receiver, address token) internal view returns (uint256 seq) {
        (,, seq,,) = escrow.accountOf(receiver, token);
    }

    function freeze(Terms memory terms, address token, uint256 amount) internal {
        WelsentQuorumAdmins.AdminSignature[] memory s = signed(adminA, escrow.freezeAction(escrow.receiverOf(terms), token, amount, REASON));
        escrow.freeze(terms, token, amount, REASON, s);
    }

    function releaseFrozen(Terms memory terms, address token, uint256 amount) internal {
        WelsentQuorumAdmins.AdminSignature[] memory s = signed(adminA, escrow.releaseFrozenAction(escrow.receiverOf(terms), token, amount, REASON));
        escrow.releaseFrozen(terms, token, amount, REASON, s);
    }
}

contract WelsentEscrowTest is EscrowFixture {
    // ── Address and terms ──────────────────────────────────────────────────────────────────────────────────────────

    function test_theAddressIsTheCloneAndCommitsToEveryField() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        bytes32 salt = keccak256(abi.encode(keccak256(abi.encode(terms.template)), terms.index, terms.refundTo));
        bytes memory clone = abi.encodePacked(hex"602c3d8160093d39f33d3d3d3d363d3d37363d73", escrow.receiverImplementation(), hex"5af43d3d93803e602a57fd5bf3");
        assertEq(escrow.saltOf(terms), salt);
        assertEq(receiver.code.length, 0);
        vm.prank(operator);
        escrow.release(terms, address(usd), 100e6, 0, 0, 0);
        assertGt(receiver.code.length, 0);
        assertEq(receiver, vm.computeCreate2Address(salt, keccak256(clone), address(escrow)));
        assertEq(WelsentEscrowReceiver(payable(receiver)).escrow(), address(escrow));

        address[12] memory seen;
        for (uint256 i = 0; i < 12; i++) {
            Terms memory t = bound();
            if (i == 1) t.template.token = address(other);
            if (i == 2) t.template.merchant = anyone;
            if (i == 3) t.template.authority = 0;
            if (i == 4) t.template.treasury = anyone;
            if (i == 5) t.template.welsentBps++;
            if (i == 6) t.template.platform = anyone;
            if (i == 7) t.template.platformBps++;
            if (i == 8) t.template.maxGasPerRelease++;
            if (i == 9) t.template.holdPeriod--;
            if (i == 10) t.index = bytes32(uint256(2));
            if (i == 11) t.template.maxGasPerRefund++;
            seen[i] = escrow.receiverOf(t);
            for (uint256 j = 0; j < i; j++) assertTrue(seen[j] != seen[i]);
        }
        Terms memory unbound = bound();
        unbound.refundTo = address(0);
        assertTrue(escrow.receiverOf(unbound) != seen[0]);
    }

    function test_tronPrefixGivesAnotherAddress() public {
        WelsentEscrow tron = deploy(0x41, keys(adminA), 1);
        Terms memory terms = batch(1);
        bytes memory clone = abi.encodePacked(hex"602c3d8160093d39f33d3d3d3d363d3d37363d73", tron.receiverImplementation(), hex"5af43d3d93803e602a57fd5bf3");
        address expected = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0x41), address(tron), tron.saltOf(terms), keccak256(clone))))));
        assertEq(tron.receiverOf(terms), expected);
    }

    function refused(Terms memory terms, bytes4 reason) internal {
        vm.expectRevert(reason);
        escrow.receiverOf(terms);
        vm.expectRevert(reason);
        escrow.giveNotice(terms, address(usd));
    }

    function test_termsAreCheckedAtTheirBounds() public {
        for (uint256 i = 0; i < 16; i++) {
            Terms memory t = batch(1);
            if (i == 0) t.template.version = 2;
            if (i == 1) t.template.ext = bytes32(uint256(1));
            if (i == 2) t.template.mode = 2;
            if (i == 3) t.template.merchant = address(0);
            if (i == 4) t.template.treasury = address(0);
            if (i == 5) t.template.merchant = treasury;
            if (i == 6) t.template.platform = merchant;
            if (i == 7) t.template.platform = treasury;
            if (i == 8) t.template.merchant = address(usd);
            if (i == 9) t.template.merchant = address(escrow);
            if (i == 10) t.template.treasury = address(usd);
            if (i == 11) t.template.treasury = address(escrow);
            if (i == 12) t.template.platform = address(usd);
            if (i == 13) t.template.platform = address(escrow);
            if (i == 14) t.template.version = 0;
            if (i == 15) t.template.mode = 255;
            refused(t, WelsentEscrow.InvalidTerms.selector);
        }
        for (uint256 i = 0; i < 4; i++) {
            Terms memory t = batch(1);
            if (i == 0) t.template.welsentBps = 201;
            if (i == 1) t.template.platformBps = 5001;
            if (i == 2) t.template.platformBps = 0;
            if (i == 3) t.template.platform = address(0);
            refused(t, WelsentEscrow.InvalidShares.selector);
        }
        Terms memory hold = batch(1);
        hold.template.holdPeriod = uint32(3 days - 1);
        refused(hold, WelsentEscrow.InvalidHoldPeriod.selector);
        hold.template.holdPeriod = uint32(7 days + 1);
        refused(hold, WelsentEscrow.InvalidHoldPeriod.selector);

        address[5] memory bad = [merchant, treasury, platform, address(usd), address(escrow)];
        for (uint256 i = 0; i < 5; i++) {
            Terms memory t = bound();
            t.refundTo = bad[i];
            refused(t, WelsentEscrow.InvalidRefundAddress.selector);
        }
        Terms memory batchWithPayer = batch(1);
        batchWithPayer.refundTo = payer;
        refused(batchWithPayer, WelsentEscrow.InvalidRefundAddress.selector);

        Terms memory atBounds = batch(1);
        (atBounds.template.welsentBps, atBounds.template.platformBps, atBounds.template.holdPeriod) = (200, 5000, 3 days);
        escrow.receiverOf(atBounds);
        (atBounds.template.welsentBps, atBounds.template.platformBps, atBounds.template.platform) = (0, 0, address(0));
        escrow.receiverOf(atBounds);
    }

    // ── Release ────────────────────────────────────────────────────────────────────────────────────────────────────

    function test_releaseSplitsWithinTheCapsAndInParts() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 1000e6);
        vm.startPrank(operator);
        vm.expectEmit(address(escrow));
        emit WelsentEscrow.Released(receiver, terms.index, address(usd), 1, 382e6, 10e6, 4e6, 4e6, false);
        escrow.release(terms, address(usd), 400e6, 4e6, 4e6, 0);
        assertEq(usd.balanceOf(merchant), 382e6);
        assertEq(usd.balanceOf(platform), 10e6);
        assertEq(usd.balanceOf(treasury), 8e6);
        assertEq(available(receiver, address(usd)), 600e6);
        escrow.release(terms, address(usd), 600e6, 0, 0, 1);
        assertEq(usd.balanceOf(receiver), 0);
        assertEq(usd.balanceOf(platform), 25e6);
        // The same receiver goes on receiving.
        usd.mint(receiver, 1);
        escrow.release(terms, address(usd), 1, 0, 0, 2);
        vm.stopPrank();
        assertEq(usd.balanceOf(merchant), 382e6 + 585e6 + 1);
    }

    function test_releaseRefusesWhatIsOutsideTheCaps() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 1000e6);
        vm.expectRevert(WelsentEscrow.OnlyOperator.selector);
        escrow.release(terms, address(usd), 100e6, 0, 0, 0);
        vm.startPrank(operator);
        vm.expectRevert(WelsentEscrow.FeeAboveCap.selector);
        escrow.release(terms, address(usd), 100e6, 1e6 + 1, 0, 0);
        vm.expectRevert(WelsentEscrow.GasSurchargeAboveCap.selector);
        escrow.release(terms, address(usd), 100e6, 1e6, 5e6 + 1, 0);
        // Not above a fifth of the amount either.
        vm.expectRevert(WelsentEscrow.GasSurchargeAboveCap.selector);
        escrow.release(terms, address(usd), 10e6, 0, 2e6 + 1, 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 1000e6));
        escrow.release(terms, address(usd), 1000e6 + 1, 0, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 1000e6));
        escrow.release(terms, address(usd), 0, 0, 0, 0);
        escrow.release(terms, address(usd), 100e6, 1e6, 5e6, 0);
        // The same call again moves nothing.
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.UnexpectedSequence.selector, 1));
        escrow.release(terms, address(usd), 100e6, 1e6, 5e6, 0);
        vm.stopPrank();
        assertEq(usd.balanceOf(receiver), 900e6);
    }

    function testFuzz_releaseSplit(uint96 amount, uint16 welsentBps, uint16 platformBps, uint96 gasSurcharge) public {
        Terms memory terms = batch(1);
        amount = uint96(bound(amount, 1, type(uint96).max));
        terms.template.welsentBps = uint16(bound(welsentBps, 0, 200));
        terms.template.platformBps = uint16(bound(platformBps, 1, 5000));
        terms.template.maxGasPerRelease = type(uint128).max;
        uint256 fee = uint256(amount) * terms.template.welsentBps / 10_000;
        uint256 surcharge = bound(gasSurcharge, 0, uint256(amount) / 5);
        fund(terms, amount);
        vm.prank(operator);
        escrow.release(terms, address(usd), amount, fee, surcharge, 0);
        uint256 share = uint256(amount) * terms.template.platformBps / 10_000;
        assertEq(usd.balanceOf(platform), share);
        assertEq(usd.balanceOf(treasury), fee + surcharge);
        assertEq(usd.balanceOf(merchant), amount - share - fee - surcharge);
        assertGt(usd.balanceOf(merchant), 0);
    }

    function test_anotherTokenAndTheNativeCoinGoWholeToTheMerchant() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 50e6);
        other.mint(receiver, 7e6);
        vm.deal(receiver, 1 ether);
        vm.startPrank(operator);
        vm.expectRevert(WelsentEscrow.FeeInOtherToken.selector);
        escrow.release(terms, address(other), 7e6, 1, 0, 0);
        vm.expectRevert(WelsentEscrow.FeeInOtherToken.selector);
        escrow.release(terms, address(other), 7e6, 0, 1, 0);
        escrow.release(terms, address(other), 7e6, 0, 0, 0);
        vm.stopPrank();
        uint256 bucket = escrow.giveNotice(terms, address(0));
        vm.warp(escrow.noticeReadyAt(terms, bucket));
        escrow.releaseNoticed(terms, address(0), bucket);
        assertEq(other.balanceOf(merchant), 7e6);
        assertEq(merchant.balance, 1 ether);
        assertEq(available(receiver, address(usd)), 50e6);
    }

    function test_invoiceInTheNativeCoinIsShared() public {
        Terms memory terms = batch(1);
        terms.template.token = address(0);
        address receiver = escrow.receiverOf(terms);
        vm.deal(receiver, 100 ether);
        vm.prank(operator);
        escrow.release(terms, address(0), 100 ether, 1 ether, 5e6, 0);
        assertEq(platform.balance, 2.5 ether);
        assertEq(treasury.balance, 1 ether + 5e6);
        assertEq(merchant.balance, 96.5 ether - 5e6);
    }

    function test_tokensThatLie() public {
        FalseReturnUsdt tron = new FalseReturnUsdt();
        Terms memory terms = batch(1);
        terms.template.token = address(tron);
        tron.mint(escrow.receiverOf(terms), 100e6);
        vm.startPrank(operator);
        escrow.release(terms, address(tron), 100e6, 1e6, 0, 0);
        assertEq(tron.balanceOf(merchant), 96.5e6);

        ShortTransferToken short = new ShortTransferToken();
        terms.template.token = address(short);
        short.mint(escrow.receiverOf(terms), 100e6);
        vm.expectRevert(WelsentEscrowReceiver.MovedAnotherAmount.selector);
        escrow.release(terms, address(short), 100e6, 1e6, 0, 0);

        LyingToken lying = new LyingToken();
        terms.template.token = address(lying);
        lying.mint(escrow.receiverOf(terms), 100e6);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.TransferRefused.selector, merchant));
        escrow.release(terms, address(lying), 100e6, 1e6, 0, 0);
        vm.stopPrank();
    }

    function test_onlyTheEscrowMovesAReceiver() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 2e6);
        vm.prank(operator);
        escrow.release(terms, address(usd), 1e6, 0, 0, 0);
        vm.expectRevert(WelsentEscrowReceiver.OnlyEscrow.selector);
        WelsentEscrowReceiver(payable(receiver)).send(address(usd), anyone, 1e6);
    }

    function test_aRecipientCannotReenter() public {
        CallsBack hostile = new CallsBack();
        Terms memory terms = batch(1);
        terms.template.token = address(0);
        terms.template.platform = address(hostile);
        address receiver = escrow.receiverOf(terms);
        vm.deal(receiver, 10 ether);
        uint256 bucket = escrow.giveNotice(terms, address(0));
        vm.warp(escrow.noticeReadyAt(terms, bucket));
        bytes[2] memory calls = [
            abi.encodeCall(escrow.releaseNoticed, (terms, address(0), bucket)),
            abi.encodeCall(escrow.giveNotice, (terms, address(0)))
        ];
        for (uint256 i = 0; i < 2; i++) {
            hostile.arm(address(escrow), calls[i]);
            vm.prank(operator);
            escrow.release(terms, address(0), 1 ether, 0, 0, i);
            assertTrue(hostile.called());
            assertEq(bytes4(hostile.reason()), ReentrancyGuard.Reentrancy.selector);
        }
        assertEq(address(hostile).balance, 0.05 ether);
        assertEq(receiver.balance, 8 ether);
    }

    // ── A blocked recipient ────────────────────────────────────────────────────────────────────────────────────────

    function test_aBlockedPlatformOrTreasuryIsOwedAndTheMerchantIsPaid() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 200e6);
        usd.setBlocked(platform, true);
        usd.setBlocked(treasury, true);
        vm.prank(operator);
        escrow.release(terms, address(usd), 100e6, 1e6, 2e6, 0);
        assertEq(usd.balanceOf(merchant), 94.5e6);
        assertEq(escrow.owedTo(receiver, address(usd), platform), 2.5e6);
        assertEq(escrow.owedTo(receiver, address(usd), treasury), 3e6);
        assertEq(available(receiver, address(usd)), 100e6);
        // What is owed cannot be released to somebody else.
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 100e6));
        escrow.release(terms, address(usd), 100e6 + 1, 0, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.TransferRefused.selector, platform));
        escrow.payOwed(receiver, address(usd), platform);
        usd.setBlocked(platform, false);
        vm.prank(anyone);
        escrow.payOwed(receiver, address(usd), platform);
        assertEq(usd.balanceOf(platform), 2.5e6);
        vm.expectRevert(WelsentEscrow.NothingOwed.selector);
        escrow.payOwed(receiver, address(usd), platform);
        vm.expectRevert(WelsentEscrow.NothingOwed.selector);
        escrow.payOwed(receiver, address(usd), anyone);
        assertEq(usd.balanceOf(receiver), 103e6);
    }

    function test_aBlockedMerchantStopsTheReleaseAndKeepsTheMoney() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        usd.setBlocked(merchant, true);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.TransferRefused.selector, merchant));
        escrow.release(terms, address(usd), 100e6, 0, 0, 0);
        assertEq(available(receiver, address(usd)), 100e6);
        assertEq(seqOf(receiver, address(usd)), 0);
    }

    /// Nobody makes a payable part "owed" by sending the call with too little gas.
    function test_littleGasDoesNotCreateADebt() public {
        HeavyToken heavy = new HeavyToken();
        heavy.setHeavy(treasury);
        Terms memory terms = batch(1);
        terms.template.token = address(heavy);
        address receiver = escrow.receiverOf(terms);
        heavy.mint(receiver, 200e6);
        // A debt from before: writing a second one is then cheap.
        heavy.setBlocked(treasury, true);
        vm.prank(operator);
        escrow.release(terms, address(heavy), 100e6, 1e6, 0, 0);
        heavy.setBlocked(treasury, false);
        uint256 bucket = escrow.giveNotice(terms, address(heavy));
        vm.warp(escrow.noticeReadyAt(terms, bucket));
        uint256 state = vm.snapshotState();
        uint256 completed;
        for (uint256 gasLimit = 200_000; gasLimit < 1_500_000; gasLimit += 5_000) {
            (bool ok,) = address(escrow).call{gas: gasLimit}(abi.encodeCall(escrow.releaseNoticed, (terms, address(heavy), bucket)));
            if (ok) completed++;
            (,,, uint256 owed,) = escrow.accountOf(receiver, address(heavy));
            assertEq(owed, 1e6);
            vm.revertToState(state);
        }
        assertGt(completed, 0);
    }

    function test_aRecipientThatRefusesTheNativeCoin() public {
        RefusesNative closed = new RefusesNative();
        Terms memory terms = batch(1);
        terms.template.token = address(0);
        terms.template.platform = address(closed);
        address receiver = escrow.receiverOf(terms);
        vm.deal(receiver, 10 ether);
        vm.prank(operator);
        escrow.release(terms, address(0), 10 ether, 0, 0, 0);
        assertEq(escrow.owedTo(receiver, address(0), address(closed)), 0.25 ether);
        closed.setOpen(true);
        escrow.payOwed(receiver, address(0), address(closed));
        assertEq(address(closed).balance, 0.25 ether);
    }

    // ── Notice ─────────────────────────────────────────────────────────────────────────────────────────────────────

    function test_anyoneReleasesWhatWasThereAtTheNoticeExactlyWhenDue() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        vm.prank(owner);
        escrow.disableOperator();
        vm.prank(anyone);
        uint256 bucket = escrow.giveNotice(terms, address(usd));
        uint256 readyAt = escrow.noticeReadyAt(terms, bucket);
        assertGe(readyAt, block.timestamp + 7 days);
        assertLe(readyAt, block.timestamp + 7 days + 1 hours);
        usd.mint(receiver, 30e6); // after the notice
        vm.warp(readyAt - 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.NoticeNotDue.selector, readyAt));
        escrow.releaseNoticed(terms, address(usd), bucket);
        vm.warp(readyAt);
        vm.prank(anyone);
        escrow.releaseNoticed(terms, address(usd), bucket);
        assertEq(usd.balanceOf(merchant), 96.5e6);
        assertEq(usd.balanceOf(platform), 2.5e6);
        assertEq(usd.balanceOf(treasury), 1e6);
        assertEq(available(receiver, address(usd)), 30e6);
        vm.expectRevert(WelsentEscrow.NoticeUsedUp.selector);
        escrow.releaseNoticed(terms, address(usd), bucket);
        vm.expectRevert(WelsentEscrow.NothingToNotice.selector);
        escrow.releaseNoticed(terms, address(usd), bucket + 1);
    }

    function test_aQuietReceiverDoesNotLetAFreshPaymentOut() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 1e6);
        uint256 old = escrow.giveNotice(terms, address(usd));
        vm.warp(block.timestamp + 30 days);
        usd.mint(receiver, 500e6);
        escrow.releaseNoticed(terms, address(usd), old);
        assertEq(available(receiver, address(usd)), 500e6);
        vm.expectRevert(WelsentEscrow.NoticeUsedUp.selector);
        escrow.releaseNoticed(terms, address(usd), old);
    }

    function test_noticesDoNotDelayEachOtherAndCountWhatLeft() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        uint256 first = escrow.giveNotice(terms, address(usd));
        usd.mint(receiver, 10e6);
        assertEq(escrow.giveNotice(terms, address(usd)), first); // the same hour: raised
        assertEq(escrow.noticeOf(receiver, address(usd), first), 110e6);
        vm.warp(block.timestamp + 6 days);
        usd.mint(receiver, 40e6);
        vm.prank(anyone);
        uint256 second = escrow.giveNotice(terms, address(usd));
        vm.prank(operator);
        escrow.release(terms, address(usd), 30e6, 0, 0, 0);
        freeze(terms, address(usd), 50e6);
        vm.warp(escrow.noticeReadyAt(terms, first));
        escrow.releaseNoticed(terms, address(usd), first); // 110 - 30 - 50
        assertEq(available(receiver, address(usd)), 40e6);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.NoticeNotDue.selector, escrow.noticeReadyAt(terms, second)));
        escrow.releaseNoticed(terms, address(usd), second);
        vm.warp(escrow.noticeReadyAt(terms, second));
        escrow.releaseNoticed(terms, address(usd), second);
        assertEq(usd.balanceOf(receiver), 50e6);
    }

    function test_nothingToNotice() public {
        Terms memory terms = batch(1);
        vm.expectRevert(WelsentEscrow.NothingToNotice.selector);
        escrow.giveNotice(terms, address(usd));
        fund(terms, 5e6);
        freeze(terms, address(usd), 5e6);
        vm.expectRevert(WelsentEscrow.NothingToNotice.selector);
        escrow.giveNotice(terms, address(usd));
    }

    // ── A bound payer ──────────────────────────────────────────────────────────────────────────────────────────────

    function test_aBoundPaymentGoesBackToItsPayerOnly() public {
        Terms memory terms = bound();
        address receiver = fund(terms, 100e6);
        other.mint(receiver, 3e6);
        vm.expectRevert(WelsentEscrow.OnlyOperator.selector);
        escrow.refundPayer(terms, address(usd), 40e6, 0, 0);
        vm.startPrank(operator);
        escrow.refundPayer(terms, address(usd), 40e6, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.UnexpectedSequence.selector, 1));
        escrow.refundPayer(terms, address(usd), 40e6, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 60e6));
        escrow.refundPayer(terms, address(usd), 60e6 + 1, 0, 1);
        vm.stopPrank();
        uint256 bucket = escrow.giveNotice(terms, address(usd));
        escrow.giveNotice(terms, address(other));
        vm.warp(escrow.noticeReadyAt(terms, bucket));
        escrow.releaseNoticed(terms, address(usd), bucket);
        escrow.releaseNoticed(terms, address(other), bucket);
        assertEq(usd.balanceOf(payer), 100e6);
        assertEq(other.balanceOf(payer), 3e6);
        assertEq(usd.balanceOf(treasury), 0);
    }

    function test_noBoundPayerNoOperatorRefund() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        vm.prank(operator);
        vm.expectRevert(WelsentEscrow.NoBoundPayer.selector);
        escrow.refundPayer(terms, address(usd), 1, 0, 0);
    }

    // ── Freeze ─────────────────────────────────────────────────────────────────────────────────────────────────────

    function test_frozenMoneyLeavesOnlyToTheMerchantByTheAdmins() public {
        Terms memory terms = bound();
        address receiver = fund(terms, 100e6);
        uint256 bucket = escrow.giveNotice(terms, address(usd));
        freeze(terms, address(usd), 60e6);
        WelsentQuorumAdmins.AdminSignature[] memory tooMuch = signed(adminA, escrow.freezeAction(receiver, address(usd), 40e6 + 1, REASON));
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 40e6));
        escrow.freeze(terms, address(usd), 40e6 + 1, REASON, tooMuch);
        vm.startPrank(operator);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 40e6));
        escrow.release(terms, address(usd), 40e6 + 1, 0, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 40e6));
        escrow.refundPayer(terms, address(usd), 40e6 + 1, 0, 0);
        vm.stopPrank();
        vm.warp(escrow.noticeReadyAt(terms, bucket));
        escrow.releaseNoticed(terms, address(usd), bucket);
        assertEq(usd.balanceOf(payer), 40e6);
        assertEq(usd.balanceOf(receiver), 60e6);
        WelsentQuorumAdmins.AdminSignature[] memory more = signed(adminA, escrow.releaseFrozenAction(receiver, address(usd), 60e6 + 1, REASON));
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 60e6));
        escrow.releaseFrozen(terms, address(usd), 60e6 + 1, REASON, more);
        releaseFrozen(terms, address(usd), 60e6);
        assertEq(usd.balanceOf(payer), 40e6);
        assertEq(usd.balanceOf(merchant), 57.9e6); // the platform's 2.5% and Welsent's cap of 1%
        assertEq(usd.balanceOf(receiver), 0);
    }

    function test_aFreezeSignatureIsOnlyForThatReceiverTokenAmountAndReason() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        fund(batch(2), 100e6);
        WelsentQuorumAdmins.AdminSignature[] memory s = signed(adminA, escrow.freezeAction(receiver, address(usd), 10e6, REASON));
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.freeze(batch(2), address(usd), 10e6, REASON, s);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.freeze(terms, address(other), 10e6, REASON, s);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.freeze(terms, address(usd), 11e6, REASON, s);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.freeze(terms, address(usd), 10e6, bytes32(0), s);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.releaseFrozen(terms, address(usd), 10e6, REASON, s);
        escrow.freeze(terms, address(usd), 10e6, REASON, s);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.freeze(terms, address(usd), 10e6, REASON, s);
    }

    // ── Operator ───────────────────────────────────────────────────────────────────────────────────────────────────

    function test_operatorIsNamedByAdminsAndDisabledByTheOwnerOrItself() public {
        vm.prank(anyone);
        vm.expectRevert(WelsentEscrow.OnlyOwnerOrOperator.selector);
        escrow.disableOperator();
        vm.prank(operator);
        escrow.disableOperator();
        assertEq(escrow.operator(), address(0));
        vm.prank(owner);
        vm.expectRevert(WelsentQuorumAdmins.NothingPending.selector);
        escrow.disableOperator();
        WelsentQuorumAdmins.AdminSignature[] memory s = signed(adminA, keccak256(abi.encode("SET_OPERATOR", anyone)));
        escrow.setOperator(anyone, s);
        assertEq(escrow.operator(), anyone);
        vm.prank(owner);
        escrow.disableOperator();
        assertEq(escrow.operator(), address(0));
    }
}

contract WelsentEscrowRefundTest is EscrowFixture {
    bytes32 constant REFUND_ID = keccak256("refund");
    uint48 until;
    address buyer = makeAddr("buyer");

    function setUp() public override {
        super.setUp();
        until = uint48(block.timestamp + 1 days);
    }

    function keySignature(uint256 privateKey, bytes32 digest, string memory origin) internal returns (KeySignature memory) {
        WelsentQuorumAdmins.AdminKey memory k = key(privateKey);
        return KeySignature(1, abi.encode(k.x, k.y), abi.encode(assertion(privateKey, digest, origin)));
    }

    function byKey(uint256 privateKey, bytes32 digest, string memory origin) internal returns (RefundProof memory proof) {
        proof.signer = keySignature(privateKey, digest, origin);
    }

    function byServer(Terms memory terms, uint256 signer, uint256 authority, bytes32 digest, uint48 certifiedUntil, string memory origin)
        internal
        returns (RefundProof memory)
    {
        bytes32 certificate = escrow.certificateDigest(escrow.templateHash(terms.template), authorityOf(signer), certifiedUntil);
        return RefundProof(keySignature(signer, digest, "welsent:server-signer"), certifiedUntil, keySignature(authority, certificate, origin));
    }

    function refund(Terms memory terms, address to, uint256 amount, RefundProof memory proof) internal {
        vm.prank(operator);
        escrow.refundSigned(terms, address(usd), to, amount, 0, REFUND_ID, until, proof);
    }

    function digestOf(Terms memory terms, address to, uint256 amount) internal view returns (bytes32) {
        return escrow.refundDigest(escrow.receiverOf(terms), address(usd), to, amount, 0, REFUND_ID, until);
    }

    function test_theMerchantsKeyRefundsOnceToTheSignedAddress() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        RefundProof memory proof = byKey(merchantKey, digestOf(terms, buyer, 20e6), WINDOW);
        vm.expectRevert(WelsentEscrow.OnlyOperator.selector);
        escrow.refundSigned(terms, address(usd), buyer, 20e6, 0, REFUND_ID, until, proof);
        vm.expectEmit(address(escrow));
        emit WelsentEscrow.Refunded(receiver, terms.index, address(usd), 1, buyer, 20e6, 0, REFUND_ID);
        refund(terms, buyer, 20e6, proof);
        assertEq(usd.balanceOf(buyer), 20e6);
        assertEq(usd.balanceOf(treasury), 0);
        vm.expectRevert(WelsentEscrow.RefundAlreadyUsed.selector);
        refund(terms, buyer, 20e6, proof);
    }

    // ── The network fee of a refund ────────────────────────────────────────────────────────────────────────────────

    function signedWithGas(Terms memory terms, address token, uint256 amount, uint256 gas) internal returns (RefundProof memory) {
        return byKey(merchantKey, escrow.refundDigest(escrow.receiverOf(terms), token, buyer, amount, gas, REFUND_ID, until), WINDOW);
    }

    function refundWithGas(Terms memory terms, address token, uint256 amount, uint256 gas, RefundProof memory proof) internal {
        vm.prank(operator);
        escrow.refundSigned(terms, token, buyer, amount, gas, REFUND_ID, until, proof);
    }

    function test_theNetworkFeeComesOutOfTheRefundedPayment() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 150e6);
        RefundProof memory proof = signedWithGas(terms, address(usd), 100e6, 2.8e6);
        vm.expectEmit(address(escrow));
        emit WelsentEscrow.Refunded(receiver, terms.index, address(usd), 1, buyer, 97.2e6, 2.8e6, REFUND_ID);
        refundWithGas(terms, address(usd), 100e6, 2.8e6, proof);
        assertEq(usd.balanceOf(buyer), 97.2e6);
        assertEq(usd.balanceOf(treasury), 2.8e6);
        assertEq(usd.balanceOf(platform), 0);
        assertEq(available(receiver, address(usd)), 50e6);
        vm.expectRevert(WelsentEscrow.RefundAlreadyUsed.selector);
        refundWithGas(terms, address(usd), 100e6, 2.8e6, proof);
    }

    function test_theOperatorCannotChangeTheSignedNetworkFee() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        RefundProof memory proof = signedWithGas(terms, address(usd), 100e6, 1e6);
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refundWithGas(terms, address(usd), 100e6, 1e6 + 1, proof);
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refundWithGas(terms, address(usd), 100e6, 0, proof);
        refundWithGas(terms, address(usd), 100e6, 1e6, proof);
    }

    function test_theNetworkFeeHasTwoCapsEvenWhenSigned() public {
        Terms memory terms = batch(1);
        fund(terms, 200e6);
        RefundProof memory proof = signedWithGas(terms, address(usd), 100e6, 3e6 + 1);
        vm.expectRevert(WelsentEscrow.RefundGasAboveCap.selector);
        refundWithGas(terms, address(usd), 100e6, 3e6 + 1, proof);
        proof = signedWithGas(terms, address(usd), 10e6, 2e6 + 1);
        vm.expectRevert(WelsentEscrow.RefundGasAboveCap.selector);
        refundWithGas(terms, address(usd), 10e6, 2e6 + 1, proof);
        refundWithGas(terms, address(usd), 10e6, 2e6, signedWithGas(terms, address(usd), 10e6, 2e6));
        refundWithGas(terms, address(usd), 100e6, 3e6, signedWithGas(terms, address(usd), 100e6, 3e6));
        assertEq(usd.balanceOf(buyer), 105e6);
        assertEq(usd.balanceOf(treasury), 5e6);
    }

    function test_theBoundPayersRefundHasTheSameCaps() public {
        Terms memory terms = bound();
        address receiver = fund(terms, 110e6);
        vm.startPrank(operator);
        vm.expectRevert(WelsentEscrow.RefundGasAboveCap.selector);
        escrow.refundPayer(terms, address(usd), 100e6, 3e6 + 1, 0);
        vm.expectRevert(WelsentEscrow.RefundGasAboveCap.selector);
        escrow.refundPayer(terms, address(usd), 10e6, 2e6 + 1, 0);
        escrow.refundPayer(terms, address(usd), 100e6, 3e6, 0);
        escrow.refundPayer(terms, address(usd), 10e6, 2e6, 1);
        vm.stopPrank();
        assertEq(usd.balanceOf(payer), 105e6);
        assertEq(usd.balanceOf(treasury), 5e6);
        assertEq(usd.balanceOf(receiver), 0);
    }

    function test_termsMayAllowNoNetworkFee() public {
        Terms memory terms = bound();
        terms.template.maxGasPerRefund = 0;
        fund(terms, 100e6);
        vm.startPrank(operator);
        vm.expectRevert(WelsentEscrow.RefundGasAboveCap.selector);
        escrow.refundPayer(terms, address(usd), 100e6, 1, 0);
        escrow.refundPayer(terms, address(usd), 100e6, 0, 0);
        vm.stopPrank();
        assertEq(usd.balanceOf(payer), 100e6);
    }

    function test_noSignedNetworkFeeInAnotherToken() public {
        Terms memory terms = batch(1);
        other.mint(escrow.receiverOf(terms), 100e6);
        RefundProof memory proof = signedWithGas(terms, address(other), 100e6, 1);
        vm.expectRevert(WelsentEscrow.FeeInOtherToken.selector);
        refundWithGas(terms, address(other), 100e6, 1, proof);
    }

    function test_noNetworkFeeInAnotherToken() public {
        Terms memory terms = bound();
        other.mint(escrow.receiverOf(terms), 100e6);
        vm.startPrank(operator);
        vm.expectRevert(WelsentEscrow.FeeInOtherToken.selector);
        escrow.refundPayer(terms, address(other), 100e6, 1, 0);
        escrow.refundPayer(terms, address(other), 100e6, 0, 0);
        vm.stopPrank();
        assertEq(other.balanceOf(payer), 100e6);
    }

    function test_aBlockedTreasuryDoesNotStopARefundButABlockedPayerDoes() public {
        Terms memory terms = bound();
        address receiver = fund(terms, 100e6);
        usd.setBlocked(payer, true);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.TransferRefused.selector, payer));
        escrow.refundPayer(terms, address(usd), 100e6, 1e6, 0);
        assertEq(usd.balanceOf(treasury), 0);
        usd.setBlocked(payer, false);
        usd.setBlocked(treasury, true);
        vm.prank(operator);
        escrow.refundPayer(terms, address(usd), 100e6, 1e6, 0);
        assertEq(usd.balanceOf(payer), 99e6);
        assertEq(escrow.owedTo(receiver, address(usd), treasury), 1e6);
        usd.setBlocked(treasury, false);
        escrow.payOwed(receiver, address(usd), treasury);
        assertEq(usd.balanceOf(treasury), 1e6);
    }

    function test_theNativeCoinPaysItsNetworkFeeToo() public {
        Terms memory terms = bound();
        terms.template.token = address(0);
        vm.deal(escrow.receiverOf(terms), 1e8);
        vm.prank(operator);
        escrow.refundPayer(terms, address(0), 1e8, 3e6, 0);
        assertEq(payer.balance, 0.97e8);
        assertEq(treasury.balance, 3e6);
    }

    function testFuzz_refundSplit(uint96 amount, uint96 gas, uint128 cap) public {
        Terms memory terms = bound();
        amount = uint96(bound(amount, 1, type(uint96).max));
        terms.template.maxGasPerRefund = cap;
        address receiver = fund(terms, amount);
        bool allowed = gas <= cap && uint256(gas) * 10_000 <= uint256(amount) * 2_000;
        vm.prank(operator);
        if (!allowed) vm.expectRevert(WelsentEscrow.RefundGasAboveCap.selector);
        escrow.refundPayer(terms, address(usd), amount, gas, 0);
        assertEq(usd.balanceOf(payer), allowed ? amount - gas : 0);
        assertEq(usd.balanceOf(treasury), allowed ? gas : 0);
        assertEq(usd.balanceOf(receiver), allowed ? 0 : amount);
    }

    function test_aRefundSignatureFitsNothingElse() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        fund(batch(2), 100e6);
        RefundProof memory proof = byKey(merchantKey, digestOf(terms, buyer, 20e6), WINDOW);
        bytes4 wrong = WelsentEscrow.InvalidRefundSignature.selector;
        vm.expectRevert(wrong);
        refund(terms, anyone, 20e6, proof);
        vm.expectRevert(wrong);
        refund(terms, buyer, 21e6, proof);
        vm.expectRevert(wrong);
        refund(batch(2), buyer, 20e6, proof);
        vm.startPrank(operator);
        vm.expectRevert(wrong);
        escrow.refundSigned(terms, address(other), buyer, 20e6, 0, REFUND_ID, until, proof);
        vm.expectRevert(wrong);
        escrow.refundSigned(terms, address(usd), buyer, 20e6, 0, REFUND_ID, until + 1, proof);
        vm.expectRevert(wrong);
        escrow.refundSigned(terms, address(usd), buyer, 20e6, 0, bytes32(0), until, proof);
        vm.stopPrank();
        vm.chainId(999);
        vm.expectRevert(wrong);
        refund(terms, buyer, 20e6, proof);
        vm.chainId(31337);
        vm.warp(until + 1);
        vm.expectRevert(WelsentEscrow.RefundExpired.selector);
        refund(terms, buyer, 20e6, proof);
        vm.warp(until);
        refund(terms, buyer, 20e6, proof);
    }

    function test_anotherEscrowRefusesTheSignature() public {
        Terms memory terms = batch(1);
        bytes32 digest = digestOf(terms, buyer, 20e6);
        RefundProof memory proof = byKey(merchantKey, digest, WINDOW);
        escrow = deploy(0xff, keys(adminA), 1);
        fund(terms, 100e6);
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refund(terms, buyer, 20e6, proof);
    }

    function test_whoMaySignARefund() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        bytes32 digest = digestOf(terms, buyer, 20e6);
        RefundProof memory strangers = byKey(stranger, digest, WINDOW);
        vm.expectRevert(WelsentEscrow.NotTheAuthority.selector);
        refund(terms, buyer, 20e6, strangers);
        RefundProof memory outside = byKey(merchantKey, digest, CABINET);
        vm.expectRevert(WelsentEscrow.NotFromSigningWindow.selector);
        refund(terms, buyer, 20e6, outside);
        RefundProof memory future = byKey(merchantKey, digest, WINDOW);
        future.signer.scheme = 2;
        vm.expectRevert(WelsentEscrow.NotTheAuthority.selector);
        refund(terms, buyer, 20e6, future);

        Terms memory unknown = batch(1);
        unknown.template.authority = keccak256(abi.encode(uint8(2), future.signer.key));
        fund(unknown, 100e6);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.UnknownScheme.selector, 2));
        refund(unknown, buyer, 20e6, future);

        Terms memory nobody = batch(1);
        nobody.template.authority = 0;
        fund(nobody, 100e6);
        RefundProof memory direct = byKey(merchantKey, digestOf(nobody, buyer, 20e6), WINDOW);
        vm.expectRevert(WelsentEscrow.NotTheAuthority.selector);
        refund(nobody, buyer, 20e6, direct);
        RefundProof memory certified = byServer(nobody, serverKey, merchantKey, digestOf(nobody, buyer, 20e6), until, WINDOW);
        vm.expectRevert(WelsentEscrow.NotTheAuthority.selector);
        refund(nobody, buyer, 20e6, certified);
    }

    function test_aRefundNeverGoesToARecipientOfReleases() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        address[7] memory bad = [merchant, treasury, platform, address(0), address(usd), address(escrow), escrow.receiverOf(terms)];
        for (uint256 i = 0; i < 7; i++) {
            RefundProof memory proof = byKey(merchantKey, digestOf(terms, bad[i], 20e6), WINDOW);
            vm.expectRevert(WelsentEscrow.InvalidRefundAddress.selector);
            refund(terms, bad[i], 20e6, proof);
        }
        Terms memory withPayer = bound();
        fund(withPayer, 100e6);
        RefundProof memory elsewhere = byKey(merchantKey, digestOf(withPayer, buyer, 20e6), WINDOW);
        vm.expectRevert(WelsentEscrow.InvalidRefundAddress.selector);
        refund(withPayer, buyer, 20e6, elsewhere);
        refund(withPayer, payer, 20e6, byKey(merchantKey, digestOf(withPayer, payer, 20e6), WINDOW));
        assertEq(usd.balanceOf(payer), 20e6);
    }

    function test_aRefundTakesOnlyWhatIsFree() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        freeze(terms, address(usd), 90e6);
        RefundProof memory proof = byKey(merchantKey, digestOf(terms, buyer, 11e6), WINDOW);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.InvalidAmount.selector, 10e6));
        refund(terms, buyer, 11e6, proof);
        // Refused as a whole: the signature is not used up.
        fund(terms, 1e6);
        refund(terms, buyer, 11e6, proof);
        assertEq(usd.balanceOf(buyer), 11e6);
    }

    function test_aCertifiedServerKeyRefunds() public {
        Terms memory terms = batch(1);
        fund(terms, 100e6);
        bytes32 digest = digestOf(terms, buyer, 20e6);
        uint48 certifiedUntil = uint48(block.timestamp + 365 days);
        RefundProof memory good = byServer(terms, serverKey, merchantKey, digest, certifiedUntil, WINDOW);

        RefundProof memory selfSigned = byServer(terms, serverKey, serverKey, digest, certifiedUntil, WINDOW);
        vm.expectRevert(WelsentEscrow.NotTheAuthority.selector);
        refund(terms, buyer, 20e6, selfSigned);
        RefundProof memory outside = byServer(terms, serverKey, merchantKey, digest, certifiedUntil, CABINET);
        vm.expectRevert(WelsentEscrow.NotFromSigningWindow.selector);
        refund(terms, buyer, 20e6, outside);
        RefundProof memory tooLong = byServer(terms, serverKey, merchantKey, digest, certifiedUntil + 1, WINDOW);
        vm.expectRevert(WelsentEscrow.CertificateTooLong.selector);
        refund(terms, buyer, 20e6, tooLong);
        RefundProof memory expired = byServer(terms, serverKey, merchantKey, digest, uint48(block.timestamp - 1), WINDOW);
        vm.expectRevert(WelsentEscrow.CertificateExpired.selector);
        refund(terms, buyer, 20e6, expired);
        // A good certificate, but the server signed something else.
        RefundProof memory otherDigest = byServer(terms, serverKey, merchantKey, keccak256("other"), certifiedUntil, WINDOW);
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refund(terms, buyer, 20e6, otherDigest);
        // Somebody else's certificate, another end date, another template.
        RefundProof memory foreign = byServer(terms, serverKey, merchantKey, digest, certifiedUntil, WINDOW);
        foreign.signer = byKey(stranger, digest, WINDOW).signer;
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refund(terms, buyer, 20e6, foreign);
        RefundProof memory stretched = byServer(terms, serverKey, merchantKey, digest, certifiedUntil - 1, WINDOW);
        stretched.certifiedUntil = certifiedUntil;
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refund(terms, buyer, 20e6, stretched);
        Terms memory second = batch(1);
        second.template.platformBps = 300;
        fund(second, 100e6);
        RefundProof memory moved = byServer(terms, serverKey, merchantKey, digestOf(second, buyer, 20e6), certifiedUntil, WINDOW);
        vm.expectRevert(WelsentEscrow.InvalidRefundSignature.selector);
        refund(second, buyer, 20e6, moved);

        refund(terms, buyer, 20e6, good);
        assertEq(usd.balanceOf(buyer), 20e6);
    }
}

contract WelsentEscrowAdminTest is EscrowFixture {
    bytes32 action = keccak256(abi.encode("SET_OPERATOR", address(7)));

    function test_initializedOnceAndTheImplementationNever() public {
        vm.expectRevert(WelsentEscrow.AlreadyInitialized.selector);
        escrow.initialize(anyone, anyone, keys(stranger), 1);
        WelsentEscrow implementation = WelsentEscrow(escrow.implementation());
        vm.expectRevert(WelsentEscrow.AlreadyInitialized.selector);
        implementation.initialize(anyone, anyone, keys(stranger), 1);
        vm.expectRevert(WelsentEscrowProxy.NoCode.selector);
        new WelsentEscrowProxy(anyone, "");
        vm.deal(address(this), 1);
        (bool ok,) = address(escrow).call{value: 1}("");
        assertFalse(ok);
    }

    function test_configIsChecked() public {
        for (uint256 i = 0; i < 7; i++) {
            vm.expectRevert(WelsentEscrow.InvalidConfig.selector);
            new WelsentEscrow(
                i == 0 ? bytes1(0x00) : bytes1(0xff), i == 1 ? 0 : i == 2 ? 8 days : 3 days, i == 3 ? 0 : 1 hours, i == 4 ? 0 : 8 days,
                i == 5 ? new string[](0) : i == 6 ? new string[](4) : origins()
            );
        }
    }

    function test_twoOfThree() public {
        escrow = deploy(0xff, keys(adminA, adminB, adminC), 2);
        WelsentQuorumAdmins.AdminSignature[] memory one = signed(adminA, action);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.WrongNumberOfSignatures.selector, 2));
        escrow.setOperator(address(7), one);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.WrongNumberOfSignatures.selector, 2));
        escrow.setOperator(address(7), new WelsentQuorumAdmins.AdminSignature[](0));
        WelsentQuorumAdmins.AdminSignature[] memory twice = signed(adminA, adminA, action);
        vm.expectRevert(WelsentQuorumAdmins.SameAdminTwice.selector);
        escrow.setOperator(address(7), twice);
        WelsentQuorumAdmins.AdminSignature[] memory foreign = signed(adminA, stranger, action);
        vm.expectRevert(WelsentQuorumAdmins.NotAnAdmin.selector);
        escrow.setOperator(address(7), foreign);
        WelsentQuorumAdmins.AdminSignature[] memory good = signed(adminC, adminB, action);
        uint256 state = vm.snapshotState();
        vm.warp(block.timestamp + 1 hours + 1);
        vm.expectRevert(WelsentQuorumAdmins.AdminSignatureExpired.selector);
        escrow.setOperator(address(7), good);
        vm.revertToState(state);
        escrow.setOperator(address(7), good);
        assertEq(escrow.operator(), address(7));
        assertEq(escrow.adminNonce(), 1);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.setOperator(address(7), good);
    }

    function test_aBadListOrThresholdIsRefused() public {
        WelsentQuorumAdmins.AdminKey[] memory zero = new WelsentQuorumAdmins.AdminKey[](1);
        vm.startPrank(owner);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(zero, 1);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(keys(adminA), 0);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(keys(adminA), 2);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(keys(adminA, adminB, adminA), 2);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(new WelsentQuorumAdmins.AdminKey[](9), 1);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(new WelsentQuorumAdmins.AdminKey[](0), 0);
        // the mirrored point is the same holder's second key
        WelsentQuorumAdmins.AdminKey[] memory mirrored = keys(adminA, adminB, adminC);
        mirrored[2] = WelsentQuorumAdmins.AdminKey(mirrored[0].x, bytes32(0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF - uint256(mirrored[0].y)));
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdmins.selector);
        escrow.proposeAdminsByOwner(mirrored, 2);
        vm.stopPrank();
    }

    function test_adminsChangeTheirListAndThresholdInADay() public {
        WelsentQuorumAdmins.AdminKey[] memory next = keys(adminA, adminB, adminC);
        WelsentQuorumAdmins.AdminSignature[] memory s = signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", keccak256(abi.encode(next, uint256(2))))));
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.proposeAdmins(next, 1, s);
        escrow.proposeAdmins(next, 2, s);
        uint256 readyAt = escrow.adminsReadyAt();
        assertEq(readyAt, block.timestamp + 24 hours);
        vm.warp(readyAt - 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeNotDue.selector, readyAt));
        escrow.applyAdmins(next, 2);
        vm.warp(readyAt);
        vm.expectRevert(WelsentQuorumAdmins.AdminsMismatch.selector);
        escrow.applyAdmins(next, 1);
        escrow.applyAdmins(next, 2);
        assertEq(escrow.adminThreshold(), 2);
        assertEq(escrow.admins().length, 3);
        WelsentQuorumAdmins.AdminSignature[] memory one = signed(adminA, action);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.WrongNumberOfSignatures.selector, 2));
        escrow.setOperator(address(7), one);
    }

    /// One of three signed an action the others refused: a later list with a lower threshold does not make it enough.
    function test_aNewListVoidsEarlierSignatures() public {
        escrow = deploy(0xff, keys(adminA, adminB, adminC), 2);
        WelsentQuorumAdmins.AdminKey memory k = key(adminA);
        uint48 until = uint48(block.timestamp + 30 days);
        WelsentQuorumAdmins.AdminSignature[] memory one = new WelsentQuorumAdmins.AdminSignature[](1);
        one[0] = WelsentQuorumAdmins.AdminSignature(k.x, k.y, until, assertion(adminA, escrow.adminDigest(0, until, action), WINDOW));
        vm.prank(owner);
        vm.expectEmit(address(escrow));
        emit WelsentQuorumAdmins.AdminsChangeScheduled(keccak256(abi.encode(keys(adminA), uint256(1))), block.timestamp + 8 days, true);
        escrow.proposeAdminsByOwner(keys(adminA), 1);
        vm.warp(block.timestamp + 8 days);
        escrow.applyAdmins(keys(adminA), 1);
        assertEq(escrow.adminNonce(), 1);
        vm.expectRevert(WelsentQuorumAdmins.InvalidAdminSignature.selector);
        escrow.setOperator(address(7), one);
        escrow.setOperator(address(7), signed(adminA, action));
    }

    function test_theOwnersListWaitsAsLongAsAnUpgradeAndAdminsCannotStopIt() public {
        vm.expectRevert(WelsentQuorumAdmins.OnlyOwner.selector);
        escrow.proposeAdminsByOwner(keys(adminB), 1);
        vm.prank(owner);
        escrow.proposeAdminsByOwner(keys(adminB), 1);
        assertEq(escrow.adminsReadyAt(), block.timestamp + 8 days);
        WelsentQuorumAdmins.AdminSignature[] memory cancel = signed(adminA, keccak256(abi.encode("CANCEL_ADMINS", escrow.pendingAdminsHash())));
        vm.expectRevert(WelsentQuorumAdmins.OwnerAdminsPending.selector);
        escrow.cancelAdmins(cancel);
        WelsentQuorumAdmins.AdminSignature[] memory proposal = signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", keccak256(abi.encode(keys(adminA), uint256(1))))));
        vm.expectRevert(WelsentQuorumAdmins.OwnerAdminsPending.selector);
        escrow.proposeAdmins(keys(adminA), 1, proposal);
        vm.warp(block.timestamp + 8 days);
        escrow.applyAdmins(keys(adminB), 1);
        WelsentQuorumAdmins.AdminSignature[] memory old = signed(adminA, action);
        vm.expectRevert(WelsentQuorumAdmins.NotAnAdmin.selector);
        escrow.setOperator(address(7), old);
    }

    function test_listsAreCancelledAndExpire() public {
        WelsentQuorumAdmins.AdminKey[] memory next = keys(adminB);
        bytes32 hash = keccak256(abi.encode(next, uint256(1)));
        escrow.proposeAdmins(next, 1, signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", hash))));
        escrow.cancelAdmins(signed(adminA, keccak256(abi.encode("CANCEL_ADMINS", hash))));
        vm.expectRevert(WelsentQuorumAdmins.NothingPending.selector);
        escrow.applyAdmins(next, 1);
        escrow.proposeAdmins(next, 1, signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", hash))));
        vm.prank(owner);
        escrow.cancelAdminsByOwner();
        vm.prank(owner);
        escrow.proposeAdminsByOwner(next, 1);
        vm.warp(block.timestamp + 15 days + 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeExpired.selector, escrow.adminsReadyAt()));
        escrow.applyAdmins(next, 1);
        // An expired owner's list no longer holds the admins back.
        escrow.proposeAdmins(next, 1, signed(adminA, keccak256(abi.encode("PROPOSE_ADMINS", hash))));
    }

    function test_ownershipWaitsAsLongAsAnUpgrade() public {
        vm.prank(owner);
        escrow.transferOwnership(anyone);
        vm.prank(anyone);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeNotDue.selector, block.timestamp + 8 days));
        escrow.acceptOwnership();
        vm.warp(block.timestamp + 8 days);
        vm.expectRevert(WelsentQuorumAdmins.OnlyPendingOwner.selector);
        escrow.acceptOwnership();
        vm.prank(anyone);
        escrow.acceptOwnership();
        assertEq(escrow.owner(), anyone);
        vm.prank(anyone);
        escrow.transferOwnership(owner);
        vm.prank(anyone);
        escrow.cancelOwnerChange();
        assertEq(escrow.pendingOwner(), address(0));
    }

    // ── Upgrade ────────────────────────────────────────────────────────────────────────────────────────────────────

    function propose(address next, bytes memory migration) internal {
        bytes32 codeHash = next.codehash;
        vm.prank(owner);
        escrow.proposeUpgrade(next, codeHash, migration.length == 0 ? bytes32(0) : keccak256(migration));
    }

    function test_anUpgradeKeepsTheStateAndTheAddresses() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        usd.setBlocked(platform, true);
        vm.prank(operator);
        escrow.release(terms, address(usd), 40e6, 0, 0, 0);
        freeze(terms, address(usd), 10e6);
        uint256 bucket = escrow.giveNotice(terms, address(usd));
        address next = address(new WelsentEscrowNext(origins()));
        bytes memory migration = abi.encodeCall(WelsentEscrowNext.migrate, (42));
        propose(next, migration);
        uint256 readyAt = escrow.upgradeReadyAt();
        assertEq(readyAt, block.timestamp + 8 days);
        vm.expectRevert(abi.encodeWithSelector(WelsentEscrow.UpgradePending.selector, readyAt));
        vm.prank(owner);
        escrow.proposeUpgrade(next, next.codehash, 0);
        vm.warp(readyAt - 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeNotDue.selector, readyAt));
        escrow.applyUpgrade(migration);
        vm.warp(readyAt);
        vm.expectRevert(WelsentEscrow.MigrationMismatch.selector);
        escrow.applyUpgrade("");
        vm.prank(anyone);
        escrow.applyUpgrade(migration);
        assertEq(escrow.implementation(), next);
        assertEq(WelsentEscrowNext(address(escrow)).added(), 42);
        assertEq(escrow.receiverOf(terms), receiver);
        assertEq(escrow.owner(), owner);
        assertEq(escrow.operator(), operator);
        assertEq(escrow.noticeOf(receiver, address(usd), bucket), 100e6);
        (uint256 out, uint256 frozen, uint256 seq, uint256 owed, uint256 free) = escrow.accountOf(receiver, address(usd));
        assertEq(out, 50e6);
        assertEq(frozen, 10e6);
        assertEq(seq, 1);
        assertEq(owed, 1e6);
        assertEq(free, 50e6);
        vm.expectRevert(WelsentQuorumAdmins.NothingPending.selector);
        escrow.applyUpgrade(migration);
    }

    function test_upgradesThatAreRefused() public {
        WelsentEscrowNext next = new WelsentEscrowNext(origins());
        vm.expectRevert(WelsentQuorumAdmins.OnlyOwner.selector);
        escrow.proposeUpgrade(address(next), address(next).codehash, 0);
        address prefix = address(new WelsentEscrowOtherPrefix(origins()));
        vm.startPrank(owner);
        vm.expectRevert(WelsentEscrow.CodeMismatch.selector);
        escrow.proposeUpgrade(address(next), bytes32(uint256(1)), 0);
        vm.expectRevert(WelsentEscrow.CodeMismatch.selector);
        escrow.proposeUpgrade(anyone, anyone.codehash, 0);
        vm.expectRevert(WelsentEscrow.NotAnEscrow.selector);
        escrow.proposeUpgrade(prefix, prefix.codehash, 0);
        vm.expectRevert(WelsentEscrow.NotAnEscrow.selector);
        escrow.proposeUpgrade(address(usd), address(usd).codehash, 0);
        vm.stopPrank();

        bytes memory migration = abi.encodeCall(WelsentEscrowNext.breakReceivers, ());
        propose(address(next), migration);
        vm.warp(escrow.upgradeReadyAt());
        vm.expectRevert(WelsentEscrow.ReceiverImplementationChanged.selector);
        escrow.applyUpgrade(migration);
        uint256 state = vm.snapshotState();
        vm.etch(address(next), hex"00");
        vm.expectRevert(WelsentEscrow.CodeMismatch.selector);
        escrow.applyUpgrade(migration);
        vm.revertToState(state);
        vm.warp(escrow.upgradeReadyAt() + 7 days + 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeExpired.selector, escrow.upgradeReadyAt()));
        escrow.applyUpgrade(migration);
        propose(address(next), ""); // an expired one does not block the next
    }

    function test_theOwnerOrTheAdminsCancelAnUpgrade() public {
        address next = address(new WelsentEscrowNext(origins()));
        propose(next, "");
        vm.prank(anyone);
        vm.expectRevert(WelsentQuorumAdmins.OnlyOwner.selector);
        escrow.cancelUpgradeByOwner();
        vm.prank(owner);
        escrow.cancelUpgradeByOwner();
        propose(next, "");
        escrow.cancelUpgrade(signed(adminA, keccak256(abi.encode("CANCEL_UPGRADE", next, escrow.upgradeReadyAt()))));
        assertEq(escrow.upgradeReadyAt(), 0);
        vm.warp(block.timestamp + 8 days);
        vm.expectRevert(WelsentQuorumAdmins.NothingPending.selector);
        escrow.applyUpgrade("");
    }

    /// A stolen owner key announces an upgrade and its own admins together: the admins still cancel the upgrade up to the
    /// last moment, and without them everything with a notice has left before either applies.
    function test_aStolenOwnerKeyTakesNothingThatHasANotice() public {
        Terms memory terms = batch(1);
        address receiver = fund(terms, 100e6);
        address next = address(new WelsentEscrowNext(origins()));
        propose(next, "");
        vm.prank(owner);
        escrow.proposeAdminsByOwner(keys(stranger), 1);
        uint256 readyAt = escrow.upgradeReadyAt();
        vm.warp(block.timestamp + 22 hours); // the alert reached somebody
        uint256 bucket = escrow.giveNotice(terms, address(usd));
        assertLt(escrow.noticeReadyAt(terms, bucket), readyAt);
        assertGe(escrow.adminsReadyAt(), readyAt);
        uint256 state = vm.snapshotState();
        vm.warp(readyAt - 1);
        escrow.cancelUpgrade(signed(adminA, keccak256(abi.encode("CANCEL_UPGRADE", next, readyAt))));
        assertEq(escrow.upgradeReadyAt(), 0);
        vm.revertToState(state);
        vm.warp(escrow.noticeReadyAt(terms, bucket));
        escrow.releaseNoticed(terms, address(usd), bucket);
        assertEq(usd.balanceOf(receiver), 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeNotDue.selector, readyAt));
        escrow.applyUpgrade("");
    }

    /// A thief who first announces only its own admins and owner: the owner can cancel both until the last second.
    function test_aPatientThiefOfTheOwnerKeyIsStopped() public {
        vm.startPrank(owner);
        escrow.proposeAdminsByOwner(keys(stranger), 1);
        escrow.transferOwnership(anyone);
        uint256 readyAt = escrow.adminsReadyAt();
        assertEq(escrow.ownerReadyAt(), readyAt);
        vm.warp(readyAt - 1);
        vm.stopPrank();
        vm.prank(anyone);
        vm.expectRevert(abi.encodeWithSelector(WelsentQuorumAdmins.ChangeNotDue.selector, readyAt));
        escrow.acceptOwnership();
        vm.startPrank(owner);
        escrow.cancelOwnerChange();
        escrow.cancelAdminsByOwner();
        vm.stopPrank();
        vm.warp(readyAt);
        vm.expectRevert(WelsentQuorumAdmins.NothingPending.selector);
        escrow.applyAdmins(keys(stranger), 1);
        vm.prank(anyone);
        vm.expectRevert(WelsentQuorumAdmins.OnlyPendingOwner.selector);
        escrow.acceptOwnership();
    }
}

/// The deployment's delays per environment.
contract WelsentEscrowConfigTest is Test, WelsentEscrowConfig {
    function check() external view {
        requireSupportedNetwork();
    }

    /// Called by the test below: both set the same environment variable.
    function checkNetworks() private {
        vm.setEnv("WELSENT_MAINNET", "true");
        uint256[7] memory good = [uint256(8453), 42161, 56, 137, 1, 43114, 10];
        for (uint256 i = 0; i < 7; i++) {
            vm.chainId(good[i]);
            this.check();
        }
        uint256[3] memory bad = [uint256(42220), 5042, 100]; // Celo, Arc, Gnosis
        for (uint256 i = 0; i < 3; i++) {
            vm.chainId(bad[i]);
            vm.expectRevert("the escrow is not checked for this network");
            this.check();
        }
        vm.setEnv("WELSENT_MAINNET", "false");
        vm.chainId(84532);
        this.check();
    }

    function test_everythingNoticedLeavesBeforeAnUpgrade() public {
        vm.setEnv("WELSENT_MAINNET", "true");
        vm.chainId(8453);
        WelsentEscrow implementation = newImplementation();
        assertEq(implementation.MIN_HOLD(), 3 days);
        assertEq(implementation.BUCKET(), 1 hours);
        assertEq(implementation.UPGRADE_DELAY(), 8 days);
        assertGt(implementation.UPGRADE_DELAY(), implementation.MAX_HOLD() + implementation.BUCKET());
        assertTrue(implementation.isSigningOrigin(keccak256("https://sign.welsent.com")));
        assertFalse(implementation.isSigningOrigin(keccak256("http://localhost:5190")));
        assertFalse(implementation.isSigningOrigin(0));
        vm.setEnv("WELSENT_MAINNET", "false");
        vm.chainId(84532);
        implementation = newImplementation();
        assertEq(implementation.MIN_HOLD(), 5 minutes);
        assertEq(implementation.BUCKET(), 1 minutes);
        assertEq(implementation.UPGRADE_DELAY(), 1 hours);
        assertTrue(implementation.isSigningOrigin(keccak256("http://localhost:5190")));
        checkNetworks();
    }
}

/// Random orders of everything, checked after every step against a separate count of what came and went.
contract WelsentEscrowAccountingTest is EscrowFixture {
    uint256 arrived;
    uint256 toPayees;
    mapping(uint256 bucket => uint256) arrivedAtNotice;
    uint256[] buckets;
    address buyer = makeAddr("buyer");

    function testFuzz_accounting(uint256 seed) public {
        Terms memory terms = batch(1);
        address receiver = escrow.receiverOf(terms);
        address token = address(usd);
        for (uint256 i = 0; i < 40; i++) {
            seed = uint256(keccak256(abi.encode(seed)));
            (uint256 out, uint256 frozen, uint256 seq,, uint256 free) = escrow.accountOf(receiver, token);
            uint256 amount = free == 0 ? 0 : 1 + (seed >> 16) % free;
            uint256 kind = seed % 100;
            if (kind < 25) {
                uint256 payment = 1 + (seed >> 16) % 1000e6;
                usd.mint(receiver, payment);
                arrived += payment;
            } else if (kind < 40) {
                if (free > 0) {
                    uint256 bucket = escrow.giveNotice(terms, token);
                    arrivedAtNotice[bucket] = arrived;
                    buckets.push(bucket);
                }
            } else if (kind < 50) {
                if (free > 0) {
                    vm.prank(operator);
                    escrow.release(terms, token, amount, amount / 100, amount / 5 > 5e6 ? 5e6 : amount / 5, seq);
                }
            } else if (kind < 55) {
                if (free > 0) refundByMerchant(terms, receiver, amount, amount / 5 > 3e6 ? 3e6 : amount / 5, bytes32(seed));
            } else if (kind < 61) {
                if (free > 0) freeze(terms, token, amount);
            } else if (kind < 65) {
                if (frozen > 0) releaseFrozen(terms, token, 1 + (seed >> 16) % frozen);
            } else if (kind < 70) {
                usd.setBlocked(platform, (seed >> 99) % 2 == 0);
                usd.setBlocked(treasury, (seed >> 100) % 2 == 0);
            } else if (kind < 73) {
                if (escrow.owedTo(receiver, token, platform) > 0 && !usd.blocked(platform)) escrow.payOwed(receiver, token, platform);
                if (escrow.owedTo(receiver, token, treasury) > 0 && !usd.blocked(treasury)) escrow.payOwed(receiver, token, treasury);
            } else if (kind < 88) {
                vm.warp(block.timestamp + (seed >> 32) % 3 days);
            } else if (buckets.length > 0) {
                uint256 bucket = buckets[(seed >> 64) % buckets.length];
                bool due = block.timestamp >= escrow.noticeReadyAt(terms, bucket);
                try escrow.releaseNoticed(terms, token, bucket) {
                    assertTrue(due);
                    (uint256 now_,,,,) = escrow.accountOf(receiver, token);
                    assertEq(now_, arrivedAtNotice[bucket]); // all of it, and nothing that came later
                } catch {
                    assertTrue(!due || out >= arrivedAtNotice[bucket]);
                }
            }
            check(receiver, token);
        }
    }

    function refundByMerchant(Terms memory terms, address receiver, uint256 amount, uint256 gas, bytes32 id) internal {
        uint48 until = uint48(block.timestamp + 1);
        WelsentQuorumAdmins.AdminKey memory k = key(merchantKey);
        RefundProof memory proof;
        proof.signer = KeySignature(1, abi.encode(k.x, k.y), abi.encode(assertion(merchantKey, escrow.refundDigest(receiver, address(usd), buyer, amount, gas, id, until), WINDOW)));
        vm.prank(operator);
        escrow.refundSigned(terms, address(usd), buyer, amount, gas, id, until, proof);
    }

    function check(address receiver, address token) internal view {
        (uint256 out, uint256 frozen,, uint256 owed, uint256 free) = escrow.accountOf(receiver, token);
        uint256 balance = usd.balanceOf(receiver);
        assertEq(balance, free + frozen + owed); // the books match the balance
        assertEq(out + free, arrived); // and everything that came
        // Nothing went anywhere else.
        uint256 paid = usd.balanceOf(merchant) + usd.balanceOf(platform) + usd.balanceOf(treasury) + usd.balanceOf(buyer);
        assertEq(paid + balance, arrived);
    }
}
