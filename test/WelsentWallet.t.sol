// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, stdStorage, StdStorage} from "forge-std/Test.sol";
import {FORK_BLOCK} from "./KernelFixture.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {Base64} from "solady/utils/Base64.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {FeeConfig, WalletDelays, WelsentWallet, WelsentWalletFactory, WelsentWalletProxy} from "../src/WelsentWallet.sol";
import {WelsentAllowances} from "../src/WelsentAllowances.sol";
import {WelsentRegistry} from "../src/WelsentRegistry.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";
import {WelsentExecutors} from "../src/WelsentExecutors.sol";

/// A stand-in executors registry for a version the tests only move to.
function someRegistry() pure returns (address[] memory registries) {
    registries = new address[](1);
    registries[0] = address(0xE0);
}

// The wallet runs on TVM (TRON), which has the P-256 precompile and CREATE2 the wallet relies on. Its logic
// is tested here on a fork with the same P-256 precompile (Base Sepolia, RIP-7212 / TIP-7951 at 0x100).
//   BASE_SEPOLIA_RPC_URL=... forge test --match-contract WelsentWalletTest

/// A payee whose `receive` burns every unit of energy it gets (R3-19).
contract BurningPayee {
    receive() external payable {
        while (true) {}
    }
}

/// A payee contract that, when it receives TRX, collects the wallet's TRX reserve mid-payout (R3-12).
contract ReentrantPayee {
    WelsentWallet public wallet;

    constructor(WelsentWallet wallet_) {
        wallet = wallet_;
    }

    receive() external payable {
        if (wallet.reserved(address(0)) != 0) wallet.collectFees(address(0));
    }
}

contract WalletTestToken is ERC20 {
    function name() public pure override returns (string memory) { return "Test USDT"; }
    function symbol() public pure override returns (string memory) { return "tUSDT"; }
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}

/// A token whose `transfer` returns nothing (the TRON USDT quirk).
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

/// TRON USDT's quirk: `transfer` moves the funds and returns `false`.
contract FalseReturnToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return false;
    }
}

/// Takes 1% on every transfer: what arrives is less than what was signed.
contract FeeOnTransferToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount + amount / 100;
        balanceOf[to] += amount;
        return true;
    }
}

/// A later wallet version: the same storage, one more view.
contract WelsentWalletV4 is WelsentWallet {
    constructor(string[] memory origins) WelsentWallet(origins, address(0), WalletDelays(24 hours, 24 hours, 1 hours), FeeConfig(new address[](0), address(0), 0), someRegistry()) {}

    function v4Marker() external pure returns (uint256) {
        return 4;
    }
}

/// A wallet version with another `VERSION` (a move goes only to a higher one).
contract WelsentWalletVersion is WelsentWallet {
    uint256 internal immutable version;

    constructor(string[] memory origins, address registry_, FeeConfig memory fees, uint256 version_)
        WelsentWallet(origins, registry_, WalletDelays(24 hours, 24 hours, 1 hours), fees, someRegistry())
    {
        version = version_;
    }

    function VERSION() public view override returns (uint256) {
        return version;
    }
}

contract WelsentWalletTest is Test {
    using stdStorage for StdStorage;

    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    WelsentWalletFactory factory;
    WelsentRegistry registry;
    WelsentAllowances allowances;
    WelsentWallet wallet;
    WalletTestToken token;
    address executor = address(uint160(uint256(keccak256("welsent.wallet-test.executor"))));
    /// The registry in the wallets' addresses (set in setUp).
    address linkedRegistry;
    address recipient = address(uint160(uint256(keccak256("welsent.wallet-test.recipient"))));
    address treasury = address(uint160(uint256(keccak256("welsent.wallet-test.treasury"))));
    uint256 owner = 0x0A11CE;
    uint256 employee = 0xE11;
    uint256 newOwner = 0xB0B;
    /// Whose Passkey is the root key now (`executeRoot` takes the key).
    uint256 rootSigner = 0x0A11CE;
    uint256 recoveryA = 0xA;
    uint256 recoveryB = 0xB;
    uint256 recoveryC = 0xC;
    string constant WINDOW = "https://sign.welsent.test";
    /// Where a signature is made (the browser writes it into clientDataJSON) and what follows the origin.
    string clientOrigin = WINDOW;
    string clientTail = ',"crossOrigin":false}';

    function _origins() internal pure returns (string[] memory origins) {
        origins = new string[](2);
        (origins[0], origins[1]) = (WINDOW, "http://localhost:5190");
    }

    /// The executors registry and its admin's Passkey.
    WelsentExecutors executors;
    uint256 adminKey = 0xAD111;

    function _registries() internal view returns (address[] memory registries) {
        registries = new address[](1);
        registries[0] = address(executors);
    }

    function setUp() public {
        vm.createSelectFork(vm.envString("BASE_SEPOLIA_RPC_URL"), FORK_BLOCK);
        vm.etch(address(0x100), address(0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a).code);
        registry = new WelsentRegistry(address(this), 1 days);
        token = new WalletTestToken();
        // The allowances in the registry: the test token 3 units, TRX 0.5 (above the code's maximum, 0.4).
        allowances = new WelsentAllowances(address(this), 1 hours);
        allowances.propose(address(token), 3e6);
        allowances.propose(address(0), 0.5 ether);
        vm.warp(block.timestamp + 1 hours);
        allowances.applyProposal(address(token));
        allowances.applyProposal(address(0));
        WelsentAdmins.AdminKey[] memory admins = new WelsentAdmins.AdminKey[](1);
        (bytes32 ax, bytes32 ay) = _key(adminKey);
        admins[0] = WelsentAdmins.AdminKey(ax, ay);
        executors = new WelsentExecutors(address(this), executor, admins);
        linkedRegistry = address(executors);
        factory = new WelsentWalletFactory(_origins(), address(registry), WalletDelays(24 hours, 24 hours, 1 hours), _fees(), _registries());
        (bytes32 x, bytes32 y) = _key(owner);
        wallet = WelsentWallet(payable(factory.createWallet(bytes32(0), executor, linkedRegistry, treasury, x, y)));
        token.mint(address(wallet), 1_000e6);
        vm.deal(address(wallet), 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    /// The tokens with a fee cap allowance (the test token, TRX), their registry, TRX's maximum 0.4.
    function _fees() internal view returns (FeeConfig memory) {
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (address(token), address(0));
        return FeeConfig(tokens, address(allowances), 0.4 ether);
    }

    function _key(uint256 key) internal pure returns (bytes32, bytes32) {
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        return (bytes32(x), bytes32(y));
    }

    function _webAuthn(uint256 key, bytes32 challenge) internal returns (WebAuthn.WebAuthnAuth memory auth) {
        bytes memory authenticatorData = abi.encodePacked(sha256("localhost"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true),
            '","origin":"', clientOrigin, '"', clientTail
        );
        (bytes32 r, bytes32 s) = vm.signP256(key, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        auth = WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: s});
    }

    /// An assertion made on `origin` (for the tests outside the signing window).
    function _webAuthnFrom(uint256 key, bytes32 challenge, string memory origin) internal returns (WebAuthn.WebAuthnAuth memory auth) {
        string memory saved = clientOrigin;
        clientOrigin = origin;
        auth = _webAuthn(key, challenge);
        clientOrigin = saved;
    }

    function _item(address asset, uint256 amount, uint256 fee, bytes32 itemId) internal view returns (WelsentWallet.MandateItem memory) {
        return WelsentWallet.MandateItem({
            token: asset, recipient: recipient, amount: amount, feeRecipient: fee == 0 ? address(0) : treasury, feeAmount: fee,
            validUntil: uint48(block.timestamp + 1 days), itemId: itemId
        });
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// A sorted-pair Merkle tree over `leaves` (odd nodes carried up): its root and each leaf's proof.
    function _tree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory proofs) {
        uint256 n = leaves.length;
        proofs = new bytes32[][](n);
        uint256[] memory position = new uint256[](n);
        bytes32[] memory level = leaves;
        for (uint256 i = 0; i < n; i++) position[i] = i;
        bytes32[][] memory paths = new bytes32[][](n);
        for (uint256 i = 0; i < n; i++) paths[i] = new bytes32[](0);
        while (level.length > 1) {
            bytes32[] memory up = new bytes32[]((level.length + 1) / 2);
            for (uint256 j = 0; j < up.length; j++) {
                up[j] = 2 * j + 1 < level.length ? _hashPair(level[2 * j], level[2 * j + 1]) : level[2 * j];
            }
            for (uint256 i = 0; i < n; i++) {
                uint256 sibling = position[i] ^ 1;
                if (sibling < level.length) {
                    bytes32[] memory longer = new bytes32[](paths[i].length + 1);
                    for (uint256 k = 0; k < paths[i].length; k++) longer[k] = paths[i][k];
                    longer[paths[i].length] = level[sibling];
                    paths[i] = longer;
                }
                position[i] /= 2;
            }
            level = up;
        }
        return (level[0], paths);
    }

    function _mandateChallenge(bytes32 root) internal view returns (bytes32) {
        return keccak256(abi.encode(wallet.MANDATE_DOMAIN(), root));
    }

    /// `executeMandates`' packed data: the signature of `root` by `signer` once, then each item and its proof.
    function _packed(WelsentWallet.MandateItem[] memory items, bytes32[][] memory proofs, bytes32 root, uint256 signer)
        internal
        returns (bytes memory data)
    {
        data = bytes.concat(_header(signer, root), bytes1(uint8(items.length)));
        for (uint256 i = 0; i < items.length; i++) {
            data = bytes.concat(data, _packedItemOf(items[i], proofs[i]));
        }
    }

    function _header(uint256 signer, bytes32 root) internal returns (bytes memory) {
        (bytes32 x, bytes32 y) = _key(signer);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(signer, _mandateChallenge(root));
        return bytes.concat(
            abi.encodePacked(x, y, auth.r, auth.s, uint16(auth.challengeIndex), uint16(auth.typeIndex)),
            abi.encodePacked(uint16(auth.authenticatorData.length), auth.authenticatorData),
            abi.encodePacked(uint16(bytes(auth.clientDataJSON).length), bytes(auth.clientDataJSON))
        );
    }

    function _packedItemOf(WelsentWallet.MandateItem memory item, bytes32[] memory proof) internal pure returns (bytes memory data) {
        data = abi.encodePacked(item.token, item.recipient, uint128(item.amount), uint128(item.feeAmount), item.validUntil);
        data = bytes.concat(data, item.itemId, bytes1(uint8(proof.length)));
        for (uint256 j = 0; j < proof.length; j++) data = bytes.concat(data, proof[j]);
    }

    function _packedOne(WelsentWallet.MandateItem memory item, bytes32[] memory proof, bytes32 root, uint256 signer) internal returns (bytes memory) {
        WelsentWallet.MandateItem[] memory items = new WelsentWallet.MandateItem[](1);
        items[0] = item;
        bytes32[][] memory proofs = new bytes32[][](1);
        proofs[0] = proof;
        return _packed(items, proofs, root, signer);
    }

    /// `executeMandates()` takes its packed data as the calldata after the selector.
    function _executeMandates(bytes memory data) internal {
        (bool success, bytes memory result) = address(wallet).call(bytes.concat(WelsentWallet.executeMandates.selector, data));
        if (!success) {
            assembly {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    function _execute(WelsentWallet.MandateItem memory item, bytes32[] memory proof, bytes32 root, uint256 signer) internal {
        bytes memory data = _packedOne(item, proof, root, signer);
        vm.prank(executor);
        _executeMandates(data);
    }

    function _single(WelsentWallet.MandateItem memory item, uint256 signer) internal {
        _execute(item, new bytes32[](0), wallet.itemLeaf(item), signer);
    }

    /// The executor sends `item` signed alone by `signer`; it is skipped for `reason`, nothing moves.
    function _skipped(WelsentWallet.MandateItem memory item, uint256 signer, uint8 reason) internal {
        bytes memory data = _packedOne(item, new bytes32[](0), wallet.itemLeaf(item), signer);
        vm.expectEmit(true, false, false, true, address(wallet));
        emit WelsentWallet.MandateItemSkipped(item.itemId, reason);
        vm.prank(executor);
        _executeMandates(data);
    }

    /// The executor's call with `item` signed alone by `signer` is refused with `error`.
    function _refused(WelsentWallet.MandateItem memory item, uint256 signer, bytes32 root, bytes memory error) internal {
        bytes memory data = _packedOne(item, new bytes32[](0), root, signer);
        vm.prank(executor);
        vm.expectRevert(error);
        _executeMandates(data);
    }

    function _calls(address target, bytes memory data) internal pure returns (WelsentWallet.Call[] memory calls) {
        calls = new WelsentWallet.Call[](1);
        calls[0] = WelsentWallet.Call({target: target, value: 0, data: data});
    }

    /// A root operation as the owner gets it done: a cancellation at once; anything else scheduled, run 24 hours later.
    function _root(WelsentWallet.Call[] memory calls, uint256 key) internal {
        if (_immediate(calls)) {
            _signed(calls, key);
            return;
        }
        _signed(_scheduleOf(calls), key);
        vm.warp(block.timestamp + wallet.DEFAULT_ROOT_DELAY());
        vm.prank(address(0xD00D)); // anyone runs it
        wallet.executeScheduled(calls);
    }

    /// `executeRoot` of exactly `calls`, signed by `key`.
    function _signed(WelsentWallet.Call[] memory calls, uint256 key) internal {
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        bytes32 digest = _digest(calls, validUntil);
        _executeRoot(calls, validUntil, new bytes32[](0), _webAuthn(key, digest));
    }

    /// `executeRoot` with the root key (`rootSigner`'s): the wallet keeps only its hash.
    function _executeRoot(WelsentWallet.Call[] memory calls, uint48 validUntil, bytes32[] memory proof, WebAuthn.WebAuthnAuth memory auth) internal {
        (bytes32 x, bytes32 y) = _key(rootSigner);
        wallet.executeRoot(calls, validUntil, proof, auth, x, y);
    }

    /// What the owner signs for `calls` to run later: `schedule(keccak256(abi.encode(calls)))`.
    function _scheduleOf(WelsentWallet.Call[] memory calls) internal view returns (WelsentWallet.Call[] memory) {
        return _calls(address(wallet), abi.encodeCall(WelsentWallet.schedule, (keccak256(abi.encode(calls)))));
    }

    function _immediate(WelsentWallet.Call[] memory calls) internal view returns (bool) {
        for (uint256 i = 0; i < calls.length; i++) {
            bytes4 selector = bytes4(calls[i].data);
            bool cancellation = selector == WelsentWallet.removeSigner.selector || selector == WelsentWallet.cancelScheduled.selector
                || selector == WelsentWallet.schedule.selector;
            if (calls[i].target != address(wallet) || !cancellation) return false;
        }
        return true;
    }

    function _digest(WelsentWallet.Call[] memory calls, uint48 validUntil) internal view returns (bytes32) {
        return keccak256(abi.encode(wallet.ROOT_TYPEHASH(), block.chainid, address(wallet), wallet.rootNonce(), validUntil, keccak256(abi.encode(calls))));
    }

    function _keys(uint256[] memory privateKeys) internal pure returns (bytes32[2][] memory keys) {
        keys = new bytes32[2][](privateKeys.length);
        for (uint256 i = 0; i < privateKeys.length; i++) {
            (bytes32 x, bytes32 y) = _key(privateKeys[i]);
            keys[i] = [x, y];
        }
    }

    function _one(uint256 a) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = a;
    }

    function _approvals(WelsentWallet.RecoveryRequest memory request, uint256[] memory keys) internal returns (WelsentWallet.Approval[] memory approvals) {
        return _scopedApprovals(request, keys, address(wallet), address(wallet));
    }

    /// Approvals over the EVM WelsentRecoveryModule challenge of (`module`, `account`).
    function _scopedApprovals(WelsentWallet.RecoveryRequest memory request, uint256[] memory keys, address module, address account)
        internal
        returns (WelsentWallet.Approval[] memory approvals)
    {
        bytes32 challenge = keccak256(abi.encode(
            wallet.RECOVERY_DOMAIN(), module, account, request.requestId, request.newX, request.newY, request.authenticatorIdHash, request.validUntil
        ));
        approvals = new WelsentWallet.Approval[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) {
            (bytes32 x, bytes32 y) = _key(keys[i]);
            approvals[i] = WelsentWallet.Approval({x: x, y: y, webAuthn: _webAuthn(keys[i], challenge)});
        }
        for (uint256 i = 1; i < approvals.length; i++) {
            for (uint256 j = i; j > 0 && wallet.keyIdOf(approvals[j - 1].x, approvals[j - 1].y) > wallet.keyIdOf(approvals[j].x, approvals[j].y); j--) {
                (approvals[j - 1], approvals[j]) = (approvals[j], approvals[j - 1]);
            }
        }
    }

    function _request(bytes32 requestId) internal view returns (WelsentWallet.RecoveryRequest memory) {
        (bytes32 x, bytes32 y) = _key(newOwner);
        return WelsentWallet.RecoveryRequest({requestId: requestId, newX: x, newY: y, authenticatorIdHash: keccak256("new"), validUntil: uint48(block.timestamp + 7 days)});
    }

    // ------------------------------------------------------------------ factory

    function test_factoryCreatesTheWalletAtItsCommittedAddressOnce() public {
        (bytes32 x, bytes32 y) = _key(owner);
        bytes32 salt = factory.saltOf(bytes32(0), executor, linkedRegistry, treasury, x, y);
        assertEq(address(wallet), vm.computeCreate2Address(salt, factory.initCodeHash(), address(factory)));
        assertEq(wallet.executor(), executor);
        assertTrue(wallet.isSigner(x, y));
        vm.expectRevert(WelsentWallet.AlreadyInitialized.selector);
        wallet.initialize(address(this), address(0), treasury, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.expectRevert(bytes("create2 failed"));
        factory.createWallet(bytes32(0), executor, linkedRegistry, treasury, x, y);
        // The treasury is in the address too: nobody creates the owner's wallet with another one first.
        assertTrue(factory.saltOf(bytes32(0), executor, linkedRegistry, address(0xBAD), x, y) != salt);
        assertEq(wallet.treasury(), treasury);
    }

    /// Creation writes the executor, its registry, the treasury, the root key's hash and the signer's epoch — no
    /// implementation slot (the proxy keeps it in its code), no wallet-wide signer epoch (1 implied), no root key
    /// coordinates.
    function test_creationWritesThreeSlotsAndTheSigner() public {
        (bytes32 x, bytes32 y) = _key(newOwner);
        vm.record();
        WelsentWallet created = WelsentWallet(payable(factory.createWallet(bytes32(uint256(7)), executor, linkedRegistry, treasury, x, y)));
        (, bytes32[] memory writes) = vm.accesses(address(created));
        assertEq(writes.length, 5); // executor, its registry, treasury, rootKey, the signer's epoch
        assertTrue(created.isRootKey(x, y));
        assertTrue(created.isSigner(x, y));
        assertEq(created.rootX(), bytes32(0));
        assertEq(created.signerEpoch(), 0);
        assertEq(created.implementation(), factory.implementation());
    }

    function test_theAddressDependsOnTheFactoryAndSaltOnlyAndTheImplementationIsNoWallet() public {
        // The proxy's init code is the same for every wallet: the address does not commit to the code.
        assertEq(factory.initCodeHash(), keccak256(type(WelsentWalletProxy).creationCode));
        assertEq(wallet.implementation(), factory.implementation());
        assertEq(wallet.VERSION(), 15);
        WelsentWallet implementation = WelsentWallet(payable(factory.implementation()));
        vm.expectRevert(WelsentWallet.AlreadyInitialized.selector);
        implementation.initialize(address(this), address(0), treasury, bytes32(uint256(1)), bytes32(uint256(2)));
        // Native coin arrives through the proxy without running the wallet's code.
        (bool sent,) = payable(address(wallet)).call{value: 1 ether}("");
        assertTrue(sent);
        assertEq(address(wallet).balance, 11 ether);
    }

    // ------------------------------------------------------------------ mandates

    /// The fee stays on the wallet, reserved for the treasury; an item is paid once.
    function test_executorSendsExactlyTheSignedItemOnceAndReservesItsFee() public {
        WelsentWallet.MandateItem memory item = _item(address(token), 5e6, 1e5, keccak256("payout-1"));
        _single(item, owner);
        assertEq(token.balanceOf(recipient), 5e6);
        assertEq(token.balanceOf(treasury), 0);
        assertEq(wallet.reserved(address(token)), 1e5);
        assertEq(token.balanceOf(address(wallet)), 1_000e6 - 5e6);
        assertTrue(wallet.itemPaid(item.itemId));
        _skipped(item, owner, wallet.SKIP_ALREADY_PAID());
        assertEq(token.balanceOf(recipient), 5e6);
    }

    function test_oneSignatureCoversSeveralItemsInAnyOrderAndTheNativeCoin() public {
        WelsentWallet.MandateItem memory a = _item(address(token), 1e6, 0, keccak256("a"));
        WelsentWallet.MandateItem memory b = _item(address(0), 1 ether, 0, keccak256("b"));
        bytes32 la = wallet.itemLeaf(a);
        bytes32 lb = wallet.itemLeaf(b);
        bytes32 root = _hashPair(la, lb);
        bytes32[] memory proofB = new bytes32[](1);
        proofB[0] = la;
        _execute(b, proofB, root, owner);
        bytes32[] memory proofA = new bytes32[](1);
        proofA[0] = lb;
        _execute(a, proofA, root, owner);
        assertEq(recipient.balance, 1 ether);
        assertEq(token.balanceOf(recipient), 1e6);
    }

    function test_aTokenWithoutReturnValueIsSent() public {
        NoReturnToken usdt = new NoReturnToken();
        usdt.mint(address(wallet), 10e6);
        _single(_item(address(usdt), 3e6, 0, keccak256("tron-usdt")), owner);
        assertEq(usdt.balanceOf(recipient), 3e6);
    }

    function test_aTokenReturningFalseIsSentByItsBalanceAndAFeeOnTransferTokenIsRefused() public {
        FalseReturnToken usdt = new FalseReturnToken();
        usdt.mint(address(wallet), 10e6);
        _single(_item(address(usdt), 3e6, 0, keccak256("false-return")), owner);
        assertEq(usdt.balanceOf(recipient), 3e6);

        // What arrives is less than what was signed: the item is skipped and nothing of it stays — not even the transfer.
        FeeOnTransferToken taxed = new FeeOnTransferToken();
        taxed.mint(address(wallet), 10e6);
        WelsentWallet.MandateItem memory item = _item(address(taxed), 1e6, 0, keccak256("taxed"));
        _skipped(item, owner, wallet.SKIP_TRANSFER_FAILED());
        assertEq(taxed.balanceOf(recipient), 0);
        assertEq(taxed.balanceOf(address(wallet)), 10e6);
        assertFalse(wallet.itemPaid(item.itemId));
    }

    function test_refusesTheWrongCallerSignerAndAnotherWalletsItemAndSkipsAnExpiredOne() public {
        WelsentWallet.MandateItem memory item = _item(address(token), 1e6, 0, keccak256("refused"));
        bytes32 leaf = wallet.itemLeaf(item);
        (bytes32 x, bytes32 y) = _key(owner);

        bytes memory data = _packedOne(item, new bytes32[](0), leaf, owner);
        vm.expectRevert(WelsentWallet.NotExecutor.selector);
        _executeMandates(data);

        _refused(item, employee, leaf, abi.encodeWithSelector(WelsentWallet.SignerNotRegistered.selector));

        // Another wallet of the same Passkey: its leaf binds its own address, the signature here is worthless.
        WelsentWallet other = WelsentWallet(payable(factory.createWallet(bytes32(uint256(1)), executor, linkedRegistry, treasury, x, y)));
        _refused(item, owner, other.itemLeaf(item), abi.encodeWithSelector(WelsentWallet.InvalidSignature.selector));

        // Malformed data: cut short, or with bytes after the last item.
        vm.prank(executor);
        vm.expectRevert(WelsentWallet.MalformedMandates.selector);
        _executeMandates(bytes.concat(data, hex"00"));

        vm.warp(item.validUntil + 1);
        _skipped(item, owner, wallet.SKIP_EXPIRED());
        assertEq(token.balanceOf(recipient), 0);
    }

    /// One signature and one call for a whole set; what cannot be paid is skipped, the rest is paid.
    function test_aSetIsPaidInOneCallSkippingWhatCannotBePaid() public {
        uint256 count = 50;
        WelsentWallet.MandateItem[] memory items = new WelsentWallet.MandateItem[](count);
        bytes32[] memory leaves = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            items[i] = _item(address(token), 1e6, 1e4, bytes32(i + 1));
            items[i].recipient = address(uint160(0x1000 + i));
            if (i == 7) items[i].amount = 2_000e6; // more than the wallet holds
            if (i == 9) items[i].validUntil = uint48(block.timestamp - 1); // expired
            leaves[i] = wallet.itemLeaf(items[i]);
        }
        (bytes32 root, bytes32[][] memory proofs) = _tree(leaves);
        // Item 3 already paid in an earlier call.
        bytes32[][] memory one = new bytes32[][](1);
        one[0] = proofs[3];
        WelsentWallet.MandateItem[] memory third = new WelsentWallet.MandateItem[](1);
        third[0] = items[3];
        bytes memory early = _packed(third, one, root, owner);
        vm.prank(executor);
        _executeMandates(early);

        bytes memory data = _packed(items, proofs, root, owner);
        vm.expectEmit(true, false, false, true, address(wallet));
        emit WelsentWallet.MandateItemSkipped(items[3].itemId, wallet.SKIP_ALREADY_PAID());
        vm.expectEmit(true, false, false, true, address(wallet));
        emit WelsentWallet.MandateItemSkipped(items[7].itemId, wallet.SKIP_INSUFFICIENT_FUNDS());
        vm.expectEmit(true, false, false, true, address(wallet));
        emit WelsentWallet.MandateItemSkipped(items[9].itemId, wallet.SKIP_EXPIRED());
        vm.prank(executor);
        _executeMandates(data);
        for (uint256 i = 0; i < count; i++) {
            assertEq(token.balanceOf(items[i].recipient), i == 7 || i == 9 ? 0 : 1e6);
        }
        assertEq(wallet.reserved(address(token)), 48 * 1e4);
        // An item of another set is not paid under this signature.
        WelsentWallet.MandateItem[] memory mixed = new WelsentWallet.MandateItem[](2);
        (mixed[0], mixed[1]) = (items[0], _item(address(token), 1e6, 0, keccak256("not in the set")));
        bytes32[][] memory mixedProofs = new bytes32[][](2);
        (mixedProofs[0], mixedProofs[1]) = (proofs[0], proofs[1]);
        bytes memory mixedData = _packed(mixed, mixedProofs, root, owner);
        vm.expectEmit(true, false, false, true, address(wallet));
        emit WelsentWallet.MandateItemSkipped(mixed[1].itemId, wallet.SKIP_NOT_IN_MANDATE());
        vm.prank(executor);
        _executeMandates(mixedData);
    }

    /// A small payout carries its whole network fee — a twentieth of it plus the token's allowance — with no minimum
    /// amount.
    function test_aSmallPayoutCarriesItsNetworkFeeUpToTheAllowance() public {
        assertEq(wallet.feeAllowance(address(token)), 3e6);
        assertEq(wallet.feeAllowance(address(0)), 0.4 ether); // the code's maximum, not the registry's 0.5
        assertEq(wallet.feeAllowance(address(0xBAD)), 0);
        // $1 with a $3.05 fee (its wallet's creation in it): 0.05 + 3 allows it.
        _single(_item(address(token), 1e6, 3.05e6, keccak256("one dollar")), owner);
        assertEq(token.balanceOf(recipient), 1e6);
        assertEq(wallet.reserved(address(token)), 3.05e6);
        _skipped(_item(address(token), 1e6, 3.05e6 + 1, keccak256("above the allowance")), owner, wallet.SKIP_INVALID_FEE());
        // TRX: 0.1 TRX payout, 0.4 TRX of allowance.
        _skipped(_item(address(0), 0.1 ether, 0.405 ether + 1, keccak256("TRX above")), owner, wallet.SKIP_INVALID_FEE());
        _single(_item(address(0), 0.1 ether, 0.405 ether, keccak256("small TRX")), owner);
        assertEq(recipient.balance, 0.1 ether);
        // A fee only in a token with an allowance (the reserve's tokens are those, fixed); without a fee any token.
        WalletTestToken other = new WalletTestToken();
        other.mint(address(wallet), 100e6);
        _skipped(_item(address(other), 10e6, 0.5e6, keccak256("fee in another token")), owner, wallet.SKIP_INVALID_FEE());
        _single(_item(address(other), 10e6, 0, keccak256("no fee in another token")), owner);
        assertEq(other.balanceOf(recipient), 10e6);
        address[] memory reservable = wallet.reserveTokens();
        assertEq(reservable.length, 2);
        assertEq(reservable[0], address(token));
        assertEq(reservable[1], address(0));
        // Five allowance tokens refused at deployment.
        vm.expectRevert(WelsentWallet.FeeAllowances.selector);
        new WelsentWallet(_origins(), address(registry), WalletDelays(24 hours, 24 hours, 1 hours), FeeConfig(new address[](5), address(allowances), 0), _registries());
        // Whatever the registry sets, a token's allowance is at most ten whole tokens (by its decimals).
        allowances.propose(address(token), 50e6);
        vm.warp(block.timestamp + 1 hours);
        allowances.applyProposal(address(token));
        assertEq(wallet.feeAllowance(address(token)), 10e6);
        _skipped(_item(address(token), 100e6, 15e6 + 1, keccak256("ten tokens above")), owner, wallet.SKIP_INVALID_FEE());
        _single(_item(address(token), 100e6, 15e6, keccak256("ten tokens")), owner);
    }

    // ------------------------------------------------------------------ property tests (docs/THREAT_MODEL.md)

    /// W4: a fee is reserved for the treasury only up to a twentieth of the amount plus the token's allowance (3 units);
    /// above it the item is skipped and nothing moves.
    function testFuzz_theFeeNeverExceedsTheCap(uint256 amount, uint256 fee) public {
        amount = bound(amount, 1, 500e6);
        fee = bound(fee, 0, 60e6);
        WelsentWallet.MandateItem memory item = _item(address(token), amount, fee, keccak256(abi.encode("fuzz fee", amount, fee)));
        if (fee <= amount / 20 + 3e6) {
            _single(item, owner);
            assertEq(token.balanceOf(recipient), amount);
            assertEq(wallet.reserved(address(token)), fee);
        } else {
            _skipped(item, owner, wallet.SKIP_INVALID_FEE());
            assertEq(token.balanceOf(recipient), 0);
            assertEq(wallet.reserved(address(token)), 0);
        }
    }

    /// W3: an item pays once, whatever its amount and id.
    function testFuzz_anItemPaysOnce(uint256 amount, bytes32 itemId) public {
        amount = bound(amount, 1, 1_000e6);
        WelsentWallet.MandateItem memory item = _item(address(token), amount, 0, itemId);
        _single(item, owner);
        _skipped(item, owner, wallet.SKIP_ALREADY_PAID());
        assertEq(token.balanceOf(recipient), amount);
    }

    /// The owner never spends below the reserve — neither a transfer nor an approval — and the reserve goes to the
    /// treasury: anyone collects it, and a new treasury or new code takes it there first.
    function test_theReserveStaysForTheTreasury() public {
        _single(_item(address(token), 900e6, 45e6, keccak256("big")), owner);
        assertEq(token.balanceOf(address(wallet)), 100e6);
        assertEq(wallet.reserved(address(token)), 45e6);
        // A payout beyond what is not reserved is skipped.
        _skipped(_item(address(token), 55e6 + 1, 0, keccak256("into the reserve")), owner, wallet.SKIP_INSUFFICIENT_FUNDS());
        // The owner's transfer below the reserve is refused; above it, fine.
        WelsentWallet.Call[] memory tooMuch = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, address(0xA11CE), 55e6 + 1));
        _signed(_scheduleOf(tooMuch), owner);
        vm.warp(block.timestamp + wallet.DEFAULT_ROOT_DELAY());
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.BelowReserve.selector, address(token)));
        wallet.executeScheduled(tooMuch);
        _root(_calls(address(token), abi.encodeWithSelector(0xa9059cbb, address(0xA11CE), 55e6)), owner);
        assertEq(token.balanceOf(address(0xA11CE)), 55e6);
        // No approval of a reserved token.
        WelsentWallet.Call[] memory approve = _calls(address(token), abi.encodeWithSelector(0x095ea7b3, address(0xA11CE), 90e6));
        _signed(_scheduleOf(approve), owner);
        vm.warp(block.timestamp + wallet.DEFAULT_ROOT_DELAY());
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.ReservedTokenCall.selector, address(token)));
        wallet.executeScheduled(approve);
        // Anyone collects it, to the treasury only.
        vm.prank(address(0xD00D));
        wallet.collectFees(address(token));
        assertEq(token.balanceOf(treasury), 45e6);
        assertEq(wallet.reserved(address(token)), 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NothingToCollect.selector, address(token)));
        wallet.collectFees(address(token));
    }

    /// R3-14 (TRON-3, TRON-6): no approval of a fee token even while its reserve is zero; a shortfall from outside (the
    /// token burning the wallet's balance) blocks only operations that take from that token; a reserve that cannot be
    /// sent does not refuse a treasury change — it stays reserved.
    function test_theReserveNeverFreezesTheOwner() public {
        assertEq(wallet.reserved(address(token)), 0);
        WelsentWallet.Call[] memory approve = _calls(address(token), abi.encodeWithSelector(0x095ea7b3, address(0xA11CE), type(uint256).max));
        _signed(_scheduleOf(approve), owner);
        vm.warp(block.timestamp + wallet.DEFAULT_ROOT_DELAY());
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.ReservedTokenCall.selector, address(token)));
        wallet.executeScheduled(approve);

        _single(_item(address(token), 900e6, 45e6, keccak256("reserve")), owner);
        deal(address(token), address(wallet), 10e6); // the token takes the wallet's balance below the reserve
        // TRX still leaves; the token does not go lower.
        WelsentWallet.Call[] memory trx = new WelsentWallet.Call[](1);
        trx[0] = WelsentWallet.Call({target: address(0xA11CE), value: 1 ether, data: ""});
        uint256 before = address(0xA11CE).balance;
        _root(trx, owner);
        assertEq(address(0xA11CE).balance - before, 1 ether);
        WelsentWallet.Call[] memory lower = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, address(0xA11CE), 1));
        _signed(_scheduleOf(lower), owner);
        vm.warp(block.timestamp + wallet.DEFAULT_ROOT_DELAY());
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.BelowReserve.selector, address(token)));
        wallet.executeScheduled(lower);

        // The token refuses every transfer (a blacklist): a new treasury still applies, the reserve stays reserved.
        vm.mockCallRevert(address(token), abi.encodeWithSelector(0xa9059cbb), "blacklisted");
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setTreasury, (address(0x7EA5)))), owner);
        vm.clearMockedCalls();
        assertEq(wallet.treasury(), address(0x7EA5));
        assertEq(wallet.reserved(address(token)), 45e6);
    }

    // ------------------------------------------------------------------ root operations

    function test_rootKeyAddsASignerOnceAndOnlyItCan() public {
        (bytes32 ex, bytes32 ey) = _key(employee);
        WelsentWallet.Call[] memory add = _calls(address(wallet), abi.encodeCall(WelsentWallet.addSigner, (ex, ey)));
        WelsentWallet.Call[] memory calls = _scheduleOf(add);
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        bytes32 digest = _digest(calls, validUntil);

        WebAuthn.WebAuthnAuth memory byEmployee = _webAuthn(employee, digest);
        vm.expectRevert(WelsentWallet.InvalidSignature.selector);
        _executeRoot(calls, validUntil, new bytes32[](0), byEmployee);

        WebAuthn.WebAuthnAuth memory byOwner = _webAuthn(owner, digest);
        _executeRoot(calls, validUntil, new bytes32[](0), byOwner);
        assertEq(wallet.rootNonce(), 1);
        // The same signature never runs twice (the nonce is in the digest).
        vm.expectRevert(WelsentWallet.InvalidSignature.selector);
        _executeRoot(calls, validUntil, new bytes32[](0), byOwner);
        vm.warp(block.timestamp + 24 hours);
        wallet.executeScheduled(add);
        assertTrue(wallet.isSigner(ex, ey));

        _single(_item(address(token), 2e6, 0, keccak256("by-employee")), employee);
        assertEq(token.balanceOf(recipient), 2e6);

        vm.expectRevert(WelsentWallet.NotSelf.selector);
        wallet.addSigner(ex, ey);
    }

    function test_rootKeyHandsOverToANewPasskeyOnlyByARootOperation() public {
        (bytes32 x, bytes32 y) = _key(newOwner);
        vm.expectRevert(WelsentWallet.NotSelf.selector);
        wallet.setRootKey(x, y);
        // The owner's new device: root key and mandate signer in one operation, the old key leaves both.
        (bytes32 oldX, bytes32 oldY) = _key(owner);
        WelsentWallet.Call[] memory calls = new WelsentWallet.Call[](3);
        calls[0] = WelsentWallet.Call({target: address(wallet), value: 0, data: abi.encodeCall(WelsentWallet.setRootKey, (x, y))});
        calls[1] = WelsentWallet.Call({target: address(wallet), value: 0, data: abi.encodeCall(WelsentWallet.addSigner, (x, y))});
        calls[2] = WelsentWallet.Call({target: address(wallet), value: 0, data: abi.encodeCall(WelsentWallet.removeSigner, (wallet.signerIdOf(oldX, oldY)))});
        _root(calls, owner);
        assertTrue(wallet.isRootKey(x, y));
        assertFalse(wallet.isRootKey(oldX, oldY));
        assertTrue(wallet.isSigner(x, y));
        assertFalse(wallet.isSigner(oldX, oldY));
        // The old Passkey can no longer sign a root operation; the new one can.
        WelsentWallet.Call[] memory next = _calls(address(wallet), abi.encodeCall(WelsentWallet.setTreasury, (address(0xE))));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        bytes32 digest = _digest(next, validUntil);
        WebAuthn.WebAuthnAuth memory stale = _webAuthn(owner, digest);
        vm.expectRevert(WelsentWallet.NotRootKey.selector); // the old key is no longer the root key
        _executeRoot(next, validUntil, new bytes32[](0), stale);
        rootSigner = newOwner;
        vm.expectRevert(WelsentWallet.InvalidSignature.selector);
        _executeRoot(next, validUntil, new bytes32[](0), stale);
        _root(next, newOwner);
        assertEq(wallet.treasury(), address(0xE));
        vm.expectRevert(WelsentWallet.InvalidNewOwner.selector);
        vm.prank(address(wallet));
        wallet.setRootKey(bytes32(0), bytes32(0));
    }

    function test_upgradeKeepsTheAddressStateAndFundsAndRefusesANonWalletImplementation() public {
        WelsentWalletV4 v4 = new WelsentWalletV4(_origins());
        vm.expectRevert(WelsentWallet.NotSelf.selector);
        wallet.upgradeTo(address(v4));
        // A wrong address — no code, or code that is not a wallet — would brick the wallet: refused.
        WelsentWallet.Call[] memory noCode = _calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(0xBEEF))));
        WelsentWallet.Call[] memory notWallet = _calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(token))));
        _signed(_scheduleOf(noCode), owner);
        _signed(_scheduleOf(notWallet), owner);
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(
            WelsentWallet.CallFailed.selector, 0, abi.encodeWithSelector(WelsentWallet.InvalidImplementation.selector, address(0xBEEF))
        ));
        wallet.executeScheduled(noCode);
        vm.expectRevert(abi.encodeWithSelector(
            WelsentWallet.CallFailed.selector, 0, abi.encodeWithSelector(WelsentWallet.InvalidImplementation.selector, address(token))
        ));
        wallet.executeScheduled(notWallet);

        (bytes32 x, bytes32 y) = _key(owner);
        uint256 nonce = wallet.rootNonce();
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(v4)))), owner);
        assertEq(wallet.implementation(), address(v4));
        assertEq(WelsentWalletV4(payable(address(wallet))).v4Marker(), 4);
        assertEq(wallet.rootNonce(), nonce + 1);
        assertTrue(wallet.isSigner(x, y));
        assertEq(wallet.executor(), executor);
        assertEq(token.balanceOf(address(wallet)), 1_000e6);
        // Still a working wallet: the executor pays out a signed item.
        _single(_item(address(token), 5e6, 0, keccak256("after-upgrade")), owner);
        assertEq(token.balanceOf(recipient), 5e6);
    }

    function test_oneSignatureCoversTheOperationOnSeveralNetworks() public {
        (bytes32 ex, bytes32 ey) = _key(employee);
        WelsentWallet.Call[] memory add = _calls(address(wallet), abi.encodeCall(WelsentWallet.addSigner, (ex, ey)));
        WelsentWallet.Call[] memory calls = _scheduleOf(add);
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        bytes32 digest = _digest(calls, validUntil);
        bytes32 evmUserOpHash = keccak256("an EVM network's UserOperation");
        bytes32 root = _hashPair(digest, evmUserOpHash);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = evmUserOpHash;
        // What the EVM multi-chain root validator verifies: EIP-191 of the Merkle root.
        bytes32 challenge = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", root));
        _executeRoot(calls, validUntil, proof, _webAuthn(owner, challenge));
        vm.warp(block.timestamp + 24 hours);
        wallet.executeScheduled(add);
        assertTrue(wallet.isSigner(ex, ey));
    }

    function test_rootOperationReturnsAToken() public {
        NoReturnToken stray = new NoReturnToken();
        stray.mint(address(wallet), 7e6);
        _root(_calls(address(stray), abi.encodeWithSelector(0xa9059cbb, recipient, 7e6)), owner);
        assertEq(stray.balanceOf(recipient), 7e6);
    }

    function test_expiredRootOperationIsRefused() public {
        WelsentWallet.Call[] memory calls = _calls(address(wallet), abi.encodeCall(WelsentWallet.setTreasury, (address(1))));
        uint48 validUntil = uint48(block.timestamp + 1);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(owner, _digest(calls, validUntil));
        vm.warp(block.timestamp + 2);
        vm.expectRevert(WelsentWallet.OperationExpired.selector);
        _executeRoot(calls, validUntil, new bytes32[](0), auth);
    }

    // ------------------------------------------------------------------ the 24-hour timelock (audit/INTERNAL_REVIEW.md X-1)

    function test_aSignatureAloneMovesNothing() public {
        // A transfer, a signer, the executor, a cancellation carrying a transfer: refused at once, whoever signed.
        WelsentWallet.Call[] memory transfer = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 1e6));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(owner, _digest(transfer, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(transfer, validUntil, new bytes32[](0), auth);
        WelsentWallet.Call[] memory mixed = new WelsentWallet.Call[](2);
        mixed[0] = WelsentWallet.Call({target: address(wallet), value: 0, data: abi.encodeCall(WelsentWallet.cancelScheduled, (bytes32(uint256(1))))});
        mixed[1] = WelsentWallet.Call({target: address(wallet), value: 0, data: abi.encodeCall(WelsentWallet.setTreasury, (address(0xE)))});
        auth = _webAuthn(owner, _digest(mixed, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 1));
        _executeRoot(mixed, validUntil, new bytes32[](0), auth);
        // A wallet call carrying TRX is not a cancellation either.
        WelsentWallet.Call[] memory paid = new WelsentWallet.Call[](1);
        paid[0] = WelsentWallet.Call({target: address(wallet), value: 1, data: abi.encodeCall(WelsentWallet.removeSigner, (bytes32(0)))});
        auth = _webAuthn(owner, _digest(paid, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(paid, validUntil, new bytes32[](0), auth);
        assertEq(wallet.rootNonce(), 0);
    }

    function test_aScheduledOperationRunsOnceInItsWindow() public {
        WelsentWallet.Call[] memory transfer = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 3e6));
        _signed(_scheduleOf(transfer), owner);
        assertEq(wallet.readyAtOf(keccak256(abi.encode(transfer))), block.timestamp + 24 hours);
        vm.warp(block.timestamp + 24 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.ScheduleNotDue.selector, uint48(block.timestamp + 1)));
        wallet.executeScheduled(transfer);
        vm.warp(block.timestamp + 1);
        wallet.executeScheduled(transfer);
        assertEq(token.balanceOf(recipient), 3e6);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotScheduled.selector, keccak256(abi.encode(transfer))));
        wallet.executeScheduled(transfer);
        // Other calls than the scheduled ones never run.
        WelsentWallet.Call[] memory other = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, address(0xBAD), 3e6));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotScheduled.selector, keccak256(abi.encode(other))));
        wallet.executeScheduled(other);

        WelsentWallet.Call[] memory late = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 4e6));
        _signed(_scheduleOf(late), owner);
        uint48 readyAt = uint48(block.timestamp + 24 hours);
        vm.warp(block.timestamp + 24 hours + 7 days + 1);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.ScheduleExpired.selector, readyAt));
        wallet.executeScheduled(late);
    }

    /// The owner's delay: raised at once, lowered only through the current delay, never below `MIN_ROOT_DELAY`.
    function test_theOwnersRootDelay() public {
        assertEq(wallet.rootDelay(), 24 hours);
        _signed(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRootDelay, (48 hours))), owner);
        assertEq(wallet.rootDelay(), 48 hours);
        WelsentWallet.Call[] memory transfer = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 3e6));
        _signed(_scheduleOf(transfer), owner);
        assertEq(wallet.readyAtOf(keccak256(abi.encode(transfer))), block.timestamp + 48 hours);

        // Lowering waits the current 48 hours; above 72 hours or below the minimum never.
        WelsentWallet.Call[] memory lower = _calls(address(wallet), abi.encodeCall(WelsentWallet.setRootDelay, (1 hours)));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(owner, _digest(lower, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(lower, validUntil, new bytes32[](0), auth);
        vm.prank(address(wallet));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.DelayTooLong.selector, uint48(72 hours + 1)));
        wallet.setRootDelay(72 hours + 1);
        vm.prank(address(wallet));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.DelayTooShort.selector, uint48(0)));
        wallet.setRootDelay(0);
        _signed(_scheduleOf(lower), owner);
        vm.warp(block.timestamp + 48 hours);
        wallet.executeScheduled(lower);
        assertEq(wallet.rootDelay(), 1 hours);
        // Even at the minimum a signed transfer waits.
        WelsentWallet.Call[] memory now_ = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 1e6));
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(now_, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(now_, validUntil, new bytes32[](0), auth);
        // Raising it back applies at once.
        _signed(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRootDelay, (24 hours))), owner);
        assertEq(wallet.rootDelay(), 24 hours);
    }

    /// A wallet that chose a zero delay under an earlier version waits the minimum.
    function test_anEarlierZeroDelayWaitsTheMinimum() public {
        // `rootDelaySet` and `customRootDelay` share a slot right after `rootDelaySet`'s predecessors: write them as an earlier version did.
        vm.store(address(wallet), _rootDelaySlot(), bytes32(uint256(1))); // set = true, delay = 0
        assertEq(wallet.rootDelay(), 1 hours);
    }

    /// The storage slot of `rootDelaySet` (found by probing: the one that makes `rootDelay()` the minimum).
    function _rootDelaySlot() internal returns (bytes32) {
        for (uint256 slot = 0; slot < 40; slot++) {
            bytes32 before = vm.load(address(wallet), bytes32(slot));
            if (before != bytes32(0)) continue;
            vm.store(address(wallet), bytes32(slot), bytes32(uint256(1)));
            bool hit = wallet.rootDelay() == 1 hours;
            vm.store(address(wallet), bytes32(slot), before);
            if (hit) return bytes32(slot);
        }
        revert("rootDelaySet slot not found");
    }

    /// An implementation the registry approved — one signature, no delay; any other code waits the owner's delay.
    function test_anApprovedVersionAtOnce() public {
        WelsentWallet next = new WelsentWalletVersion(_origins(), address(registry), _fees(), 16);
        WelsentWallet.Call[] memory upgrade = _calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(next))));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(owner, _digest(upgrade, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(upgrade, validUntil, new bytes32[](0), auth);

        registry.propose(address(next));
        vm.warp(block.timestamp + 1 days - 1);
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(upgrade, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(upgrade, validUntil, new bytes32[](0), auth);
        vm.warp(block.timestamp + 1);

        uint256 balance = token.balanceOf(address(wallet));
        _signed(upgrade, owner);
        assertEq(wallet.implementation(), address(next));
        assertEq(token.balanceOf(address(wallet)), balance);
        (bytes32 x, bytes32 y) = _key(owner);
        assertTrue(wallet.isRootKey(x, y));
        // Carried along with anything else, it is an ordinary root operation.
        WelsentWallet next2 = new WelsentWalletVersion(_origins(), address(registry), _fees(), 17);
        registry.propose(address(next2));
        vm.warp(block.timestamp + 1 days);
        WelsentWallet.Call[] memory pair = new WelsentWallet.Call[](2);
        pair[0] = WelsentWallet.Call({target: address(wallet), value: 0, data: abi.encodeCall(WelsentWallet.upgradeTo, (address(next2)))});
        pair[1] = WelsentWallet.Call({target: address(token), value: 0, data: abi.encodeWithSelector(0xa9059cbb, recipient, 1)});
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(pair, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 1));
        _executeRoot(pair, validUntil, new bytes32[](0), auth);
        // A revoked version waits like any other code.
        registry.cancel(address(next2));
        WelsentWallet.Call[] memory revoked = _calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(next2))));
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(revoked, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(revoked, validUntil, new bytes32[](0), auth);
    }

    function test_theOwnerCancelsAndANewRootKeyVoidsWhatWasScheduled() public {
        WelsentWallet.Call[] memory transfer = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 1e6));
        bytes32 callsHash = keccak256(abi.encode(transfer));
        _signed(_scheduleOf(transfer), owner);
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.cancelScheduled, (callsHash))), owner); // at once
        assertEq(wallet.readyAtOf(callsHash), 0);
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotScheduled.selector, callsHash));
        wallet.executeScheduled(transfer);

        // Scheduled again, then the root key changes (after its own 24 hours): the old key's plan is void.
        _signed(_scheduleOf(transfer), owner);
        (bytes32 x, bytes32 y) = _key(newOwner);
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRootKey, (x, y))), owner);
        assertEq(wallet.readyAtOf(callsHash), 0);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotScheduled.selector, callsHash));
        wallet.executeScheduled(transfer);
        assertEq(token.balanceOf(recipient), 0);
    }

    function test_payoutsNeverWait() public {
        _single(_item(address(token), 2e6, 1e4, keccak256("instant")), owner);
        assertEq(token.balanceOf(recipient), 2e6);
        assertEq(wallet.reserved(address(token)), 1e4);
    }

    // ------------------------------------------------------------------ signing window, fee leg (audit/INTERNAL_REVIEW.md X-1)

    /// A tampered cabinet page gets a signature on its own origin: it pays only recipients the wallet already paid.
    function test_aNewRecipientOnlyThroughTheSigningWindow() public {
        clientOrigin = "https://app.welsent.test";
        _skipped(_item(address(token), 5e6, 0, keccak256("cabinet, new")), owner, wallet.SKIP_NOT_SIGNED_IN_WINDOW());
        clientOrigin = WINDOW;
        _single(_item(address(token), 5e6, 0, keccak256("window, new")), owner);
        assertTrue(wallet.knownRecipient(recipient));
        clientOrigin = "https://app.welsent.test";
        _single(_item(address(token), 3e6, 0, keccak256("cabinet, known")), owner);
        assertEq(token.balanceOf(recipient), 8e6);
    }

    /// A company's server key writes its own clientDataJSON, so it can claim the window's origin: added as known-only it
    /// never pays a new recipient, only ones the wallet has paid. Adding it is scheduled like any signer change.
    function test_aKnownOnlySignerNeverPaysANewRecipient() public {
        uint256 server = 0x5E7E7;
        (bytes32 sx, bytes32 sy) = _key(server);
        WelsentWallet.Call[] memory add = _calls(address(wallet), abi.encodeCall(WelsentWallet.addKnownOnlySigner, (sx, sy)));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory now_ = _webAuthn(owner, _digest(add, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(add, validUntil, new bytes32[](0), now_);
        _root(add, owner);
        assertTrue(wallet.isSigner(sx, sy));
        assertTrue(wallet.knownOnly(wallet.signerIdOf(sx, sy)));

        clientOrigin = WINDOW;
        _skipped(_item(address(token), 5e6, 0, keccak256("server, new")), server, wallet.SKIP_KNOWN_RECIPIENTS_ONLY());

        _single(_item(address(token), 5e6, 0, keccak256("owner, window, new")), owner);
        _single(_item(address(token), 3e6, 0, keccak256("server, known")), server);
        assertEq(token.balanceOf(recipient), 8e6);

        // Removed, it pays nothing; added again as an ordinary signer, the flag is gone.
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.removeSigner, (wallet.signerIdOf(sx, sy)))), owner);
        assertFalse(wallet.knownOnly(wallet.signerIdOf(sx, sy)));
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.addSigner, (sx, sy))), owner);
        recipient = address(0xBEEF);
        _single(_item(address(token), 1e6, 0, keccak256("server as a Passkey, window, new")), server);
        assertEq(token.balanceOf(address(0xBEEF)), 1e6);
    }

    /// The origin is compared exactly, right after the challenge; a framed window is refused.
    function test_theSigningWindowOriginIsExact() public {
        string[5] memory wrong = ["https://sign.welsent.test.evil.com", "https://sign.welsent.tes", "http://sign.welsent.test", "https://evil.sign.welsent.test", "https://sign.welsent.test:443"];
        for (uint256 i = 0; i < wrong.length; i++) {
            clientOrigin = wrong[i];
            _skipped(_item(address(token), 1e6, 0, keccak256(bytes(wrong[i]))), owner, wallet.SKIP_NOT_SIGNED_IN_WINDOW());
        }
        clientOrigin = WINDOW;
        clientTail = ',"crossOrigin":true,"topOrigin":"https://evil.test"}';
        _skipped(_item(address(token), 1e6, 0, keccak256("framed")), owner, wallet.SKIP_NOT_SIGNED_IN_WINDOW());
        clientTail = "}";
        _single(_item(address(token), 1e6, 0, keccak256("no crossOrigin")), owner);
        assertEq(token.balanceOf(recipient), 1e6);
    }

    /// The fee is only the treasury's and at most a twentieth plus the allowance; the treasury changes only by a scheduled root operation, which
    /// sends what is reserved to the treasury it was reserved for first.
    function test_theFeeOnlyForTheTreasuryAndAtMostATwentieth() public {
        // Signed for another fee recipient: the item the executor can send names the treasury, so the signature fails.
        WelsentWallet.MandateItem memory elsewhere = _item(address(token), 100e6, 1e6, keccak256("fee elsewhere"));
        elsewhere.feeRecipient = address(0xBAD);
        WelsentWallet.MandateItem memory sent = _item(address(token), 100e6, 1e6, keccak256("fee elsewhere"));
        _refused(sent, owner, wallet.itemLeaf(elsewhere), abi.encodeWithSelector(WelsentWallet.InvalidSignature.selector));
        // A twentieth plus the token's allowance (3 units).
        _skipped(_item(address(token), 100e6, 8e6 + 1, keccak256("fee above")), owner, wallet.SKIP_INVALID_FEE());
        _single(_item(address(token), 100e6, 8e6, keccak256("fee a twentieth")), owner);
        assertEq(wallet.reserved(address(token)), 8e6);

        address next = address(uint160(uint256(keccak256("welsent.wallet-test.treasury.v2"))));
        WelsentWallet.Call[] memory change = _calls(address(wallet), abi.encodeCall(WelsentWallet.setTreasury, (next)));
        vm.expectRevert(WelsentWallet.NotSelf.selector);
        wallet.setTreasury(next);
        uint256 nonce = wallet.rootNonce();
        bytes32 digest = wallet.rootDigest(nonce, uint48(block.timestamp + 1 hours), change);
        WebAuthn.WebAuthnAuth memory now_ = _webAuthn(owner, digest);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(change, uint48(block.timestamp + 1 hours), new bytes32[](0), now_);
        _root(change, owner); // scheduled, 24 hours later
        assertEq(wallet.treasury(), next);
        assertEq(token.balanceOf(treasury), 8e6); // the reserve went to the treasury it was reserved for
        assertEq(wallet.reserved(address(token)), 0);
        WelsentWallet.MandateItem memory toNext = _item(address(token), 100e6, 1e6, keccak256("fee to the new treasury"));
        toNext.feeRecipient = next;
        _single(toNext, owner);
        wallet.collectFees(address(token));
        assertEq(token.balanceOf(next), 1e6);
    }

    // ------------------------------------------------------------------ recovery

    function test_recoveryReplacesTheRootKeyAndSignersAfter24Hours() public {
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        // Something the lost key scheduled (e.g. a page that tricked the owner) dies with the recovery.
        WelsentWallet.Call[] memory planned = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, address(0xBAD), 1e6));
        _signed(_scheduleOf(planned), owner);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("r-1"));
        wallet.initiateRecovery(request, _approvals(request, _one(recoveryA)));

        vm.warp(block.timestamp + 24 hours - 1);
        vm.expectRevert();
        wallet.executeRecovery();
        vm.warp(block.timestamp + 1);
        vm.prank(address(0xD00D));
        wallet.executeRecovery();

        (bytes32 nx, bytes32 ny) = _key(newOwner);
        (bytes32 ox, bytes32 oy) = _key(owner);
        assertTrue(wallet.isRootKey(nx, ny));
        rootSigner = newOwner;
        assertTrue(wallet.isSigner(nx, ny));
        assertFalse(wallet.isSigner(ox, oy));
        _single(_item(address(token), 1e6, 0, keccak256("new-owner")), newOwner);
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setTreasury, (treasury))), newOwner);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotScheduled.selector, keccak256(abi.encode(planned))));
        wallet.executeScheduled(planned);
    }

    /// The root key cannot cancel a recovery, nor change or remove the recovery keys while it is pending; the recovery
    /// keys (any two of three) cancel it.
    function test_onlyTheRecoveryKeysCancelARecovery() public {
        uint256[] memory three = new uint256[](3);
        (three[0], three[1], three[2]) = (recoveryA, recoveryB, recoveryC);
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(2), _keys(three), address(0), address(0)))), owner);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("r-2"));

        WelsentWallet.Approval[] memory onlyOne = _approvals(request, _one(recoveryB));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
        wallet.initiateRecovery(request, onlyOne);

        uint256[] memory two = new uint256[](2);
        (two[0], two[1]) = (recoveryA, recoveryC);
        wallet.initiateRecovery(request, _approvals(request, two));
        assertGt(wallet.pending().readyAt, 0);

        // The root key: removing the recovery keys is refused — at once and as a plan.
        WelsentWallet.Call[] memory remove = _calls(address(wallet), abi.encodeCall(WelsentWallet.removeRecoveryKeys, ()));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(owner, _digest(remove, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(remove, validUntil, new bytes32[](0), auth);
        WelsentWallet.Call[] memory plan = _scheduleOf(remove);
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(plan, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(plan, validUntil, new bytes32[](0), auth);

        // A pending request is never replaced.
        WelsentWallet.RecoveryRequest memory other = _request(keccak256("r-other"));
        WelsentWallet.Approval[] memory otherApprovals = _approvals(other, two);
        vm.expectRevert(WelsentWallet.RecoveryPending.selector);
        wallet.initiateRecovery(other, otherApprovals);

        // One recovery key does not cancel; any two do (not necessarily those that started it).
        WelsentWallet.CancelRequest memory cancel = WelsentWallet.CancelRequest({requestId: request.requestId, validUntil: uint48(block.timestamp + 1 days)});
        WelsentWallet.Approval[] memory oneCancel = _over(wallet.cancelChallenge(cancel), _one(recoveryB));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
        wallet.cancelRecovery(cancel, oneCancel);
        uint256[] memory others = new uint256[](2);
        (others[0], others[1]) = (recoveryB, recoveryC);
        vm.prank(address(0xD00D)); // anyone submits
        wallet.cancelRecovery(cancel, _over(wallet.cancelChallenge(cancel), others));
        assertEq(wallet.pending().readyAt, 0);
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(WelsentWallet.NoPendingRecovery.selector);
        wallet.executeRecovery();
        _single(_item(address(token), 1e6, 0, keccak256("after-cancel")), owner); // payouts resume
    }

    function _pair(uint256 a, uint256 b) internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        (list[0], list[1]) = (a, b);
    }

    function _setKeys(uint8 threshold, uint256[] memory keys) internal {
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (threshold, _keys(keys), address(0), address(0)))), owner);
    }

    /// 2 of 2 (two servers): both start a recovery — one, one twice, or one with a stranger do not; either one cancels,
    /// a stranger and the root key do not.
    function test_twoOfTwoStartsWithBothAndEitherCancels() public {
        _setKeys(2, _pair(recoveryA, recoveryB));
        assertEq(wallet.recoveryKeyCount(), 2);
        for (uint256 i = 0; i < 2; i++) {
            uint256 key = i == 0 ? recoveryA : recoveryB;
            WelsentWallet.RecoveryRequest memory request = _request(keccak256(abi.encode("pair", i)));
            WelsentWallet.Approval[] memory one = _approvals(request, _one(key));
            vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
            wallet.initiateRecovery(request, one);
            WelsentWallet.Approval[] memory withStranger = _approvals(request, _pair(key, recoveryC));
            vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
            wallet.initiateRecovery(request, withStranger);
            WelsentWallet.Approval[] memory twice = new WelsentWallet.Approval[](2);
            (twice[0], twice[1]) = (one[0], one[0]);
            vm.expectRevert();
            wallet.initiateRecovery(request, twice);
            wallet.initiateRecovery(request, _approvals(request, _pair(recoveryA, recoveryB)));

            WelsentWallet.CancelRequest memory cancel = WelsentWallet.CancelRequest({requestId: request.requestId, validUntil: uint48(block.timestamp + 1 days)});
            bytes32 challenge = wallet.cancelChallenge(cancel);
            uint256[2] memory others = [recoveryC, owner];
            for (uint256 j = 0; j < 2; j++) {
                WelsentWallet.Approval[] memory other = _over(challenge, _one(others[j]));
                vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 0, 1));
                wallet.cancelRecovery(cancel, other);
            }
            wallet.cancelRecovery(cancel, _over(challenge, _one(key)));
            assertEq(wallet.pending().readyAt, 0);
        }
        WelsentWallet.RecoveryRequest memory last = _request(keccak256("pair-last"));
        wallet.initiateRecovery(last, _approvals(last, _pair(recoveryA, recoveryB)));
        vm.warp(block.timestamp + 24 hours);
        wallet.executeRecovery();
        (bytes32 nx, bytes32 ny) = _key(newOwner);
        assertTrue(wallet.isRootKey(nx, ny));
    }

    /// A wallet that does not exist yet: its owner signs the two servers' keys for its future address; three years later
    /// the wallet is created, the keys are set, and the two servers recover an owner who lost the Passkey.
    function test_keysSignedBeforeTheWalletExistsRecoverIt() public {
        (bytes32 x, bytes32 y) = _key(owner);
        bytes32 salt = factory.saltOf(bytes32(uint256(1)), executor, linkedRegistry, treasury, x, y);
        address future = vm.computeCreate2Address(salt, factory.initCodeHash(), address(factory));
        assertEq(future.code.length, 0);
        WelsentWallet.Call[] memory setKeys =
            _calls(future, abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(2), _keys(_pair(recoveryA, recoveryB)), address(0), address(0))));
        WelsentWallet.Call[] memory plan = _calls(future, abi.encodeCall(WelsentWallet.schedule, (keccak256(abi.encode(setKeys)))));
        uint48 validUntil = uint48(block.timestamp + 10 * 365 days);
        WebAuthn.WebAuthnAuth memory saved = _webAuthn(
            owner, keccak256(abi.encode(wallet.ROOT_TYPEHASH(), block.chainid, future, uint256(0), validUntil, keccak256(abi.encode(plan))))
        );

        vm.warp(block.timestamp + 3 * 365 days);
        wallet = WelsentWallet(payable(factory.createWallet(bytes32(uint256(1)), executor, linkedRegistry, treasury, x, y)));
        assertEq(address(wallet), future);
        _executeRoot(plan, validUntil, new bytes32[](0), saved);
        vm.warp(block.timestamp + 24 hours);
        wallet.executeScheduled(setKeys);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("future"));
        wallet.initiateRecovery(request, _approvals(request, _pair(recoveryA, recoveryB)));
        vm.warp(block.timestamp + 24 hours);
        wallet.executeRecovery();
        (bytes32 nx, bytes32 ny) = _key(newOwner);
        assertTrue(wallet.isRootKey(nx, ny));
        assertFalse(wallet.isRootKey(x, y));
    }

    /// The policies are fixed: no other threshold or number of keys.
    function test_onlyTheFixedRecoveryPolicies() public {
        uint256[] memory four = new uint256[](4);
        (four[0], four[1], four[2], four[3]) = (recoveryA, recoveryB, recoveryC, employee);
        uint256[][5] memory sets = [_pair(recoveryA, recoveryB), _one(recoveryA), four, new uint256[](0), four];
        uint8[5] memory thresholds = [1, 2, 2, 2, 3];
        for (uint256 i = 0; i < 5; i++) {
            bytes32[2][] memory keys = _keys(sets[i]);
            vm.prank(address(wallet));
            vm.expectRevert(abi.encodeWithSelector(WelsentWallet.InvalidPolicy.selector, thresholds[i], keys.length));
            wallet.setRecoveryKeys(thresholds[i], keys, address(0), address(0));
        }
    }

    /// `resolve` sets 2 of 2, and under it takes both keys and the root key; the number of keys follows every change —
    /// 2 of 3 after 2 of 2 needs two to cancel again.
    function test_resolveWithTwoOfTwo() public {
        _setKeys(1, _one(recoveryC));
        bytes32[2][] memory keys = _keys(_pair(recoveryA, recoveryB));
        WelsentWallet.ResolveRequest memory request = WelsentWallet.ResolveRequest({
            requestId: keccak256("to-pair"), newX: 0, newY: 0, authenticatorIdHash: 0, threshold: 2, keysHash: keccak256(abi.encode(keys)),
            validUntil: uint48(block.timestamp + 1 days)
        });
        bytes32 challenge = wallet.resolveChallenge(request);
        wallet.resolve(request, keys, _over(challenge, _one(owner))[0], _over(challenge, _one(recoveryC)));
        assertEq(wallet.recoveryKeyCount(), 2);

        uint256[] memory three = new uint256[](3);
        (three[0], three[1], three[2]) = (recoveryA, recoveryB, recoveryC);
        keys = _keys(three);
        (request.requestId, request.keysHash) = (keccak256("to-three"), keccak256(abi.encode(keys)));
        challenge = wallet.resolveChallenge(request);
        WelsentWallet.Approval memory ownerRoot = _over(challenge, _one(owner))[0];
        WelsentWallet.Approval[] memory one = _over(challenge, _one(recoveryB));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
        wallet.resolve(request, keys, ownerRoot, one);
        wallet.resolve(request, keys, ownerRoot, _over(challenge, _pair(recoveryA, recoveryB)));
        assertEq(wallet.recoveryKeyCount(), 3);

        WelsentWallet.RecoveryRequest memory start = _request(keccak256("three"));
        wallet.initiateRecovery(start, _approvals(start, _pair(recoveryA, recoveryB)));
        WelsentWallet.CancelRequest memory cancel = WelsentWallet.CancelRequest({requestId: start.requestId, validUntil: uint48(block.timestamp + 1 days)});
        one = _over(wallet.cancelChallenge(cancel), _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
        wallet.cancelRecovery(cancel, one);
    }

    /// A wallet of an earlier implementation has no number of keys stored (0): its 2 of 3 still needs two to cancel.
    /// Removed keys leave no number behind.
    function test_keysSetByAnEarlierImplementationKeepTheirPolicy() public {
        uint256[] memory three = new uint256[](3);
        (three[0], three[1], three[2]) = (recoveryA, recoveryB, recoveryC);
        _setKeys(2, three);
        stdstore.target(address(wallet)).sig("recoveryKeyCount()").enable_packed_slots().checked_write(uint256(0));
        assertEq(wallet.recoveryKeyCount(), 0);
        assertEq(wallet.recoveryThreshold(), 2);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("earlier"));
        wallet.initiateRecovery(request, _approvals(request, _pair(recoveryA, recoveryB)));
        WelsentWallet.CancelRequest memory cancel = WelsentWallet.CancelRequest({requestId: request.requestId, validUntil: uint48(block.timestamp + 1 days)});
        bytes32 challenge = wallet.cancelChallenge(cancel);
        WelsentWallet.Approval[] memory one = _over(challenge, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 1, 2));
        wallet.cancelRecovery(cancel, one);
        wallet.cancelRecovery(cancel, _over(challenge, _pair(recoveryB, recoveryC)));

        _setKeys(2, _pair(recoveryA, recoveryB));
        assertEq(wallet.recoveryKeyCount(), 2);
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.removeRecoveryKeys, ())), owner);
        assertEq(wallet.recoveryKeyCount(), 0);
    }

    /// Starting a recovery voids the root key's plans and stops payouts at once.
    function test_aRecoveryVoidsPlansAndStopsPayouts() public {
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        WelsentWallet.Call[] memory transfer = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 1e6));
        _signed(_scheduleOf(transfer), owner);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("void"));
        wallet.initiateRecovery(request, _approvals(request, _one(recoveryA)));
        assertEq(wallet.readyAtOf(keccak256(abi.encode(transfer))), 0);
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotScheduled.selector, keccak256(abi.encode(transfer))));
        wallet.executeScheduled(transfer);
        WelsentWallet.MandateItem memory item = _item(address(token), 1e6, 0, keccak256("frozen"));
        _refused(item, owner, wallet.itemLeaf(item), abi.encodeWithSelector(WelsentWallet.RecoveryPending.selector));
    }

    /// `resolve` is never blind (audit/INTERNAL_REVIEW.md R3-9): the root key's approval comes from the signing window, and
    /// no recovery key is the root key, a signer or the new root key.
    function test_resolveIsNeverBlind() public {
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        bytes32[2][] memory keys = _keys(_one(recoveryB));
        WelsentWallet.ResolveRequest memory request = WelsentWallet.ResolveRequest({
            requestId: keccak256("blind"), newX: bytes32(0), newY: bytes32(0), authenticatorIdHash: bytes32(0), threshold: 1,
            keysHash: keccak256(abi.encode(keys)), validUntil: uint48(block.timestamp + 1 days)
        });
        bytes32 challenge = wallet.resolveChallenge(request);
        WelsentWallet.Approval[] memory approvals = _over(challenge, _one(recoveryA));
        (bytes32 ox, bytes32 oy) = _key(owner);
        WelsentWallet.Approval memory tampered = WelsentWallet.Approval({x: ox, y: oy, webAuthn: _webAuthnFrom(owner, challenge, "https://app.tampered.example")});
        vm.expectRevert(WelsentWallet.NotInSigningWindow.selector);
        wallet.resolve(request, keys, tampered, approvals);

        // The root key as a recovery key: refused (a root operation, so its revert shows as the scheduled call's).
        bytes32[2][] memory rootAsKey = _keys(_one(owner));
        WelsentWallet.ResolveRequest memory rootKeys = WelsentWallet.ResolveRequest({
            requestId: keccak256("root-as-key"), newX: bytes32(0), newY: bytes32(0), authenticatorIdHash: bytes32(0), threshold: 1,
            keysHash: keccak256(abi.encode(rootAsKey)), validUntil: uint48(block.timestamp + 1 days)
        });
        bytes32 rootKeysChallenge = wallet.resolveChallenge(rootKeys);
        WelsentWallet.Approval memory ownerRoot = _over(rootKeysChallenge, _one(owner))[0];
        WelsentWallet.Approval[] memory rootKeyApprovals = _over(rootKeysChallenge, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.KeyHoldsAnotherRole.selector, wallet.keyIdOf(ox, oy)));
        wallet.resolve(rootKeys, rootAsKey, ownerRoot, rootKeyApprovals);

        // Signed in the window, with a key of its own: it applies.
        wallet.resolve(request, keys, _over(challenge, _one(owner))[0], approvals);
        assertTrue(wallet.isRecoveryKey(keys[0][0], keys[0][1]));
    }

    /// The root key and the recovery keys together decide at once — a new root key and new recovery keys, the
    /// pending recovery cancelled; one kind of key alone never.
    function test_rootAndRecoveryKeysTogetherDecideAtOnce() public {
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        WelsentWallet.RecoveryRequest memory hostile = _request(keccak256("hostile"));
        wallet.initiateRecovery(hostile, _approvals(hostile, _one(recoveryA)));

        bytes32[2][] memory keys = _keys(_one(recoveryB));
        (bytes32 nx, bytes32 ny) = _key(newOwner);
        WelsentWallet.ResolveRequest memory request = WelsentWallet.ResolveRequest({
            requestId: keccak256("resolve"), newX: nx, newY: ny, authenticatorIdHash: keccak256("new"), threshold: 1,
            keysHash: keccak256(abi.encode(keys)), validUntil: uint48(block.timestamp + 1 days)
        });
        bytes32 challenge = wallet.resolveChallenge(request);
        WelsentWallet.Approval[] memory approvals = _over(challenge, _one(recoveryA));
        // A stranger's "root" approval, or the root key without the recovery keys, does not do it.
        WelsentWallet.Approval memory strangerRoot = _over(challenge, _one(employee))[0];
        vm.expectRevert(WelsentWallet.NotTheRootKey.selector);
        wallet.resolve(request, keys, strangerRoot, approvals);
        WelsentWallet.Approval memory ownerRoot = _over(challenge, _one(owner))[0];
        WelsentWallet.Approval[] memory wrong = _over(challenge, _one(recoveryC));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 0, 1));
        wallet.resolve(request, keys, ownerRoot, wrong);

        wallet.resolve(request, keys, ownerRoot, approvals);
        assertEq(wallet.pending().readyAt, 0);
        (bytes32 ox, bytes32 oy) = _key(owner);
        assertTrue(wallet.isRootKey(nx, ny));
        assertFalse(wallet.isRootKey(ox, oy));
        assertTrue(wallet.isSigner(nx, ny));
        assertFalse(wallet.isSigner(ox, oy));
        assertFalse(wallet.isRecoveryKey(_keys(_one(recoveryA))[0][0], _keys(_one(recoveryA))[0][1]));
        assertTrue(wallet.isRecoveryKey(keys[0][0], keys[0][1]));
        rootSigner = newOwner;
        _single(_item(address(token), 1e6, 0, keccak256("resolved")), newOwner);
    }

    /// The emergency exit address: proposed in the signing window, in effect after the delay; an exit to it runs
    /// at once, also while a recovery is pending; anything else then is refused.
    function test_theExitAddress() public {
        address safe = address(0x5AFE);
        WelsentWallet.Call[] memory propose = _calls(address(wallet), abi.encodeCall(WelsentWallet.proposeSafeAddress, (safe)));
        // Outside the window: refused.
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory auth = _webAuthnFrom(owner, _digest(propose, validUntil), "https://evil.example");
        vm.expectRevert(WelsentWallet.NotInSigningWindow.selector);
        _executeRoot(propose, validUntil, new bytes32[](0), auth);
        // Through a plan: refused when due.
        _signed(_scheduleOf(propose), owner);
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        wallet.executeScheduled(propose);
        // In the window: proposed; due after the delay.
        _signed(propose, owner);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.SafeProposalNotDue.selector, uint48(block.timestamp + 24 hours)));
        wallet.applySafeAddress();
        vm.warp(block.timestamp + 24 hours);
        wallet.applySafeAddress();
        assertEq(wallet.safeAddress(), safe);

        // An exit runs at once: the token and TRX.
        vm.deal(address(wallet), 5 ether);
        WelsentWallet.Call[] memory exit = new WelsentWallet.Call[](2);
        exit[0] = WelsentWallet.Call({target: address(token), value: 0, data: abi.encodeWithSelector(0xa9059cbb, safe, 2e6)});
        exit[1] = WelsentWallet.Call({target: safe, value: 1 ether, data: ""});
        _signed(exit, owner);
        assertEq(token.balanceOf(safe), 2e6);
        assertEq(safe.balance, 1 ether);
        // To anyone else it waits.
        WelsentWallet.Call[] memory elsewhere = _calls(address(token), abi.encodeWithSelector(0xa9059cbb, recipient, 1));
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(elsewhere, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(elsewhere, validUntil, new bytes32[](0), auth);

        // While a recovery is pending: the exit still runs; a new exit address does not.
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("exit-pending"));
        wallet.initiateRecovery(request, _approvals(request, _one(recoveryA)));
        _signed(_calls(address(token), abi.encodeWithSelector(0xa9059cbb, safe, 1e6)), owner);
        assertEq(token.balanceOf(safe), 3e6);
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(propose, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(propose, validUntil, new bytes32[](0), auth);
        // R3-13: the recovery installs the new root key and clears the exit address (a thief's would outlive him).
        vm.warp(block.timestamp + 24 hours);
        wallet.executeRecovery();
        assertEq(wallet.safeAddress(), address(0));
    }

    /// An admin's WebAuthn assertion of `action` on the executors registry (its next nonce, valid for an hour).
    function _adminSigned(bytes32 action) internal view returns (WelsentAdmins.AdminSignature memory signature) {
        return _adminSignedOn(executors, action);
    }

    /// `_adminSigned` on another registry `target`.
    function _adminSignedOn(WelsentExecutors target, bytes32 action) internal view returns (WelsentAdmins.AdminSignature memory signature) {
        uint48 validUntil = uint48(block.timestamp + 1 hours);
        bytes32 challenge = target.adminDigest(target.adminNonce(), validUntil, action);
        bytes memory authenticatorData = abi.encodePacked(sha256("admin.welsent.test"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true), '","origin":"https://admin.welsent.test","crossOrigin":false}'
        );
        (bytes32 r, bytes32 sig) = vm.signP256(adminKey, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(sig) > P256_N / 2) sig = bytes32(P256_N - uint256(sig));
        (bytes32 x, bytes32 y) = _key(adminKey);
        signature = WelsentAdmins.AdminSignature({
            x: x, y: y, validUntil: validUntil,
            webAuthn: WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: sig})
        });
    }

    /// No backup executor: the wallet's registry names who sends mandates; an admin changes it there, at once, and
    /// the earlier executor is refused. A wallet whose executor no registry names yet keeps it until it adopts one.
    function test_theRegistrysExecutorSendsAndAnAdminChangesIt() public {
        assertEq(wallet.executors(), address(executors));
        assertEq(wallet.backupExecutor(), address(0));
        WelsentWallet.MandateItem memory first = _item(address(token), 1e6, 0, keccak256("by-registry"));
        _single(first, owner);
        assertTrue(wallet.itemPaid(first.itemId));
        address next = address(uint160(uint256(keccak256("welsent.wallet-test.next-executor"))));
        executors.setExecutor(next, _adminSigned(executors.executorAction(next)));
        WelsentWallet.MandateItem memory second = _item(address(token), 1e6, 0, keccak256("old-refused"));
        _refused(second, owner, wallet.itemLeaf(second), abi.encodeWithSelector(WelsentWallet.NotExecutor.selector));
        bytes memory data = _packedOne(second, new bytes32[](0), wallet.itemLeaf(second), owner);
        vm.prank(next);
        _executeMandates(data);
        assertTrue(wallet.itemPaid(second.itemId));

        // No registry in the address: refused (R3-20 — the matching rule of earlier factories is gone).
        address legacy = address(uint160(uint256(keccak256("welsent.wallet-test.legacy-executor"))));
        (bytes32 x, bytes32 y) = _key(owner);
        vm.expectRevert(WelsentWallet.NoExecutorsRegistry.selector);
        factory.createWallet(bytes32(uint256(9)), legacy, address(0), treasury, x, y);
        // A wallet an earlier implementation created (no `executors`, in effect): it sends; then it adopts.
        WelsentWallet old = WelsentWallet(payable(factory.createWallet(bytes32(uint256(9)), legacy, linkedRegistry, treasury, x, y)));
        stdstore.target(address(old)).sig(old.executors.selector).checked_write(address(0));
        assertEq(old.executors(), address(0));
        vm.expectRevert(WelsentWallet.NoExecutorsRegistry.selector);
        old.adoptExecutors();
        executors.setExecutor(legacy, _adminSigned(executors.executorAction(legacy)));
        old.adoptExecutors(); // anyone
        assertEq(old.executors(), address(executors));
    }

    /// R3-18 (TRON2-4): a recovery key never takes another role — not as the new key of a recovery, a resolve that keeps the
    /// recovery keys, the owner's key change or a new signer.
    function test_aRecoveryKeyTakesNoOtherRole() public {
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        (bytes32 ax, bytes32 ay) = _key(recoveryA);
        bytes32 aId = wallet.keyIdOf(ax, ay);
        WelsentWallet.RecoveryRequest memory ontoA = _request(keccak256("onto-a"));
        (ontoA.newX, ontoA.newY) = (ax, ay);
        WelsentWallet.Approval[] memory approvals = _approvals(ontoA, _one(recoveryA));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.KeyHoldsAnotherRole.selector, aId));
        wallet.initiateRecovery(ontoA, approvals);
        for (uint256 i = 0; i < 3; i++) {
            bytes memory call = i == 0 ? abi.encodeCall(WelsentWallet.setRootKey, (ax, ay))
                : i == 1 ? abi.encodeCall(WelsentWallet.addSigner, (ax, ay)) : abi.encodeCall(WelsentWallet.addKnownOnlySigner, (ax, ay));
            WelsentWallet.Call[] memory change = _calls(address(wallet), call);
            _signed(_scheduleOf(change), owner);
            vm.warp(block.timestamp + wallet.DEFAULT_ROOT_DELAY());
            vm.expectRevert(abi.encodeWithSelector(WelsentWallet.CallFailed.selector, 0, abi.encodeWithSelector(WelsentWallet.KeyHoldsAnotherRole.selector, aId)));
            wallet.executeScheduled(change);
        }
    }

    /// R3-19 (TRON2-1): a TRX payee that burns its energy fails only its own item — the rest of the set is paid.
    function test_aBurningPayeeFailsOnlyItsItem() public {
        WelsentWallet.MandateItem[] memory items = new WelsentWallet.MandateItem[](2);
        items[0] = WelsentWallet.MandateItem({
            token: address(0), recipient: address(new BurningPayee()), amount: 0.1 ether, feeRecipient: address(0), feeAmount: 0,
            validUntil: uint48(block.timestamp + 1 days), itemId: keccak256("burner")
        });
        items[1] = _item(address(token), 1e6, 0, keccak256("after-the-burner"));
        bytes32[] memory leaves = new bytes32[](2);
        (leaves[0], leaves[1]) = (wallet.itemLeaf(items[0]), wallet.itemLeaf(items[1]));
        (bytes32 root, bytes32[][] memory proofs) = _tree(leaves);
        bytes memory data = _packed(items, proofs, root, owner);
        uint256 before = token.balanceOf(recipient);
        vm.expectEmit(true, false, false, true, address(wallet));
        emit WelsentWallet.MandateItemSkipped(items[0].itemId, wallet.SKIP_TRANSFER_FAILED());
        vm.prank(executor);
        (bool ok,) = address(wallet).call{gas: 3_000_000}(bytes.concat(WelsentWallet.executeMandates.selector, data));
        assertTrue(ok);
        assertEq(token.balanceOf(recipient) - before, 1e6);
        assertFalse(wallet.itemPaid(items[0].itemId));
    }

    /// R3-12 (TRON-1): a TRX payee that collects the reserve while it is paid leaves it counted once — the treasury gets
    /// exactly the signed fees, the wallet loses exactly what it signed.
    function test_aReentrantPayeeCannotDoubleTheReserve() public {
        WelsentWallet.MandateItem memory first = _item(address(0), 1 ether, 0.05 ether, keccak256("trx-reserve"));
        _single(first, owner);
        assertEq(wallet.reserved(address(0)), 0.05 ether);
        ReentrantPayee payee = new ReentrantPayee(wallet);
        uint256 walletBefore = address(wallet).balance;
        uint256 treasuryBefore = treasury.balance;
        WelsentWallet.MandateItem memory second = WelsentWallet.MandateItem({
            token: address(0), recipient: address(payee), amount: 1 ether, feeRecipient: treasury, feeAmount: 0.05 ether,
            validUntil: uint48(block.timestamp + 1 days), itemId: keccak256("trx-reentrant")
        });
        _single(second, owner);
        assertEq(wallet.reserved(address(0)), 0.05 ether); // the payee collected the first 0.05; only the new fee stays
        wallet.collectFees(address(0));
        assertEq(treasury.balance - treasuryBefore, 0.10 ether);
        assertEq(walletBefore - address(wallet).balance, 1 ether + 0.10 ether);
    }

    /// R3-11 (TRON-4, TRON-2): the registry in the wallet's address is the one it is linked to — another registry naming
    /// the same executor takes nothing, a rotation before creation does not strand the wallet, an unlisted one is refused.
    function test_theRegistryInTheAddressIsTheWalletsForGood() public {
        WelsentAdmins.AdminKey[] memory admins = new WelsentAdmins.AdminKey[](1);
        (bytes32 ax, bytes32 ay) = _key(adminKey);
        admins[0] = WelsentAdmins.AdminKey(ax, ay);
        address otherExecutor = address(uint160(uint256(keccak256("welsent.wallet-test.other-environment"))));
        WelsentExecutors other = new WelsentExecutors(address(this), otherExecutor, admins);
        address[] memory both = new address[](2);
        (both[0], both[1]) = (address(other), address(executors)); // the other environment's registry listed first
        WelsentWalletFactory shared = new WelsentWalletFactory(_origins(), address(registry), WalletDelays(24 hours, 24 hours, 1 hours), _fees(), both);
        (bytes32 x, bytes32 y) = _key(owner);

        // The other registry's admin names this environment's executor there: a new wallet still links to its own.
        other.setExecutor(executor, _adminSignedOn(other, other.executorAction(executor)));
        WelsentWallet mine = WelsentWallet(payable(shared.createWallet(bytes32(uint256(21)), executor, address(executors), treasury, x, y)));
        assertEq(mine.executors(), address(executors));
        mine.adoptExecutors(); // linked: nothing to adopt
        assertEq(mine.executors(), address(executors));
        address attacker = address(uint160(uint256(keccak256("welsent.wallet-test.attacker"))));
        other.setExecutor(attacker, _adminSignedOn(other, other.executorAction(attacker)));
        WelsentWallet.MandateItem memory item = _item(address(token), 1e6, 0, keccak256("captured?"));
        token.mint(address(mine), 10e6);
        bytes memory data = _packedOne(item, new bytes32[](0), mine.itemLeaf(item), owner);
        vm.prank(attacker);
        (bool ok,) = address(mine).call(abi.encodePacked(WelsentWallet.executeMandates.selector, data));
        assertFalse(ok);

        // The registry rotated before the wallet existed: created with the old executor, it follows the registry.
        address next = address(uint160(uint256(keccak256("welsent.wallet-test.rotated"))));
        executors.setExecutor(next, _adminSigned(executors.executorAction(next)));
        WelsentWallet late = WelsentWallet(payable(shared.createWallet(bytes32(uint256(22)), executor, address(executors), treasury, x, y)));
        assertEq(late.executors(), address(executors));
        token.mint(address(late), 10e6);
        WelsentWallet.MandateItem memory paid = _item(address(token), 1e6, 0, keccak256("after-rotation"));
        data = _packedOne(paid, new bytes32[](0), late.itemLeaf(paid), owner);
        vm.prank(next);
        (ok,) = address(late).call(abi.encodePacked(WelsentWallet.executeMandates.selector, data));
        assertTrue(ok && late.itemPaid(paid.itemId));

        // A registry the implementation does not list.
        vm.expectRevert(WelsentWallet.NoExecutorsRegistry.selector);
        shared.createWallet(bytes32(uint256(23)), executor, address(0xBEEF), treasury, x, y);
    }

    /// A move only to a newer version, never while a recovery is pending.
    function test_aMoveOnlyForwardAndNotDuringARecovery() public {
        WelsentWallet same = new WelsentWalletVersion(_origins(), address(registry), _fees(), 15);
        WelsentWallet newer = new WelsentWalletVersion(_origins(), address(registry), _fees(), 16);
        registry.propose(address(same));
        registry.propose(address(newer));
        vm.warp(block.timestamp + 1 days);
        WelsentWallet.Call[] memory toSame = _calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(same))));
        uint48 validUntil = uint48(block.timestamp + 10 minutes);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(owner, _digest(toSame, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(toSame, validUntil, new bytes32[](0), auth);

        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), address(0), address(0)))), owner);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("upgrade-race"));
        wallet.initiateRecovery(request, _approvals(request, _one(recoveryA)));
        WelsentWallet.Call[] memory toNewer = _calls(address(wallet), abi.encodeCall(WelsentWallet.upgradeTo, (address(newer))));
        validUntil = uint48(block.timestamp + 10 minutes);
        auth = _webAuthn(owner, _digest(toNewer, validUntil));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.MustBeScheduled.selector, 0));
        _executeRoot(toNewer, validUntil, new bytes32[](0), auth);
    }

    /// Approvals of `keys` over `challenge`, sorted by key id.
    function _over(bytes32 challenge, uint256[] memory keys) internal returns (WelsentWallet.Approval[] memory approvals) {
        approvals = new WelsentWallet.Approval[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) {
            (bytes32 x, bytes32 y) = _key(keys[i]);
            approvals[i] = WelsentWallet.Approval({x: x, y: y, webAuthn: _webAuthn(keys[i], challenge)});
        }
        for (uint256 i = 1; i < approvals.length; i++) {
            for (uint256 j = i; j > 0 && wallet.keyIdOf(approvals[j - 1].x, approvals[j - 1].y) > wallet.keyIdOf(approvals[j].x, approvals[j].y); j--) {
                (approvals[j - 1], approvals[j]) = (approvals[j], approvals[j - 1]);
            }
        }
    }

    function test_oneApprovalCoversTheEvmAccountAndThisWalletThroughTheScope() public {
        address module = address(0xd30aA8185d73Bdf1F6030f7c05E9643e408fB95b);
        address evmAccount = address(0xACC0);
        WelsentWallet.Call[] memory half = _calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), module, address(0))));
        _signed(_scheduleOf(half), owner);
        vm.warp(block.timestamp + 24 hours);
        vm.expectRevert(abi.encodeWithSelector(
            WelsentWallet.CallFailed.selector, 0, abi.encodeWithSelector(WelsentWallet.InvalidScope.selector)
        ));
        wallet.executeScheduled(half);

        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.setRecoveryKeys, (uint8(1), _keys(_one(recoveryA)), module, evmAccount))), owner);
        assertEq(wallet.recoveryScopeAccount(), evmAccount);
        WelsentWallet.RecoveryRequest memory request = _request(keccak256("scoped"));
        // The wallet's own challenge no longer counts; another account's neither.
        WelsentWallet.Approval[] memory own = _approvals(request, _one(recoveryA));
        WelsentWallet.Approval[] memory other = _scopedApprovals(request, _one(recoveryA), module, address(0xBEEF));
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 0, 1));
        wallet.initiateRecovery(request, own);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.NotEnoughApprovals.selector, 0, 1));
        wallet.initiateRecovery(request, other);
        // The approval the EVM WelsentRecoveryModule takes for the owner's smart account does.
        wallet.initiateRecovery(request, _scopedApprovals(request, _one(recoveryA), module, evmAccount));
        assertEq(wallet.pending().requestId, keccak256("scoped"));
        // The cancellation is the EVM module's too — over the scope.
        WelsentWallet.CancelRequest memory cancel = WelsentWallet.CancelRequest({requestId: request.requestId, validUntil: uint48(block.timestamp + 1 days)});
        assertEq(
            wallet.cancelChallenge(cancel),
            keccak256(abi.encode(keccak256("Welsent.RecoveryCancel.v1"), module, evmAccount, request.requestId, cancel.validUntil))
        );
        wallet.cancelRecovery(cancel, _over(wallet.cancelChallenge(cancel), _one(recoveryA)));

        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.removeRecoveryKeys, ())), owner);
        assertEq(wallet.recoveryScopeAccount(), address(0));
    }

    /// The delays are the deployment's (5 minutes here); the constructor bounds them.
    function test_delaysAreTheDeployments() public {
        WelsentWallet testnet = new WelsentWallet(_origins(), address(registry), WalletDelays(5 minutes, 5 minutes, 5 minutes), _fees(), _registries());
        assertEq(testnet.DEFAULT_ROOT_DELAY(), 5 minutes);
        assertEq(testnet.RECOVERY_DELAY(), 5 minutes);
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.DelayTooLong.selector, uint48(73 hours)));
        new WelsentWallet(_origins(), address(registry), WalletDelays(73 hours, 24 hours, 1 hours), _fees(), _registries());
        vm.expectRevert(WelsentWallet.ZeroRecoveryDelay.selector);
        new WelsentWallet(_origins(), address(registry), WalletDelays(24 hours, 0, 1 hours), _fees(), _registries());
        // A minimum root delay, never zero and never above the default.
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.DelayTooShort.selector, uint48(0)));
        new WelsentWallet(_origins(), address(registry), WalletDelays(24 hours, 24 hours, 0), _fees(), _registries());
        vm.expectRevert(abi.encodeWithSelector(WelsentWallet.DelayTooShort.selector, uint48(25 hours)));
        new WelsentWallet(_origins(), address(registry), WalletDelays(24 hours, 24 hours, 25 hours), _fees(), _registries());
    }

    // ------------------------------------------------------------------ a known recipient added, and forgotten

    function _addKnownOnly(uint256 server) internal {
        (bytes32 sx, bytes32 sy) = _key(server);
        _root(_calls(address(wallet), abi.encodeCall(WelsentWallet.addKnownOnlySigner, (sx, sy))), owner);
        assertTrue(wallet.knownOnly(wallet.signerIdOf(sx, sy)));
    }

    function _forget(bytes32 itemId) internal view returns (WelsentWallet.MandateItem memory) {
        return _item(wallet.FORGET_TOKEN(), 0, 0, itemId);
    }

    /// The executor's call of `item` signed alone by `signer`, its gas.
    function _measured(WelsentWallet.MandateItem memory item, uint256 signer) internal returns (uint256 used) {
        bytes memory data = bytes.concat(WelsentWallet.executeMandates.selector, _packedOne(item, new bytes32[](0), wallet.itemLeaf(item), signer));
        vm.prank(executor);
        used = gasleft();
        (bool success,) = address(wallet).call(data);
        used -= gasleft();
        assertTrue(success);
    }

    /// An item of amount zero to a recipient the wallet does not know makes it known: nothing goes to it, its fee is
    /// reserved for the treasury (at most the allowance); only in the signing window; to a known recipient — skipped.
    function test_anAddMakesTheRecipientKnownWithoutATransferAndReservesItsFee() public {
        clientOrigin = "https://app.welsent.test";
        _skipped(_item(address(token), 0, 1e6, keccak256("add, cabinet")), owner, wallet.SKIP_NOT_SIGNED_IN_WINDOW());
        assertFalse(wallet.knownRecipient(recipient));
        clientOrigin = WINDOW;
        WelsentWallet.MandateItem memory add = _item(address(token), 0, 2e6, keccak256("add, window"));
        vm.expectEmit(true, false, false, false, address(wallet));
        emit WelsentWallet.RecipientKnown(recipient);
        uint256 gasAdd = _measured(add, owner);
        emit log_named_uint("TRON add item (window, fee reserved) gas", gasAdd);
        assertTrue(wallet.knownRecipient(recipient));
        assertTrue(wallet.itemPaid(add.itemId));
        assertEq(token.balanceOf(recipient), 0);
        assertEq(wallet.reserved(address(token)), 2e6);
        // Once only; to a known recipient — skipped, whatever the origin.
        _skipped(add, owner, wallet.SKIP_ALREADY_PAID());
        _skipped(_item(address(token), 0, 0, keccak256("add again")), owner, wallet.SKIP_ALREADY_KNOWN());
        clientOrigin = "https://app.welsent.test";
        _skipped(_item(address(token), 0, 0, keccak256("add again, cabinet")), owner, wallet.SKIP_ALREADY_KNOWN());
        // Known now: a payout needs no window.
        emit log_named_uint("TRON payout to a known recipient gas (for comparison)", _measured(_item(address(token), 4e6, 0, keccak256("payout after add")), owner));
        assertEq(token.balanceOf(recipient), 4e6);
        // The fee of nothing is at most the allowance (3 units); without a fee it reserves nothing; TRX too.
        clientOrigin = WINDOW;
        recipient = address(0xADD1);
        _skipped(_item(address(token), 0, 3e6 + 1, keccak256("add, fee above")), owner, wallet.SKIP_INVALID_FEE());
        assertFalse(wallet.knownRecipient(recipient));
        _single(_item(address(token), 0, 0, keccak256("add, no fee")), owner);
        assertTrue(wallet.knownRecipient(recipient));
        assertEq(wallet.reserved(address(token)), 2e6);
        recipient = address(0xADD2);
        _single(_item(address(0), 0, 0.4 ether, keccak256("add, TRX fee")), owner);
        assertTrue(wallet.knownRecipient(recipient));
        assertEq(address(0xADD2).balance, 0);
        assertEq(wallet.reserved(address(0)), 0.4 ether);
        // A fee the wallet cannot cover is skipped, the recipient stays unknown.
        recipient = address(0xADD3);
        vm.deal(address(wallet), wallet.reserved(address(0)) + 0.1 ether);
        _skipped(_item(address(0), 0, 0.4 ether, keccak256("add, TRX short")), owner, wallet.SKIP_INSUFFICIENT_FUNDS());
        assertFalse(wallet.knownRecipient(recipient));
    }

    /// A known-only signer never adds a recipient, even claiming the window's origin.
    function test_aKnownOnlySignerNeverAddsARecipient() public {
        uint256 server = 0x5E7E7;
        _addKnownOnly(server);
        clientOrigin = WINDOW;
        _skipped(_item(address(token), 0, 0, keccak256("server add")), server, wallet.SKIP_KNOWN_RECIPIENTS_ONLY());
        assertFalse(wallet.knownRecipient(recipient));
    }

    /// Any signer forgets a known recipient — the Passkey outside the window, a known-only signer too — with no fee;
    /// a later payout to it needs the window again. An unknown one: nothing changes, the item is used.
    function test_anySignerForgetsARecipientWithoutTheWindow() public {
        uint256 server = 0x5E7E7;
        _addKnownOnly(server);
        clientOrigin = WINDOW;
        _single(_item(address(token), 0, 0, keccak256("add")), owner);
        assertTrue(wallet.knownRecipient(recipient));

        clientOrigin = "https://app.welsent.test";
        WelsentWallet.MandateItem memory forget = _forget(keccak256("forget, owner, cabinet"));
        vm.expectEmit(true, false, false, false, address(wallet));
        emit WelsentWallet.RecipientForgotten(recipient);
        uint256 gasForget = _measured(forget, owner);
        emit log_named_uint("TRON forget item gas", gasForget);
        assertFalse(wallet.knownRecipient(recipient));
        assertTrue(wallet.itemPaid(forget.itemId));
        _skipped(forget, owner, wallet.SKIP_ALREADY_PAID());
        _skipped(_item(address(token), 1e6, 0, keccak256("payout after forget")), owner, wallet.SKIP_NOT_SIGNED_IN_WINDOW());
        _skipped(_item(address(token), 1e6, 0, keccak256("server after forget")), server, wallet.SKIP_KNOWN_RECIPIENTS_ONLY());

        // Known again through the window; the known-only signer forgets it.
        clientOrigin = WINDOW;
        _single(_item(address(token), 1e6, 0, keccak256("window again")), owner);
        assertTrue(wallet.knownRecipient(recipient));
        clientOrigin = "https://app.welsent.test";
        _single(_forget(keccak256("forget, server")), server);
        assertFalse(wallet.knownRecipient(recipient));

        // Not known: a no-op, the item used all the same.
        WelsentWallet.MandateItem memory idle = _forget(keccak256("forget, unknown"));
        _single(idle, server);
        assertTrue(wallet.itemPaid(idle.itemId));
        assertFalse(wallet.knownRecipient(recipient));

        // The forget token with an amount or a fee is no item; nothing reserved, nothing moved.
        uint256 balance = token.balanceOf(address(wallet));
        WelsentWallet.MandateItem memory bad = _item(wallet.FORGET_TOKEN(), 1, 0, keccak256("forget with amount"));
        _skipped(bad, owner, wallet.SKIP_INVALID_ITEM());
        bad = _item(wallet.FORGET_TOKEN(), 0, 1, keccak256("forget with fee"));
        _skipped(bad, owner, wallet.SKIP_INVALID_ITEM());
        assertFalse(wallet.itemPaid(bad.itemId));
        assertEq(token.balanceOf(address(wallet)), balance);
        assertEq(wallet.reserved(wallet.FORGET_TOKEN()), 0);
    }
}
