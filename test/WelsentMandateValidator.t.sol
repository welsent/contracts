// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {FORK_BLOCK} from "./KernelFixture.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {Base64} from "solady/utils/Base64.sol";
import {LibString} from "solady/utils/LibString.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";
import {WelsentMandateValidator, PackedUserOperation, Execution} from "../src/WelsentMandateValidator.sol";
import {WelsentMandatePayer} from "../src/WelsentMandatePayer.sol";
import {WelsentAllowances} from "../src/WelsentAllowances.sol";
import {WelsentPaymaster, WelsentPaymasterProxy} from "../src/WelsentPaymaster.sol";
import {WelsentAdmins} from "../src/WelsentAdmins.sol";
import {WelsentExecutors} from "../src/WelsentExecutors.sol";

// Fork tests against the real Kernel v3.1 and EntryPoint v0.7 deployed on Base Sepolia (RIP-7212 P-256 precompile).
//   BASE_SEPOLIA_RPC_URL=... forge test

interface IEntryPoint {
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function depositTo(address account) external payable;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

interface IKernelFactory {
    function createAccount(bytes calldata data, bytes32 salt) external payable returns (address);
}

interface IKernel {
    function initialize(bytes21 rootValidator, address hook, bytes calldata validatorData, bytes calldata hookData, bytes[] calldata initConfig) external;
    function installModule(uint256 moduleType, address module, bytes calldata initData) external payable;
    function execute(bytes32 mode, bytes calldata executionCalldata) external payable;
}

/// A recipient whose `receive` burns every unit of gas it gets (R3-14).
contract GasBurner {
    receive() external payable {
        while (true) {}
    }
}

/// A recipient that answers a payment with a megabyte of data (R3-14).
contract ReturnBomb {
    fallback() external payable {
        assembly {
            return(0, 1000000)
        }
    }
}

/// A token whose `transfer` moves the balance and answers 2 — neither true nor false (R3-14).
contract TwoToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (uint256) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return 2;
    }
}

/// A token whose `decimals()` burns every unit of gas it gets (R3-19); its balances and transfers are plain.
contract BurningDecimalsToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function decimals() external pure returns (uint8) {
        while (true) {}
        return 6;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract TestToken is ERC20 {
    function name() public pure override returns (string memory) { return "Test USDT"; }
    function symbol() public pure override returns (string memory) { return "tUSDT"; }
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}

/// An earlier version the account moved from that knows every recipient.
contract KnowsEveryone {
    function isKnownRecipient(address, address) external pure returns (bool) {
        return true;
    }
}

/// Sponsors everything; stands in for Pimlico's verifying paymaster.
contract TestPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata, bytes32, uint256) external pure returns (bytes memory, uint256) {
        return ("", 0);
    }
    function postOp(uint8, bytes calldata, uint256, uint256) external {}
}

contract MandateValidatorTest is Test {
    IEntryPoint constant ENTRY_POINT = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    IKernelFactory constant KERNEL_FACTORY = IKernelFactory(0xaac5D4240AF87249B3f71BC8E4A2cae074A3E419);
    address constant ECDSA_VALIDATOR = 0x845ADb2C711129d4f3966735eD98a9F09fC4cE57;
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    WelsentMandateValidator validator;
    TestToken token;
    TestPaymaster paymaster;
    address account;
    address owner;
    uint256 ownerKey;
    address executor;
    uint256 executorKey;
    uint256 passkey = 0xA11CE;
    bytes32 passkeyX;
    bytes32 passkeyY;
    // Unique addresses: well-known test addresses (makeAddr) can carry code on a fork of a public chain.
    address recipient = address(uint160(uint256(keccak256("welsent.mandate-test.recipient.v1"))));
    address treasury = address(uint160(uint256(keccak256("welsent.mandate-test.treasury.v1"))));
    string constant WINDOW = "https://sign.welsent.test";
    /// Where a mandate is signed (the browser writes it into clientDataJSON) and what follows the origin.
    string clientOrigin = WINDOW;
    string clientTail = ',"crossOrigin":false}';
    WelsentAllowances allowances;
    /// Welsent's own paymaster beside the stand-in for Pimlico's; its signer is a hot key.
    WelsentPaymaster welsentPaymaster;
    uint256 sponsorKey = 0x5B0B;
    /// The executors registry and its admin's Passkey.
    WelsentExecutors executors;
    uint256 adminKey = 0xAD111;

    function setUp() public {
        vm.createSelectFork(vm.envString("BASE_SEPOLIA_RPC_URL"), FORK_BLOCK);
        // Base has the RIP-7212 P-256 precompile at 0x100, the forked local EVM does not: emulate it with the
        // reference verifier deployed on the same chain (same input/output interface).
        vm.etch(address(0x100), address(0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a).code);
        paymaster = new TestPaymaster();
        string[] memory origins = new string[](2);
        (origins[0], origins[1]) = (WINDOW, "http://localhost:5190");
        token = new TestToken();
        // The allowances in the registry: the test token 3 units, the native coin 0.01 (above this chain's maximum,
        // 0.008: the wallet's code bounds it).
        allowances = new WelsentAllowances(address(this), 1 hours);
        allowances.propose(address(token), 3e6);
        allowances.propose(address(0), 0.01 ether);
        vm.warp(block.timestamp + 1 hours);
        allowances.applyProposal(address(token));
        allowances.applyProposal(address(0));
        uint256[] memory natives = new uint256[](1);
        natives[0] = block.chainid << 96 | 0.008 ether;
        address implementation = address(new WelsentPaymaster());
        welsentPaymaster = WelsentPaymaster(payable(address(new WelsentPaymasterProxy(implementation, address(this), vm.addr(sponsorKey)))));
        welsentPaymaster.deposit{value: 10 ether}();
        (owner, ownerKey) = makeAddrAndKey("owner");
        (executor, executorKey) = makeAddrAndKey("executor");
        WelsentAdmins.AdminKey[] memory admins = new WelsentAdmins.AdminKey[](1);
        (uint256 ax, uint256 ay) = vm.publicKeyP256(adminKey);
        admins[0] = WelsentAdmins.AdminKey(bytes32(ax), bytes32(ay));
        executors = new WelsentExecutors(address(this), executor, admins);
        address[] memory registries = new address[](1);
        registries[0] = address(executors);
        validator = new WelsentMandateValidator(address(paymaster), address(welsentPaymaster), origins, address(allowances), natives, registries);
        ENTRY_POINT.depositTo{value: 10 ether}(address(paymaster));
        (uint256 x, uint256 y) = vm.publicKeyP256(passkey);
        (passkeyX, passkeyY) = (bytes32(x), bytes32(y));
        account = _createAccount(bytes32(0));
        token.mint(account, 1_000e6);
        vm.deal(account, 1 ether);
    }

    // ------------------------------------------------------------------ helpers

    function _createAccount(bytes32 salt) internal returns (address) {
        bytes[] memory initConfig = new bytes[](1);
        initConfig[0] = abi.encodeCall(
            IKernel.installModule,
            (1, address(validator), abi.encodePacked(address(0), abi.encode(abi.encode(address(executors), executor, treasury, passkeyX, passkeyY), bytes(""), abi.encodePacked(bytes4(0xe9ae5c53)))))
        );
        bytes21 root = bytes21(abi.encodePacked(bytes1(0x01), ECDSA_VALIDATOR));
        bytes memory data = abi.encodeCall(IKernel.initialize, (root, address(0), abi.encodePacked(owner), bytes(""), initConfig));
        return KERNEL_FACTORY.createAccount(data, salt);
    }

    function _item(uint256 amount, bytes32 itemId) internal view returns (WelsentMandateValidator.MandateItem memory) {
        return WelsentMandateValidator.MandateItem({
            token: address(token), recipient: recipient, amount: amount, feeRecipient: address(0), feeAmount: 0,
            validUntil: uint48(block.timestamp + 1 days), itemId: itemId
        });
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// A Passkey (software P-256) signs the mandate challenge the way a browser authenticator does.
    function _webAuthn(uint256 key, bytes32 root) internal view returns (WebAuthn.WebAuthnAuth memory auth) {
        bytes memory authenticatorData = abi.encodePacked(sha256("localhost"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(validator.mandateChallenge(root)), true, true),
            '","origin":"', clientOrigin, '"', clientTail
        );
        bytes32 digest = sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(key, digest);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s)); // authenticators may return high s
        auth = WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: s});
    }

    function _nonce(address sender) internal view returns (uint256) {
        uint192 key = uint192((uint256(0x01) << 176) | (uint256(uint160(address(validator))) << 16));
        return ENTRY_POINT.getNonce(sender, key);
    }

    function _op(address sender, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op = PackedUserOperation({
            sender: sender, nonce: _nonce(sender), initCode: "", callData: callData,
            accountGasLimits: bytes32((uint256(2_000_000) << 128) | 300_000), preVerificationGas: 100_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | 1 gwei),
            paymasterAndData: abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000)),
            signature: ""
        });
    }

    /// The operation's callData for `items` (packed, after a count byte) of `sender`.
    function _callData(address sender, WelsentMandateValidator.MandateItem[] memory items) internal view returns (bytes memory) {
        bytes memory packed = abi.encodePacked(uint8(items.length));
        for (uint256 i = 0; i < items.length; i++) packed = bytes.concat(packed, validator.packedItem(items[i]));
        return validator.expectedCallData(validator.treasuryOf(sender), packed);
    }

    function _callData(WelsentMandateValidator.MandateItem memory item) internal view returns (bytes memory) {
        WelsentMandateValidator.MandateItem[] memory items = new WelsentMandateValidator.MandateItem[](1);
        items[0] = item;
        return _callData(account, items);
    }

    /// `userOp.signature`: the executor's signature of `op`, the Passkey `key`'s of `root` once, each item's proof.
    function _signSet(PackedUserOperation memory op, bytes32[][] memory proofs, bytes32 root, uint256 key, uint256 execKey)
        internal view returns (PackedUserOperation memory)
    {
        bytes32 digest = validator.executorDigest(op.sender, op.nonce, keccak256(op.callData));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(execKey, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)));
        op.signature = bytes.concat(abi.encodePacked(r, s, v), _header(key, root));
        for (uint256 i = 0; i < proofs.length; i++) {
            op.signature = bytes.concat(op.signature, bytes1(uint8(proofs[i].length)));
            for (uint256 j = 0; j < proofs[i].length; j++) op.signature = bytes.concat(op.signature, proofs[i][j]);
        }
        return op;
    }

    function _header(uint256 key, bytes32 root) internal view returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        WebAuthn.WebAuthnAuth memory auth = _webAuthn(key, root);
        return bytes.concat(
            abi.encodePacked(bytes32(x), bytes32(y), auth.r, auth.s, uint16(auth.challengeIndex), uint16(auth.typeIndex)),
            abi.encodePacked(uint16(auth.authenticatorData.length), auth.authenticatorData),
            abi.encodePacked(uint16(bytes(auth.clientDataJSON).length), bytes(auth.clientDataJSON))
        );
    }

    /// One item: the executor's and the Passkey's signatures for `op` (whose callData carries `item`).
    function _sign(PackedUserOperation memory op, WelsentMandateValidator.MandateItem memory, bytes32[] memory proof, bytes32 root, uint256 key, uint256 execKey)
        internal view returns (PackedUserOperation memory)
    {
        bytes32[][] memory proofs = new bytes32[][](1);
        proofs[0] = proof;
        return _signSet(op, proofs, root, key, execKey);
    }

    function _singleOp(WelsentMandateValidator.MandateItem memory item) internal view returns (PackedUserOperation memory) {
        bytes32 leaf = validator.itemLeaf(account, item);
        return _sign(_op(account, _callData(item)), item, new bytes32[](0), leaf, passkey, executorKey);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    string constant SIGNATURE_ERROR = "AA24 signature error";
    string constant EXPIRED = "AA22 expired or not due";

    /// The EntryPoint refuses `op` in validation with exactly `reason` (nothing executes).
    function _refused(PackedUserOperation memory op, string memory reason) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(abi.encodeWithSignature("FailedOp(uint256,string)", 0, reason));
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
    }

    function _refused(PackedUserOperation memory op) internal {
        _refused(op, SIGNATURE_ERROR);
    }

    // ------------------------------------------------------------------ happy paths

    function test_executesExactlyTheSignedItemOnce() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("payout-1"));
        _handle(_singleOp(item));
        assertEq(token.balanceOf(recipient), 5e6);
        assertTrue(validator.itemPaid(account, item.itemId));
        _refused(_singleOp(item)); // the same item never executes twice
        assertEq(token.balanceOf(recipient), 5e6);
    }

    /// An admin's WebAuthn assertion of `action` on the executors registry (its next nonce, valid for an hour).
    function _adminSigned(bytes32 action) internal view returns (WelsentAdmins.AdminSignature memory signature) {
        uint48 validUntil = uint48(block.timestamp + 1 hours);
        bytes32 challenge = executors.adminDigest(executors.adminNonce(), validUntil, action);
        bytes memory authenticatorData = abi.encodePacked(sha256("admin.welsent.test"), bytes1(0x05), uint32(1));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', Base64.encode(abi.encodePacked(challenge), true, true), '","origin":"https://admin.welsent.test","crossOrigin":false}'
        );
        (bytes32 r, bytes32 sig) = vm.signP256(adminKey, sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON)))));
        if (uint256(sig) > P256_N / 2) sig = bytes32(P256_N - uint256(sig));
        (uint256 x, uint256 y) = vm.publicKeyP256(adminKey);
        signature = WelsentAdmins.AdminSignature({
            x: bytes32(x), y: bytes32(y), validUntil: validUntil,
            webAuthn: WebAuthn.WebAuthnAuth({authenticatorData: authenticatorData, clientDataJSON: clientDataJSON, challengeIndex: 23, typeIndex: 1, r: r, s: sig})
        });
    }

    /// No backup executor; an admin names the executor in the registry, anyone copies it to the account, and only it
    /// executes from then on. The owner names no executor.
    function test_anAdminChangesTheExecutorThroughTheRegistry() public {
        assertEq(validator.executorsOf(account), address(executors));
        (address next, uint256 nextKey) = makeAddrAndKey("next-executor");
        executors.setExecutor(next, _adminSigned(executors.executorAction(next)));
        assertEq(executors.executor(), next);
        // Until it is copied, the account's executor is the earlier one.
        WelsentMandateValidator.MandateItem memory byOld = _item(1e6, keccak256("by-old"));
        _handle(_singleOp(byOld));
        assertEq(token.balanceOf(recipient), 1e6);
        validator.syncExecutor(account); // anyone
        assertEq(validator.executorOf(account), next);
        WelsentMandateValidator.MandateItem memory refused = _item(1e6, keccak256("old-refused"));
        _refused(_singleOp(refused));
        WelsentMandateValidator.MandateItem memory byNext = _item(1e6, keccak256("by-next"));
        _handle(_sign(_op(account, _callData(byNext)), byNext, new bytes32[](0), validator.itemLeaf(account, byNext), passkey, nextKey));
        assertEq(token.balanceOf(recipient), 2e6);
        assertEq(validator.backupExecutorOf(account), address(0));
        vm.expectRevert(abi.encodeWithSelector(WelsentMandateValidator.NotInitialized.selector, address(this)));
        validator.syncExecutor(address(this));
    }

    /// While a recovery is pending the account is frozen (its WelsentRecoveryModule sets it through the account): no payout,
    /// however signed; unfrozen, the same item pays.
    function test_aFrozenAccountPaysNothing() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("frozen"));
        vm.prank(account);
        validator.setFrozen(true);
        _refused(_singleOp(item));
        assertEq(token.balanceOf(recipient), 0);
        vm.prank(account);
        validator.setFrozen(false);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(recipient), 5e6);
        // Only the account itself sets it.
        vm.expectRevert(abi.encodeWithSelector(WelsentMandateValidator.NotInitialized.selector, address(this)));
        validator.setFrozen(true);
    }

    function test_oneSignatureCoversSeveralItemsExecutedInAnyOrderIndependently() public {
        WelsentMandateValidator.MandateItem memory a = _item(1e6, keccak256("a"));
        WelsentMandateValidator.MandateItem memory b = _item(2e6, keccak256("b"));
        WelsentMandateValidator.MandateItem memory c = _item(3e6, keccak256("c"));
        bytes32 la = validator.itemLeaf(account, a);
        bytes32 lb = validator.itemLeaf(account, b);
        bytes32 lc = validator.itemLeaf(account, c);
        bytes32 ab = _hashPair(la, lb);
        bytes32 root = _hashPair(ab, lc);
        bytes32[] memory proofC = new bytes32[](1);
        proofC[0] = ab;
        bytes32[] memory proofA = new bytes32[](2);
        (proofA[0], proofA[1]) = (lb, lc);
        // c first, a later, b never: no item waits for another.
        _handle(_sign(_op(account, _callData(c)), c, proofC, root, passkey, executorKey));
        _handle(_sign(_op(account, _callData(a)), a, proofA, root, passkey, executorKey));
        assertEq(token.balanceOf(recipient), 4e6);
    }

    function test_nativeCoinAndFeeLeg() public {
        WelsentMandateValidator.MandateItem memory item = WelsentMandateValidator.MandateItem({
            token: address(0), recipient: recipient, amount: 0.1 ether, feeRecipient: treasury, feeAmount: 0.01 ether,
            validUntil: uint48(block.timestamp + 1 hours), itemId: keccak256("native")
        });
        _handle(_singleOp(item));
        assertEq(recipient.balance, 0.1 ether);
        assertEq(treasury.balance, 0.01 ether);
    }

    /// One operation pays a set (50 items here) under one Passkey check; what the account cannot pay is skipped.
    function test_aSetIsPaidInOneOperationSkippingWhatCannotBePaid() public {
        uint256 count = 50;
        WelsentMandateValidator.MandateItem[] memory items = new WelsentMandateValidator.MandateItem[](count);
        bytes32[] memory leaves = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            items[i] = _item(1e6, bytes32(i + 1));
            (items[i].feeRecipient, items[i].feeAmount) = (treasury, 1e4);
            if (i == 7) items[i].amount = 2_000e6; // more than the account holds
            leaves[i] = validator.itemLeaf(account, items[i]);
        }
        (bytes32 root, bytes32[][] memory proofs) = _tree(leaves);
        PackedUserOperation memory unsigned = _op(account, _callData(account, items));
        unsigned.accountGasLimits = bytes32((uint256(5_000_000) << 128) | 5_000_000); // 50 transfers
        PackedUserOperation memory op = _signSet(unsigned, proofs, root, passkey, executorKey);
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(items[7].itemId, 8);
        _handle(op);
        assertEq(token.balanceOf(recipient), 49e6);
        assertEq(token.balanceOf(treasury), 49e4);
        for (uint256 i = 0; i < count; i++) assertTrue(validator.itemPaid(account, items[i].itemId));
        // Any item again — alone or within a set — is refused.
        _refused(_signSet(_op(account, _callData(account, items)), proofs, root, passkey, executorKey));
        // Two items with the same index in one operation: refused.
        WelsentMandateValidator.MandateItem[] memory twice = new WelsentMandateValidator.MandateItem[](2);
        twice[0] = _item(1e6, bytes32(uint256(1000)));
        twice[1] = _item(1e6, bytes32(uint256(1000) | (uint256(1) << 128)));
        bytes32[] memory twiceLeaves = new bytes32[](2);
        (twiceLeaves[0], twiceLeaves[1]) = (validator.itemLeaf(account, twice[0]), validator.itemLeaf(account, twice[1]));
        (bytes32 twiceRoot, bytes32[][] memory twiceProofs) = _tree(twiceLeaves);
        _refused(_signSet(_op(account, _callData(account, twice)), twiceProofs, twiceRoot, passkey, executorKey));
    }

    /// R3-19 (EVM2-2): a token whose `decimals()` burns its gas (read for the fee cap's allowance) fails only its own
    /// item's check — the rest of the set is paid.
    function test_aTokenBurningGasInDecimalsFailsOnlyItsItem() public {
        BurningDecimalsToken burning = new BurningDecimalsToken();
        burning.mint(account, 10e6);
        WelsentMandateValidator.MandateItem[] memory items = new WelsentMandateValidator.MandateItem[](2);
        items[0] = _item(1e6, keccak256("burning-decimals"));
        (items[0].token, items[0].feeRecipient, items[0].feeAmount) = (address(burning), treasury, 1e4);
        items[1] = _item(1e6, keccak256("plain-after"));
        bytes32[] memory leaves = new bytes32[](2);
        for (uint256 i = 0; i < 2; i++) leaves[i] = validator.itemLeaf(account, items[i]);
        (bytes32 root, bytes32[][] memory proofs) = _tree(leaves);
        PackedUserOperation memory unsigned = _op(account, _callData(account, items));
        unsigned.accountGasLimits = bytes32((uint256(5_000_000) << 128) | 5_000_000);
        _handle(_signSet(unsigned, proofs, root, passkey, executorKey));
        assertEq(token.balanceOf(recipient), 1e6); // the plain item after it is paid
    }

    /// R3-14 (EVM-4): a recipient that burns its gas or returns a megabyte, or a token answering neither true nor false,
    /// fails only its own item — the rest of the set is paid.
    function test_aHostileRecipientFailsOnlyItsItem() public {
        TwoToken two = new TwoToken();
        two.mint(account, 10e6);
        WelsentMandateValidator.MandateItem[] memory items = new WelsentMandateValidator.MandateItem[](4);
        items[0] = _item(0.01 ether, keccak256("burner"));
        (items[0].token, items[0].recipient) = (address(0), address(new GasBurner()));
        items[1] = _item(0.01 ether, keccak256("bomb"));
        (items[1].token, items[1].recipient) = (address(0), address(new ReturnBomb()));
        items[2] = _item(1e6, keccak256("two"));
        items[2].token = address(two);
        items[3] = _item(1e6, keccak256("plain"));
        bytes32[] memory leaves = new bytes32[](4);
        for (uint256 i = 0; i < 4; i++) leaves[i] = validator.itemLeaf(account, items[i]);
        (bytes32 root, bytes32[][] memory proofs) = _tree(leaves);
        PackedUserOperation memory unsigned = _op(account, _callData(account, items));
        unsigned.accountGasLimits = bytes32((uint256(5_000_000) << 128) | 5_000_000);
        PackedUserOperation memory op = _signSet(unsigned, proofs, root, passkey, executorKey);
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(items[0].itemId, 9);
        vm.expectEmit(true, false, false, true, account); // a megabyte does not fit the call's gas: its item fails
        emit WelsentMandatePayer.MandateItemSkipped(items[1].itemId, 9);
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(items[2].itemId, 9);
        _handle(op);
        assertEq(token.balanceOf(recipient), 1e6); // the plain item after them is paid
        assertEq(items[0].recipient.balance + items[1].recipient.balance, 0);
    }

    /// The payer runs only as the account (DELEGATECALL); called directly it moves nothing.
    function test_thePayerRunsOnlyAsTheAccount() public {
        WelsentMandatePayer payer = WelsentMandatePayer(validator.payer());
        bytes memory items = abi.encodePacked(uint8(1), validator.packedItem(_item(1e6, keccak256("direct"))));
        vm.expectRevert(WelsentMandatePayer.OnlyDelegateCall.selector);
        payer.payItems(treasury, items);
    }

    /// A sorted-pair Merkle tree over `leaves` (odd nodes carried up): its root and each leaf's proof.
    function _tree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory proofs) {
        uint256 n = leaves.length;
        uint256[] memory position = new uint256[](n);
        bytes32[] memory level = leaves;
        proofs = new bytes32[][](n);
        for (uint256 i = 0; i < n; i++) (position[i], proofs[i]) = (i, new bytes32[](0));
        while (level.length > 1) {
            bytes32[] memory up = new bytes32[]((level.length + 1) / 2);
            for (uint256 j = 0; j < up.length; j++) {
                up[j] = 2 * j + 1 < level.length ? _hashPair(level[2 * j], level[2 * j + 1]) : level[2 * j];
            }
            for (uint256 i = 0; i < n; i++) {
                uint256 sibling = position[i] ^ 1;
                if (sibling < level.length) {
                    bytes32[] memory longer = new bytes32[](proofs[i].length + 1);
                    for (uint256 k = 0; k < proofs[i].length; k++) longer[k] = proofs[i][k];
                    longer[proofs[i].length] = level[sibling];
                    proofs[i] = longer;
                }
                position[i] /= 2;
            }
            level = up;
        }
        root = level[0];
    }

    // ------------------------------------------------------------------ nothing outside the mandate

    function test_refusesAnyCallDataOtherThanTheItem() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("strict"));
        bytes32 leaf = validator.itemLeaf(account, item);
        bytes[] memory tampered = new bytes[](6);
        // another recipient, another amount, another token, another function, the module itself, batch-wrapped
        tampered[0] = abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(token), uint256(0), abi.encodeCall(ERC20.transfer, (address(0xBAD), 5e6)))));
        tampered[1] = abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(token), uint256(0), abi.encodeCall(ERC20.transfer, (recipient, 6e6)))));
        tampered[2] = abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(new TestToken()), uint256(0), abi.encodeCall(ERC20.transfer, (recipient, 5e6)))));
        tampered[3] = abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(token), uint256(0), abi.encodeCall(ERC20.approve, (executor, type(uint256).max)))));
        tampered[4] = abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(validator), uint256(0), abi.encodeCall(WelsentMandateValidator.syncExecutor, (address(0xBAD))))));
        Execution[] memory legs = new Execution[](2);
        legs[0] = Execution(address(token), 0, abi.encodeCall(ERC20.transfer, (recipient, 5e6)));
        legs[1] = Execution(address(token), 0, abi.encodeCall(ERC20.transfer, (address(0xBAD), 1e6)));
        tampered[5] = abi.encodeCall(IKernel.execute, (bytes32(uint256(1) << 248), abi.encode(legs)));
        // the payer's call with another treasury, or as a plain CALL instead of DELEGATECALL.
        bytes memory items = abi.encodePacked(uint8(1), validator.packedItem(item));
        bytes memory payItems = abi.encodeWithSignature("payItems(address,bytes)", address(0xBAD), items);
        bytes[] memory more = new bytes[](2);
        more[0] = abi.encodeCall(IKernel.execute, (bytes32(uint256(0xff) << 248), abi.encodePacked(validator.payer(), payItems)));
        more[1] = abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(validator.payer(), uint256(0),
            abi.encodeWithSignature("payItems(address,bytes)", treasury, items))));
        for (uint256 i = 0; i < more.length; i++) {
            _refused(_sign(_op(account, more[i]), item, new bytes32[](0), leaf, passkey, executorKey));
        }
        for (uint256 i = 0; i < tampered.length; i++) {
            _refused(_sign(_op(account, tampered[i]), item, new bytes32[](0), leaf, passkey, executorKey));
        }
        assertEq(token.balanceOf(recipient), 0);
        assertFalse(validator.itemPaid(account, item.itemId));
        _handle(_singleOp(item)); // the untouched item still works afterwards
    }

    function test_refusesWithoutAValidSignedItem() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("auth"));
        bytes32 leaf = validator.itemLeaf(account, item);
        bytes memory callData = _callData(item);
        // item not covered by the signed root
        _refused(_sign(_op(account, callData), item, new bytes32[](0), keccak256("another root"), passkey, executorKey));
        // a Passkey that is not a registered signer
        _refused(_sign(_op(account, callData), item, new bytes32[](0), leaf, 0xB0B, executorKey));
        // not the executor
        (, uint256 strangerKey) = makeAddrAndKey("stranger");
        _refused(_sign(_op(account, callData), item, new bytes32[](0), leaf, passkey, strangerKey));
        // unsponsored: would pay gas with the account's own ETH
        PackedUserOperation memory unsponsored = _op(account, callData);
        unsponsored.paymasterAndData = "";
        _refused(_sign(unsponsored, item, new bytes32[](0), leaf, passkey, executorKey));
        assertEq(token.balanceOf(recipient), 0);
    }

    function test_refusesAnExpiredItem() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("expiring"));
        item.validUntil = uint48(block.timestamp + 60);
        PackedUserOperation memory op = _singleOp(item);
        vm.warp(block.timestamp + 61);
        _refused(op, EXPIRED);
    }

    /// Known trade-off (documented in the contract): an item that passed validation and was skipped in execution is
    /// consumed; a new mandate signature is needed for that payout.
    function test_aSkippedItemIsConsumed() public {
        WelsentMandateValidator.MandateItem memory item = _item(2_000e6, keccak256("too-much")); // the account holds 1000
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(item.itemId, 8);
        _handle(_singleOp(item)); // included: validation passed, the payer skipped it
        assertEq(token.balanceOf(recipient), 0);
        assertTrue(validator.itemPaid(account, item.itemId));
        token.mint(account, 2_000e6);
        _refused(_singleOp(item));
    }

    function test_itemOfAnotherAccountIsWorthlessHere() public {
        address other = _createAccount(bytes32(uint256(1)));
        token.mint(other, 100e6);
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("other"));
        bytes32 otherLeaf = validator.itemLeaf(other, item); // signed for `other`
        _refused(_sign(_op(account, _callData(item)), item, new bytes32[](0), otherLeaf, passkey, executorKey));
    }

    function test_nobodyButTheAccountCanValidateOrAdminister() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("direct"));
        PackedUserOperation memory op = _singleOp(item);
        // calling the validator directly cannot burn the account's item
        assertEq(validator.validateUserOp(op, bytes32(0)), 1);
        assertFalse(validator.itemPaid(account, item.itemId));
        vm.expectRevert(abi.encodeWithSelector(WelsentMandateValidator.NotInitialized.selector, address(this)));
        validator.setTreasury(address(this));
        _handle(op);
    }

    function test_removedSignerAndUninstallStopEverything() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("revoked"));
        PackedUserOperation memory op = _singleOp(item);
        bytes32 signerId = validator.signerIdOf(passkeyX, passkeyY);
        vm.prank(account); // stands for an operation the owner's root validator signed
        validator.removeSigner(signerId);
        _refused(op);
        vm.prank(account);
        validator.addSigner(passkeyX, passkeyY);
        vm.prank(account);
        validator.onUninstall("");
        vm.prank(account);
        validator.onInstall(abi.encode(address(executors), executor, treasury, bytes32(uint256(1)), bytes32(uint256(2)))); // new, unrelated signer
        assertFalse(validator.isSigner(account, passkeyX, passkeyY)); // old signers do not come back
        _refused(_singleOp(item));
    }

    // ------------------------------------------------------------------ invariants (audit/INTERNAL_REVIEW.md)

    /// The executor can never get a message signed through the mandate validator (no `permit`, no Permit2, no
    /// ERC-1271 order), whatever it asks the account.
    function test_mandateValidatorNeverSignsMessagesForTheAccount() public {
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("1271"));
        PackedUserOperation memory op = _singleOp(item);
        bytes32 hash = keccak256("permit: approve the executor for everything");
        bytes memory signature = abi.encodePacked(bytes1(0x01), address(validator), op.signature);
        (bool ok, bytes memory result) = account.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, signature));
        assertTrue(!ok || result.length < 4 || bytes4(result) != bytes4(0x1626ba7e));
    }

    /// Any change to any byte of the item's exact call is refused in validation and moves nothing: by this module
    /// (AA24), or earlier by Kernel itself when the selector is no longer `execute` (AA23).
    /// forge-config: default.fuzz.runs = 64
    function testFuzz_anyAlteredCallDataIsRefused(uint256 position, uint8 flip) public {
        vm.assume(flip != 0);
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("fuzz"));
        bytes32 leaf = validator.itemLeaf(account, item);
        bytes memory callData = _callData(item);
        position = bound(position, 0, callData.length - 1);
        callData[position] = bytes1(uint8(callData[position]) ^ flip);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _sign(_op(account, callData), item, new bytes32[](0), leaf, passkey, executorKey);
        vm.expectRevert();
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
        assertEq(token.balanceOf(recipient), 0);
        assertFalse(validator.itemPaid(account, item.itemId));
    }

    /// (audit/INTERNAL_REVIEW.md MV-2) Only the paymaster the module was deployed for sponsors mandate operations — never one the
    /// executor picks (a token-charging paymaster could take the account's tokens through an allowance).
    function test_onlyTheModulesPaymasterSponsors() public {
        TestPaymaster other = new TestPaymaster();
        ENTRY_POINT.depositTo{value: 10 ether}(address(other));
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("other paymaster"));
        bytes32 leaf = validator.itemLeaf(account, item);
        PackedUserOperation memory op = _op(account, _callData(item));
        op.paymasterAndData = abi.encodePacked(address(other), uint128(200_000), uint128(50_000));
        _refused(_sign(op, item, new bytes32[](0), leaf, passkey, executorKey));
        assertEq(token.balanceOf(recipient), 0);
        _handle(_singleOp(item)); // through the module's paymaster it pays
        assertEq(token.balanceOf(recipient), 5e6);
    }

    /// `op` sponsored by Welsent's paymaster, its signer key `key` signing for the window.
    function _sponsoredByWelsent(PackedUserOperation memory op, uint256 key, uint48 validUntil) internal view returns (PackedUserOperation memory) {
        op.paymasterAndData = abi.encodePacked(address(welsentPaymaster), uint128(200_000), uint128(50_000), validUntil, uint48(0));
        bytes32 hash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", welsentPaymaster.sponsorHash(op, validUntil, 0)));
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(key, hash);
        op.paymasterAndData = abi.encodePacked(op.paymasterAndData, r, s_, v);
        return op;
    }

    /// Welsent's own paymaster is the second sponsor — what its signer key signed, within its window.
    function test_welsentsOwnPaymasterSponsorsToo() public {
        assertTrue(validator.isPaymaster(address(paymaster)) && validator.isPaymaster(address(welsentPaymaster)));
        assertFalse(validator.isPaymaster(address(0)));
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("welsent paymaster"));
        bytes32 leaf = validator.itemLeaf(account, item);
        uint48 until = uint48(block.timestamp + 10 minutes);
        // Another key's sponsorship is refused by the paymaster.
        PackedUserOperation memory forged = _sponsoredByWelsent(_op(account, _callData(item)), 0xBAD, until);
        _refused(_sign(forged, item, new bytes32[](0), leaf, passkey, executorKey), "AA34 signature error");
        // An expired one too.
        vm.warp(block.timestamp + 1 hours);
        PackedUserOperation memory late = _sponsoredByWelsent(_op(account, _callData(item)), sponsorKey, until);
        _refused(_sign(late, item, new bytes32[](0), leaf, passkey, executorKey), "AA32 paymaster expired or not due");
        uint256 before = welsentPaymaster.depositOf();
        _handle(_sign(_sponsoredByWelsent(_op(account, _callData(item)), sponsorKey, uint48(block.timestamp + 10 minutes)), item, new bytes32[](0), leaf, passkey, executorKey));
        assertEq(token.balanceOf(recipient), 5e6);
        assertLt(welsentPaymaster.depositOf(), before); // the gas came from its deposit
    }

    /// Only the owner (the registry's cold key) changes the signer, withdraws, stakes or upgrades; the proxy was
    /// initialized in its constructor, the implementation never.
    function test_welsentPaymasterOwnerOnly() public {
        address stranger = address(0xD00D);
        address other = address(new WelsentPaymaster());
        vm.startPrank(stranger);
        vm.expectRevert();
        welsentPaymaster.setSigner(stranger);
        vm.expectRevert();
        welsentPaymaster.withdrawTo(payable(stranger), 1);
        vm.expectRevert();
        welsentPaymaster.upgradeToAndCall(other, "");
        vm.expectRevert();
        welsentPaymaster.initialize(stranger, stranger);
        vm.stopPrank();
        vm.expectRevert();
        WelsentPaymaster(payable(_implementation())).initialize(stranger, stranger);
        welsentPaymaster.setSigner(address(0x5160));
        assertEq(welsentPaymaster.signer(), address(0x5160));
        uint256 deposit = welsentPaymaster.depositOf();
        address payable to = payable(address(uint160(uint256(keccak256("welsent.mandate-test.paymaster-withdrawal")))));
        welsentPaymaster.withdrawTo(to, 1 ether);
        assertEq(to.balance, 1 ether);
        assertEq(welsentPaymaster.depositOf(), deposit - 1 ether);
        address next = address(new WelsentPaymaster());
        welsentPaymaster.upgradeToAndCall(next, "");
        assertEq(_implementation(), next);
        assertEq(welsentPaymaster.signer(), address(0x5160)); // the storage stays
    }

    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(welsentPaymaster), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc))));
    }

    // ------------------------------------------------------------------ the signing window (audit/INTERNAL_REVIEW.md X-1)

    /// A tampered cabinet page gets a Passkey signature on its own origin: it pays only recipients the account already
    /// paid. A new recipient needs a signature made in the signing window, and is known from then on.
    function test_aNewRecipientOnlyThroughTheSigningWindow() public {
        clientOrigin = "https://app.welsent.test";
        _refused(_singleOp(_item(5e6, keccak256("cabinet, new recipient"))));
        assertFalse(validator.knownRecipient(recipient, account));
        clientOrigin = WINDOW;
        _handle(_singleOp(_item(5e6, keccak256("window, new recipient"))));
        assertTrue(validator.knownRecipient(recipient, account));
        clientOrigin = "https://app.welsent.test";
        _handle(_singleOp(_item(3e6, keccak256("cabinet, known recipient"))));
        assertEq(token.balanceOf(recipient), 8e6);
        // Known on this account only.
        address other = _createAccount(bytes32(uint256(7)));
        token.mint(other, 100e6);
        WelsentMandateValidator.MandateItem memory item = _item(1e6, keccak256("other account"));
        WelsentMandateValidator.MandateItem[] memory one = new WelsentMandateValidator.MandateItem[](1);
        one[0] = item;
        _refused(_sign(_op(other, _callData(other, one)), item, new bytes32[](0), validator.itemLeaf(other, item), passkey, executorKey));
    }

    /// A company's server key added as known-only writes its own clientDataJSON — it may claim the window's origin,
    /// and is refused a new recipient all the same; recipients the account already paid it pays.
    function test_aKnownOnlySignerNeverPaysANewRecipient() public {
        uint256 serverKey = 0x5E7E7;
        (uint256 sx, uint256 sy) = vm.publicKeyP256(serverKey);
        bytes32 serverId = validator.signerIdOf(bytes32(sx), bytes32(sy));
        vm.expectRevert(abi.encodeWithSelector(WelsentMandateValidator.NotInitialized.selector, address(this)));
        validator.addKnownOnlySigner(bytes32(sx), bytes32(sy)); // only the account itself, i.e. its root key (scheduled)
        vm.prank(account);
        validator.addKnownOnlySigner(bytes32(sx), bytes32(sy));
        assertTrue(validator.knownOnly(serverId, account));
        WelsentMandateValidator.MandateItem memory item = _item(5e6, keccak256("server, new recipient"));
        bytes32 leaf = validator.itemLeaf(account, item);
        _refused(_sign(_op(account, _callData(item)), item, new bytes32[](0), leaf, serverKey, executorKey)); // window origin claimed
        assertFalse(validator.knownRecipient(recipient, account));
        // The owner's Passkey pays the recipient through the window once; from then on the server key may.
        _handle(_singleOp(_item(1e6, keccak256("owner, window"))));
        item = _item(2e6, keccak256("server, known recipient"));
        _handle(_sign(_op(account, _callData(item)), item, new bytes32[](0), validator.itemLeaf(account, item), serverKey, executorKey));
        assertEq(token.balanceOf(recipient), 3e6);
        // Added again as an ordinary signer, or removed: no longer known-only.
        vm.prank(account);
        validator.addSigner(bytes32(sx), bytes32(sy));
        assertFalse(validator.knownOnly(serverId, account));
        vm.prank(account);
        validator.addKnownOnlySigner(bytes32(sx), bytes32(sy));
        vm.prank(account);
        validator.removeSigner(serverId);
        assertFalse(validator.knownOnly(serverId, account));
        assertFalse(validator.isSigner(account, bytes32(sx), bytes32(sy)));
    }

    /// The origin is compared exactly, right after the challenge; a window framed in another page is refused.
    function test_theSigningWindowOriginIsExact() public {
        string[6] memory wrong = [
            "https://sign.welsent.test.evil.com", "https://sign.welsent.tes", "http://sign.welsent.test", "https://evil.sign.welsent.test",
            "https://SIGN.welsent.test", "https://sign.welsent.test:443"
        ];
        for (uint256 i = 0; i < wrong.length; i++) {
            clientOrigin = wrong[i];
            _refused(_singleOp(_item(1e6, keccak256(bytes(wrong[i])))));
        }
        clientOrigin = WINDOW;
        clientTail = ',"crossOrigin":true,"topOrigin":"https://evil.test"}';
        _refused(_singleOp(_item(1e6, keccak256("framed"))));
        clientTail = "}"; // Safari writes no crossOrigin
        _handle(_singleOp(_item(1e6, keccak256("no crossOrigin"))));
        clientOrigin = "http://localhost:5190"; // the second origin of this deployment
        clientTail = ',"crossOrigin":false,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"}';
        recipient = address(uint160(uint256(keccak256("welsent.mandate-test.recipient.local"))));
        _handle(_singleOp(_item(1e6, keccak256("local window"))));
        assertEq(token.balanceOf(recipient), 1e6);
    }

    /// A small payout carries its whole network fee — a twentieth of it plus the token's allowance — with no minimum
    /// amount; the payer checks the exact cap at execution and skips an item above it.
    function test_aSmallPayoutCarriesItsNetworkFeeUpToTheAllowance() public {
        assertEq(validator.feeAllowance(address(token)), 3e6);
        assertEq(validator.feeAllowance(address(0)), 0.008 ether); // the chain's maximum, not the registry's 0.01
        assertEq(validator.feeAllowance(address(0xBAD)), 0);
        WelsentMandateValidator.MandateItem memory item = _item(1e6, keccak256("one dollar"));
        (item.feeRecipient, item.feeAmount) = (treasury, 3.05e6);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(recipient), 1e6);
        assertEq(token.balanceOf(treasury), 3.05e6);
        item = _item(1e6, keccak256("above the allowance"));
        (item.feeRecipient, item.feeAmount) = (treasury, 3.05e6 + 1);
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(item.itemId, 5);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(recipient), 1e6);
        // Above the coarse bound of validation (ten 18-decimal tokens) — refused outright.
        item = _item(1e6, keccak256("above the bound"));
        (item.feeRecipient, item.feeAmount) = (treasury, 10e18 + 1e6);
        _refused(_singleOp(item));
    }

    /// Whatever the registry sets, a token's allowance is at most ten whole tokens by its own decimals; a change waits
    /// the registry's delay.
    function test_theAllowanceIsBoundedByTenTokens() public {
        allowances.propose(address(token), 50e6);
        assertEq(validator.feeAllowance(address(token)), 3e6);
        vm.expectRevert(abi.encodeWithSelector(WelsentAllowances.NotDue.selector, block.timestamp + 1 hours));
        allowances.applyProposal(address(token));
        vm.warp(block.timestamp + 1 hours);
        allowances.applyProposal(address(token));
        assertEq(validator.feeAllowance(address(token)), 10e6);
        WelsentMandateValidator.MandateItem memory item = _item(100e6, keccak256("ten tokens above"));
        (item.feeRecipient, item.feeAmount) = (treasury, 15e6 + 1);
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(item.itemId, 5);
        _handle(_singleOp(item));
        item = _item(100e6, keccak256("ten tokens"));
        (item.feeRecipient, item.feeAmount) = (treasury, 15e6);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(treasury), 15e6);
        vm.prank(address(0xBAD));
        vm.expectRevert(WelsentAllowances.OnlyOwner.selector);
        allowances.propose(address(token), 1);
    }

    /// The fee leg goes only to the account's treasury and is at most a twentieth of the payout plus the allowance.
    function test_theFeeLegOnlyToTheTreasuryAndAtMostATwentieth() public {
        WelsentMandateValidator.MandateItem memory item = _item(100e6, keccak256("fee elsewhere"));
        (item.feeRecipient, item.feeAmount) = (address(0xBAD), 1e6);
        _refused(_singleOp(item));
        item = _item(100e6, keccak256("fee above a twentieth"));
        (item.feeRecipient, item.feeAmount) = (treasury, 8e6 + 1); // a twentieth plus the token's 3 units
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(item.itemId, 5);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(treasury), 0);
        item = _item(100e6, keccak256("fee a twentieth"));
        (item.feeRecipient, item.feeAmount) = (treasury, 8e6);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(treasury), 8e6);
        // The treasury changes only through the account (a root operation: timelocked by WelsentRootValidator).
        vm.expectRevert(abi.encodeWithSelector(WelsentMandateValidator.NotInitialized.selector, address(this)));
        validator.setTreasury(address(0xBAD));
        address next = address(uint160(uint256(keccak256("welsent.mandate-test.treasury.v2"))));
        vm.prank(account);
        validator.setTreasury(next);
        item = _item(100e6, keccak256("fee to the new treasury"));
        (item.feeRecipient, item.feeAmount) = (next, 1e6);
        _handle(_singleOp(item));
        assertEq(token.balanceOf(next), 1e6);
    }

    // ------------------------------------------------------------------ property tests (docs/THREAT_MODEL.md)

    /// W4: a fee leg is paid only up to a twentieth of the amount plus the token's allowance (3 units here); above it the
    /// item is skipped and nothing moves.
    function testFuzz_theFeeLegNeverExceedsTheCap(uint256 amount, uint256 fee) public {
        amount = bound(amount, 1, 500e6);
        fee = bound(fee, 0, 60e6);
        WelsentMandateValidator.MandateItem memory item = _item(amount, keccak256(abi.encode("fuzz fee", amount, fee)));
        // No fee leg is written with no fee recipient (the leaf binds it).
        (item.feeRecipient, item.feeAmount) = (fee == 0 ? address(0) : treasury, fee);
        bool withinCap = fee <= amount / 20 + 3e6;
        if (!withinCap) {
            vm.expectEmit(true, false, false, true, account);
            emit WelsentMandatePayer.MandateItemSkipped(item.itemId, 5);
        }
        _handle(_singleOp(item));
        assertEq(token.balanceOf(treasury), withinCap ? fee : 0);
        assertEq(token.balanceOf(recipient), withinCap ? amount : 0);
    }

    /// W4: a fee leg to anyone but the treasury is refused in validation, whatever the address.
    function testFuzz_theFeeLegGoesOnlyToTheTreasury(address feeRecipient, uint256 fee) public {
        vm.assume(feeRecipient != treasury && feeRecipient != address(0));
        fee = bound(fee, 1, 8e6);
        WelsentMandateValidator.MandateItem memory item = _item(100e6, keccak256(abi.encode("fuzz fee recipient", feeRecipient)));
        (item.feeRecipient, item.feeAmount) = (feeRecipient, fee);
        _refused(_singleOp(item));
        assertEq(token.balanceOf(feeRecipient), 0);
    }

    /// W3: an item pays once, whatever its amount and id.
    function testFuzz_anItemPaysOnce(uint256 amount, bytes32 itemId) public {
        amount = bound(amount, 1, 1_000e6);
        WelsentMandateValidator.MandateItem memory item = _item(amount, itemId);
        _handle(_singleOp(item));
        _refused(_singleOp(item));
        assertEq(token.balanceOf(recipient), amount);
    }

    // ------------------------------------------------------------------ a known recipient added, and forgotten

    string constant CABINET = "https://app.welsent.test";

    function _forget(bytes32 itemId) internal view returns (WelsentMandateValidator.MandateItem memory item) {
        item = _item(0, itemId);
        item.token = validator.FORGET_TOKEN();
    }

    /// `item` signed alone by `key` (the account's executor submits it).
    function _opBy(WelsentMandateValidator.MandateItem memory item, uint256 key) internal view returns (PackedUserOperation memory) {
        return _sign(_op(account, _callData(item)), item, new bytes32[](0), validator.itemLeaf(account, item), key, executorKey);
    }

    /// The gas of handling `op` (the EntryPoint's whole `handleOps`).
    function _measured(PackedUserOperation memory op) internal returns (uint256 used) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        used = gasleft();
        ENTRY_POINT.handleOps(ops, payable(address(0xB0B)));
        used -= gasleft();
    }

    function _knownOnlyServer() internal returns (uint256 serverKey) {
        serverKey = 0x5E7E7;
        (uint256 sx, uint256 sy) = vm.publicKeyP256(serverKey);
        vm.prank(account);
        validator.addKnownOnlySigner(bytes32(sx), bytes32(sy));
    }

    /// An item of amount zero to a recipient the account does not know makes it known: nothing goes to it, its fee leg
    /// goes to the treasury (at most the allowance); only signed in the window; to a known recipient — refused.
    function test_anAddMakesTheRecipientKnownWithoutATransferAndPaysItsFeeLeg() public {
        WelsentMandateValidator.MandateItem memory add = _item(0, keccak256("add, cabinet"));
        (add.feeRecipient, add.feeAmount) = (treasury, 2e6);
        clientOrigin = CABINET;
        _refused(_singleOp(add));
        assertFalse(validator.knownRecipient(recipient, account));

        clientOrigin = WINDOW;
        add.itemId = keccak256("add, window");
        vm.expectEmit(true, true, false, false, address(validator));
        emit WelsentMandateValidator.RecipientKnown(account, recipient);
        uint256 gasAdd = _measured(_singleOp(add));
        emit log_named_uint("EVM add item (window, fee leg) handleOps gas", gasAdd);
        assertTrue(validator.knownRecipient(recipient, account));
        assertTrue(validator.itemPaid(account, add.itemId));
        assertEq(token.balanceOf(recipient), 0);
        assertEq(token.balanceOf(treasury), 2e6);
        _refused(_singleOp(add)); // once only
        // To a known recipient: refused, from the window too.
        _refused(_singleOp(_item(0, keccak256("add again"))));
        // Known now: a payout needs no window.
        clientOrigin = CABINET;
        uint256 gasPayout = _measured(_singleOp(_item(4e6, keccak256("payout after add"))));
        emit log_named_uint("EVM payout to a known recipient handleOps gas (for comparison)", gasPayout);
        assertEq(token.balanceOf(recipient), 4e6);

        // Without a fee — nothing moves; in the native coin — only the fee leg.
        clientOrigin = WINDOW;
        recipient = address(uint160(uint256(keccak256("welsent.mandate-test.recipient.add1"))));
        _handle(_singleOp(_item(0, keccak256("add, no fee"))));
        assertTrue(validator.knownRecipient(recipient, account));
        assertEq(token.balanceOf(treasury), 2e6);
        recipient = address(uint160(uint256(keccak256("welsent.mandate-test.recipient.add2"))));
        add = _item(0, keccak256("add, native fee"));
        (add.token, add.feeRecipient, add.feeAmount) = (address(0), treasury, 0.008 ether);
        uint256 before = treasury.balance;
        _handle(_singleOp(add));
        assertEq(recipient.balance, 0);
        assertEq(treasury.balance, before + 0.008 ether);

        // The fee of nothing is at most the token's allowance (3 units): above it the payer pays no fee leg. Validation
        // cannot read the allowance (ERC-7562), so the recipient is known all the same — like a skipped payout.
        recipient = address(uint160(uint256(keccak256("welsent.mandate-test.recipient.add3"))));
        add = _item(0, keccak256("add, fee above"));
        (add.feeRecipient, add.feeAmount) = (treasury, 3e6 + 1);
        vm.expectEmit(true, false, false, true, account);
        emit WelsentMandatePayer.MandateItemSkipped(add.itemId, 5);
        _handle(_singleOp(add));
        assertEq(token.balanceOf(treasury), 2e6);
    }

    /// A known-only signer never adds a recipient, even claiming the window's origin.
    function test_aKnownOnlySignerNeverAddsARecipient() public {
        uint256 server = _knownOnlyServer();
        clientOrigin = WINDOW;
        _refused(_opBy(_item(0, keccak256("server add")), server));
        assertFalse(validator.knownRecipient(recipient, account));
    }

    /// Any signer forgets a known recipient — the Passkey outside the window, a known-only signer too — with no fee;
    /// a later payout to it needs the window again. An unknown one: nothing changes, the item is used.
    function test_anySignerForgetsARecipientWithoutTheWindow() public {
        uint256 server = _knownOnlyServer();
        _handle(_singleOp(_item(1e6, keccak256("window, first payout"))));
        assertTrue(validator.knownRecipient(recipient, account));

        clientOrigin = CABINET;
        WelsentMandateValidator.MandateItem memory forget = _forget(keccak256("forget, owner, cabinet"));
        vm.expectEmit(true, true, false, false, address(validator));
        emit WelsentMandateValidator.RecipientForgotten(account, recipient);
        uint256 gasForget = _measured(_singleOp(forget));
        emit log_named_uint("EVM forget item handleOps gas", gasForget);
        assertFalse(validator.knownRecipient(recipient, account));
        assertFalse(validator.isKnownRecipient(recipient, account));
        assertTrue(validator.itemPaid(account, forget.itemId));
        assertEq(token.balanceOf(recipient), 1e6);
        assertEq(token.balanceOf(treasury), 0);
        _refused(_singleOp(forget)); // once only
        _refused(_singleOp(_item(1e6, keccak256("cabinet after forget"))));
        _refused(_opBy(_item(1e6, keccak256("server after forget")), server));

        // Known again through the window; the known-only signer forgets it.
        clientOrigin = WINDOW;
        _handle(_singleOp(_item(1e6, keccak256("window again"))));
        assertTrue(validator.knownRecipient(recipient, account));
        clientOrigin = CABINET;
        _handle(_opBy(_forget(keccak256("forget, server")), server));
        assertFalse(validator.knownRecipient(recipient, account));

        // Not known: a no-op, the item used all the same.
        WelsentMandateValidator.MandateItem memory idle = _forget(keccak256("forget, unknown"));
        _handle(_opBy(idle, server));
        assertTrue(validator.itemPaid(account, idle.itemId));
        assertFalse(validator.knownRecipient(recipient, account));
    }

    /// The forget token with an amount or a fee is no item — the operation is refused, nothing moves.
    function test_theForgetTokenCarriesNothing() public {
        _handle(_singleOp(_item(1e6, keccak256("window, first payout"))));
        WelsentMandateValidator.MandateItem memory bad = _forget(keccak256("forget with amount"));
        bad.amount = 1;
        _refused(_singleOp(bad));
        bad = _forget(keccak256("forget with fee"));
        (bad.feeRecipient, bad.feeAmount) = (treasury, 1);
        _refused(_singleOp(bad));
        assertTrue(validator.knownRecipient(recipient, account));
        assertFalse(validator.itemPaid(account, bad.itemId));
        // In a set with a payout, the forget goes first: the payout to the same recipient needs the window again.
        WelsentMandateValidator.MandateItem[] memory items = new WelsentMandateValidator.MandateItem[](2);
        (items[0], items[1]) = (_forget(keccak256("set, forget")), _item(1e6, keccak256("set, payout")));
        bytes32[] memory leaves = new bytes32[](2);
        (leaves[0], leaves[1]) = (validator.itemLeaf(account, items[0]), validator.itemLeaf(account, items[1]));
        (bytes32 root, bytes32[][] memory proofs) = _tree(leaves);
        clientOrigin = CABINET;
        _refused(_signSet(_op(account, _callData(account, items)), proofs, root, passkey, executorKey));
        clientOrigin = WINDOW;
        _handle(_signSet(_op(account, _callData(account, items)), proofs, root, passkey, executorKey));
        assertTrue(validator.knownRecipient(recipient, account));
        assertEq(token.balanceOf(recipient), 2e6);
    }

    /// `predecessorOf`'s storage slot (found by probing).
    function _predecessorSlot(address probe) internal returns (bytes32) {
        for (uint256 slot = 0; slot < 30; slot++) {
            bytes32 at = keccak256(abi.encode(probe, slot));
            bytes32 saved = vm.load(address(validator), at);
            vm.store(address(validator), at, bytes32(uint256(0xBEEF)));
            bool hit = validator.predecessorOf(probe) == address(0xBEEF);
            vm.store(address(validator), at, saved);
            if (hit) return at;
        }
        revert("predecessorOf slot not found");
    }

    /// A recipient forgotten here stays forgotten — the earlier version the account moved from, which still knows it,
    /// is no longer asked; added again, it is known here.
    function test_aForgottenRecipientIsNotBroughtBackByTheEarlierVersion() public {
        address earlier = address(new KnowsEveryone());
        vm.store(address(validator), _predecessorSlot(account), bytes32(uint256(uint160(earlier))));
        assertEq(validator.predecessorOf(account), earlier);
        assertTrue(validator.isKnownRecipient(recipient, account));
        assertFalse(validator.knownRecipient(recipient, account)); // known through the earlier version only
        clientOrigin = CABINET;
        _handle(_singleOp(_item(1e6, keccak256("known through the earlier version"))));
        assertEq(token.balanceOf(recipient), 1e6);
        // An add to it is refused: it is known.
        clientOrigin = WINDOW;
        _refused(_singleOp(_item(0, keccak256("add, known earlier"))));

        clientOrigin = CABINET;
        _handle(_singleOp(_forget(keccak256("forget, known earlier"))));
        assertFalse(validator.isKnownRecipient(recipient, account));
        assertTrue(KnowsEveryone(earlier).isKnownRecipient(recipient, account));
        _refused(_singleOp(_item(1e6, keccak256("cabinet after forget"))));

        clientOrigin = WINDOW;
        _handle(_singleOp(_item(0, keccak256("add after forget"))));
        assertTrue(validator.knownRecipient(recipient, account));
        assertTrue(validator.isKnownRecipient(recipient, account));
    }
}
