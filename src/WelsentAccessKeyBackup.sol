// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ECDSA} from "solady/utils/ECDSA.sol";

/// @title WelsentAccessKeyBackup — encrypted wallet access keys, findable without Welsent.
/// @notice The Wallet App derives two keys from a Passkey's WebAuthn PRF secret: one encrypts the user's wallet access
/// keys, the other is a secp256k1 key whose address names the backup here. On a new device the same Passkey gives the
/// same secret, so the app finds and decrypts its backup with no Welsent server involved.
/// @dev Anyone may submit a write (Welsent relays them and pays the gas); only a signature of the owner — the key
/// derived from the Passkey — is accepted, over this contract, chain, owner, nonce and the exact blob. The blob is
/// ciphertext: this contract never sees what it holds. An owner's nonce only grows, so an old signed write cannot
/// bring back an older backup.
contract WelsentAccessKeyBackup {
    /// keccak256("Welsent.AccessKeyBackup.v1")
    bytes32 public constant DOMAIN = keccak256("Welsent.AccessKeyBackup.v1");
    /// A backup larger than this is refused (an access key of a few wallets compresses to well under it).
    uint256 public constant MAX_BLOB_BYTES = 16_384;

    mapping(address owner => bytes blob) private blobs;
    mapping(address owner => uint256 nonce) public nonces;

    event BackupStored(address indexed owner, uint256 nonce, bytes32 blobHash);

    error InvalidSignature();
    error BlobTooLarge(uint256 size);

    /// The digest the owner signs (EIP-191) to store `blob` as its write number `nonce`.
    function digestOf(address owner, uint256 nonce, bytes calldata blob) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), owner, nonce, keccak256(blob)));
    }

    /// Replaces `owner`'s backup with `blob`, signed by `owner` for its current nonce.
    function store(address owner, bytes calldata blob, bytes calldata signature) external {
        if (blob.length > MAX_BLOB_BYTES) revert BlobTooLarge(blob.length);
        uint256 nonce = nonces[owner];
        bytes32 digest = ECDSA.toEthSignedMessageHash(digestOf(owner, nonce, blob));
        if (ECDSA.tryRecoverCalldata(digest, signature) != owner || owner == address(0)) revert InvalidSignature();
        nonces[owner] = nonce + 1;
        blobs[owner] = blob;
        emit BackupStored(owner, nonce, keccak256(blob));
    }

    /// The owner's latest backup (empty — none).
    function backupOf(address owner) external view returns (bytes memory) {
        return blobs[owner];
    }
}
