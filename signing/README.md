# @welsent/signing

What the contracts verify, encoded off chain: the bytes a Passkey (or a server signer) signs and the messages the
executor sends.

| Module | What |
|---|---|
| `mandate` | Payout mandates: items, their Merkle tree, the challenge a signer signs |
| `recovery` | Recovery challenges (start, cancel, resolve) and the recovery keys hash |
| `root-operation` | Root operations of the EVM account and their signatures |
| `tron` | `WelsentWallet` calls |
| `solana` | `welsent_wallet` instructions and challenges, token accounts |
| `solana-escrow` | `welsent_escrow` instructions and events |
| `ton` | `welsent_wallet.tolk` messages and challenges |
| `ton-escrow`, `ton-executors` | The TON escrow, its receivers, the executors registry, admin signatures |
| `merchant-escrow` | `WelsentEscrow` (EVM, TRON): terms and their checks, receiver addresses, shares, calls, admin actions; for TON too: a merchant's template signature, refund and certificate digests and their off-chain checks |
| `ton-merchant-escrow` | `merchant_escrow.tolk` and its receivers: terms, addresses, messages, admin signatures, error names |
| `assertion` | Checks an assertion off chain by the contracts' rules: key, challenge, user verification, the page it was made on |
| `server-signer` | A server signer's P-256 key and its assertion in a Passkey's form |
| `access-backup` | `WelsentAccessKeyBackup`: the encrypted access keys record |
| `encoding`, `memo` | Shared helpers |

Pure functions only: data → bytes. No network, storage or keys. Every encoding matches the contracts byte for byte;
the TON and Solana tests (`ton/test`, `solana/test`) build every transaction with this package, and
`test/WelsentEscrowSigning.t.sol` gives `vectors/merchant-escrow.json` — what `src/merchant-escrow.test.ts` computes, with
real P-256 signatures — to the EVM contract. After a wanted change of an encoding rewrite the file with
`pnpm --filter @welsent/signing exec vitest run -u` and run `forge test`. MIT.

Build: `pnpm --filter @welsent/signing build`.
