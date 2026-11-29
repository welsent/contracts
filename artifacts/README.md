# @welsent/contracts

The contracts as built, for the tools that deploy, derive addresses of or check them.

- `ton/<contract>[-v<N>].json` — `{ contract, version?, codeBoc64, codeHash? }`: `welsent_wallet-v1` … `-v13` (every
  version: older wallets move by SetCode), `welsent_escrow`, `welsent_escrow_receiver`. Written by
  `deploy/ton/build-wallet-code.ts`; kept in git.
- `abi/<Contract>.json` — `{ abi, bytecode }` of each `src/*.sol` contract, from `forge build` (`out/`).
- `solana/<program>.so` and `solana/programs.json` (`{ <program>: <program id> }`) — from `solana/build.sh`.
- `COMMIT` — the commit the package was packed from.

`abi/`, `solana/` and `COMMIT` are generated, not in git: `forge build && solana/build.sh && node scripts/pack.mjs`.
