# Security policy

## Reporting a vulnerability

Write to **security@welsent.com** (policy: <https://welsent.com/security>). Do not open a public issue for a
vulnerability.

Please include the contract or file, the network, what an attacker gains and how (a failing test or the steps), and
whether it is already exploitable on mainnet.

We reply within 3 business days, keep you updated while we fix it, and credit you publicly if you want. Please do not
access other people's funds or data, and do not test against mainnet wallets you do not own: a local fork or the
testnets are enough for every contract here. We will not take legal action over research done in good faith within
these rules.

There is no paid bug bounty yet; we will announce one here.

## Disclosure

Please keep a finding private until it is fixed on mainnet, or 90 days after your report, whichever comes first; we may
ask for more time only while a fix is rolling out. A fix to wallet code cannot land at once: a new version goes through
the version registry's public delay (7 days on mainnet), and each wallet moves to it with its owner's signature. Welsent
can act faster where the contracts allow it — disable an escrow operator at once, or replace the executor through the
admins.

## Scope

Everything in this repository that is deployed — the contracts listed in
[`artifacts/deployments/mainnet.json`](artifacts/deployments/mainnet.json) and their sources (`src/`, `ton/`,
`solana/`) — and `signing/` (`@welsent/signing`), which builds what a signer is shown and what the contracts verify.
[`docs/SCOPE.md`](docs/SCOPE.md) describes each contract, and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) the roles
and the invariants the contracts must hold. A break of any invariant there is in scope.

Out of scope: third-party contracts (ZeroDev Kernel, ERC-4337 EntryPoint, token contracts), Welsent's servers and apps
(report those to the same address), and findings that need a key the threat model already assumes is honest.

## Supported versions

The mainnet deployment (tag `mainnet-v1`, 2026-11-28). Wallets move to a newer code only by their owner's signature,
so an older wallet code that may still run on mainnet is in scope too (`artifacts/ton/`, the previous rows of
`signing/src/root-operation.ts`).

## Audits

The contracts went through internal reviews and AI-assisted audit rounds ([`audit/`](audit/)); they have not yet been
independently audited.
