//! WelsentWallet on Solana — a Passkey wallet (SECURITY-CRITICAL). The same model as the EVM and TRON wallets, so one
//! Passkey signature covers payouts on every network:
//!  - **Wallet** — a PDA of (index, executor, treasury, root key), or of (index, executor, backup, treasury, root key)
//!    for `create_wallet_v2`; its funds sit at the **vault**, a system-owned PDA of the wallet that owns the token
//!    accounts. The vault address is known before anything exists: deposits may arrive before the wallet account is
//!    created.
//!  - **Mandates** — the wallet's executor (fee payer) sends funds only as an exact item of a mandate a signer's Passkey
//!    signed: a Merkle root over items of all networks, challenge `keccak256(keccak256("Welsent.Mandate.v1") ‖ root)`.
//!    In two steps, so a token payout transaction stays within Solana's 1232 bytes for up to 4096 items (proofs of 12
//!    levels): `register_mandate` verifies the Passkey signature once and keeps the root (a `mandate` PDA of wallet and
//!    root); each item then pays with its proof to that root, while its signer is still a signer of the wallet. The
//!    Solana leaf binds the cluster, this program, the wallet, the mint, the recipient (owner of the receiving token
//!    account), the amounts, the expiry and the item id. Each item once (a `used` PDA per leaf). Without a signed item
//!    the executor moves nothing.
//!  - **Signing window** (audit/INTERNAL_REVIEW.md X-1) — an item to a recipient the wallet has never paid (no
//!    `["known", wallet, recipient]` account yet) is paid only from a mandate signed in the signing window: the
//!    WebAuthn origin right after the challenge is one of `SIGNING_ORIGINS` (`register_mandate` keeps it as
//!    `in_window`); the recipient is known from then on.
//!  - **Fee leg** — goes only to the wallet's treasury (its `settings` account, written by `create_wallet*`; the
//!    treasury is part of the wallet's address — audit/INTERNAL_REVIEW.md R2-2 — and changes only by a scheduled
//!    `SetTreasury`) and is at most a twentieth of the item plus the mint's allowance (see the fee cap below).
//!  - **Known-only signers** — a signer added with `RootAction::AddKnownOnlySigner` (e.g. a company's server key;
//!    scheduled like every signer change) never pays a recipient the wallet has not paid, whatever its signature says:
//!    a server key writes its own clientDataJSON and could claim the signing window's origin. Its key id is in the
//!    wallet's `["signer-policy", wallet]` account, which every mandate payout reads (seeds-checked; absent — no such
//!    signer).
//!  - **Root operations** — signed by the root Passkey over `rootDigest` at the wallet's nonce; several networks at
//!    once: the EIP-191 hash of the sorted-pair Merkle root of every network's digest (the multi-chain convention of
//!    the EVM root validator and the TRON wallet).
//!  - **Passkey signatures** are verified by Solana's secp256r1 precompile (SIMD-0075) in the instruction just before
//!    this program's: this program checks it verified exactly this key over exactly
//!    `authenticatorData ‖ SHA-256(clientDataJSON)`, then checks the WebAuthn fields (type, challenge, UP/UV flags).
//!
//!  - **The owner's delay** (audit/INTERNAL_REVIEW.md X-1): a root signature applies at once only to `RemoveSigner`
//!    (`execute_root`, `execute_root_v2`), `CancelScheduled` (`execute_root_cancel_scheduled`), raising the delay
//!    (`execute_root_set_delay`) and an exit to the applied exit address (`exit_to_safe`). Anything else — a signer or
//!    recovery keys added, the root key, the treasury, a lower delay, a transfer — is signed as
//!    `Schedule { actions_hash }` (`execute_root_schedule`): a `["scheduled", wallet, keccak256(borsh(actions))]`
//!    account records it with the root key and guard epoch of the time. From the owner's delay later, for
//!    `SCHEDULE_WINDOW`, anyone runs exactly those actions once — `execute_scheduled`, or `execute_scheduled_transfer`
//!    for a lone `Transfer` — with no signature. A new root key or a new guard epoch voids every earlier plan. Mandates
//!    never wait. The delay is the wallet's `["root-delay", wallet]` account (absent — `SCHEDULE_DELAY`), between
//!    `MIN_ROOT_DELAY` and `MAX_ROOT_DELAY`. With the `mainnet` feature `SCHEDULE_DELAY` is 24 hours and
//!    `MIN_ROOT_DELAY` 1 hour; otherwise both are 5 minutes.
//!
//!  - **Recovery**: recovery Passkeys (1 of 1, 2 of 3), kept in the wallet's `recovery` PDA and set by the root key
//!    (scheduled `SetRecoveryKeys`), approve a new root key; once enough approved, `initiate_recovery` starts
//!    `RECOVERY_DELAY` (24 hours with the `mainnet` feature, 5 minutes otherwise); afterwards anyone may execute it:
//!    the new Passkey becomes the root key and the only mandate signer. The approvals sign the EVM RecoveryModule
//!    challenge of the scope the root key set with the keys (the owner's EVM smart account and that module; none —
//!    this wallet), so one approval per recovery Passkey covers every network. One approval per transaction
//!    (`approve_recovery`; a Passkey assertion is ~700 bytes of 1232), then `initiate_recovery`. Approvals are kept per
//!    exact request (its hash), so another request under the same id cannot wipe them.
//!  - **Recovery ranks above root** — every key conflict has a winner in bounded time: starting a recovery voids every
//!    root plan, a proposed exit address and a pending move (the wallet's `["guard", wallet]` epoch), and stops payouts
//!    while it is pending; the root key cannot cancel a recovery (`CancelRecovery` is refused) — only the recovery keys
//!    cancel it, at the threshold (`approve_cancel` + `cancel_recovery`, the EVM module's cancel challenge); a pending
//!    request is never replaced; the root key and the recovery keys together decide at once (`approve_resolve` +
//!    `resolve`: a new root key and/or new recovery keys). While a recovery is pending the root key may only remove a
//!    signer, cancel a plan or exit.
//!
//!  - **Root transfer**: the root Passkey sends SOL or a token from the vault to any address (`RootAction::Transfer`,
//!    scheduled, then `execute_scheduled_transfer` with the token accounts) — anyone may submit and pay for it, so the
//!    owner withdraws without the executor.
//!  - **Emergency exit address**: proposed by a root operation signed in the signing window
//!    (`execute_root_propose_safe`, never through a plan), in effect the owner's delay later (`apply_safe_address`,
//!    anyone); `exit_to_safe` sends SOL or a token from the vault to it at once, at any time — a pending recovery
//!    included.
//!
//!  - **A newer version**: once its upgrade authority is removed (`finalize.ts`) this program cannot change, so a
//!    newer version is a new program. The `["registry"]` account lists the programs a wallet may move to: the
//!    registry's owner proposes one, it is approved the registry's `delay` later, in public; cancelling is at once.
//!    The owner's signature (`RootAction::MigrateTo`, `execute_root_migrate`) points the wallet at an approved program;
//!    the owner's delay later, while no recovery is pending and the guard epoch stands, anyone moves the vault's SOL
//!    and tokens (`migrate_sol`, `migrate_token`) to the vault of the wallet that program derives for the same index,
//!    executor, (backup,) treasury and current root key — nowhere else. A new program's wallet has none of this
//!    wallet's recovery keys, so a stolen root key cannot carry the funds out of the recovery's reach.
//!
//!  - **Memo**: an item to an exchange that needs a memo carries it in the signature — its leaf is
//!    `keccak256(leaf ‖ keccak256(memo))` — and is paid by `execute_token_mandate_memo` / `execute_sol_mandate_memo`
//!    only in a transaction that has a Memo program instruction of exactly that text (the instructions sysvar, the last
//!    account): the exchange reads the memo there. An item without a memo keeps its plain leaf; the item's `used` mark
//!    is its leaf without the memo either way.
//!
//!  - **The executor from an executor registry**: an `ExecutorRegistry` (`["executor-registry", id]`, set up by the
//!    upgrade authority) names the executor by an admin's Passkey (secp256r1, as the wallet's own signers), at once;
//!    the admin list changes `ADMIN_DELAY` after an admin or the registry's owner (the reserve) announced it. The
//!    wallet keeps a copy (`wallet.executor`, what every executor-only instruction checks); `sync_executor` (anyone)
//!    copies the registry's to it and links the wallet to the registry in `["executors", wallet]` (its `backup` field
//!    — a wallet made by `create_wallet_v2` with the registry there is linked from the start; another wallet adopts
//!    the registry whose executor is its own). The owner's `SetExecutor` / `SetBackupExecutor` are refused.
//!  - **The fee cap**: a fee leg is at most a twentieth of its item plus the mint's allowance from `["allowances"]`
//!    (the registry's owner proposes, the registry's delay, anyone applies), bounded here by ten whole tokens of the
//!    mint's decimals and `SOL_MAX_ALLOWANCE`. **Token-2022** mints go through the same instructions (the token
//!    program and the token accounts by the mint's owner); a payout refuses a mint with a transfer fee (now or from a
//!    later epoch) or a transfer hook, while `exit_to_safe`, `execute_scheduled_transfer` and `migrate_token` take
//!    them — the hook's accounts follow as remaining accounts, its fee is withheld on the way.
//!  - **Known recipients added and forgotten**: an item of amount 0 adds a recipient the wallet does not know yet
//!    without paying it (the signing window, as any first payout; the fee leg to the treasury as usual; no token
//!    account is opened for it); to a known recipient it is refused (`AlreadyKnown`). An item whose mint is
//!    `FORGET_MINT` (`0x00…01`), amount 0 and fee 0, forgets its recipient (`forget_known_recipient`): any signer, a
//!    known-only one too, no window; the known account's rent goes back to the executor. Like every mandate item, it
//!    stops while a recovery is pending.

use anchor_lang::prelude::*;
use solana_instructions_sysvar as instructions_sysvar;
use solana_keccak_hasher as keccak;
use solana_sha256_hasher::hash as sha256;
use anchor_lang::system_program;
use anchor_spl::associated_token::{self, AssociatedToken};
use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
use anchor_lang::solana_program::program::invoke_signed;
use anchor_spl::token_interface::{Mint, TokenAccount, TokenInterface};

declare_id!("Gvpc6y36EFfeQR3MwtEbLA5FBV4W2nUs4gFix661N1SY");

/// Solana's secp256r1 signature verification precompile (SIMD-0075).
pub const SECP256R1_PROGRAM: Pubkey = pubkey!("Secp256r1SigVerify1111111111111111111111111");

/// The cluster a mandate or root operation is for (the leaf's `chainId`; Solana has none): 103 (devnet) by default,
/// 101 (mainnet-beta) with the `mainnet` feature.
#[cfg(feature = "mainnet")]
pub const CHAIN_ID: u64 = 101;
#[cfg(not(feature = "mainnet"))]
pub const CHAIN_ID: u64 = 103;

pub const MAX_SIGNERS: usize = 10;
pub const MAX_RECOVERY_KEYS: usize = 3;
/// The recovery delay and the default root delay (a scheduled operation runs from this long after it was signed, for
/// `SCHEDULE_WINDOW`, unless the owner chose another delay) — 24 hours with the `mainnet` feature, 5 minutes
/// otherwise.
#[cfg(feature = "mainnet")]
pub const RECOVERY_DELAY: i64 = 24 * 60 * 60;
#[cfg(not(feature = "mainnet"))]
pub const RECOVERY_DELAY: i64 = 5 * 60;
#[cfg(feature = "mainnet")]
pub const SCHEDULE_DELAY: i64 = 24 * 60 * 60;
#[cfg(not(feature = "mainnet"))]
pub const SCHEDULE_DELAY: i64 = 5 * 60;
/// The longest delay an owner may choose (`SetRootDelay`).
pub const MAX_ROOT_DELAY: u32 = 72 * 60 * 60;
/// The shortest: 1 hour with the `mainnet` feature, 5 minutes otherwise (below).
#[cfg(feature = "mainnet")]
pub const MIN_ROOT_DELAY: u32 = 60 * 60;
/// An executor registry's admin list changes this long after it was announced, within `ADMIN_WINDOW`.
pub const ADMIN_DELAY: i64 = 24 * 60 * 60;
pub const ADMIN_WINDOW: i64 = 7 * 24 * 60 * 60;
pub const MAX_ADMINS: usize = 8;
/// What a registry admin's WebAuthn challenge commits to first.
pub const EXECUTORS_ADMIN_DOMAIN: &[u8] = b"WelsentExecutorsAdmin.v1";
#[cfg(not(feature = "mainnet"))]
pub const MIN_ROOT_DELAY: u32 = 5 * 60;
/// Programs the registry lists at most (newer versions; an old one is cancelled to make room).
pub const MAX_VERSIONS: usize = 8;
pub const SCHEDULE_WINDOW: i64 = 7 * 24 * 60 * 60;
const P256_N_HALF: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// The signing window origins a mandate to a new recipient must be signed in (with the `mainnet` feature: only the
/// production origin).
#[cfg(feature = "mainnet")]
pub const SIGNING_ORIGINS: &[&[u8]] = &[b"https://sign.welsent.com"];
#[cfg(not(feature = "mainnet"))]
pub const SIGNING_ORIGINS: &[&[u8]] = &[b"https://sign.welsent.com", b"https://sign.welsent.dev", b"http://localhost:5190"];
/// The fee leg is at most amount / FEE_CAP_DIVISOR (5%) plus the token's allowance.
pub const FEE_CAP_DIVISOR: u64 = 20;
/// The fee cap's allowance (from the `["allowances"]` account: set by the version registry's owner after the
/// registry's delay): a small payout carries its whole network fee, its wallet's creation included, with no minimum
/// amount. Whatever is set there, a token's allowance is at most ten whole tokens (by its mint's decimals), SOL's at most
/// `SOL_MAX_ALLOWANCE`.
pub const MAX_ALLOWANCE_TOKENS: u64 = 10;
pub const SOL_MAX_ALLOWANCE: u64 = 50_000_000;
/// Mints the allowances account lists at most.
pub const MAX_ALLOWANCES: usize = 16;
/// Token-2022 (e.g. PYUSD, USDG); payouts refuse its mints with a transfer fee or a transfer hook.
pub const TOKEN_2022_PROGRAM: Pubkey = pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
/// The leaf's mint of an item that forgets a known recipient — the 32-byte value `0x00…01` (no mint
/// account can live there), as the other networks mark it (`forget_known_recipient`).
pub const FORGET_MINT: Pubkey = Pubkey::new_from_array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

#[program]
pub mod welsent_wallet {
    use super::*;

    /// The cluster this build is for (`CHAIN_ID`, u64 little-endian) as return data — read in a simulation by
    /// solana/finalize.ts, which refuses a build whose `CHAIN_ID` is not the RPC's cluster (audit/INTERNAL_REVIEW.md
    /// R3-13: a default build finalized on mainnet-beta would keep testnet delays and origins for good).
    pub fn chain_id(_ctx: Context<ChainId>) -> Result<()> {
        anchor_lang::solana_program::program::set_return_data(&CHAIN_ID.to_le_bytes());
        Ok(())
    }

    /// Creates the wallet of (index, executor, treasury, root key) and its settings — anyone may; the address commits to
    /// all four, so the treasury is the one the owner's address was derived with (audit/INTERNAL_REVIEW.md R2-2).
    pub fn create_wallet(ctx: Context<CreateWallet>, index: [u8; 32], executor: Pubkey, treasury: Pubkey, root_x: [u8; 32], root_y: [u8; 32]) -> Result<()> {
        require!(treasury != Pubkey::default(), WalletError::InvalidFee);
        let settings = &mut ctx.accounts.settings;
        settings.wallet = ctx.accounts.wallet.key();
        settings.treasury = treasury;
        emit!(TreasurySet { wallet: settings.wallet, treasury });
        let wallet = &mut ctx.accounts.wallet;
        wallet.bump = ctx.bumps.wallet;
        wallet.vault_bump = Pubkey::find_program_address(&[b"vault", wallet.key().as_ref()], ctx.program_id).1;
        wallet.index = index;
        wallet.executor = executor;
        wallet.root_x = root_x;
        wallet.root_y = root_y;
        wallet.root_nonce = 0;
        wallet.signers = vec![P256Key { x: root_x, y: root_y }];
        emit!(WalletCreated { wallet: wallet.key(), executor, root_x, root_y });
        Ok(())
    }

    /// `create_wallet` with a `backup` key in the address too (`wallet_seed_v2`) and an `executors` account holding it:
    /// an executor registry's address there links the wallet to that registry from the start (`sync_executor`).
    pub fn create_wallet_v2(
        ctx: Context<CreateWalletV2>, index: [u8; 32], executor: Pubkey, backup: Pubkey, treasury: Pubkey, root_x: [u8; 32], root_y: [u8; 32],
    ) -> Result<()> {
        require!(treasury != Pubkey::default(), WalletError::InvalidFee);
        let settings = &mut ctx.accounts.settings;
        settings.wallet = ctx.accounts.wallet.key();
        settings.treasury = treasury;
        emit!(TreasurySet { wallet: settings.wallet, treasury });
        let executors = &mut ctx.accounts.executors;
        executors.wallet = ctx.accounts.wallet.key();
        executors.backup = backup;
        let wallet = &mut ctx.accounts.wallet;
        wallet.bump = ctx.bumps.wallet;
        wallet.vault_bump = Pubkey::find_program_address(&[b"vault", wallet.key().as_ref()], ctx.program_id).1;
        wallet.index = index;
        wallet.executor = executor;
        wallet.root_x = root_x;
        wallet.root_y = root_y;
        wallet.root_nonce = 0;
        wallet.signers = vec![P256Key { x: root_x, y: root_y }];
        emit!(WalletCreated { wallet: wallet.key(), executor, root_x, root_y });
        Ok(())
    }

    /// The executor keeps a mandate root a signer of the wallet signed (its Passkey assertion verified in the
    /// instruction before), with whether it was signed in the signing window. The executor pays the account's rent.
    pub fn register_mandate(ctx: Context<RegisterMandate>, root: [u8; 32], signer_x: [u8; 32], signer_y: [u8; 32], webauthn: WebAuthnAssertion) -> Result<()> {
        let wallet = &ctx.accounts.wallet;
        require!(is_executor(wallet, &ctx.accounts.executors, &ctx.accounts.executor.key())?, WalletError::OnlyExecutor);
        require!(wallet.signers.iter().any(|key| key.x == signer_x && key.y == signer_y), WalletError::UnknownSigner);
        let domain = keccak::hash(b"Welsent.Mandate.v1").to_bytes();
        let challenge = keccak::hashv(&[domain.as_ref(), root.as_ref()]).to_bytes();
        verify_webauthn(&ctx.accounts.instructions, &signer_x, &signer_y, &challenge, &webauthn)?;
        let mandate = &mut ctx.accounts.mandate;
        mandate.wallet = wallet.key();
        mandate.root = root;
        mandate.signer = P256Key { x: signer_x, y: signer_y };
        mandate.in_window = signed_in_window(&webauthn.client_data_json, &challenge);
        emit!(MandateRegistered { wallet: wallet.key(), root });
        Ok(())
    }

    /// One mandate item paying a token (SPL Token or Token-2022): the recipient's token account is created if missing
    /// (the executor pays its rent), then `amount` to the recipient and `fee_amount` to the fee recipient, from the
    /// vault.
    pub fn execute_token_mandate(ctx: Context<ExecuteTokenMandate>, args: MandateArgs) -> Result<()> {
        token_mandate(ctx, args, None)
    }

    /// `execute_token_mandate` of an item signed with a memo: the transaction must carry it.
    pub fn execute_token_mandate_memo<'info>(ctx: Context<'info, ExecuteTokenMandate<'info>>, args: MandateArgs, memo: Vec<u8>) -> Result<()> {
        require_memo_instruction(ctx.remaining_accounts, &memo)?;
        token_mandate(ctx, args, Some(memo))
    }

    /// One mandate item paying SOL from the vault (`mint` in the leaf: the default pubkey).
    pub fn execute_sol_mandate(ctx: Context<ExecuteSolMandate>, args: MandateArgs) -> Result<()> {
        sol_mandate(ctx, args, None)
    }

    /// `execute_sol_mandate` of an item signed with a memo: the transaction must carry it.
    pub fn execute_sol_mandate_memo<'info>(ctx: Context<'info, ExecuteSolMandate<'info>>, args: MandateArgs, memo: Vec<u8>) -> Result<()> {
        require_memo_instruction(ctx.remaining_accounts, &memo)?;
        sol_mandate(ctx, args, Some(memo))
    }

    /// Forgets a known recipient — an item of the wallet's mandate whose mint is `FORGET_MINT`
    /// (`0x00…01`), amount 0 and fee 0, `recipient` the address to forget. Any signer of the wallet signs it, a
    /// known-only signer too, and no signing window is needed: forgetting only takes a right away (the next payout to
    /// that recipient needs the window again). The `["known", wallet, recipient]` account closes, its rent goes back to
    /// the executor; a recipient that is not known — nothing to close, the item is still used. A separate instruction
    /// because the payout instructions need a mint account (tokens) or pin the SOL mint in the leaf.
    pub fn forget_known_recipient(ctx: Context<ForgetKnownRecipient>, args: MandateArgs) -> Result<()> {
        let wallet = &ctx.accounts.wallet;
        require!(is_executor(wallet, &ctx.accounts.executors, &ctx.accounts.executor.key())?, WalletError::OnlyExecutor);
        require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending); // every item stops meanwhile
        require!(args.amount == 0 && args.fee_amount == 0, WalletError::InvalidForget);
        let leaf = item_leaf(&wallet.key(), &FORGET_MINT, &args);
        verify_item(wallet, &ctx.accounts.mandate, leaf, &args)?;
        let known = ctx.accounts.known.to_account_info();
        if known.owner == &crate::ID && !known.data_is_empty() {
            // Closed as Anchor's `close` does: the lamports to the executor, the account back to the system program, empty.
            let executor = ctx.accounts.executor.to_account_info();
            **executor.try_borrow_mut_lamports()? = executor.lamports().checked_add(known.lamports()).ok_or(WalletError::InvalidForget)?;
            **known.try_borrow_mut_lamports()? = 0;
            known.assign(&system_program::ID);
            known.resize(0)?;
            emit!(RecipientForgotten { wallet: wallet.key(), recipient: args.recipient });
        }
        emit!(MandateItemUsed { wallet: wallet.key(), leaf, item_id: args.item_id });
        Ok(())
    }

    /// Closes an item's used mark once the item can no longer run: its `valid_until` has passed, so no
    /// replay is possible without it. The rent goes back to the executor that paid it. `mint` — the item's token, the
    /// default key for SOL; the mark's address is the item's leaf, recomputed here from its fields.
    pub fn close_used_item(ctx: Context<CloseUsedItem>, mint: Pubkey, args: MandateArgs) -> Result<()> {
        require!(is_executor(&ctx.accounts.wallet, &ctx.accounts.executors, &ctx.accounts.executor.key())?, WalletError::OnlyExecutor);
        require!(Clock::get()?.unix_timestamp > args.valid_until as i64, WalletError::ItemNotExpired);
        let expected = Pubkey::find_program_address(&[b"used".as_ref(), ctx.accounts.wallet.key().as_ref(), item_leaf(&ctx.accounts.wallet.key(), &mint, &args).as_ref()], &crate::ID).0;
        require_keys_eq!(ctx.accounts.used.key(), expected, WalletError::NotTheItem);
        Ok(())
    }

    /// Closes a registered mandate: the wallet's executor, once its items are done or expired, gets the rent back.
    /// Allowed at any time — the used marks still refuse a replay; the same root can be registered again with its
    /// signer's assertion (it has no nonce).
    pub fn close_mandate(ctx: Context<CloseMandate>) -> Result<()> {
        require!(is_executor(&ctx.accounts.wallet, &ctx.accounts.executors, &ctx.accounts.executor.key())?, WalletError::OnlyExecutor);
        Ok(())
    }

    /// The root Passkey's operation applied at once: only `RemoveSigner` actions (anything else is scheduled), under
    /// `rootDigest` of the wallet's next nonce. Anyone may submit it; the signature decides.
    pub fn execute_root(ctx: Context<ExecuteRoot>, args: RootArgs) -> Result<()> {
        apply_root(&mut ctx.accounts.wallet, None, &ctx.accounts.instructions, &args)
    }

    /// `execute_root` that also creates the wallet's `recovery` account if missing (the payer pays its rent). The same
    /// actions only: `RemoveSigner`; the recovery keys are set by a schedule and `CancelRecovery` is refused.
    pub fn execute_root_v2(ctx: Context<ExecuteRootV2>, args: RootArgs) -> Result<()> {
        let recovery = &mut ctx.accounts.recovery;
        if recovery.wallet == Pubkey::default() {
            recovery.wallet = ctx.accounts.wallet.key();
        }
        apply_root(&mut ctx.accounts.wallet, Some(recovery), &ctx.accounts.instructions, &args)
    }

    /// A root transfer under a signature alone: always refused (`MustBeScheduled`) — a transfer is scheduled, then run
    /// by `execute_scheduled_transfer`. Kept so that a client calling it gets the reason.
    pub fn execute_root_transfer(_ctx: Context<ExecuteRootTransfer>, _args: RootArgs) -> Result<()> {
        err!(WalletError::MustBeScheduled)
    }

    /// The root Passkey schedules a root operation (`Schedule { actions_hash }`, its one action): it may run the
    /// owner's delay later (`root_delay_of`), for `SCHEDULE_WINDOW`. Not while a recovery is pending. Anyone may submit
    /// and pay the schedule account's rent; the signature decides.
    pub fn execute_root_schedule(ctx: Context<ExecuteRootSchedule>, args: RootArgs) -> Result<()> {
        let actions_hash = match args.actions.as_slice() {
            [RootAction::Schedule { actions_hash }] => *actions_hash,
            _ => return err!(WalletError::ScheduleAlone),
        };
        require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending);
        let (nonce, digest) = verify_root(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        let ready_at = Clock::get()?.unix_timestamp + root_delay_of(&ctx.accounts.root_delay)?;
        let epoch = guard_epoch(&ctx.accounts.guard)?;
        let wallet = &ctx.accounts.wallet;
        let scheduled = &mut ctx.accounts.scheduled;
        scheduled.wallet = wallet.key();
        scheduled.root_x = wallet.root_x;
        scheduled.root_y = wallet.root_y;
        scheduled.ready_at = ready_at;
        scheduled.epoch = epoch;
        emit!(OperationScheduled { wallet: wallet.key(), actions_hash, ready_at });
        emit!(RootOperationExecuted { wallet: wallet.key(), nonce, digest });
        Ok(())
    }

    /// The root Passkey raises its delay (`SetRootDelay`, its one action) — at once, to at least the current delay
    /// (stored, or `SCHEDULE_DELAY`) and `MIN_ROOT_DELAY`, at most `MAX_ROOT_DELAY`; a shorter delay is scheduled. Not
    /// while a recovery is pending. The payer pays the `root-delay` account's rent the first time.
    pub fn execute_root_set_delay(ctx: Context<ExecuteRootSetDelay>, args: RootArgs) -> Result<()> {
        let delay = match args.actions.as_slice() {
            [RootAction::SetRootDelay { delay }] => *delay,
            _ => return err!(WalletError::ScheduleAlone),
        };
        require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending);
        let current = if ctx.accounts.root_delay.wallet == Pubkey::default() { SCHEDULE_DELAY } else { ctx.accounts.root_delay.delay };
        require!(i64::from(delay) >= current.max(i64::from(MIN_ROOT_DELAY)), WalletError::MustBeScheduled);
        let (nonce, digest) = verify_root(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        apply_actions(&mut ctx.accounts.wallet, None, None, None, Some(&mut ctx.accounts.root_delay), None, &args.actions)?;
        emit!(RootOperationExecuted { wallet: ctx.accounts.wallet.key(), nonce, digest });
        Ok(())
    }

    // ------------------------------------------------------------------ the version registry and the move

    /// One-time setup of the version registry: its owner and delay (> 0). Only the program's upgrade authority — before
    /// the program is made immutable — so nobody else can take it.
    pub fn registry_initialize(ctx: Context<RegistryInitialize>, owner: Pubkey, delay: i64) -> Result<()> {
        require!(delay > 0 && owner != Pubkey::default(), WalletError::InvalidRegistry);
        let registry = &mut ctx.accounts.registry;
        registry.owner = owner;
        registry.delay = delay;
        Ok(())
    }

    /// The registry's owner proposes a newer program: approved `delay` later.
    pub fn registry_propose(ctx: Context<RegistryAdmin>, program: Pubkey) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        require!(!registry.versions.iter().any(|version| version.program == program), WalletError::AlreadyProposed);
        require!(registry.versions.len() < MAX_VERSIONS, WalletError::RegistryFull);
        let approved_at = Clock::get()?.unix_timestamp + registry.delay;
        registry.versions.push(Version { program, approved_at });
        emit!(VersionProposed { program, approved_at });
        Ok(())
    }

    /// The registry's owner cancels a proposal or revokes an approved program — at once.
    pub fn registry_cancel(ctx: Context<RegistryAdmin>, program: Pubkey) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        let before = registry.versions.len();
        registry.versions.retain(|version| version.program != program);
        require!(registry.versions.len() < before, WalletError::VersionNotApproved);
        emit!(VersionCancelled { program });
        Ok(())
    }

    /// The registry's owner names a new owner, who accepts `delay` later (`registry_accept_owner`).
    pub fn registry_transfer_owner(ctx: Context<RegistryAdmin>, owner: Pubkey) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        registry.pending_owner = owner;
        registry.owner_ready_at = Clock::get()?.unix_timestamp + registry.delay;
        Ok(())
    }

    pub fn registry_accept_owner(ctx: Context<RegistryAccept>) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        require!(registry.owner_ready_at != 0 && ctx.accounts.new_owner.key() == registry.pending_owner, WalletError::RegistryOnlyOwner);
        require!(Clock::get()?.unix_timestamp >= registry.owner_ready_at, WalletError::ScheduleNotDue);
        registry.owner = registry.pending_owner;
        registry.pending_owner = Pubkey::default();
        registry.owner_ready_at = 0;
        Ok(())
    }

    // ------------------------------------------------------------------ the fee cap's allowances

    /// The registry's owner proposes `amount` (base units; SOL — the default key) as `mint`'s allowance: in effect the
    /// registry's delay later. A new proposal replaces one still pending. The owner pays the account's rent once.
    pub fn allowance_propose(ctx: Context<AllowanceAdmin>, mint: Pubkey, amount: u64) -> Result<()> {
        let ready_at = Clock::get()?.unix_timestamp + ctx.accounts.registry.delay;
        let entries = &mut ctx.accounts.allowances.entries;
        match entries.iter_mut().find(|entry| entry.mint == mint) {
            Some(entry) => (entry.proposed, entry.ready_at) = (amount, ready_at),
            None => {
                require!(entries.len() < MAX_ALLOWANCES, WalletError::AllowancesFull);
                entries.push(Allowance { mint, amount: 0, proposed: amount, ready_at });
            }
        }
        emit!(AllowanceProposed { mint, amount, ready_at });
        Ok(())
    }

    pub fn allowance_cancel(ctx: Context<AllowanceAdmin>, mint: Pubkey) -> Result<()> {
        let entries = &mut ctx.accounts.allowances.entries;
        let entry = entries.iter_mut().find(|entry| entry.mint == mint && entry.ready_at != 0).ok_or(WalletError::NothingProposed)?;
        (entry.proposed, entry.ready_at) = (0, 0);
        entries.retain(|entry| entry.amount != 0 || entry.ready_at != 0);
        emit!(AllowanceCancelled { mint });
        Ok(())
    }

    /// Anyone: a due proposal takes effect (an allowance of zero leaves the list).
    pub fn allowance_apply(ctx: Context<AllowanceApply>, mint: Pubkey) -> Result<()> {
        let entries = &mut ctx.accounts.allowances.entries;
        let entry = entries.iter_mut().find(|entry| entry.mint == mint && entry.ready_at != 0).ok_or(WalletError::NothingProposed)?;
        require!(Clock::get()?.unix_timestamp >= entry.ready_at, WalletError::ScheduleNotDue);
        (entry.amount, entry.proposed, entry.ready_at) = (entry.proposed, 0, 0);
        let amount = entry.amount;
        entries.retain(|entry| entry.amount != 0 || entry.ready_at != 0);
        emit!(AllowanceSet { mint, amount });
        Ok(())
    }

    /// The root Passkey points the wallet at an approved newer program (`MigrateTo`, its one action): the move may run
    /// the owner's delay later. Not while a recovery is pending. The payer pays the `migration` account's rent once.
    pub fn execute_root_migrate(ctx: Context<ExecuteRootMigrate>, args: RootArgs) -> Result<()> {
        let program = match args.actions.as_slice() {
            [RootAction::MigrateTo { program }] => *program,
            _ => return err!(WalletError::ScheduleAlone),
        };
        require!(ctx.accounts.registry.is_approved(&program)?, WalletError::VersionNotApproved);
        require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending);
        let (nonce, digest) = verify_root(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        let ready_at = Clock::get()?.unix_timestamp + root_delay_of(&ctx.accounts.root_delay)?;
        let epoch = guard_epoch(&ctx.accounts.guard)?;
        let wallet = &ctx.accounts.wallet;
        // A wallet linked to a backup key (an executor registry) moves to the new program's wallet of the same six
        // (`wallet_seed_v2`).
        let backup = backup_of(&ctx.accounts.executors)?;
        let seed = if backup == Pubkey::default() {
            wallet_seed(&wallet.index, &wallet.executor, &ctx.accounts.settings.treasury, &wallet.root_x, &wallet.root_y)
        } else {
            wallet_seed_v2(&wallet.index, &wallet.executor, &backup, &ctx.accounts.settings.treasury, &wallet.root_x, &wallet.root_y)
        };
        let new_wallet = Pubkey::find_program_address(&[b"wallet", seed.as_ref()], &program).0;
        let destination = Pubkey::find_program_address(&[b"vault", new_wallet.as_ref()], &program).0;
        let migration = &mut ctx.accounts.migration;
        migration.wallet = wallet.key();
        migration.program = program;
        migration.destination = destination;
        // The move runs the owner's delay later, unless a recovery voids it meanwhile.
        migration.ready_at = ready_at;
        migration.epoch = epoch;
        migration.root_x = wallet.root_x;
        migration.root_y = wallet.root_y;
        emit!(MigrationApproved { wallet: wallet.key(), program, destination });
        emit!(RootOperationExecuted { wallet: wallet.key(), nonce, digest });
        Ok(())
    }

    /// The root Passkey stops an approved move at once (`CancelMigration`, its one action), also while a recovery is
    /// pending — like every cancellation: the move's account closes, its rent to the payer. Before, only a recovery's
    /// start or a resolve voided a move, so a blind-signed one ran unless the recovery keys acted
    /// (audit/INTERNAL_REVIEW.md R3-15).
    pub fn execute_root_cancel_migration(ctx: Context<ExecuteRootCancelMigration>, args: RootArgs) -> Result<()> {
        require!(matches!(args.actions.as_slice(), [RootAction::CancelMigration]), WalletError::ScheduleAlone);
        let (nonce, digest) = verify_root(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        emit!(MigrationCancelled { wallet: ctx.accounts.wallet.key(), program: ctx.accounts.migration.program });
        emit!(RootOperationExecuted { wallet: ctx.accounts.wallet.key(), nonce, digest });
        Ok(())
    }

    /// Anyone, once the owner's move is due (`check_move`) and its program still approved: the vault's whole SOL to the
    /// new wallet's vault.
    pub fn migrate_sol(ctx: Context<MigrateSol>) -> Result<()> {
        require!(ctx.accounts.registry.is_approved(&ctx.accounts.migration.program)?, WalletError::VersionNotApproved);
        check_move(&ctx.accounts.migration, &ctx.accounts.wallet, &ctx.accounts.guard, &ctx.accounts.recovery)?;
        let amount = ctx.accounts.vault.lamports();
        require!(amount > 0, WalletError::NothingToMigrate);
        let wallet_key = ctx.accounts.wallet.key();
        let seeds: &[&[u8]] = &[b"vault", wallet_key.as_ref(), &[ctx.accounts.wallet.vault_bump]];
        system_program::transfer(CpiContext::new_with_signer(ctx.accounts.system_program.key(), system_program::Transfer {
            from: ctx.accounts.vault.to_account_info(),
            to: ctx.accounts.destination.to_account_info(),
        }, &[seeds]), amount)?;
        emit!(Migrated { wallet: wallet_key, mint: Pubkey::default(), destination: ctx.accounts.destination.key(), amount });
        Ok(())
    }

    /// Anyone, under the same conditions as `migrate_sol`: the vault's whole balance of one token to the new wallet
    /// vault's token account (opened if missing; the payer pays its rent).
    pub fn migrate_token<'info>(ctx: Context<'info, MigrateToken<'info>>) -> Result<()> {
        let accounts = &ctx.accounts;
        require!(accounts.registry.is_approved(&accounts.migration.program)?, WalletError::VersionNotApproved);
        check_move(&accounts.migration, &accounts.wallet, &accounts.guard, &accounts.recovery)?;
        let amount = accounts.vault_token.amount;
        require!(amount > 0, WalletError::NothingToMigrate);
        let mint = accounts.mint.key();
        let token_program = accounts.token_program.key();
        require_keys_eq!(accounts.destination_token.key(), associated_token::get_associated_token_address_with_program_id(&accounts.destination.key(), &mint, &token_program), WalletError::RecipientMismatch);
        if accounts.destination_token.data_is_empty() {
            associated_token::create_idempotent(CpiContext::new(accounts.associated_token_program.key(), associated_token::Create {
                payer: accounts.payer.to_account_info(),
                associated_token: accounts.destination_token.to_account_info(),
                authority: accounts.destination.to_account_info(),
                mint: accounts.mint.to_account_info(),
                system_program: accounts.system_program.to_account_info(),
                token_program: accounts.token_program.to_account_info(),
            }))?;
        }
        let wallet_key = accounts.wallet.key();
        let seeds: &[&[u8]] = &[b"vault", wallet_key.as_ref(), &[accounts.wallet.vault_bump]];
        // A Token-2022 mint's transfer hook accounts follow in `remaining_accounts` (its fee is withheld on the way).
        transfer_checked(
            &accounts.token_program.to_account_info(), &accounts.vault_token.to_account_info(), &accounts.mint.to_account_info(),
            &accounts.destination_token.to_account_info(), &accounts.vault.to_account_info(), ctx.remaining_accounts, amount, accounts.mint.decimals, seeds,
        )?;
        emit!(Migrated { wallet: wallet_key, mint, destination: accounts.destination.key(), amount });
        Ok(())
    }

    /// The root Passkey stops a scheduled operation (`CancelScheduled { actions_hash }`, its one action) — a
    /// cancellation, applied at once, also while a recovery is pending; the schedule account's rent goes to the
    /// submitter.
    pub fn execute_root_cancel_scheduled(ctx: Context<ExecuteRootCancelScheduled>, args: RootArgs) -> Result<()> {
        let actions_hash = match args.actions.as_slice() {
            [RootAction::CancelScheduled { actions_hash }] => *actions_hash,
            _ => return err!(WalletError::ScheduleAlone),
        };
        let (nonce, digest) = verify_root(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        emit!(OperationCancelled { wallet: ctx.accounts.wallet.key(), actions_hash });
        emit!(RootOperationExecuted { wallet: ctx.accounts.wallet.key(), nonce, digest });
        Ok(())
    }

    /// Runs the actions the root key scheduled, once due (`check_due`) and while no recovery is pending (no signature:
    /// the schedule is the owner's); anyone may submit and pay, also for the accounts created on first use. A
    /// `Transfer` goes through `execute_scheduled_transfer`.
    pub fn execute_scheduled(ctx: Context<ExecuteScheduled>, actions: Vec<RootAction>) -> Result<()> {
        check_due(&ctx.accounts.scheduled, &ctx.accounts.wallet, &ctx.accounts.guard)?;
        let recovery = &mut ctx.accounts.recovery;
        require!(recovery.pending.is_none(), WalletError::RecoveryPending);
        if recovery.wallet == Pubkey::default() {
            recovery.wallet = ctx.accounts.wallet.key();
        }
        let policy = &mut ctx.accounts.signer_policy;
        if policy.wallet == Pubkey::default() {
            policy.wallet = ctx.accounts.wallet.key();
        }
        let executors = &mut ctx.accounts.executors;
        if executors.wallet == Pubkey::default() {
            executors.wallet = ctx.accounts.wallet.key();
        }
        apply_actions(
            &mut ctx.accounts.wallet, Some(recovery), Some(&mut ctx.accounts.settings), Some(policy), Some(&mut ctx.accounts.root_delay),
            Some(executors), &actions,
        )?;
        emit!(OperationExecuted { wallet: ctx.accounts.wallet.key(), actions_hash: actions_hash(&actions)? });
        Ok(())
    }

    /// Runs a scheduled transfer out of the vault (`Transfer`, its one action), once due; anyone may submit and pay
    /// (also the recipient's token account if it is missing).
    pub fn execute_scheduled_transfer<'info>(ctx: Context<'info, ExecuteScheduledTransfer<'info>>, actions: Vec<RootAction>) -> Result<()> {
        let (mint, to, amount) = match actions.as_slice() {
            [RootAction::Transfer { mint, to, amount }] => (*mint, *to, *amount),
            _ => return err!(WalletError::TransferAlone),
        };
        check_due(&ctx.accounts.scheduled, &ctx.accounts.wallet, &ctx.accounts.guard)?;
        require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending);
        require_keys_eq!(ctx.accounts.recipient.key(), to, WalletError::RecipientMismatch);
        let wallet_key = ctx.accounts.wallet.key();
        let seeds: &[&[u8]] = &[b"vault", wallet_key.as_ref(), &[ctx.accounts.wallet.vault_bump]];
        if mint == Pubkey::default() {
            system_program::transfer(CpiContext::new_with_signer(ctx.accounts.system_program.key(), system_program::Transfer {
                from: ctx.accounts.vault.to_account_info(),
                to: ctx.accounts.recipient.to_account_info(),
            }, &[seeds]), amount)?;
        } else {
            let accounts = &ctx.accounts;
            let (Some(mint_account), Some(vault_token), Some(recipient_token), Some(token_program), Some(associated_token_program)) = (
                accounts.mint.as_ref(), accounts.vault_token.as_ref(), accounts.recipient_token.as_ref(),
                accounts.token_program.as_ref(), accounts.associated_token_program.as_ref(),
            ) else {
                return err!(WalletError::TokenAccountsMissing);
            };
            require_keys_eq!(mint_account.key(), mint, WalletError::TokenAccountsMissing);
            require_keys_eq!(*mint_account.to_account_info().owner, token_program.key(), WalletError::TokenAccountsMissing);
            let program = token_program.key();
            require_keys_eq!(vault_token.key(), associated_token::get_associated_token_address_with_program_id(&accounts.vault.key(), &mint, &program), WalletError::TokenAccountsMissing);
            require_keys_eq!(recipient_token.key(), associated_token::get_associated_token_address_with_program_id(&to, &mint, &program), WalletError::RecipientMismatch);
            if recipient_token.data_is_empty() {
                associated_token::create_idempotent(CpiContext::new(associated_token_program.key(), associated_token::Create {
                    payer: accounts.payer.to_account_info(),
                    associated_token: recipient_token.to_account_info(),
                    authority: accounts.recipient.to_account_info(),
                    mint: mint_account.to_account_info(),
                    system_program: accounts.system_program.to_account_info(),
                    token_program: token_program.to_account_info(),
                }))?;
            }
            transfer_checked(
                &token_program.to_account_info(), &vault_token.to_account_info(), &mint_account.to_account_info(), &recipient_token.to_account_info(),
                &accounts.vault.to_account_info(), ctx.remaining_accounts, amount, mint_account.decimals, seeds,
            )?;
        }
        emit!(RootTransferExecuted { wallet: wallet_key, mint, to, amount });
        emit!(OperationExecuted { wallet: wallet_key, actions_hash: actions_hash(&actions)? });
        Ok(())
    }

    /// One recovery key's approval of a request (its Passkey assertion verified in the instruction before), kept until
    /// enough keys approved; anyone may submit it.
    pub fn approve_recovery(ctx: Context<ApproveRecovery>, request: RecoveryRequestArgs, key: P256Key, webauthn: WebAuthnAssertion) -> Result<()> {
        let recovery = &ctx.accounts.recovery;
        require!(recovery.threshold != 0, WalletError::NoRecoveryKeys);
        require!(recovery.keys.iter().any(|candidate| candidate.x == key.x && candidate.y == key.y), WalletError::NotARecoveryKey);
        let challenge = recovery_challenge(recovery, &ctx.accounts.wallet.key(), &request);
        verify_webauthn(&ctx.accounts.instructions, &key.x, &key.y, &challenge, &webauthn)?;
        let approvals = &mut ctx.accounts.approvals;
        // The account is this exact request's (its seeds hash every field), so only a key change — another epoch or
        // scope, hence another challenge — makes earlier approvals stale. Another request under the same id collects
        // its approvals in an account of its own and never touches these (audit/INTERNAL_REVIEW.md SW-4).
        if approvals.challenge != challenge || approvals.epoch != recovery.epoch {
            approvals.challenge = challenge;
            approvals.epoch = recovery.epoch;
            approvals.keys = Vec::new();
        }
        let id = key_id(&key);
        if !approvals.keys.contains(&id) {
            approvals.keys.push(id);
        }
        emit!(RecoveryApproved { wallet: ctx.accounts.wallet.key(), request_id: request.request_id, key_id: id });
        Ok(())
    }

    /// Enough keys approved: the recovery is pending for `RECOVERY_DELAY`. Each request once, never while another
    /// recovery is pending; anyone may submit it.
    pub fn initiate_recovery(ctx: Context<InitiateRecovery>, request: RecoveryRequestArgs) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let wallet = ctx.accounts.wallet.key();
        let recovery = &mut ctx.accounts.recovery;
        require!(recovery.threshold != 0, WalletError::NoRecoveryKeys);
        require!(request.new_x != [0u8; 32] || request.new_y != [0u8; 32], WalletError::InvalidNewOwner);
        not_a_recovery_key(Some(recovery), &request.new_x, &request.new_y)?;
        require!(now <= request.valid_until as i64, WalletError::RequestExpired);
        let approvals = &ctx.accounts.approvals;
        require!(approvals.challenge == recovery_challenge(recovery, &wallet, &request) && approvals.epoch == recovery.epoch, WalletError::NotEnoughApprovals);
        let valid = approvals.keys.iter().filter(|id| recovery.keys.iter().any(|key| key_id(key) == **id)).count();
        require!(valid >= recovery.threshold as usize, WalletError::NotEnoughApprovals);
        // A pending request is never replaced (two holders of one recovery key would restart it forever).
        require!(recovery.pending.is_none(), WalletError::RecoveryPending);
        let ready_at = now + RECOVERY_DELAY;
        recovery.pending = Some(PendingRecovery { request_id: request.request_id, new_x: request.new_x, new_y: request.new_y, ready_at });
        // At once: every root plan, a proposed exit address and a pending move are void.
        void_plans(&mut ctx.accounts.guard, wallet);
        emit!(RecoveryInitiated { wallet, request_id: request.request_id, ready_at });
        Ok(())
    }

    /// One recovery key's approval of cancelling the pending recovery (its Passkey assertion verified in the instruction
    /// before); anyone may submit it.
    pub fn approve_cancel(ctx: Context<ApproveCancel>, request: CancelArgs, key: P256Key, webauthn: WebAuthnAssertion) -> Result<()> {
        let recovery = &ctx.accounts.recovery;
        require!(recovery.threshold != 0, WalletError::NoRecoveryKeys);
        require!(recovery.keys.iter().any(|candidate| candidate.x == key.x && candidate.y == key.y), WalletError::NotARecoveryKey);
        let challenge = cancel_challenge(recovery, &ctx.accounts.wallet.key(), &request);
        verify_webauthn(&ctx.accounts.instructions, &key.x, &key.y, &challenge, &webauthn)?;
        collect_approval(&mut ctx.accounts.approvals, challenge, recovery.epoch, key_id(&key));
        Ok(())
    }

    /// The recovery keys, at the threshold, cancel the pending recovery `request_id` before the cancel's `valid_until`:
    /// payouts resume; what the root key had scheduled stays void. The root key cannot do this. Anyone may submit it.
    pub fn cancel_recovery(ctx: Context<CancelRecoveryByKeys>, request: CancelArgs) -> Result<()> {
        require!(Clock::get()?.unix_timestamp <= request.valid_until as i64, WalletError::RequestExpired);
        let wallet = ctx.accounts.wallet.key();
        let recovery = &mut ctx.accounts.recovery;
        let pending = recovery.pending.clone().ok_or(WalletError::NoPendingRecovery)?;
        require!(pending.request_id == request.request_id, WalletError::NoPendingRecovery);
        require_approvals(&ctx.accounts.approvals, recovery, cancel_challenge(recovery, &wallet, &request))?;
        recovery.pending = None;
        emit!(RecoveryCancelled { wallet, request_id: request.request_id });
        Ok(())
    }

    /// One key's approval of a decision the root key and the recovery keys take together: a recovery key, or
    /// the wallet's root key (`root`). Its Passkey assertion verified in the instruction before; anyone may submit it.
    pub fn approve_resolve(ctx: Context<ApproveResolve>, request: ResolveArgs, key: P256Key, webauthn: WebAuthnAssertion) -> Result<()> {
        let wallet = &ctx.accounts.wallet;
        let recovery = &ctx.accounts.recovery;
        require!(recovery.threshold != 0, WalletError::NoRecoveryKeys);
        let is_root = key.x == wallet.root_x && key.y == wallet.root_y;
        require!(is_root || recovery.keys.iter().any(|candidate| candidate.x == key.x && candidate.y == key.y), WalletError::NotARecoveryKey);
        let challenge = resolve_challenge(recovery, &wallet.key(), &request);
        verify_webauthn(&ctx.accounts.instructions, &key.x, &key.y, &challenge, &webauthn)?;
        // A resolve takes effect at once, so the root key's approval is never blind: made in the signing window
        // (audit/INTERNAL_REVIEW.md R3-9).
        require!(!is_root || signed_in_window(&webauthn.client_data_json, &challenge), WalletError::NotSignedInSigningWindow);
        let approvals = &mut ctx.accounts.approvals;
        if approvals.challenge != challenge || approvals.epoch != recovery.epoch {
            approvals.challenge = challenge;
            approvals.epoch = recovery.epoch;
            approvals.keys = Vec::new();
            approvals.root = [0u8; 32];
        }
        let id = key_id(&key);
        if is_root {
            approvals.root = id;
        } else if !approvals.keys.contains(&id) {
            approvals.keys.push(id);
        }
        Ok(())
    }

    /// The root key and the recovery keys (at the threshold) decided together: at once, a new root key (the
    /// only mandate signer, as after a recovery) and/or new recovery keys (`keys`, their scope stays); a pending recovery
    /// is cancelled, every plan, proposed exit address and move is void. Each request once; anyone may submit it.
    pub fn resolve(ctx: Context<Resolve>, request: ResolveArgs, keys: Vec<P256Key>) -> Result<()> {
        require!(Clock::get()?.unix_timestamp <= request.valid_until as i64, WalletError::RequestExpired);
        let wallet_key = ctx.accounts.wallet.key();
        let new_root = request.new_x != [0u8; 32] || request.new_y != [0u8; 32];
        require!(new_root || request.threshold != 0, WalletError::NothingToResolve);
        if request.threshold != 0 {
            require!(abi_keys_hash(&keys) == request.keys_hash, WalletError::KeysMismatch);
        }
        let recovery = &mut ctx.accounts.recovery;
        let approvals = &ctx.accounts.approvals;
        require!(approvals.challenge == resolve_challenge(recovery, &wallet_key, &request) && approvals.epoch == recovery.epoch, WalletError::NotEnoughApprovals);
        let wallet = &mut ctx.accounts.wallet;
        require!(approvals.root == key_id(&P256Key { x: wallet.root_x, y: wallet.root_y }), WalletError::NotTheRootKey);
        // One key is never both sides (R3-18): a root key that is also a recovery key is refused, and a new root key that
        // stays beside the current recovery keys is not one of them.
        not_a_recovery_key(Some(recovery), &wallet.root_x, &wallet.root_y)?;
        if new_root && request.threshold == 0 {
            not_a_recovery_key(Some(recovery), &request.new_x, &request.new_y)?;
        }
        let valid = approvals.keys.iter().filter(|id| recovery.keys.iter().any(|key| key_id(key) == **id)).count();
        require!(valid >= recovery.threshold as usize, WalletError::NotEnoughApprovals);
        recovery.pending = None;
        if request.threshold != 0 {
            check_key_roles(wallet, &keys, Some((&request.new_x, &request.new_y)))?;
            set_recovery_keys(recovery, request.threshold, &keys)?;
        }
        if new_root {
            wallet.root_x = request.new_x;
            wallet.root_y = request.new_y;
            wallet.signers = vec![P256Key { x: request.new_x, y: request.new_y }];
            clear_safe(&mut ctx.accounts.guard, wallet_key);
        }
        void_plans(&mut ctx.accounts.guard, wallet_key);
        emit!(RecoveryResolved { wallet: wallet_key, request_id: request.request_id });
        Ok(())
    }

    // ------------------------------------------------------------------ the emergency exit address

    /// The root Passkey proposes an exit address (`ProposeSafeAddress`, its one action) — only signed in the signing
    /// window; it takes effect the owner's delay later. Never while a recovery is pending.
    pub fn execute_root_propose_safe(ctx: Context<ExecuteRootProposeSafe>, args: RootArgs) -> Result<()> {
        let safe = match args.actions.as_slice() {
            [RootAction::ProposeSafeAddress { safe }] => *safe,
            _ => return err!(WalletError::ScheduleAlone),
        };
        require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending);
        let wallet_key = ctx.accounts.wallet.key();
        require!(safe != Pubkey::default() && safe != wallet_key && safe != crate::ID, WalletError::InvalidSafeAddress);
        let (nonce, digest, challenge) = verify_root_challenge(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        require!(signed_in_window(&args.webauthn.client_data_json, &challenge), WalletError::NotSignedInSigningWindow);
        let ready_at = Clock::get()?.unix_timestamp + root_delay_of(&ctx.accounts.root_delay)?;
        let guard = &mut ctx.accounts.guard;
        guard.wallet = wallet_key;
        guard.proposal = Some(SafeProposal { safe, ready_at, epoch: guard.plans_epoch });
        emit!(SafeAddressProposed { wallet: wallet_key, safe, ready_at });
        emit!(RootOperationExecuted { wallet: wallet_key, nonce, digest });
        Ok(())
    }

    /// The proposed exit address takes effect once due (anyone may submit).
    pub fn apply_safe_address(ctx: Context<ApplySafeAddress>) -> Result<()> {
        let guard = &mut ctx.accounts.guard;
        let proposal = guard.proposal.clone().ok_or(WalletError::NoSafeProposal)?;
        require!(proposal.epoch == guard.plans_epoch, WalletError::NoSafeProposal);
        require!(Clock::get()?.unix_timestamp >= proposal.ready_at, WalletError::ScheduleNotDue);
        guard.safe = proposal.safe;
        guard.proposal = None;
        emit!(SafeAddressSet { wallet: ctx.accounts.wallet.key(), safe: proposal.safe });
        Ok(())
    }

    /// The root Passkey sends SOL or a token from the vault to the exit address (`Exit`, its one action) — at once, at any
    /// time, a pending recovery included. Anyone pays (also the exit address's token account if missing).
    pub fn exit_to_safe<'info>(ctx: Context<'info, ExitToSafe<'info>>, args: RootArgs) -> Result<()> {
        let (mint, amount) = match args.actions.as_slice() {
            [RootAction::Exit { mint, amount }] => (*mint, *amount),
            _ => return err!(WalletError::TransferAlone),
        };
        let safe = ctx.accounts.guard.safe;
        require!(safe != Pubkey::default(), WalletError::NoSafeAddress);
        require_keys_eq!(ctx.accounts.safe.key(), safe, WalletError::RecipientMismatch);
        let (nonce, digest) = verify_root(&mut ctx.accounts.wallet, &ctx.accounts.instructions, &args)?;
        let wallet_key = ctx.accounts.wallet.key();
        let seeds: &[&[u8]] = &[b"vault", wallet_key.as_ref(), &[ctx.accounts.wallet.vault_bump]];
        if mint == Pubkey::default() {
            system_program::transfer(CpiContext::new_with_signer(ctx.accounts.system_program.key(), system_program::Transfer {
                from: ctx.accounts.vault.to_account_info(),
                to: ctx.accounts.safe.to_account_info(),
            }, &[seeds]), amount)?;
        } else {
            let accounts = &ctx.accounts;
            let (Some(mint_account), Some(vault_token), Some(safe_token), Some(token_program), Some(associated_token_program)) = (
                accounts.mint.as_ref(), accounts.vault_token.as_ref(), accounts.safe_token.as_ref(),
                accounts.token_program.as_ref(), accounts.associated_token_program.as_ref(),
            ) else {
                return err!(WalletError::TokenAccountsMissing);
            };
            require_keys_eq!(mint_account.key(), mint, WalletError::TokenAccountsMissing);
            require_keys_eq!(*mint_account.to_account_info().owner, token_program.key(), WalletError::TokenAccountsMissing);
            let program = token_program.key();
            require_keys_eq!(vault_token.key(), associated_token::get_associated_token_address_with_program_id(&accounts.vault.key(), &mint, &program), WalletError::TokenAccountsMissing);
            require_keys_eq!(safe_token.key(), associated_token::get_associated_token_address_with_program_id(&safe, &mint, &program), WalletError::RecipientMismatch);
            if safe_token.data_is_empty() {
                associated_token::create_idempotent(CpiContext::new(associated_token_program.key(), associated_token::Create {
                    payer: accounts.payer.to_account_info(),
                    associated_token: safe_token.to_account_info(),
                    authority: accounts.safe.to_account_info(),
                    mint: mint_account.to_account_info(),
                    system_program: accounts.system_program.to_account_info(),
                    token_program: token_program.to_account_info(),
                }))?;
            }
            transfer_checked(
                &token_program.to_account_info(), &vault_token.to_account_info(), &mint_account.to_account_info(), &safe_token.to_account_info(),
                &accounts.vault.to_account_info(), ctx.remaining_accounts, amount, mint_account.decimals, seeds,
            )?;
        }
        emit!(ExitedToSafe { wallet: wallet_key, mint, safe, amount });
        emit!(RootOperationExecuted { wallet: wallet_key, nonce, digest });
        Ok(())
    }

    /// Once `RECOVERY_DELAY` has passed: the new Passkey is the root key and the only mandate signer. Anyone may submit
    /// it.
    pub fn execute_recovery(ctx: Context<ExecuteRecovery>) -> Result<()> {
        let recovery = &mut ctx.accounts.recovery;
        let pending = recovery.pending.clone().ok_or(WalletError::NoPendingRecovery)?;
        require!(Clock::get()?.unix_timestamp >= pending.ready_at, WalletError::TimelockNotElapsed);
        let wallet = &mut ctx.accounts.wallet;
        wallet.root_x = pending.new_x;
        wallet.root_y = pending.new_y;
        wallet.signers = vec![P256Key { x: pending.new_x, y: pending.new_y }];
        recovery.pending = None;
        clear_safe(&mut ctx.accounts.guard, wallet.key());
        emit!(RecoveryExecuted { wallet: wallet.key(), request_id: pending.request_id });
        Ok(())
    }

    /// One executor registry (`["executor-registry", id]`, once per `id`), by the program's upgrade authority: its owner
    /// (the reserve when the admin keys are lost), executor and first admins.
    pub fn initialize_executor_registry(ctx: Context<InitializeExecutorRegistry>, id: u8, owner: Pubkey, executor: Pubkey, admins: Vec<P256Key>) -> Result<()> {
        require!(owner != Pubkey::default() && executor != Pubkey::default(), WalletError::InvalidRegistry);
        check_admin_keys(&admins)?;
        let registry = &mut ctx.accounts.registry;
        registry.id = id;
        registry.owner = owner;
        registry.executor = executor;
        registry.admins = admins;
        emit!(RegistryExecutorChanged { registry: registry.key(), executor });
        Ok(())
    }

    /// An admin names the registry's executor — at once; each wallet takes it with `sync_executor`.
    pub fn set_registry_executor(ctx: Context<ExecutorRegistrySigned>, executor: Pubkey, signature: AdminSignature) -> Result<()> {
        require!(executor != Pubkey::default(), WalletError::InvalidRegistry);
        let action = keccak::hashv(&[b"SET_EXECUTOR".as_ref(), executor.as_ref()]).to_bytes();
        use_registry_signature(&mut ctx.accounts.registry, &ctx.accounts.instructions, &action, &signature)?;
        ctx.accounts.registry.executor = executor;
        emit!(RegistryExecutorChanged { registry: ctx.accounts.registry.key(), executor });
        Ok(())
    }

    /// An admin announces a new admin list; `apply_registry_admins` sets it `ADMIN_DELAY` later, within `ADMIN_WINDOW`.
    pub fn propose_registry_admins_signed(ctx: Context<ExecutorRegistrySigned>, admins: Vec<P256Key>, signature: AdminSignature) -> Result<()> {
        // The owner's announced list is never replaced by an admin (audit/INTERNAL_REVIEW.md R3-7).
        require!(ctx.accounts.registry.pending_ready_at == 0 || !ctx.accounts.registry.pending_by_owner, WalletError::OwnerAdminsPending);
        check_admin_keys(&admins)?;
        let hash = admin_keys_hash(&admins);
        let action = keccak::hashv(&[b"PROPOSE_ADMINS".as_ref(), hash.as_ref()]).to_bytes();
        use_registry_signature(&mut ctx.accounts.registry, &ctx.accounts.instructions, &action, &signature)?;
        schedule_registry_admins(&mut ctx.accounts.registry, hash, false)
    }

    /// The registry's owner — the reserve for the day every admin key is lost — announces a list.
    pub fn propose_registry_admins_by_owner(ctx: Context<ExecutorRegistryByOwner>, admins: Vec<P256Key>) -> Result<()> {
        check_admin_keys(&admins)?;
        schedule_registry_admins(&mut ctx.accounts.registry, admin_keys_hash(&admins), true)
    }

    /// Anyone, once due: the announced list replaces the admins.
    pub fn apply_registry_admins(ctx: Context<ExecutorRegistryApply>, admins: Vec<P256Key>) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        require!(registry.pending_ready_at != 0, WalletError::NothingProposed);
        let now = Clock::get()?.unix_timestamp;
        require!(now >= registry.pending_ready_at, WalletError::ScheduleNotDue);
        require!(now <= registry.pending_ready_at + ADMIN_WINDOW, WalletError::ScheduleExpired);
        require!(admin_keys_hash(&admins) == registry.pending_hash, WalletError::AdminsMismatch);
        check_admin_keys(&admins)?;
        registry.admins = admins;
        registry.pending_hash = [0; 32];
        registry.pending_ready_at = 0;
        registry.pending_by_owner = false;
        Ok(())
    }

    /// An admin (signed) stops an announced list.
    pub fn cancel_registry_admins_signed(ctx: Context<ExecutorRegistrySigned>, signature: AdminSignature) -> Result<()> {
        // Only the owner stops the owner's announced list: a stolen admin key cannot keep itself in (R3-7).
        require!(!ctx.accounts.registry.pending_by_owner, WalletError::OwnerAdminsPending);
        let action = keccak::hashv(&[b"CANCEL_ADMINS".as_ref(), ctx.accounts.registry.pending_hash.as_ref()]).to_bytes();
        use_registry_signature(&mut ctx.accounts.registry, &ctx.accounts.instructions, &action, &signature)?;
        cancel_registry_admins(&mut ctx.accounts.registry)
    }

    /// The registry's owner stops an announced list.
    pub fn cancel_registry_admins_by_owner(ctx: Context<ExecutorRegistryByOwner>) -> Result<()> {
        cancel_registry_admins(&mut ctx.accounts.registry)
    }

    /// Anyone copies the wallet's registry's executor to the wallet (after an admin changed it there). A wallet not
    /// linked to any registry links to `registry` when its executor is the registry's now (a `create_wallet_v2` wallet
    /// made with the registry as its `backup` is linked from the start). A wallet linked to another registry is never
    /// moved (`linked` is the account its link names — audit/INTERNAL_REVIEW.md R3-11: one registry's admin naming
    /// another registry's executor took that registry's wallets).
    pub fn sync_executor(ctx: Context<SyncExecutor>) -> Result<()> {
        let registry_key = ctx.accounts.registry.key();
        let registry_executor = ctx.accounts.registry.executor;
        let executors = &mut ctx.accounts.executors;
        let wallet = &mut ctx.accounts.wallet;
        if executors.backup != registry_key {
            let linked = &ctx.accounts.linked;
            let is_registry = linked.owner == ctx.program_id
                && linked.try_borrow_data()?.starts_with(ExecutorRegistry::DISCRIMINATOR);
            require!(!is_registry, WalletError::LinkedToAnotherRegistry);
            require!(registry_executor == wallet.executor, WalletError::NotItsRegistry);
            executors.wallet = wallet.key();
            executors.backup = registry_key;
            executors.primary_revoked = false;
        }
        wallet.executor = registry_executor;
        emit!(ExecutorSynced { wallet: wallet.key(), registry: registry_key, executor: registry_executor });
        Ok(())
    }
}

/// The root Passkey's actions in order, under `rootDigest` of the wallet's next nonce — `RemoveSigner` only (the owner's
/// delay): anything else is scheduled or has its own instruction.
fn apply_root(wallet: &mut Account<Wallet>, recovery: Option<&mut Account<Recovery>>, instructions: &AccountInfo, args: &RootArgs) -> Result<()> {
    for action in &args.actions {
        match action {
            RootAction::RemoveSigner { .. } => {}
            // The root key never cancels a recovery (the recovery keys do: `cancel_recovery`).
            RootAction::CancelRecovery => return err!(WalletError::RootCannotCancelRecovery),
            RootAction::Schedule { .. } | RootAction::CancelScheduled { .. } => return err!(WalletError::ScheduleAlone),
            _ => return err!(WalletError::MustBeScheduled),
        }
    }
    let (nonce, digest) = verify_root(wallet, instructions, args)?;
    apply_actions(wallet, recovery, None, None, None, None, &args.actions)?;
    emit!(RootOperationExecuted { wallet: wallet.key(), nonce, digest });
    Ok(())
}

/// The owner's delay: the wallet's `root-delay` account (seeds checked by the instruction), at least `MIN_ROOT_DELAY`;
/// none there — `SCHEDULE_DELAY`.
fn root_delay_of(account: &AccountInfo) -> Result<i64> {
    if account.owner != &crate::ID || account.data_is_empty() {
        return Ok(SCHEDULE_DELAY);
    }
    // Never below the minimum, whatever the account holds.
    Ok(RootDelay::try_deserialize(&mut &account.data.borrow()[..])?.delay.max(i64::from(MIN_ROOT_DELAY)))
}

/// Whether `signer` executes for the wallet: `wallet.executor` (the registry's copy, `sync_executor`); the `executors`
/// account is not read.
fn is_executor(wallet: &Account<Wallet>, _executors: &AccountInfo, signer: &Pubkey) -> Result<bool> {
    Ok(*signer == wallet.executor)
}

/// 1..`MAX_ADMINS` keys, none zero, none twice.
fn check_admin_keys(keys: &[P256Key]) -> Result<()> {
    require!(!keys.is_empty() && keys.len() <= MAX_ADMINS, WalletError::InvalidAdmins);
    for (index, key) in keys.iter().enumerate() {
        require!(key.x != [0; 32] || key.y != [0; 32], WalletError::InvalidAdmins);
        require!(!keys[..index].iter().any(|other| other.x == key.x && other.y == key.y), WalletError::InvalidAdmins);
    }
    Ok(())
}

/// `keccak256` of the keys, each `x ‖ y`, in order.
pub fn admin_keys_hash(keys: &[P256Key]) -> [u8; 32] {
    let parts: Vec<&[u8]> = keys.iter().flat_map(|key| [key.x.as_ref(), key.y.as_ref()]).collect();
    keccak::hashv(&parts).to_bytes()
}

fn schedule_registry_admins(registry: &mut ExecutorRegistry, hash: [u8; 32], by_owner: bool) -> Result<()> {
    registry.pending_hash = hash;
    registry.pending_ready_at = Clock::get()?.unix_timestamp + ADMIN_DELAY;
    registry.pending_by_owner = by_owner;
    Ok(())
}

fn cancel_registry_admins(registry: &mut ExecutorRegistry) -> Result<()> {
    require!(registry.pending_ready_at != 0, WalletError::NothingProposed);
    registry.pending_hash = [0; 32];
    registry.pending_ready_at = 0;
    registry.pending_by_owner = false;
    Ok(())
}

/// A registry admin's WebAuthn challenge: `keccak256(EXECUTORS_ADMIN_DOMAIN ‖ CHAIN_ID (u64) ‖ program ‖ registry ‖ nonce
/// (u64) ‖ valid_until (i64) ‖ action)`.
pub fn registry_admin_digest(registry: &Pubkey, nonce: u64, valid_until: i64, action: &[u8; 32]) -> [u8; 32] {
    keccak::hashv(&[
        EXECUTORS_ADMIN_DOMAIN, CHAIN_ID.to_be_bytes().as_ref(), crate::ID.as_ref(), registry.as_ref(), nonce.to_be_bytes().as_ref(),
        valid_until.to_be_bytes().as_ref(), action.as_ref(),
    ]).to_bytes()
}

/// An admin's signature of `action` on `registry`, used once: an admin's key, not expired, the assertion verified by the
/// secp256r1 instruction before.
fn use_registry_signature(registry: &mut Account<ExecutorRegistry>, instructions: &AccountInfo, action: &[u8; 32], signature: &AdminSignature) -> Result<()> {
    require!(registry.admins.iter().any(|key| key.x == signature.key.x && key.y == signature.key.y), WalletError::NotAnAdmin);
    require!(Clock::get()?.unix_timestamp <= signature.valid_until, WalletError::OperationExpired);
    let nonce = registry.nonce;
    let digest = registry_admin_digest(&registry.key(), nonce, signature.valid_until, action);
    verify_webauthn(instructions, &signature.key.x, &signature.key.y, &digest, &signature.webauthn)?;
    registry.nonce = nonce + 1;
    Ok(())
}


/// Whether a recovery of the wallet is pending: its `recovery` account (seeds checked by the instruction; absent — none).
fn recovery_pending(account: &AccountInfo) -> Result<bool> {
    if account.owner != &crate::ID || account.data_is_empty() {
        return Ok(false);
    }
    Ok(Recovery::try_deserialize(&mut &account.data.borrow()[..])?.pending.is_some())
}

/// The fee cap's allowance of `mint` (SOL — the default key): what the `["allowances"]` account sets (absent — none),
/// at most ten whole tokens by `decimals` / `SOL_MAX_ALLOWANCE`.
fn fee_allowance(account: &AccountInfo, mint: &Pubkey, decimals: u8) -> Result<u64> {
    if account.owner != &crate::ID || account.data_is_empty() {
        return Ok(0);
    }
    let set = Allowances::try_deserialize(&mut &account.data.borrow()[..])?
        .entries.iter().find(|entry| entry.mint == *mint).map_or(0, |entry| entry.amount);
    let max = if *mint == Pubkey::default() {
        SOL_MAX_ALLOWANCE
    } else {
        10u64.checked_pow(decimals as u32).and_then(|unit| unit.checked_mul(MAX_ALLOWANCE_TOKENS)).unwrap_or(u64::MAX)
    };
    Ok(set.min(max))
}

/// A payout refuses a Token-2022 mint whose transfer takes a fee (now or from a later epoch) or runs a hook —
/// the recipient would get less than signed, or another program would run inside a payout. Exit and moves take them.
fn require_plain_mint(mint: &AccountInfo) -> Result<()> {
    if mint.owner != &TOKEN_2022_PROGRAM {
        return Ok(());
    }
    let data = mint.try_borrow_data()?;
    // The base mint (82 bytes) padded to 165, the account type, then the extensions: type u16, length u16, value.
    let mut at = 166;
    while at + 4 <= data.len() {
        let kind = u16::from_le_bytes([data[at], data[at + 1]]);
        let length = u16::from_le_bytes([data[at + 2], data[at + 3]]) as usize;
        let value = data.get(at + 4..at + 4 + length).ok_or(WalletError::UnsupportedMint)?;
        match kind {
            0 => break,
            // TransferFeeConfig: two authorities, the withheld amount, then the older and the newer fee (epoch,
            // maximum, basis points).
            1 => {
                require!(length >= 108, WalletError::UnsupportedMint);
                let older = u16::from_le_bytes([value[88], value[89]]);
                let newer = u16::from_le_bytes([value[106], value[107]]);
                require!(older == 0 && newer == 0, WalletError::UnsupportedMint);
            }
            // TransferHook: its authority, its program (none — zero).
            14 => require!(value.get(32..64).is_some_and(|program| program.iter().all(|byte| *byte == 0)), WalletError::UnsupportedMint),
            _ => {}
        }
        at += 4 + length;
    }
    Ok(())
}

/// A token transfer signed by the vault (`transfer_checked`, either token program); `extra` — a Token-2022
/// mint's transfer hook accounts (its program, its validation account, theirs), passed on as given and never as signers.
#[allow(clippy::too_many_arguments)]
fn transfer_checked<'info>(
    token_program: &AccountInfo<'info>, from: &AccountInfo<'info>, mint: &AccountInfo<'info>, to: &AccountInfo<'info>,
    authority: &AccountInfo<'info>, extra: &[AccountInfo<'info>], amount: u64, decimals: u8, seeds: &[&[u8]],
) -> Result<()> {
    let mut data = Vec::with_capacity(10);
    data.push(12u8); // TransferChecked
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    let mut accounts = vec![
        AccountMeta::new(from.key(), false), AccountMeta::new_readonly(mint.key(), false), AccountMeta::new(to.key(), false),
        AccountMeta::new_readonly(authority.key(), true),
    ];
    accounts.extend(extra.iter().map(|account| AccountMeta { pubkey: account.key(), is_signer: false, is_writable: account.is_writable }));
    let mut infos = vec![from.clone(), mint.clone(), to.clone(), authority.clone()];
    infos.extend(extra.iter().cloned());
    invoke_signed(&Instruction { program_id: token_program.key(), accounts, data }, &infos, &[seeds])?;
    Ok(())
}

/// The wallet's guard epoch: bumped by a recovery's start and by a decision of the root and recovery keys;
/// plans, exit address proposals and moves of an earlier epoch are void. Absent account — 0.
fn guard_epoch(account: &AccountInfo) -> Result<u64> {
    if account.owner != &crate::ID || account.data_is_empty() {
        return Ok(0);
    }
    Ok(Guard::try_deserialize(&mut &account.data.borrow()[..])?.plans_epoch)
}

/// A recovery that installs a new root key clears the exit address (and its proposal): one a thief planted would
/// outlive him otherwise (audit/INTERNAL_REVIEW.md R3-13); the new owner proposes one again under the delay.
fn clear_safe(guard: &mut Account<Guard>, wallet: Pubkey) {
    guard.proposal = None;
    if guard.safe != Pubkey::default() {
        guard.safe = Pubkey::default();
        emit!(SafeAddressSet { wallet, safe: Pubkey::default() });
    }
}

/// Every root plan, a proposed exit address and a pending move of the wallet are void from now on.
fn void_plans(guard: &mut Account<Guard>, wallet: Pubkey) {
    guard.wallet = wallet;
    guard.plans_epoch += 1;
    guard.proposal = None;
    emit!(PlansVoided { wallet, epoch: guard.plans_epoch });
}

/// A move may run: the owner's delay passed since `MigrateTo`, no recovery is pending and no recovery voided it since.
fn check_move(migration: &Account<Migration>, wallet: &Wallet, guard: &AccountInfo, recovery: &AccountInfo) -> Result<()> {
    require!(Clock::get()?.unix_timestamp >= migration.ready_at, WalletError::ScheduleNotDue);
    // Approved by the root key still in place: after a root key change the destination is the old key's (R3-20).
    require!(migration.root_x == wallet.root_x && migration.root_y == wallet.root_y, WalletError::ScheduleVoided);
    require!(migration.epoch == guard_epoch(guard)?, WalletError::ScheduleVoided);
    require!(!recovery_pending(recovery)?, WalletError::RecoveryPending);
    Ok(())
}

/// Adds `key_id` to the approvals of `challenge` (fresh ones when the challenge or the keys' epoch changed).
fn collect_approval(approvals: &mut Account<RecoveryApprovals>, challenge: [u8; 32], epoch: u64, id: [u8; 32]) {
    if approvals.challenge != challenge || approvals.epoch != epoch {
        approvals.challenge = challenge;
        approvals.epoch = epoch;
        approvals.keys = Vec::new();
    }
    if !approvals.keys.contains(&id) {
        approvals.keys.push(id);
    }
}

/// At least the threshold of the current recovery keys approved `challenge`.
fn require_approvals(approvals: &RecoveryApprovals, recovery: &Recovery, challenge: [u8; 32]) -> Result<()> {
    require!(approvals.challenge == challenge && approvals.epoch == recovery.epoch, WalletError::NotEnoughApprovals);
    let valid = approvals.keys.iter().filter(|id| recovery.keys.iter().any(|key| key_id(key) == **id)).count();
    require!(valid >= recovery.threshold as usize, WalletError::NotEnoughApprovals);
    Ok(())
}

/// The recovery keys and policy (fixed: 1 of 1, 2 of 3; distinct keys); approvals of earlier keys no longer count.
/// No recovery key is the root key, a mandate signer or the root key a resolve installs: a recovery key that is also the
/// root key would make one signature both sides of a resolve (audit/INTERNAL_REVIEW.md R3-9).
/// The key is none of the wallet's recovery keys (R3-18): a recovery key never becomes the root key or a signer — by a
/// recovery onto it, a resolve that keeps the recovery keys, the owner's key change or a new signer.
fn not_a_recovery_key(recovery: Option<&Recovery>, x: &[u8; 32], y: &[u8; 32]) -> Result<()> {
    let held = recovery.is_some_and(|recovery| recovery.threshold != 0 && recovery.keys.iter().any(|key| key.x == *x && key.y == *y));
    require!(!held, WalletError::KeyHoldsAnotherRole);
    Ok(())
}

fn check_key_roles(wallet: &Wallet, keys: &[P256Key], new_root: Option<(&[u8; 32], &[u8; 32])>) -> Result<()> {
    for key in keys {
        let root = key.x == wallet.root_x && key.y == wallet.root_y;
        let signer = wallet.signers.iter().any(|other| other.x == key.x && other.y == key.y);
        let heir = new_root.is_some_and(|(x, y)| key.x == *x && key.y == *y);
        require!(!root && !signer && !heir, WalletError::KeyHoldsAnotherRole);
    }
    Ok(())
}

fn set_recovery_keys(recovery: &mut Recovery, threshold: u8, keys: &[P256Key]) -> Result<()> {
    require!((threshold == 1 && keys.len() == 1) || (threshold == 2 && keys.len() == 3), WalletError::InvalidPolicy);
    for (index, key) in keys.iter().enumerate() {
        require!(!keys[..index].iter().any(|other| other.x == key.x && other.y == key.y), WalletError::DuplicateKey);
    }
    recovery.threshold = threshold;
    recovery.keys = keys.to_vec();
    recovery.epoch += 1;
    Ok(())
}

/// A scheduled operation may run now: the root key that scheduled it is still the root key, no recovery voided it (the
/// guard epoch), and it is in its window.
fn check_due(scheduled: &Account<Scheduled>, wallet: &Account<Wallet>, guard: &AccountInfo) -> Result<()> {
    require!(scheduled.root_x == wallet.root_x && scheduled.root_y == wallet.root_y, WalletError::ScheduleVoided);
    require!(scheduled.epoch == guard_epoch(guard)?, WalletError::ScheduleVoided);
    let now = Clock::get()?.unix_timestamp;
    require!(now >= scheduled.ready_at, WalletError::ScheduleNotDue);
    require!(now <= scheduled.ready_at + SCHEDULE_WINDOW, WalletError::ScheduleExpired);
    Ok(())
}

/// Applies root actions in order (signed cancellations, or a schedule once due).
fn apply_actions(
    wallet: &mut Account<Wallet>, mut recovery: Option<&mut Account<Recovery>>, mut settings: Option<&mut Account<Settings>>,
    mut policy: Option<&mut Account<SignerPolicy>>, mut root_delay: Option<&mut Account<RootDelay>>, mut executors: Option<&mut Account<Executors>>,
    actions: &[RootAction],
) -> Result<()> {
    for action in actions {
        match action {
            RootAction::AddSigner { x, y } | RootAction::AddKnownOnlySigner { x, y } => {
                not_a_recovery_key(recovery.as_deref().map(|account| &**account), x, y)?;
                require!(!wallet.signers.iter().any(|key| key.x == *x && key.y == *y), WalletError::SignerExists);
                require!(wallet.signers.len() < MAX_SIGNERS, WalletError::TooManySigners);
                let key = P256Key { x: *x, y: *y };
                let id = key_id(&key);
                wallet.signers.push(key);
                // Scheduled only (execute_scheduled), so the policy account is there; a key added again loses its flag.
                let policy = policy.as_deref_mut().ok_or(WalletError::SignerPolicyMissing)?;
                policy.known_only.retain(|known_only| *known_only != id);
                if matches!(action, RootAction::AddKnownOnlySigner { .. }) {
                    policy.known_only.push(id);
                    emit!(KnownOnlySignerAdded { wallet: wallet.key(), key_id: id });
                }
            }
            RootAction::RemoveSigner { x, y } => {
                let before = wallet.signers.len();
                wallet.signers.retain(|key| !(key.x == *x && key.y == *y));
                require!(wallet.signers.len() < before, WalletError::SignerNotFound);
            }
            RootAction::SetRootKey { x, y } => {
                not_a_recovery_key(recovery.as_deref().map(|account| &**account), x, y)?;
                wallet.root_x = *x;
                wallet.root_y = *y;
            }
            // The executor is the registry's (`sync_executor`), never the owner's choice.
            RootAction::SetExecutor { .. } | RootAction::SetBackupExecutor { .. } => {
                let _ = executors.as_deref_mut();
                return err!(WalletError::ExecutorByAdmins);
            }
            RootAction::SetRecoveryKeys { threshold, keys, scope_module, scope_account } => {
                let recovery = recovery.as_deref_mut().ok_or(WalletError::RecoveryAccountMissing)?;
                // Fixed policies only: 1 of 1, 2 of 3; distinct keys; a scope is both or none. A key change bumps the
                // epoch, so the approvals collected so far no longer count.
                require!((*threshold == 1 && keys.len() == 1) || (*threshold == 2 && keys.len() == 3), WalletError::InvalidPolicy);
                for (index, key) in keys.iter().enumerate() {
                    require!(!keys[..index].iter().any(|other| other.x == key.x && other.y == key.y), WalletError::DuplicateKey);
                }
                require!((*scope_module == [0u8; 32]) == (*scope_account == [0u8; 32]), WalletError::InvalidScope);
                check_key_roles(wallet, keys, None)?;
                // Never while a recovery is pending (a key change must not cancel one).
                require!(recovery.pending.is_none(), WalletError::RecoveryPending);
                recovery.threshold = *threshold;
                recovery.keys = keys.clone();
                recovery.scope_module = *scope_module;
                recovery.scope_account = *scope_account;
                recovery.epoch += 1;
            }
            RootAction::RemoveRecoveryKeys => {
                let recovery = recovery.as_deref_mut().ok_or(WalletError::RecoveryAccountMissing)?;
                require!(recovery.pending.is_none(), WalletError::RecoveryPending);
                recovery.threshold = 0;
                recovery.keys = Vec::new();
                recovery.scope_module = [0u8; 32];
                recovery.scope_account = [0u8; 32];
                recovery.epoch += 1;
            }
            // The root key never cancels a recovery, not even through a plan.
            RootAction::CancelRecovery => return err!(WalletError::RootCannotCancelRecovery),
            RootAction::SetTreasury { treasury } => {
                let settings = settings.as_deref_mut().ok_or(WalletError::SettingsMissing)?;
                require!(*treasury != Pubkey::default(), WalletError::InvalidFee);
                settings.wallet = wallet.key();
                settings.treasury = *treasury;
                emit!(TreasurySet { wallet: wallet.key(), treasury: *treasury });
            }
            RootAction::SetRootDelay { delay } => {
                let root_delay = root_delay.as_deref_mut().ok_or(WalletError::RootDelayMissing)?;
                require!(*delay <= MAX_ROOT_DELAY, WalletError::DelayTooLong);
                require!(*delay >= MIN_ROOT_DELAY, WalletError::DelayTooShort);
                root_delay.wallet = wallet.key();
                root_delay.delay = i64::from(*delay);
                emit!(RootDelaySet { wallet: wallet.key(), delay: *delay });
            }
            RootAction::Transfer { .. } | RootAction::Exit { .. } => return err!(WalletError::TransferAlone),
            // An exit address is proposed only by a signature made in the window (`execute_root_propose_safe`).
            RootAction::Schedule { .. } | RootAction::CancelScheduled { .. } | RootAction::MigrateTo { .. } | RootAction::ProposeSafeAddress { .. }
            | RootAction::CancelMigration => {
                return err!(WalletError::ScheduleAlone)
            }
        }
    }
    // Only the wallet's signers stay in the policy (a removed or recovered-away key leaves it the next time it is
    // written), so it never outgrows MAX_SIGNERS.
    if let Some(policy) = policy {
        let signers: Vec<[u8; 32]> = wallet.signers.iter().map(key_id).collect();
        policy.known_only.retain(|id| signers.contains(id));
    }
    Ok(())
}

/// The root Passkey signed this operation (`rootDigest` at the wallet's nonce, alone or in a multi-network Merkle root)
/// before it expired: the nonce moves on. Returns the nonce it ran at and its digest.
fn verify_root(wallet: &mut Account<Wallet>, instructions: &AccountInfo, args: &RootArgs) -> Result<(u64, [u8; 32])> {
    let (nonce, digest, _) = verify_root_challenge(wallet, instructions, args)?;
    Ok((nonce, digest))
}

/// `verify_root`, also returning the challenge the Passkey signed (the signing window check reads it).
fn verify_root_challenge(wallet: &mut Account<Wallet>, instructions: &AccountInfo, args: &RootArgs) -> Result<(u64, [u8; 32], [u8; 32])> {
    require!(Clock::get()?.unix_timestamp <= args.valid_until as i64, WalletError::OperationExpired);
    let digest = root_digest(&wallet.key(), wallet.root_nonce, args.valid_until, &args.actions)?;
    let challenge = if args.merkle_proof.is_empty() {
        digest
    } else {
        let root = process_proof(&args.merkle_proof, digest);
        keccak::hashv(&[b"\x19Ethereum Signed Message:\n32".as_ref(), root.as_ref()]).to_bytes()
    };
    verify_webauthn(instructions, &wallet.root_x, &wallet.root_y, &challenge, &args.webauthn)?;
    let nonce = wallet.root_nonce;
    wallet.root_nonce = nonce + 1;
    Ok((nonce, digest, challenge))
}

/// `keccak256(borsh(actions))` — what a schedule commits to (the `actionsHash` of `root_digest`).
pub fn actions_hash(actions: &[RootAction]) -> Result<[u8; 32]> {
    let mut encoded = Vec::new();
    actions.to_vec().serialize(&mut encoded)?;
    Ok(keccak::hash(&encoded).to_bytes())
}

/// The hash a `Schedule` / `CancelScheduled` operation is about (the schedule account's seed); zeros for anything else.
pub fn scheduled_hash_of(args: &RootArgs) -> [u8; 32] {
    match args.actions.as_slice() {
        [RootAction::Schedule { actions_hash }] | [RootAction::CancelScheduled { actions_hash }] => *actions_hash,
        _ => [0u8; 32],
    }
}

/// The schedule account's seed of `actions`; zeros if they cannot be encoded (the seeds then match no schedule).
pub fn scheduled_seed(actions: &[RootAction]) -> [u8; 32] {
    actions_hash(actions).unwrap_or([0u8; 32])
}

pub fn key_id(key: &P256Key) -> [u8; 32] {
    keccak::hashv(&[key.x.as_ref(), key.y.as_ref()]).to_bytes()
}

/// The EVM RecoveryModule's challenge for the scope (none — this wallet as module and account); 32-byte words, so
/// `abi.encode` is plain concatenation. No chain id: one approval covers the owner's wallets on every network.
pub fn recovery_challenge(recovery: &Recovery, wallet: &Pubkey, request: &RecoveryRequestArgs) -> [u8; 32] {
    let domain = keccak::hash(b"Welsent.Recovery.v1").to_bytes();
    let scoped = recovery.scope_account != [0u8; 32];
    let module = if scoped { recovery.scope_module } else { wallet.to_bytes() };
    let account = if scoped { recovery.scope_account } else { wallet.to_bytes() };
    keccak::hashv(&[
        &domain, &module, &account, &request.request_id, &request.new_x, &request.new_y, &request.authenticator_id_hash,
        &word(request.valid_until as u128),
    ]).to_bytes()
}

/// The scope's module and account (none — the wallet as both): whose EVM RecoveryModule challenges the keys sign.
fn scope_of(recovery: &Recovery, wallet: &Pubkey) -> ([u8; 32], [u8; 32]) {
    let scoped = recovery.scope_account != [0u8; 32];
    (if scoped { recovery.scope_module } else { wallet.to_bytes() }, if scoped { recovery.scope_account } else { wallet.to_bytes() })
}

/// The EVM RecoveryModule's cancel challenge for the scope (any network).
pub fn cancel_challenge(recovery: &Recovery, wallet: &Pubkey, request: &CancelArgs) -> [u8; 32] {
    let domain = keccak::hash(b"Welsent.RecoveryCancel.v1").to_bytes();
    let (module, account) = scope_of(recovery, wallet);
    keccak::hashv(&[&domain, &module, &account, &request.request_id, &word(request.valid_until as u128)]).to_bytes()
}

/// The EVM RecoveryModule's resolve challenge for the scope (any network).
pub fn resolve_challenge(recovery: &Recovery, wallet: &Pubkey, request: &ResolveArgs) -> [u8; 32] {
    let domain = keccak::hash(b"Welsent.RecoveryResolve.v1").to_bytes();
    let (module, account) = scope_of(recovery, wallet);
    keccak::hashv(&[
        &domain, &module, &account, &request.request_id, &request.new_x, &request.new_y, &request.authenticator_id_hash,
        &word(request.threshold as u128), &request.keys_hash, &word(request.valid_until as u128),
    ]).to_bytes()
}

/// `keccak256(abi.encode(bytes32[2][] keys))` — the EVM module's `keysHash` of new recovery keys.
pub fn abi_keys_hash(keys: &[P256Key]) -> [u8; 32] {
    let mut encoded = Vec::with_capacity(64 + keys.len() * 64);
    encoded.extend_from_slice(&word(32));
    encoded.extend_from_slice(&word(keys.len() as u128));
    for key in keys {
        encoded.extend_from_slice(&key.x);
        encoded.extend_from_slice(&key.y);
    }
    keccak::hash(&encoded).to_bytes()
}

/// The resolve approvals account's seed: `keccak256` of every field of the request.
pub fn resolve_request_hash(request: &ResolveArgs) -> [u8; 32] {
    keccak::hashv(&[
        &request.request_id, &request.new_x, &request.new_y, &request.authenticator_id_hash, &word(request.threshold as u128), &request.keys_hash,
        &word(request.valid_until as u128),
    ]).to_bytes()
}

/// The approvals account's seed: `keccak256(requestId ‖ newX ‖ newY ‖ authenticatorIdHash ‖ validUntil)` — one account
/// per exact request, so approvals of different requests under one id never mix.
pub fn recovery_request_hash(request: &RecoveryRequestArgs) -> [u8; 32] {
    keccak::hashv(&[&request.request_id, &request.new_x, &request.new_y, &request.authenticator_id_hash, &word(request.valid_until as u128)]).to_bytes()
}

/// The seed of a wallet made with a `backup` key (`create_wallet_v2`):
/// `keccak256(index ‖ executor ‖ backup ‖ treasury ‖ x ‖ y)`.
pub fn wallet_seed_v2(index: &[u8; 32], executor: &Pubkey, backup: &Pubkey, treasury: &Pubkey, x: &[u8; 32], y: &[u8; 32]) -> [u8; 32] {
    keccak::hashv(&[index.as_ref(), executor.as_ref(), backup.as_ref(), treasury.as_ref(), x.as_ref(), y.as_ref()]).to_bytes()
}

/// The wallet's `backup` key from its `executors` account — the linked executor registry (default — none, or no
/// account).
fn backup_of(executors: &AccountInfo) -> Result<Pubkey> {
    if executors.owner != &crate::ID || executors.data_is_empty() {
        return Ok(Pubkey::default());
    }
    Ok(Executors::try_deserialize(&mut &executors.data.borrow()[..])?.backup)
}

/// The wallet PDA's seed: `keccak256(index ‖ executor ‖ treasury ‖ x ‖ y)` (the address commits to all of them).
pub fn wallet_seed(index: &[u8; 32], executor: &Pubkey, treasury: &Pubkey, x: &[u8; 32], y: &[u8; 32]) -> [u8; 32] {
    keccak::hashv(&[index.as_ref(), executor.as_ref(), treasury.as_ref(), x.as_ref(), y.as_ref()]).to_bytes()
}

/// The Memo program (SPL Memo v2): what exchanges read a deposit's memo from.
pub const MEMO_PROGRAM_ID: Pubkey = pubkey!("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
/// A memo is at most this many bytes (an exchange's deposit tag or comment).
pub const MAX_MEMO: usize = 120;

/// The leaf of an item signed with a memo: `keccak256(MEMO_TAG ‖ leaf ‖ keccak256(memo))` — 96 bytes, so it is never a
/// Merkle node (keccak256 of two 32-byte words) and an item cannot be paid once with and once without its memo
/// (audit/INTERNAL_REVIEW.md R3-6).
pub fn memo_leaf(leaf: [u8; 32], memo: &[u8]) -> [u8; 32] {
    keccak::hashv(&[&MEMO_TAG, &leaf, &keccak::hash(memo).to_bytes()]).to_bytes()
}

/// `keccak256("Welsent.MandateItemMemo.v1")`: the memo leaf's domain (signing/src/memo.ts).
pub const MEMO_TAG: [u8; 32] = [
    0xfc, 0x39, 0x16, 0xcd, 0x03, 0x38, 0x85, 0xd7, 0x37, 0x0f, 0x5c, 0xec, 0x70, 0x00, 0x67, 0x8a,
    0xb8, 0xa3, 0x15, 0xfe, 0x2d, 0xde, 0xeb, 0x40, 0x62, 0xe2, 0x67, 0x13, 0xb7, 0x40, 0xe4, 0x8f,
];

/// The transaction carries a Memo program instruction of exactly `memo` (the instructions sysvar: the last account).
fn require_memo_instruction(remaining: &[AccountInfo], memo: &[u8]) -> Result<()> {
    require!(!memo.is_empty() && memo.len() <= MAX_MEMO, WalletError::InvalidMemo);
    let instructions = remaining.last().ok_or(WalletError::MemoMissing)?;
    require_keys_eq!(instructions.key(), instructions_sysvar::ID, WalletError::MemoMissing);
    let mut index = 0usize;
    while let Ok(instruction) = instructions_sysvar::load_instruction_at_checked(index, instructions) {
        if instruction.program_id == MEMO_PROGRAM_ID && instruction.data.as_slice() == memo {
            return Ok(());
        }
        index += 1;
    }
    err!(WalletError::MemoMissing)
}

/// One token item: the leaf (with the memo when it was signed with one), the checks, the transfers.
fn token_mandate(ctx: Context<ExecuteTokenMandate>, args: MandateArgs, memo: Option<Vec<u8>>) -> Result<()> {
    let wallet = &ctx.accounts.wallet;
    require!(is_executor(wallet, &ctx.accounts.executors, &ctx.accounts.executor.key())?, WalletError::OnlyExecutor);
    require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending); // payouts stop meanwhile
    require_keys_eq!(ctx.accounts.recipient.key(), args.recipient, WalletError::RecipientMismatch);
    require_keys_eq!(ctx.accounts.fee_recipient.key(), args.fee_recipient, WalletError::RecipientMismatch);
    let base = item_leaf(&wallet.key(), &ctx.accounts.mint.key(), &args);
    let leaf = memo.as_deref().map_or(base, |memo| memo_leaf(base, memo));
    verify_item(wallet, &ctx.accounts.mandate, leaf, &args)?;
    let restricted = is_known_only(&ctx.accounts.signer_policy, &ctx.accounts.mandate.signer)?;
    let mint_info = ctx.accounts.mint.to_account_info();
    require_keys_eq!(*mint_info.owner, ctx.accounts.token_program.key(), WalletError::TokenAccountsMissing);
    require_plain_mint(&mint_info)?;
    let (allowances, decimals) = (ctx.accounts.allowances.to_account_info(), ctx.accounts.mint.decimals);
    let allowance_of = || fee_allowance(&allowances, &mint_info.key(), decimals);
    check_recipient_and_fee(wallet, &ctx.accounts.mandate, &ctx.accounts.settings, &mut ctx.accounts.known, restricted, &args, allowance_of)?;

    // Only a leg that moves tokens gets its account (an item of amount 0 only adds its recipient — no rent for an
    // account it would never use; a fee of 0 opens none for the treasury either).
    for (owner, ata, amount) in [
        (&ctx.accounts.recipient, &ctx.accounts.recipient_token, args.amount), (&ctx.accounts.fee_recipient, &ctx.accounts.fee_token, args.fee_amount),
    ] {
        if amount > 0 && ata.data_is_empty() {
            associated_token::create_idempotent(CpiContext::new(ctx.accounts.associated_token_program.key(), associated_token::Create {
                payer: ctx.accounts.executor.to_account_info(),
                associated_token: ata.to_account_info(),
                authority: owner.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                system_program: ctx.accounts.system_program.to_account_info(),
                token_program: ctx.accounts.token_program.to_account_info(),
            }))?;
        }
    }
    let program = ctx.accounts.token_program.key();
    require_keys_eq!(ctx.accounts.recipient_token.key(), associated_token::get_associated_token_address_with_program_id(&args.recipient, &ctx.accounts.mint.key(), &program), WalletError::RecipientMismatch);
    require_keys_eq!(ctx.accounts.fee_token.key(), associated_token::get_associated_token_address_with_program_id(&args.fee_recipient, &ctx.accounts.mint.key(), &program), WalletError::RecipientMismatch);

    let wallet_key = wallet.key();
    let seeds: &[&[u8]] = &[b"vault", wallet_key.as_ref(), &[wallet.vault_bump]];
    let decimals = ctx.accounts.mint.decimals;
    for (to, amount) in [(&ctx.accounts.recipient_token, args.amount), (&ctx.accounts.fee_token, args.fee_amount)] {
        if amount == 0 { continue; }
        transfer_checked(
            &ctx.accounts.token_program.to_account_info(), &ctx.accounts.vault_token.to_account_info(), &ctx.accounts.mint.to_account_info(),
            &to.to_account_info(), &ctx.accounts.vault.to_account_info(), &[], amount, decimals, seeds,
        )?;
    }
    emit!(MandateItemUsed { wallet: wallet_key, leaf, item_id: args.item_id });
    Ok(())
}

/// One SOL item: the leaf (with the memo when it was signed with one), the checks, the transfers.
fn sol_mandate(ctx: Context<ExecuteSolMandate>, args: MandateArgs, memo: Option<Vec<u8>>) -> Result<()> {
    let wallet = &ctx.accounts.wallet;
    require!(is_executor(wallet, &ctx.accounts.executors, &ctx.accounts.executor.key())?, WalletError::OnlyExecutor);
    require!(!recovery_pending(&ctx.accounts.recovery)?, WalletError::RecoveryPending); // payouts stop meanwhile
    require_keys_eq!(ctx.accounts.recipient.key(), args.recipient, WalletError::RecipientMismatch);
    require_keys_eq!(ctx.accounts.fee_recipient.key(), args.fee_recipient, WalletError::RecipientMismatch);
    let base = item_leaf(&wallet.key(), &Pubkey::default(), &args);
    let leaf = memo.as_deref().map_or(base, |memo| memo_leaf(base, memo));
    verify_item(wallet, &ctx.accounts.mandate, leaf, &args)?;
    let restricted = is_known_only(&ctx.accounts.signer_policy, &ctx.accounts.mandate.signer)?;
    let allowances = ctx.accounts.allowances.to_account_info();
    let allowance_of = || fee_allowance(&allowances, &Pubkey::default(), 9);
    check_recipient_and_fee(wallet, &ctx.accounts.mandate, &ctx.accounts.settings, &mut ctx.accounts.known, restricted, &args, allowance_of)?;
    let wallet_key = wallet.key();
    let seeds: &[&[u8]] = &[b"vault", wallet_key.as_ref(), &[wallet.vault_bump]];
    for (to, amount) in [(&ctx.accounts.recipient, args.amount), (&ctx.accounts.fee_recipient, args.fee_amount)] {
        if amount == 0 { continue; }
        system_program::transfer(CpiContext::new_with_signer(ctx.accounts.system_program.key(), system_program::Transfer {
            from: ctx.accounts.vault.to_account_info(),
            to: to.to_account_info(),
        }, &[seeds]), amount)?;
    }
    emit!(MandateItemUsed { wallet: wallet_key, leaf, item_id: args.item_id });
    Ok(())
}

/// Mandate item leaf (Solana form; 32-byte words, so `abi.encode` is plain concatenation).
pub fn item_leaf(wallet: &Pubkey, mint: &Pubkey, args: &MandateArgs) -> [u8; 32] {
    let typehash = keccak::hash(b"SolanaMandateItem(uint256 chainId,bytes32 program,bytes32 wallet,bytes32 mint,bytes32 recipient,uint256 amount,bytes32 feeRecipient,uint256 feeAmount,uint48 validUntil,bytes32 itemId)").to_bytes();
    keccak::hashv(&[
        &typehash, &word(CHAIN_ID as u128), crate::ID.as_ref(), wallet.as_ref(), mint.as_ref(), args.recipient.as_ref(),
        &word(args.amount as u128), args.fee_recipient.as_ref(), &word(args.fee_amount as u128), &word(args.valid_until as u128), &args.item_id,
    ]).to_bytes()
}

/// `keccak256(abi.encode(ROOT_TYPEHASH, chainId, program, wallet, nonce, validUntil, keccak256(borsh(actions))))`.
pub fn root_digest(wallet: &Pubkey, nonce: u64, valid_until: u64, actions: &[RootAction]) -> Result<[u8; 32]> {
    let typehash = keccak::hash(b"SolanaRootOperation(uint256 chainId,bytes32 program,bytes32 wallet,uint256 nonce,uint48 validUntil,bytes32 actionsHash)").to_bytes();
    let mut encoded = Vec::new();
    actions.to_vec().serialize(&mut encoded)?;
    let actions_hash = keccak::hash(&encoded).to_bytes();
    Ok(keccak::hashv(&[&typehash, &word(CHAIN_ID as u128), crate::ID.as_ref(), wallet.as_ref(), &word(nonce as u128), &word(valid_until as u128), &actions_hash]).to_bytes())
}

fn word(value: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&value.to_be_bytes());
    out
}

/// The sorted-pair Merkle root of `leaf` with `proof` (the EVM contracts' `_processProof`).
pub fn process_proof(proof: &[[u8; 32]], leaf: [u8; 32]) -> [u8; 32] {
    proof.iter().fold(leaf, |hash, sibling| {
        if hash <= *sibling { keccak::hashv(&[&hash, sibling]).to_bytes() } else { keccak::hashv(&[sibling, &hash]).to_bytes() }
    })
}

/// The item is in a registered mandate of this wallet, not expired, and its signer still signs for the wallet.
fn verify_item(wallet: &Account<Wallet>, mandate: &Account<Mandate>, leaf: [u8; 32], args: &MandateArgs) -> Result<()> {
    require!(Clock::get()?.unix_timestamp <= args.valid_until as i64, WalletError::MandateExpired);
    require_keys_eq!(mandate.wallet, wallet.key(), WalletError::MandateMismatch);
    require!(process_proof(&args.proof, leaf) == mandate.root, WalletError::MandateMismatch);
    require!(wallet.signers.iter().any(|key| key.x == mandate.signer.x && key.y == mandate.signer.y), WalletError::UnknownSigner);
    Ok(())
}

/// The item's recipient and fee leg (audit/INTERNAL_REVIEW.md X-1): a recipient never paid only from a mandate signed
/// in the signing window and not by a known-only signer — then known; an item of amount 0 only for an unknown
/// recipient; the fee leg only to the treasury, at most a twentieth of the item plus the token's allowance
/// (`allowance_of`, read only for a fee above the twentieth).
fn check_recipient_and_fee(
    wallet: &Account<Wallet>, mandate: &Account<Mandate>, settings: &Account<Settings>, known: &mut Account<KnownRecipient>, restricted: bool,
    args: &MandateArgs, allowance_of: impl FnOnce() -> Result<u64>,
) -> Result<()> {
    if args.fee_amount > 0 {
        require!(settings.treasury != Pubkey::default() && args.fee_recipient == settings.treasury, WalletError::InvalidFee);
        let share = args.amount / FEE_CAP_DIVISOR;
        require!(args.fee_amount <= share || args.fee_amount - share <= allowance_of()?, WalletError::InvalidFee);
    }
    // An item of amount 0 adds its recipient without a transfer — only one the wallet does not know.
    require!(args.amount > 0 || !known.known, WalletError::AlreadyKnown);
    if !known.known {
        require!(!restricted, WalletError::KnownRecipientsOnly);
        require!(mandate.in_window, WalletError::NotSignedInSigningWindow);
        known.known = true;
        emit!(RecipientKnown { wallet: wallet.key(), recipient: args.recipient });
    }
    Ok(())
}

/// Whether the mandate's signer is a known-only signer of the wallet: its key id is in the wallet's signer policy
/// (`["signer-policy", wallet]`, seeds checked by the instruction). No account there (never written: only this program
/// creates it) — no such signer.
fn is_known_only(policy: &AccountInfo, signer: &P256Key) -> Result<bool> {
    if policy.owner != &crate::ID || policy.data_is_empty() {
        return Ok(false);
    }
    let policy = SignerPolicy::try_deserialize(&mut &policy.data.borrow()[..])?;
    Ok(policy.known_only.contains(&key_id(signer)))
}

/// Whether `client_data_json` was written by the signing window: right after `"challenge":"<challenge>"` comes
/// `,"origin":"<one of SIGNING_ORIGINS>"`, then `}` or `,"crossOrigin":false` (never a window framed in another page).
pub fn signed_in_window(client: &[u8], challenge: &[u8; 32]) -> bool {
    let mut needle = br#""challenge":""#.to_vec();
    needle.extend_from_slice(&base64url(challenge));
    needle.push(b'"');
    let Some(start) = client.windows(needle.len()).position(|window| window == needle.as_slice()) else { return false };
    let rest = &client[start + needle.len()..];
    SIGNING_ORIGINS.iter().any(|origin| {
        let mut field = br#","origin":""#.to_vec();
        field.extend_from_slice(origin);
        field.push(b'"');
        rest.starts_with(&field) && {
            let after = &rest[field.len()..];
            after.starts_with(b"}") || after.starts_with(br#","crossOrigin":false"#)
        }
    })
}

/// The secp256r1 instruction right before this one verified (x, y) over `authenticatorData ‖ SHA-256(clientDataJSON)`
/// — all data inside that instruction — and the WebAuthn assertion is a `webauthn.get` of `challenge` with user
/// presence and verification.
pub fn verify_webauthn(instructions: &AccountInfo, x: &[u8; 32], y: &[u8; 32], challenge: &[u8; 32], webauthn: &WebAuthnAssertion) -> Result<()> {
    let current = instructions_sysvar::load_current_index_checked(instructions)?;
    require!(current > 0, WalletError::SignatureMissing);
    let verify = instructions_sysvar::load_instruction_at_checked(current as usize - 1, instructions)?;
    require_keys_eq!(verify.program_id, SECP256R1_PROGRAM, WalletError::SignatureMissing);
    let data = &verify.data;
    require!(data.len() >= 16 && data[0] == 1, WalletError::SignatureMissing);
    let field = |index: usize| u16::from_le_bytes([data[2 + index * 2], data[3 + index * 2]]) as usize;
    let (signature_offset, signature_ix, key_offset, key_ix, message_offset, message_size, message_ix) =
        (field(0), field(1), field(2), field(3), field(4), field(5), field(6));
    require!(signature_ix == 0xffff && key_ix == 0xffff && message_ix == 0xffff, WalletError::SignatureMissing);
    require!(signature_offset + 64 <= data.len() && key_offset + 33 <= data.len() && message_offset + message_size <= data.len(), WalletError::SignatureMissing);
    // The precompile accepts only low-S signatures; any other S was normalized off-chain (the same signature).
    require!(data[signature_offset + 32..signature_offset + 64] <= P256_N_HALF[..], WalletError::SignatureMissing);
    let mut compressed = [0u8; 33];
    compressed[0] = if y[31] & 1 == 1 { 3 } else { 2 };
    compressed[1..].copy_from_slice(x);
    require!(data[key_offset..key_offset + 33] == compressed, WalletError::InvalidSignature);
    let client_hash = sha256(&webauthn.client_data_json).to_bytes();
    let message = &data[message_offset..message_offset + message_size];
    let auth = &webauthn.authenticator_data;
    require!(message.len() == auth.len() + 32 && message[..auth.len()] == auth[..] && message[auth.len()..] == client_hash, WalletError::InvalidSignature);
    // authenticatorData: rpIdHash (32) ‖ flags ‖ signCount; UP (0x01) and UV (0x04) required, as the EVM verifier does.
    require!(auth.len() >= 37 && auth[32] & 0x05 == 0x05, WalletError::InvalidSignature);
    let client = &webauthn.client_data_json;
    require!(contains(client, br#""type":"webauthn.get""#), WalletError::InvalidSignature);
    let mut expected = br#""challenge":""#.to_vec();
    expected.extend_from_slice(&base64url(challenge));
    expected.push(b'"');
    require!(contains(client, &expected), WalletError::InvalidSignature);
    Ok(())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// base64url without padding (32 bytes → 43 characters), as browsers put the challenge in clientDataJSON.
fn base64url(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity((bytes.len() * 4 + 2) / 3);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        let take = chunk.len() + 1;
        for i in 0..take { out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]); }
    }
    out
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct WebAuthnAssertion {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct MandateArgs {
    pub recipient: Pubkey,
    pub amount: u64,
    pub fee_recipient: Pubkey,
    pub fee_amount: u64,
    pub valid_until: u64,
    pub item_id: [u8; 32],
    pub proof: Vec<[u8; 32]>,
}

/// Variants only append: the borsh encoding of the earlier ones (and so their digests) never changes.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub enum RootAction {
    AddSigner { x: [u8; 32], y: [u8; 32] },
    RemoveSigner { x: [u8; 32], y: [u8; 32] },
    SetRootKey { x: [u8; 32], y: [u8; 32] },
    SetExecutor { executor: Pubkey },
    /// The recovery keys and their approvals' scope (EVM addresses as 32-byte words; zeros — none).
    SetRecoveryKeys { threshold: u8, keys: Vec<P256Key>, scope_module: [u8; 32], scope_account: [u8; 32] },
    RemoveRecoveryKeys,
    CancelRecovery,
    /// Scheduled, run alone by `execute_scheduled_transfer`: `amount` of `mint` (the default pubkey — SOL) from the vault
    /// to `to` (for a token, to the associated token account of `to`).
    Transfer { mint: Pubkey, to: Pubkey, amount: u64 },
    /// (`execute_root_schedule` only, alone): the actions with this `keccak256(borsh(actions))` may run the owner's
    /// delay later.
    Schedule { actions_hash: [u8; 32] },
    /// (`execute_root_cancel_scheduled` only, alone): the owner stops a scheduled operation.
    CancelScheduled { actions_hash: [u8; 32] },
    /// Where the fee legs go (the wallet's `settings`); scheduled, run by `execute_scheduled`.
    SetTreasury { treasury: Pubkey },
    /// A signer that pays only recipients the wallet has paid (a company's server key); scheduled, run by
    /// `execute_scheduled`.
    AddKnownOnlySigner { x: [u8; 32], y: [u8; 32] },
    /// The owner's root delay in seconds (`MIN_ROOT_DELAY` to 72 hours): raised at once (`execute_root_set_delay`),
    /// any value scheduled.
    SetRootDelay { delay: u32 },
    /// A move to an approved newer program (`execute_root_migrate` only, alone; it runs the owner's delay later).
    MigrateTo { program: Pubkey },
    /// (`execute_root_propose_safe` only, alone, signed in the signing window): the emergency exit address.
    ProposeSafeAddress { safe: Pubkey },
    /// (`exit_to_safe` only, alone, at once): `amount` of `mint` (the default pubkey — SOL) to the exit address.
    Exit { mint: Pubkey, amount: u64 },
    /// Refused wherever it appears (`ExecutorByAdmins`): the executor comes from the executor registry.
    SetBackupExecutor { backup: Pubkey },
    /// (`execute_root_cancel_migration` only, alone, at once): the owner stops an approved move before it runs.
    CancelMigration,
}

/// The recovery keys cancel the pending recovery `request_id`.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct CancelArgs {
    pub request_id: [u8; 32],
    pub valid_until: u64,
}

/// What the root key and the recovery keys decide together (zero `new_x`/`new_y` — the root key stays; zero
/// `threshold` — the recovery keys stay, else `keys_hash` = keccak256(abi.encode(keys))).
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct ResolveArgs {
    pub request_id: [u8; 32],
    pub new_x: [u8; 32],
    pub new_y: [u8; 32],
    pub authenticator_id_hash: [u8; 32],
    pub threshold: u8,
    pub keys_hash: [u8; 32],
    pub valid_until: u64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct RecoveryRequestArgs {
    pub request_id: [u8; 32],
    pub new_x: [u8; 32],
    pub new_y: [u8; 32],
    pub authenticator_id_hash: [u8; 32],
    pub valid_until: u64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct PendingRecovery {
    pub request_id: [u8; 32],
    pub new_x: [u8; 32],
    pub new_y: [u8; 32],
    pub ready_at: i64,
}

/// A wallet's recovery keys, their scope and a pending recovery (`["recovery", wallet]`).
#[account]
#[derive(InitSpace)]
pub struct Recovery {
    pub wallet: Pubkey,
    pub threshold: u8,
    #[max_len(MAX_RECOVERY_KEYS)]
    pub keys: Vec<P256Key>,
    pub scope_module: [u8; 32],
    pub scope_account: [u8; 32],
    /// Bumped by every key change: approvals of earlier keys no longer count.
    pub epoch: u64,
    pub pending: Option<PendingRecovery>,
}

/// The approvals collected for one exact request (`["recovery-approvals", wallet, recovery_request_hash]`), closed
/// when it starts.
#[account]
#[derive(InitSpace)]
pub struct RecoveryApprovals {
    pub challenge: [u8; 32],
    pub epoch: u64,
    #[max_len(MAX_RECOVERY_KEYS)]
    pub keys: Vec<[u8; 32]>,
}

/// A request that started a recovery (its existence is the mark: each request once).
#[account]
#[derive(InitSpace)]
pub struct UsedRecoveryRequest {}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct RootArgs {
    pub actions: Vec<RootAction>,
    pub valid_until: u64,
    pub merkle_proof: Vec<[u8; 32]>,
    pub webauthn: WebAuthnAssertion,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct P256Key {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

#[account]
#[derive(InitSpace)]
pub struct Wallet {
    pub bump: u8,
    pub vault_bump: u8,
    pub index: [u8; 32],
    pub executor: Pubkey,
    pub root_x: [u8; 32],
    pub root_y: [u8; 32],
    pub root_nonce: u64,
    #[max_len(MAX_SIGNERS)]
    pub signers: Vec<P256Key>,
}

/// A registered mandate root of a wallet and the Passkey that signed it.
#[account]
#[derive(InitSpace)]
pub struct Mandate {
    pub wallet: Pubkey,
    pub root: [u8; 32],
    pub signer: P256Key,
    /// Signed in the signing window: may pay recipients the wallet has never paid.
    pub in_window: bool,
}

/// The wallet's settings (`["settings", wallet]`): where its fee legs go.
#[account]
#[derive(InitSpace)]
pub struct Settings {
    pub wallet: Pubkey,
    pub treasury: Pubkey,
}

/// The wallet's known-only signers (`["signer-policy", wallet]`, key ids): they pay recipients the wallet has paid only.
#[account]
#[derive(InitSpace)]
pub struct SignerPolicy {
    pub wallet: Pubkey,
    #[max_len(MAX_SIGNERS)]
    pub known_only: Vec<[u8; 32]>,
}

/// A recipient the wallet has paid (`["known", wallet, recipient]`): no signing window needed for it any more.
#[account]
#[derive(InitSpace)]
pub struct KnownRecipient {
    pub known: bool,
}

/// A root operation scheduled by the root key (`["scheduled", wallet, actions_hash]`): it runs from `ready_at` while that
/// key is still the wallet's root key; closed when it runs or is cancelled.
#[account]
#[derive(InitSpace)]
pub struct Scheduled {
    pub wallet: Pubkey,
    pub root_x: [u8; 32],
    pub root_y: [u8; 32],
    pub ready_at: i64,
    /// The wallet's guard epoch it was scheduled in (a recovery's start or a resolve voids it).
    pub epoch: u64,
}

/// An executor registry (`["executor-registry", id]`): its owner (the reserve when the admin keys are lost), the
/// executor of its wallets, the admins' Passkeys, the next signed action's nonce, an announced admin list.
#[account]
#[derive(InitSpace)]
pub struct ExecutorRegistry {
    pub id: u8,
    pub owner: Pubkey,
    pub executor: Pubkey,
    #[max_len(8)]
    pub admins: Vec<P256Key>,
    pub nonce: u64,
    pub pending_hash: [u8; 32],
    pub pending_ready_at: i64,
    /// The announced list is the owner's: only the owner cancels or replaces it (R3-7). Last, so an account written
    /// before it reads `false` from its zeroed spare space.
    pub pending_by_owner: bool,
}

/// A registry admin's signature of one action: the key, the deadline (unix seconds), the assertion.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct AdminSignature {
    pub key: P256Key,
    pub valid_until: i64,
    pub webauthn: WebAuthnAssertion,
}

/// The wallet's link to its executor registry (`["executors", wallet]`): `backup` holds the registry's address
/// (`create_wallet_v2`, `sync_executor`); `primary_revoked` is not used (`sync_executor` clears it).

#[account]
#[derive(InitSpace)]
pub struct Executors {
    pub wallet: Pubkey,
    pub backup: Pubkey,
    pub primary_revoked: bool,
}

/// What voids root plans, exit address proposals and moves (`["guard", wallet]`), and the exit address.
#[account]
#[derive(InitSpace)]
pub struct Guard {
    pub wallet: Pubkey,
    pub plans_epoch: u64,
    /// The emergency exit address (default — none).
    pub safe: Pubkey,
    pub proposal: Option<SafeProposal>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct SafeProposal {
    pub safe: Pubkey,
    pub ready_at: i64,
    pub epoch: u64,
}

/// The approvals of one decision of the root and recovery keys (`["recovery-resolve", wallet, hash]`).
#[account]
#[derive(InitSpace)]
pub struct ResolveApprovals {
    pub challenge: [u8; 32],
    pub epoch: u64,
    #[max_len(MAX_RECOVERY_KEYS)]
    pub keys: Vec<[u8; 32]>,
    /// The root key's id when the root key approved (zero — not yet).
    pub root: [u8; 32],
}

/// The version registry (`["registry"]`): the programs a wallet may move to, their owner, its delay and a pending
/// owner.
#[account]
#[derive(InitSpace)]
pub struct Registry {
    pub owner: Pubkey,
    pub delay: i64,
    pub pending_owner: Pubkey,
    pub owner_ready_at: i64,
    #[max_len(MAX_VERSIONS)]
    pub versions: Vec<Version>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct Version {
    pub program: Pubkey,
    pub approved_at: i64,
}

/// The fee cap's allowance per mint (`["allowances"]`): set by the registry's owner after its delay.
#[account]
#[derive(InitSpace)]
pub struct Allowances {
    #[max_len(MAX_ALLOWANCES)]
    pub entries: Vec<Allowance>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct Allowance {
    pub mint: Pubkey,
    pub amount: u64,
    pub proposed: u64,
    /// When `proposed` may take effect (0 — nothing proposed).
    pub ready_at: i64,
}

impl Registry {
    pub fn is_approved(&self, program: &Pubkey) -> Result<bool> {
        let now = Clock::get()?.unix_timestamp;
        Ok(self.versions.iter().any(|version| version.program == *program && now >= version.approved_at))
    }
}

/// The owner pointed the wallet at a newer program (`["migration", wallet]`): where its vault's funds may go.
#[account]
#[derive(InitSpace)]
pub struct Migration {
    pub wallet: Pubkey,
    pub program: Pubkey,
    pub destination: Pubkey,
    /// When the move may run, and the guard epoch it was approved in.
    pub ready_at: i64,
    pub epoch: u64,
    /// The root key that approved it (and that `destination` was derived from): a new root key voids the move (R3-20).
    pub root_x: [u8; 32],
    pub root_y: [u8; 32],
}

/// The owner's root delay (`["root-delay", wallet]`); absent — `SCHEDULE_DELAY`.
#[account]
#[derive(InitSpace)]
pub struct RootDelay {
    pub wallet: Pubkey,
    pub delay: i64,
}

/// A used mandate item (its existence is the mark).
#[account]
#[derive(InitSpace)]
pub struct UsedItem {}

#[derive(Accounts)]
#[instruction(index: [u8; 32], executor: Pubkey, treasury: Pubkey, root_x: [u8; 32], root_y: [u8; 32])]
pub struct CreateWallet<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        init, payer = payer, space = 8 + Wallet::INIT_SPACE,
        seeds = [b"wallet".as_ref(), wallet_seed(&index, &executor, &treasury, &root_x, &root_y).as_ref()], bump,
    )]
    pub wallet: Account<'info, Wallet>,
    #[account(init, payer = payer, space = 8 + Settings::INIT_SPACE, seeds = [b"settings".as_ref(), wallet.key().as_ref()], bump)]
    pub settings: Account<'info, Settings>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(index: [u8; 32], executor: Pubkey, backup: Pubkey, treasury: Pubkey, root_x: [u8; 32], root_y: [u8; 32])]
pub struct CreateWalletV2<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        init, payer = payer, space = 8 + Wallet::INIT_SPACE,
        seeds = [b"wallet".as_ref(), wallet_seed_v2(&index, &executor, &backup, &treasury, &root_x, &root_y).as_ref()], bump,
    )]
    pub wallet: Account<'info, Wallet>,
    #[account(init, payer = payer, space = 8 + Settings::INIT_SPACE, seeds = [b"settings".as_ref(), wallet.key().as_ref()], bump)]
    pub settings: Account<'info, Settings>,
    #[account(init, payer = payer, space = 8 + Executors::INIT_SPACE, seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: Account<'info, Executors>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(id: u8)]
pub struct InitializeExecutorRegistry<'info> {
    /// The program's upgrade authority (checked against its ProgramData), who also pays the registry's rent.
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(init, payer = payer, space = 8 + ExecutorRegistry::INIT_SPACE, seeds = [b"executor-registry".as_ref(), &[id]], bump)]
    pub registry: Account<'info, ExecutorRegistry>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ WalletError::OnlyUpgradeAuthority)]
    pub program: Program<'info, crate::program::WelsentWallet>,
    #[account(constraint = program_data.upgrade_authority_address == Some(payer.key()) @ WalletError::OnlyUpgradeAuthority)]
    pub program_data: Account<'info, ProgramData>,
    pub system_program: Program<'info, System>,
}

/// An admin-signed change of a registry: anyone sends it.
#[derive(Accounts)]
pub struct ExecutorRegistrySigned<'info> {
    pub payer: Signer<'info>,
    #[account(mut, seeds = [b"executor-registry".as_ref(), &[registry.id]], bump)]
    pub registry: Account<'info, ExecutorRegistry>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ExecutorRegistryByOwner<'info> {
    pub owner: Signer<'info>,
    #[account(mut, seeds = [b"executor-registry".as_ref(), &[registry.id]], bump, has_one = owner @ WalletError::RegistryOnlyOwner)]
    pub registry: Account<'info, ExecutorRegistry>,
}

#[derive(Accounts)]
pub struct ExecutorRegistryApply<'info> {
    #[account(mut, seeds = [b"executor-registry".as_ref(), &[registry.id]], bump)]
    pub registry: Account<'info, ExecutorRegistry>,
}

#[derive(Accounts)]
pub struct SyncExecutor<'info> {
    /// Anyone; pays the link's rent the first time (a wallet made without one).
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(init_if_needed, payer = payer, space = 8 + Executors::INIT_SPACE, seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: Account<'info, Executors>,
    #[account(seeds = [b"executor-registry".as_ref(), &[registry.id]], bump)]
    pub registry: Account<'info, ExecutorRegistry>,
    /// The account the wallet's link names now (`executors.backup`; the default key when there is none).
    /// CHECK: only its owner and discriminator are read — a registry of this program refuses a relink.
    #[account(address = executors.backup)]
    pub linked: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CloseUsedItem<'info> {
    #[account(mut)]
    pub executor: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(mut, close = executor)]
    pub used: Account<'info, UsedItem>,
    /// CHECK: the wallet's executors link (may not exist); `is_executor` does not read it.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct CloseMandate<'info> {
    #[account(mut)]
    pub executor: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(mut, close = executor, has_one = wallet)]
    pub mandate: Account<'info, Mandate>,
    /// CHECK: the wallet's executors link (may not exist); `is_executor` does not read it.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(root: [u8; 32])]
pub struct RegisterMandate<'info> {
    #[account(mut)]
    pub executor: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(init, payer = executor, space = 8 + Mandate::INIT_SPACE, seeds = [b"mandate".as_ref(), wallet.key().as_ref(), root.as_ref()], bump)]
    pub mandate: Account<'info, Mandate>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's executors link (may not exist); `is_executor` does not read it.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(args: MandateArgs)]
pub struct ExecuteTokenMandate<'info> {
    #[account(mut)]
    pub executor: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    pub mandate: Account<'info, Mandate>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfers.
    #[account(seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    #[account(
        init, payer = executor, space = 8 + UsedItem::INIT_SPACE,
        seeds = [b"used".as_ref(), wallet.key().as_ref(), item_leaf(&wallet.key(), &mint.key(), &args).as_ref()], bump,
    )]
    pub used: Account<'info, UsedItem>,
    /// A Token or Token-2022 mint (its owner is `token_program`).
    pub mint: InterfaceAccount<'info, Mint>,
    /// CHECK: the vault's associated token account of `mint` (the token program checks the authority and mint).
    #[account(mut, address = associated_token::get_associated_token_address_with_program_id(&vault.key(), &mint.key(), mint.to_account_info().owner))]
    pub vault_token: UncheckedAccount<'info>,
    /// CHECK: the mandate's recipient (owner of the receiving token account); checked against the args.
    pub recipient: UncheckedAccount<'info>,
    /// CHECK: the recipient's associated token account, created if missing; checked by address.
    #[account(mut)]
    pub recipient_token: UncheckedAccount<'info>,
    /// CHECK: the fee recipient (the wallet's treasury); checked against the args.
    pub fee_recipient: UncheckedAccount<'info>,
    /// CHECK: the fee recipient's associated token account, created if missing; checked by address.
    #[account(mut)]
    pub fee_token: UncheckedAccount<'info>,
    #[account(seeds = [b"settings".as_ref(), wallet.key().as_ref()], bump)]
    pub settings: Account<'info, Settings>,
    #[account(init_if_needed, payer = executor, space = 8 + KnownRecipient::INIT_SPACE, seeds = [b"known".as_ref(), wallet.key().as_ref(), args.recipient.as_ref()], bump)]
    pub known: Account<'info, KnownRecipient>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's signer policy, read by `is_known_only` (may not exist); its address is checked by the seeds.
    #[account(seeds = [b"signer-policy".as_ref(), wallet.key().as_ref()], bump)]
    pub signer_policy: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no payout while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
    /// CHECK: the wallet's executors link (may not exist); `is_executor` does not read it.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
    /// CHECK: the fee cap's allowances (may not exist: none); read by `fee_allowance`.
    #[account(seeds = [b"allowances".as_ref()], bump)]
    pub allowances: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(args: MandateArgs)]
pub struct ExecuteSolMandate<'info> {
    #[account(mut)]
    pub executor: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    pub mandate: Account<'info, Mandate>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfers.
    #[account(mut, seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    #[account(
        init, payer = executor, space = 8 + UsedItem::INIT_SPACE,
        seeds = [b"used".as_ref(), wallet.key().as_ref(), item_leaf(&wallet.key(), &Pubkey::default(), &args).as_ref()], bump,
    )]
    pub used: Account<'info, UsedItem>,
    /// CHECK: the mandate's recipient; checked against the args.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    /// CHECK: the fee recipient; checked against the args.
    #[account(mut)]
    pub fee_recipient: UncheckedAccount<'info>,
    #[account(seeds = [b"settings".as_ref(), wallet.key().as_ref()], bump)]
    pub settings: Account<'info, Settings>,
    #[account(init_if_needed, payer = executor, space = 8 + KnownRecipient::INIT_SPACE, seeds = [b"known".as_ref(), wallet.key().as_ref(), args.recipient.as_ref()], bump)]
    pub known: Account<'info, KnownRecipient>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's signer policy, read by `is_known_only` (may not exist); its address is checked by the seeds.
    #[account(seeds = [b"signer-policy".as_ref(), wallet.key().as_ref()], bump)]
    pub signer_policy: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no payout while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
    /// CHECK: the wallet's executors link (may not exist); `is_executor` does not read it.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
    /// CHECK: the fee cap's allowances (may not exist: none); read by `fee_allowance`.
    #[account(seeds = [b"allowances".as_ref()], bump)]
    pub allowances: UncheckedAccount<'info>,
}

/// `forget_known_recipient` — the item's used mark (its leaf with `FORGET_MINT`) and the known account.
#[derive(Accounts)]
#[instruction(args: MandateArgs)]
pub struct ForgetKnownRecipient<'info> {
    #[account(mut)]
    pub executor: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    pub mandate: Account<'info, Mandate>,
    #[account(
        init, payer = executor, space = 8 + UsedItem::INIT_SPACE,
        seeds = [b"used".as_ref(), wallet.key().as_ref(), item_leaf(&wallet.key(), &FORGET_MINT, &args).as_ref()], bump,
    )]
    pub used: Account<'info, UsedItem>,
    /// CHECK: the wallet's known account of the recipient (may not exist: nothing to forget); closed to the executor.
    #[account(mut, seeds = [b"known".as_ref(), wallet.key().as_ref(), args.recipient.as_ref()], bump)]
    pub known: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's executors link (may not exist); `is_executor` does not read it.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no mandate item runs while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ExecuteRoot<'info> {
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ExecuteRootTransfer<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfer.
    #[account(mut, seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    /// CHECK: the transfer's recipient (for a token, owner of the receiving token account); checked against the action.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    /// A token transfer only: the mint, the vault's and the recipient's associated token accounts (checked by address;
    /// the recipient's is created if missing), the token programs.
    pub mint: Option<InterfaceAccount<'info, Mint>>,
    /// CHECK: the vault's associated token account of `mint`.
    #[account(mut)]
    pub vault_token: Option<UncheckedAccount<'info>>,
    /// CHECK: the recipient's associated token account of `mint`.
    #[account(mut)]
    pub recipient_token: Option<UncheckedAccount<'info>>,
    pub token_program: Option<Interface<'info, TokenInterface>>,
    pub associated_token_program: Option<Program<'info, AssociatedToken>>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(args: RootArgs)]
pub struct ExecuteRootSchedule<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(init, payer = payer, space = 8 + Scheduled::INIT_SPACE, seeds = [b"scheduled".as_ref(), wallet.key().as_ref(), scheduled_hash_of(&args).as_ref()], bump)]
    pub scheduled: Account<'info, Scheduled>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's `root-delay` account (seeds checked; absent — `SCHEDULE_DELAY`), read by `root_delay_of`.
    #[account(seeds = [b"root-delay".as_ref(), wallet.key().as_ref()], bump)]
    pub root_delay: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no plan while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
    /// CHECK: the wallet's guard (may not exist): the epoch the plan is made in.
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct RegistryInitialize<'info> {
    /// The program's upgrade authority (checked against its ProgramData), who also pays the registry's rent.
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(init, payer = payer, space = 8 + Registry::INIT_SPACE, seeds = [b"registry".as_ref()], bump)]
    pub registry: Account<'info, Registry>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ WalletError::OnlyUpgradeAuthority)]
    pub program: Program<'info, crate::program::WelsentWallet>,
    #[account(constraint = program_data.upgrade_authority_address == Some(payer.key()) @ WalletError::OnlyUpgradeAuthority)]
    pub program_data: Account<'info, ProgramData>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RegistryAdmin<'info> {
    pub owner: Signer<'info>,
    #[account(mut, seeds = [b"registry".as_ref()], bump, has_one = owner @ WalletError::RegistryOnlyOwner)]
    pub registry: Account<'info, Registry>,
}

#[derive(Accounts)]
pub struct AllowanceAdmin<'info> {
    #[account(mut)]
    pub owner: Signer<'info>,
    #[account(seeds = [b"registry".as_ref()], bump, has_one = owner @ WalletError::RegistryOnlyOwner)]
    pub registry: Account<'info, Registry>,
    #[account(init_if_needed, payer = owner, space = 8 + Allowances::INIT_SPACE, seeds = [b"allowances".as_ref()], bump)]
    pub allowances: Account<'info, Allowances>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AllowanceApply<'info> {
    #[account(mut, seeds = [b"allowances".as_ref()], bump)]
    pub allowances: Account<'info, Allowances>,
}

#[derive(Accounts)]
pub struct RegistryAccept<'info> {
    pub new_owner: Signer<'info>,
    #[account(mut, seeds = [b"registry".as_ref()], bump)]
    pub registry: Account<'info, Registry>,
}

#[derive(Accounts)]
#[instruction(args: RootArgs)]
pub struct ExecuteRootMigrate<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(seeds = [b"settings".as_ref(), wallet.key().as_ref()], bump)]
    pub settings: Account<'info, Settings>,
    #[account(seeds = [b"registry".as_ref()], bump)]
    pub registry: Account<'info, Registry>,
    #[account(init_if_needed, payer = payer, space = 8 + Migration::INIT_SPACE, seeds = [b"migration".as_ref(), wallet.key().as_ref()], bump)]
    pub migration: Account<'info, Migration>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's `root-delay` account (absent — the default): the move waits it.
    #[account(seeds = [b"root-delay".as_ref(), wallet.key().as_ref()], bump)]
    pub root_delay: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no move while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
    /// CHECK: the wallet's guard (may not exist): the epoch the move is approved in.
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: UncheckedAccount<'info>,
    /// CHECK: the wallet's executors (may not exist): a `backup` key is in the new wallet's seed too.
    #[account(seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct MigrateSol<'info> {
    pub wallet: Account<'info, Wallet>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfer.
    #[account(mut, seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    #[account(seeds = [b"migration".as_ref(), wallet.key().as_ref()], bump)]
    pub migration: Account<'info, Migration>,
    #[account(seeds = [b"registry".as_ref()], bump)]
    pub registry: Account<'info, Registry>,
    /// CHECK: the new wallet's vault, as the owner's move recorded it.
    #[account(mut, address = migration.destination @ WalletError::RecipientMismatch)]
    pub destination: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's guard (may not exist): a recovery since the move voids it.
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no move while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct MigrateToken<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfer.
    #[account(seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    #[account(seeds = [b"migration".as_ref(), wallet.key().as_ref()], bump)]
    pub migration: Account<'info, Migration>,
    #[account(seeds = [b"registry".as_ref()], bump)]
    pub registry: Account<'info, Registry>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = vault, associated_token::token_program = token_program)]
    pub vault_token: InterfaceAccount<'info, TokenAccount>,
    /// CHECK: the new wallet's vault, as the owner's move recorded it.
    #[account(address = migration.destination @ WalletError::RecipientMismatch)]
    pub destination: UncheckedAccount<'info>,
    /// CHECK: its associated token account of `mint`, opened if missing; checked by address.
    #[account(mut)]
    pub destination_token: UncheckedAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's guard (may not exist): a recovery since the move voids it.
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no move while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(args: RootArgs)]
pub struct ExecuteRootSetDelay<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(init_if_needed, payer = payer, space = 8 + RootDelay::INIT_SPACE, seeds = [b"root-delay".as_ref(), wallet.key().as_ref()], bump)]
    pub root_delay: Account<'info, RootDelay>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's recovery account (may not exist): no change while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(args: RootArgs)]
pub struct ExecuteRootCancelScheduled<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(mut, close = payer, seeds = [b"scheduled".as_ref(), wallet.key().as_ref(), scheduled_hash_of(&args).as_ref()], bump)]
    pub scheduled: Account<'info, Scheduled>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ExecuteRootCancelMigration<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(mut, close = payer, seeds = [b"migration".as_ref(), wallet.key().as_ref()], bump)]
    pub migration: Account<'info, Migration>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(actions: Vec<RootAction>)]
pub struct ExecuteScheduled<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(init_if_needed, payer = payer, space = 8 + Recovery::INIT_SPACE, seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(mut, close = payer, seeds = [b"scheduled".as_ref(), wallet.key().as_ref(), scheduled_seed(&actions).as_ref()], bump)]
    pub scheduled: Account<'info, Scheduled>,
    /// The wallet's settings (`SetTreasury`), created on first use; the payer pays its rent.
    #[account(init_if_needed, payer = payer, space = 8 + Settings::INIT_SPACE, seeds = [b"settings".as_ref(), wallet.key().as_ref()], bump)]
    pub settings: Account<'info, Settings>,
    pub system_program: Program<'info, System>,
    /// The wallet's known-only signers (`AddSigner`, `AddKnownOnlySigner`), created on first use; the payer pays its rent.
    #[account(init_if_needed, payer = payer, space = 8 + SignerPolicy::INIT_SPACE, seeds = [b"signer-policy".as_ref(), wallet.key().as_ref()], bump)]
    pub signer_policy: Account<'info, SignerPolicy>,
    /// The owner's root delay (`SetRootDelay`), created on first use; the payer pays its rent.
    #[account(init_if_needed, payer = payer, space = 8 + RootDelay::INIT_SPACE, seeds = [b"root-delay".as_ref(), wallet.key().as_ref()], bump)]
    pub root_delay: Account<'info, RootDelay>,
    /// CHECK: the wallet's guard (may not exist): a recovery since the plan voids it.
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: UncheckedAccount<'info>,
    /// The wallet's executors link, created on first use (the payer pays its rent); the actions do not change it
    /// (`SetExecutor` / `SetBackupExecutor` are refused).
    #[account(init_if_needed, payer = payer, space = 8 + Executors::INIT_SPACE, seeds = [b"executors".as_ref(), wallet.key().as_ref()], bump)]
    pub executors: Account<'info, Executors>,
}

#[derive(Accounts)]
#[instruction(actions: Vec<RootAction>)]
pub struct ExecuteScheduledTransfer<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfer.
    #[account(mut, seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    /// CHECK: the transfer's recipient (for a token, owner of the receiving token account); checked against the action.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    /// A token transfer only: the mint, the vault's and the recipient's associated token accounts (checked by address;
    /// the recipient's is created if missing), the token programs.
    pub mint: Option<InterfaceAccount<'info, Mint>>,
    /// CHECK: the vault's associated token account of `mint`.
    #[account(mut)]
    pub vault_token: Option<UncheckedAccount<'info>>,
    /// CHECK: the recipient's associated token account of `mint`.
    #[account(mut)]
    pub recipient_token: Option<UncheckedAccount<'info>>,
    pub token_program: Option<Interface<'info, TokenInterface>>,
    pub associated_token_program: Option<Program<'info, AssociatedToken>>,
    #[account(mut, close = payer, seeds = [b"scheduled".as_ref(), wallet.key().as_ref(), scheduled_seed(&actions).as_ref()], bump)]
    pub scheduled: Account<'info, Scheduled>,
    pub system_program: Program<'info, System>,
    /// CHECK: the wallet's guard (may not exist): a recovery since the plan voids it.
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no plan runs while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ExecuteRootV2<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(init_if_needed, payer = payer, space = 8 + Recovery::INIT_SPACE, seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(request: RecoveryRequestArgs)]
pub struct ApproveRecovery<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(
        init_if_needed, payer = payer, space = 8 + RecoveryApprovals::INIT_SPACE,
        seeds = [b"recovery-approvals".as_ref(), wallet.key().as_ref(), recovery_request_hash(&request).as_ref()], bump,
    )]
    pub approvals: Account<'info, RecoveryApprovals>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(request: RecoveryRequestArgs)]
pub struct InitiateRecovery<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(mut, seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(mut, close = payer, seeds = [b"recovery-approvals".as_ref(), wallet.key().as_ref(), recovery_request_hash(&request).as_ref()], bump)]
    pub approvals: Account<'info, RecoveryApprovals>,
    #[account(
        init, payer = payer, space = 8 + UsedRecoveryRequest::INIT_SPACE,
        seeds = [b"recovery-request".as_ref(), wallet.key().as_ref(), request.request_id.as_ref()], bump,
    )]
    pub used: Account<'info, UsedRecoveryRequest>,
    pub system_program: Program<'info, System>,
    /// The wallet's guard, created on first use (the payer pays its rent): the recovery voids the plans.
    #[account(init_if_needed, payer = payer, space = 8 + Guard::INIT_SPACE, seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: Account<'info, Guard>,
}

#[derive(Accounts)]
#[instruction(request: CancelArgs)]
pub struct ApproveCancel<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(
        init_if_needed, payer = payer, space = 8 + RecoveryApprovals::INIT_SPACE,
        seeds = [b"recovery-cancel".as_ref(), wallet.key().as_ref(), request.request_id.as_ref()], bump,
    )]
    pub approvals: Account<'info, RecoveryApprovals>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(request: CancelArgs)]
pub struct CancelRecoveryByKeys<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(mut, seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(
        mut, close = payer,
        seeds = [b"recovery-cancel".as_ref(), wallet.key().as_ref(), request.request_id.as_ref()], bump,
    )]
    pub approvals: Account<'info, RecoveryApprovals>,
}

#[derive(Accounts)]
#[instruction(request: ResolveArgs)]
pub struct ApproveResolve<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub wallet: Account<'info, Wallet>,
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(
        init_if_needed, payer = payer, space = 8 + ResolveApprovals::INIT_SPACE,
        seeds = [b"recovery-resolve".as_ref(), wallet.key().as_ref(), resolve_request_hash(&request).as_ref()], bump,
    )]
    pub approvals: Account<'info, ResolveApprovals>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(request: ResolveArgs)]
pub struct Resolve<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(mut, seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    #[account(mut, close = payer, seeds = [b"recovery-resolve".as_ref(), wallet.key().as_ref(), resolve_request_hash(&request).as_ref()], bump)]
    pub approvals: Account<'info, ResolveApprovals>,
    /// Each request once (shared with `initiate_recovery`'s marks).
    #[account(
        init, payer = payer, space = 8 + UsedRecoveryRequest::INIT_SPACE,
        seeds = [b"recovery-request".as_ref(), wallet.key().as_ref(), request.request_id.as_ref()], bump,
    )]
    pub used: Account<'info, UsedRecoveryRequest>,
    #[account(init_if_needed, payer = payer, space = 8 + Guard::INIT_SPACE, seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: Account<'info, Guard>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ExecuteRootProposeSafe<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(init_if_needed, payer = payer, space = 8 + Guard::INIT_SPACE, seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: Account<'info, Guard>,
    /// CHECK: the wallet's `root-delay` account (absent — the default).
    #[account(seeds = [b"root-delay".as_ref(), wallet.key().as_ref()], bump)]
    pub root_delay: UncheckedAccount<'info>,
    /// CHECK: the wallet's recovery account (may not exist): no proposal while a recovery is pending.
    #[account(seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: UncheckedAccount<'info>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ApplySafeAddress<'info> {
    pub wallet: Account<'info, Wallet>,
    #[account(mut, seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: Account<'info, Guard>,
}

#[derive(Accounts)]
pub struct ExitToSafe<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: Account<'info, Guard>,
    /// CHECK: the wallet's vault PDA (system-owned, no data); signs the transfer.
    #[account(mut, seeds = [b"vault", wallet.key().as_ref()], bump = wallet.vault_bump)]
    pub vault: UncheckedAccount<'info>,
    /// CHECK: the exit address (for a token, owner of the receiving token account); checked against the guard.
    #[account(mut)]
    pub safe: UncheckedAccount<'info>,
    pub mint: Option<InterfaceAccount<'info, Mint>>,
    /// CHECK: the vault's associated token account of `mint`.
    #[account(mut)]
    pub vault_token: Option<UncheckedAccount<'info>>,
    /// CHECK: the exit address's associated token account of `mint` (created if missing).
    #[account(mut)]
    pub safe_token: Option<UncheckedAccount<'info>>,
    pub token_program: Option<Interface<'info, TokenInterface>>,
    pub associated_token_program: Option<Program<'info, AssociatedToken>>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ExecuteRecovery<'info> {
    #[account(mut)]
    pub wallet: Account<'info, Wallet>,
    #[account(mut, seeds = [b"recovery".as_ref(), wallet.key().as_ref()], bump)]
    pub recovery: Account<'info, Recovery>,
    /// The wallet's guard (the recovery's start created it): the exit address is cleared.
    #[account(mut, seeds = [b"guard".as_ref(), wallet.key().as_ref()], bump)]
    pub guard: Account<'info, Guard>,
}

#[event]
pub struct AllowanceProposed {
    pub mint: Pubkey,
    pub amount: u64,
    pub ready_at: i64,
}

#[event]
pub struct AllowanceCancelled {
    pub mint: Pubkey,
}

#[event]
pub struct AllowanceSet {
    pub mint: Pubkey,
    pub amount: u64,
}

#[event]
pub struct RecoveryApproved { pub wallet: Pubkey, pub request_id: [u8; 32], pub key_id: [u8; 32] }
#[event]
pub struct RecoveryInitiated { pub wallet: Pubkey, pub request_id: [u8; 32], pub ready_at: i64 }
#[event]
pub struct RecoveryExecuted { pub wallet: Pubkey, pub request_id: [u8; 32] }
#[event]
pub struct RegistryExecutorChanged { pub registry: Pubkey, pub executor: Pubkey }
#[event]
pub struct ExecutorSynced { pub wallet: Pubkey, pub registry: Pubkey, pub executor: Pubkey }
#[event]
pub struct RecoveryCancelled { pub wallet: Pubkey, pub request_id: [u8; 32] }
#[event]
pub struct RecoveryResolved { pub wallet: Pubkey, pub request_id: [u8; 32] }
#[event]
pub struct PlansVoided { pub wallet: Pubkey, pub epoch: u64 }
#[event]
pub struct SafeAddressProposed { pub wallet: Pubkey, pub safe: Pubkey, pub ready_at: i64 }
#[event]
pub struct SafeAddressSet { pub wallet: Pubkey, pub safe: Pubkey }

#[event]
pub struct MigrationCancelled { pub wallet: Pubkey, pub program: Pubkey }
#[event]
pub struct BackupExecutorSet { pub wallet: Pubkey, pub backup: Pubkey }
#[event]
pub struct PrimaryRevoked { pub wallet: Pubkey, pub primary: Pubkey, pub backup: Pubkey }
#[event]
pub struct ExitedToSafe { pub wallet: Pubkey, pub mint: Pubkey, pub safe: Pubkey, pub amount: u64 }

#[event]
pub struct WalletCreated { pub wallet: Pubkey, pub executor: Pubkey, pub root_x: [u8; 32], pub root_y: [u8; 32] }
#[event]
pub struct MandateRegistered { pub wallet: Pubkey, pub root: [u8; 32] }
#[event]
pub struct MandateItemUsed { pub wallet: Pubkey, pub leaf: [u8; 32], pub item_id: [u8; 32] }
#[event]
pub struct RootOperationExecuted { pub wallet: Pubkey, pub nonce: u64, pub digest: [u8; 32] }
#[event]
pub struct RootTransferExecuted { pub wallet: Pubkey, pub mint: Pubkey, pub to: Pubkey, pub amount: u64 }
#[event]
pub struct OperationScheduled { pub wallet: Pubkey, pub actions_hash: [u8; 32], pub ready_at: i64 }
#[event]
pub struct OperationCancelled { pub wallet: Pubkey, pub actions_hash: [u8; 32] }
#[event]
pub struct OperationExecuted { pub wallet: Pubkey, pub actions_hash: [u8; 32] }
#[event]
pub struct TreasurySet { pub wallet: Pubkey, pub treasury: Pubkey }
#[event]
pub struct RecipientKnown { pub wallet: Pubkey, pub recipient: Pubkey }
/// A known recipient forgotten (`forget_known_recipient`): the next payout to it needs the signing window again.
#[event]
pub struct RecipientForgotten { pub wallet: Pubkey, pub recipient: Pubkey }
#[event]
pub struct KnownOnlySignerAdded { pub wallet: Pubkey, pub key_id: [u8; 32] }
#[event]
pub struct RootDelaySet { pub wallet: Pubkey, pub delay: u32 }
#[event]
pub struct VersionProposed { pub program: Pubkey, pub approved_at: i64 }
#[event]
pub struct VersionCancelled { pub program: Pubkey }
#[event]
pub struct MigrationApproved { pub wallet: Pubkey, pub program: Pubkey, pub destination: Pubkey }
#[event]
pub struct Migrated { pub wallet: Pubkey, pub mint: Pubkey, pub destination: Pubkey, pub amount: u64 }

#[error_code]
pub enum WalletError {
    #[msg("The executor comes from the wallet's executor registry (sync_executor), not from a root operation")]
    ExecutorByAdmins,
    #[msg("Not an admin of this registry")]
    NotAnAdmin,
    #[msg("Invalid admin list (1 to 8 different keys)")]
    InvalidAdmins,
    #[msg("This is not the announced admin list")]
    AdminsMismatch,
    #[msg("The wallet's executor is not this registry's")]
    NotItsRegistry,
    #[msg("Only the wallet's executor may send this")]
    OnlyExecutor,
    #[msg("An account is not the one the signed item, exit address or move names")]
    RecipientMismatch,
    #[msg("The mandate item expired")]
    MandateExpired,
    #[msg("The root operation expired")]
    OperationExpired,
    #[msg("The Passkey is not a signer of this wallet")]
    UnknownSigner,
    #[msg("The item is not in this registered mandate of the wallet")]
    MandateMismatch,
    #[msg("No secp256r1 verification of this signature precedes the instruction")]
    SignatureMissing,
    #[msg("The Passkey signature does not cover this operation")]
    InvalidSignature,
    #[msg("The Passkey is already a signer")]
    SignerExists,
    #[msg("The Passkey is not a signer")]
    SignerNotFound,
    #[msg("Too many signers")]
    TooManySigners,
    #[msg("This action needs the wallet's recovery account")]
    RecoveryAccountMissing,
    #[msg("Only 1 of 1 or 2 of 3 recovery keys")]
    InvalidPolicy,
    #[msg("A recovery key appears twice")]
    DuplicateKey,
    #[msg("A recovery scope is a module and an account, or none")]
    InvalidScope,
    #[msg("The wallet has no recovery keys")]
    NoRecoveryKeys,
    #[msg("The Passkey is not a recovery key of this wallet")]
    NotARecoveryKey,
    #[msg("The new owner key is empty")]
    InvalidNewOwner,
    #[msg("The request expired")]
    RequestExpired,
    #[msg("Not enough recovery keys approved this request")]
    NotEnoughApprovals,
    #[msg("No recovery is pending")]
    NoPendingRecovery,
    #[msg("The recovery delay has not passed")]
    TimelockNotElapsed,
    #[msg("A transfer or an exit is the only action of its operation")]
    TransferAlone,
    #[msg("A token transfer needs the mint, the token accounts and the token programs")]
    TokenAccountsMissing,
    #[msg("This takes effect only through a schedule (execute_root_schedule), after the owner's delay")]
    MustBeScheduled,
    #[msg("This action is the only one of its instruction")]
    ScheduleAlone,
    #[msg("The root key, a recovery or a resolve voided this scheduled operation")]
    ScheduleVoided,
    #[msg("The scheduled operation is not due yet")]
    ScheduleNotDue,
    #[msg("The scheduled operation's window passed")]
    ScheduleExpired,
    #[msg("A recipient the wallet has never paid needs a mandate signed in the signing window")]
    NotSignedInSigningWindow,
    #[msg("The fee leg goes only to the wallet's treasury, within the fee cap; the treasury is not the default key")]
    InvalidFee,
    #[msg("SetTreasury needs the wallet's settings account (execute_scheduled)")]
    SettingsMissing,
    #[msg("A known-only signer pays only recipients the wallet has paid")]
    KnownRecipientsOnly,
    #[msg("A signer is added only by execute_scheduled (with the wallet's signer policy account)")]
    SignerPolicyMissing,
    #[msg("SetRootDelay needs the wallet's root-delay account (execute_root_set_delay, execute_scheduled)")]
    RootDelayMissing,
    #[msg("The root delay is at most 72 hours")]
    DelayTooLong,
    #[msg("Only the program's upgrade authority sets the registry up")]
    OnlyUpgradeAuthority,
    #[msg("The registry needs an owner and a delay")]
    InvalidRegistry,
    #[msg("Only the registry's owner")]
    RegistryOnlyOwner,
    #[msg("This program is already proposed")]
    AlreadyProposed,
    #[msg("The registry lists at most 8 programs: cancel an old one")]
    RegistryFull,
    #[msg("The program is not an approved version")]
    VersionNotApproved,
    #[msg("Nothing to move")]
    NothingToMigrate,
    #[msg("A memo is 1 to 120 bytes")]
    InvalidMemo,
    #[msg("The transaction does not carry the item's memo")]
    MemoMissing,
    #[msg("The item may still run: its used mark closes after its valid_until")]
    ItemNotExpired,
    #[msg("The used mark is not this item's")]
    NotTheItem,
    #[msg("A recovery is pending: payouts, plans and key changes wait; the root key may only remove a signer, cancel a plan or exit")]
    RecoveryPending,
    #[msg("The root key cannot cancel a recovery: the recovery keys can (cancel_recovery)")]
    RootCannotCancelRecovery,
    #[msg("The root delay is at least the minimum (1 hour on mainnet)")]
    DelayTooShort,
    #[msg("Not the wallet's root key")]
    NotTheRootKey,
    #[msg("The keys do not match the decision's keys hash")]
    KeysMismatch,
    #[msg("A decision changes the root key, the recovery keys or both")]
    NothingToResolve,
    #[msg("The exit address may not be empty, the wallet or this program")]
    InvalidSafeAddress,
    #[msg("No exit address proposed (or a recovery voided it)")]
    NoSafeProposal,
    #[msg("The wallet has no exit address")]
    NoSafeAddress,
    #[msg("Not used: there is no backup executor")]
    NotBackupExecutor,
    #[msg("Not used: there is no backup executor")]
    ExecutorsMissing,
    #[msg("The allowances account lists at most 16 mints")]
    AllowancesFull,
    #[msg("No allowance proposed for this mint")]
    NothingProposed,
    #[msg("A payout refuses a Token-2022 mint with a transfer fee or a transfer hook")]
    UnsupportedMint,
    #[msg("An item of amount 0 adds a recipient the wallet does not know yet")]
    AlreadyKnown,
    #[msg("An item that forgets a recipient carries no amount and no fee")]
    InvalidForget,
    #[msg("The owner announced the admin list: only the owner cancels or replaces it")]
    OwnerAdminsPending,
    #[msg("A recovery key may not be the root key, a mandate signer or the new root key")]
    KeyHoldsAnotherRole,
    #[msg("The wallet is linked to another executor registry")]
    LinkedToAnotherRegistry,
}

/// `chain_id`: no accounts.
#[derive(Accounts)]
pub struct ChainId {}
