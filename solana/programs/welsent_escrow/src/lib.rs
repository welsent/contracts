//! WelsentEscrow on Solana — invoice payments held until they are released or refunded (the Solana counterpart of
//! `src/AcquiringEscrow.sol`; SECURITY-CRITICAL):
//!  - **Receiver per payment** — a PDA of the hash of the payment's terms (mint, company, treasury, fee cap, refund
//!    destination). It is system-owned with no data and owns the token account the payer sends to; the address
//!    commits to the terms before anything exists, so the operator cannot redirect a release, raise the fee cap or
//!    refund a bound payment elsewhere than to its payer.
//!  - **Release** (operator): the receiver's whole balance of the invoice mint — `fee` to the Treasury, the rest to the
//!    company. `max_fee` caps the fee of each release and each refund separately, not their sum — and only a call
//!    that empties the receiver takes a fee (a release always does; a refund only when it is the last of that token),
//!    so a run of small refunds cannot each take `max_fee` (audit/INTERNAL_REVIEW.md R3-10). There is no per-receiver
//!    state to count fees in: a receiver emptied once and paid into again is a new payment's worth of fee.
//!  - **Refund**: any token the receiver holds — to the bound payer by the operator at once (`refund`), otherwise
//!    where an admin decided, with that admin's Passkey approval (`approve_refund`, then `refund_signed`; two
//!    transactions, because the Passkey check does not fit in one transaction with the refund), at once. A refund pays
//!    its own network fee: `fee` of the invoice mint (at most `max_fee`) goes to the Treasury in the same instruction,
//!    only when the refund empties the receiver of that mint (`FeeOnlyWhenEmptied`).
//!  - **Each call once**: the caller's operation id becomes an `op` PDA, so re-sending a call (a Solana transaction
//!    expires within a minute and is sent again) can never release or refund twice. The operator closes the marks of
//!    finished calls (`close_operations`) once no copy of them can land any more: their rent comes back.
//!  - **Nothing left behind**: a release or refund that empties the receiver's token account closes it, its rent to
//!    the operator; there is no per-receiver state. A Solana invoice costs its transaction fees, not rent kept for good.
//!  - **SOL**: an invoice in SOL has the default pubkey as its mint; the payer sends SOL to the receiver itself.
//!    `release_sol`, `refund_sol` and `refund_signed_sol` move it under the same rules (a refund of SOL also from a
//!    token invoice's receiver: SOL sent by mistake). A system account keeps either nothing or its rent-exempt
//!    minimum, so a partial SOL refund must leave at least that.
//! The owner hands ownership over only `ADMIN_DELAY` after announcing it (`["admin-change"]`), within `ADMIN_WINDOW`;
//! the operator is named by an admin (below). `disable_operator`: the owner or the operator itself stops the operator
//! at once (the default key — nobody signs as it). The owner cannot name an operator or move funds.
//!
//! **Admin Passkeys.** A refund to an address the payment did not bind (`approve_refund`, then `refund_signed` /
//! `refund_signed_sol`) and a change of the operator (`set_operator_signed`) are signed by one of the escrow's admins —
//! a Passkey (P-256 WebAuthn, verified by the secp256r1 precompile in the instruction right before, as the wallet
//! program does), sent by anyone and applied at once. The admin list (`["admins"]`) changes `ADMIN_DELAY` after an
//! admin or the owner proposed it, unless an admin or the owner cancels it; the owner is the reserve for the day every
//! admin key is lost. Each admin signature commits to this program, the cluster, the admins' nonce, a deadline and the
//! action, and is used once.

use anchor_lang::prelude::*;
use anchor_lang::system_program;
use anchor_spl::associated_token::{self, AssociatedToken};
use anchor_spl::token::{self, CloseAccount, Mint, Token, TokenAccount, TransferChecked};
use solana_instructions_sysvar as instructions_sysvar;
use solana_keccak_hasher as keccak;
use solana_sha256_hasher::hash as sha256;

/// A new owner or admin list takes over this long after it was announced, within `ADMIN_WINDOW`.
pub const ADMIN_DELAY: i64 = 24 * 60 * 60;
pub const ADMIN_WINDOW: i64 = 7 * 24 * 60 * 60;
/// At most this many admins (the list is replaced whole).
pub const MAX_ADMINS: usize = 8;
/// Solana's secp256r1 signature verification precompile (SIMD-0075).
pub const SECP256R1_PROGRAM: Pubkey = pubkey!("Secp256r1SigVerify1111111111111111111111111");
/// Half the P-256 group order: the precompile accepts only low-S signatures.
const P256_N_HALF: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];
/// What an admin's WebAuthn challenge commits to first (`admin_digest`).
pub const ADMIN_DOMAIN: &[u8] = b"WelsentAcquiringEscrowAdmin.v1";
/// The cluster an admin signature is for: 103 (devnet) by default, 101 (mainnet-beta) with the `mainnet` feature (as
/// the wallet program's `CHAIN_ID`).
#[cfg(feature = "mainnet")]
pub const CHAIN_ID: u64 = 101;
#[cfg(not(feature = "mainnet"))]
pub const CHAIN_ID: u64 = 103;

// The program id. `--features prd` builds the same code under another program id: a separate deployment with its own
// upgrade authority, owner and operator, so the singleton `config` of each stays apart.
#[cfg(not(feature = "prd"))]
declare_id!("4QeuP7M4hfFHmYJeYa1ARiJUzqLLAEbnCZ2zJv6Ykf9B");
#[cfg(feature = "prd")]
declare_id!("3Ne6ndpPUSmh8s5stv3vaXG19o9JKEsXctj5vR44uqGT");

#[program]
pub mod welsent_escrow {
    use super::*;

    /// The cluster this build is for (`CHAIN_ID`, u64 little-endian) as return data — read in a simulation by
    /// solana/finalize.ts, which refuses a build whose `CHAIN_ID` is not the RPC's cluster (audit/INTERNAL_REVIEW.md
    /// R3-13: a default build finalized on mainnet-beta would keep testnet delays and origins for good).
    pub fn chain_id(_ctx: Context<ChainId>) -> Result<()> {
        anchor_lang::solana_program::program::set_return_data(&CHAIN_ID.to_le_bytes());
        Ok(())
    }

    /// One-time setup: the owner (disables the operator, hands ownership over, reserve for the admin list) and the
    /// operator (releases, refunds). Only the program's upgrade authority may run it, so nobody can take the singleton
    /// `config` between the deploy and the setup (audit/INTERNAL_REVIEW.md SE-1).
    pub fn initialize(ctx: Context<Initialize>, owner: Pubkey, operator: Pubkey) -> Result<()> {
        let config = &mut ctx.accounts.config;
        config.owner = owner;
        config.operator = operator;
        emit!(OperatorChanged { operator });
        Ok(())
    }

    /// One-time setup of the admins: the program's upgrade authority, after `initialize`. 1..`MAX_ADMINS` Passkeys.
    pub fn initialize_admins(ctx: Context<InitializeAdmins>, keys: Vec<P256Key>) -> Result<()> {
        set_admin_keys(&mut ctx.accounts.admins, keys)
    }

    /// An admin names the operator — at once (the default key — none); `["operator-since"]` records when.
    pub fn set_operator_signed(ctx: Context<SetOperatorSigned>, operator: Pubkey, signature: AdminSignature) -> Result<()> {
        let mut action_input = b"SET_OPERATOR".to_vec();
        action_input.extend_from_slice(operator.as_ref());
        use_admin_signature(&mut ctx.accounts.admins, &ctx.accounts.instructions, &keccak::hash(&action_input).to_bytes(), &signature)?;
        ctx.accounts.config.operator = operator;
        ctx.accounts.since.since = Clock::get()?.unix_timestamp;
        emit!(OperatorChanged { operator });
        Ok(())
    }

    /// An admin announces a new admin list (replaced whole); `apply_admins` sets it `ADMIN_DELAY` later.
    pub fn propose_admins_signed(ctx: Context<AdminSigned>, keys: Vec<P256Key>, signature: AdminSignature) -> Result<()> {
        // The owner's announced list is never replaced by an admin (audit/INTERNAL_REVIEW.md R3-7).
        require!(ctx.accounts.admins.pending_ready_at == 0 || !ctx.accounts.admins.pending_by_owner, EscrowError::OwnerAdminsPending);
        let mut action_input = b"PROPOSE_ADMINS".to_vec();
        action_input.extend_from_slice(&admins_hash(&keys));
        use_admin_signature(&mut ctx.accounts.admins, &ctx.accounts.instructions, &keccak::hash(&action_input).to_bytes(), &signature)?;
        schedule_admins(&mut ctx.accounts.admins, &keys, false)
    }

    /// The owner's reserve: the same announcement, for the day every admin key is lost.
    pub fn propose_admins_by_owner(ctx: Context<AdminsByOwner>, keys: Vec<P256Key>) -> Result<()> {
        schedule_admins(&mut ctx.accounts.admins, &keys, true)
    }

    /// Anyone, once due: the announced list replaces the admins.
    pub fn apply_admins(ctx: Context<ApplyAdmins>, keys: Vec<P256Key>) -> Result<()> {
        let admins = &mut ctx.accounts.admins;
        check_change_due(admins.pending_ready_at)?;
        require!(admins_hash(&keys) == admins.pending_hash, EscrowError::AdminsMismatch);
        admins.pending_hash = [0; 32];
        admins.pending_ready_at = 0;
        admins.pending_by_owner = false;
        set_admin_keys(admins, keys)
    }

    /// An admin (signed) stops an announced admin list.
    pub fn cancel_admins_signed(ctx: Context<AdminSigned>, signature: AdminSignature) -> Result<()> {
        // Only the owner stops the owner's announced list: a stolen admin key cannot keep itself in (R3-7).
        require!(!ctx.accounts.admins.pending_by_owner, EscrowError::OwnerAdminsPending);
        let mut action_input = b"CANCEL_ADMINS".to_vec();
        action_input.extend_from_slice(&ctx.accounts.admins.pending_hash);
        use_admin_signature(&mut ctx.accounts.admins, &ctx.accounts.instructions, &keccak::hash(&action_input).to_bytes(), &signature)?;
        cancel_admins(&mut ctx.accounts.admins)
    }

    /// The owner stops an announced admin list.
    pub fn cancel_admins_by_owner(ctx: Context<AdminsByOwner>) -> Result<()> {
        cancel_admins(&mut ctx.accounts.admins)
    }

    /// The owner or the operator itself: no operator from now on, at once (`["operator-since"]` records
    /// when). An admin names the next one (`set_operator_signed`). The signer pays the `operator-since` account's rent
    /// the first time.
    pub fn disable_operator(ctx: Context<DisableOperator>) -> Result<()> {
        let signer = ctx.accounts.signer.key();
        let config = &mut ctx.accounts.config;
        require!(signer == config.owner || signer == config.operator, EscrowError::OnlyOwnerOrOperator);
        require!(config.operator != Pubkey::default(), EscrowError::NothingPending);
        let operator = config.operator;
        config.operator = Pubkey::default();
        ctx.accounts.since.since = Clock::get()?.unix_timestamp;
        emit!(OperatorDisabled { operator });
        Ok(())
    }

    /// The owner announces a new owner (not the default key); the new owner takes over with `accept_owner` from
    /// `ADMIN_DELAY` to `ADMIN_DELAY + ADMIN_WINDOW` later. A new announcement replaces the previous one.
    pub fn set_owner(ctx: Context<SetOperator>, owner: Pubkey) -> Result<()> {
        require!(owner != Pubkey::default(), EscrowError::InvalidAddress);
        let ready_at = Clock::get()?.unix_timestamp + ADMIN_DELAY;
        let change = &mut ctx.accounts.change;
        change.owner = owner;
        change.owner_ready_at = ready_at;
        emit!(OwnerChangeScheduled { owner, ready_at });
        Ok(())
    }

    pub fn accept_owner(ctx: Context<AcceptOwner>) -> Result<()> {
        let change = &mut ctx.accounts.change;
        require_keys_eq!(ctx.accounts.new_owner.key(), change.owner, EscrowError::OnlyPendingOwner);
        check_change_due(change.owner_ready_at)?;
        ctx.accounts.config.owner = change.owner;
        change.owner_ready_at = 0;
        emit!(OwnerChanged { owner: change.owner });
        Ok(())
    }

    /// The owner stops an announced change of the owner. `operator == true` always fails: there is no announced
    /// operator change (an admin names the operator at once).
    pub fn cancel_change(ctx: Context<CancelChange>, operator: bool) -> Result<()> {
        require!(!operator, EscrowError::NothingPending);
        let change = &mut ctx.accounts.change;
        require!(change.owner_ready_at != 0, EscrowError::NothingPending);
        change.owner_ready_at = 0;
        emit!(ChangeCancelled { operator });
        Ok(())
    }

    /// Releases the receiver's whole balance of the invoice mint: `fee` (at most `max_fee`) to the Treasury, the rest
    /// to the company. Opens their token accounts if missing (the operator pays) and closes the receiver's.
    pub fn release(ctx: Context<Release>, terms: PaymentTerms, fee: u64, _op_id: [u8; 32]) -> Result<()> {
        require_keys_eq!(ctx.accounts.mint.key(), terms.mint, EscrowError::WrongMint);
        require_keys_eq!(ctx.accounts.company.key(), terms.company, EscrowError::InvalidAddress);
        require_keys_eq!(ctx.accounts.treasury.key(), terms.treasury, EscrowError::InvalidAddress);
        let balance = ctx.accounts.receiver_token.amount;
        require!(balance > 0, EscrowError::NothingToRelease);
        require!(fee <= balance && fee <= terms.max_fee, EscrowError::FeeAboveCap);

        for (owner, account) in [(&ctx.accounts.treasury, &ctx.accounts.treasury_token), (&ctx.accounts.company, &ctx.accounts.company_token)] {
            open_token_account(&ctx.accounts.operator, owner, account, &ctx.accounts.mint, &ctx.accounts.associated_token_program,
                &ctx.accounts.system_program, &ctx.accounts.token_program)?;
        }
        require_keys_eq!(ctx.accounts.company_token.key(), associated_token::get_associated_token_address(&terms.company, &terms.mint), EscrowError::InvalidAddress);
        require_keys_eq!(ctx.accounts.treasury_token.key(), associated_token::get_associated_token_address(&terms.treasury, &terms.mint), EscrowError::InvalidAddress);
        let hash = terms_hash(&terms);
        let seeds: &[&[u8]] = &[b"receiver", hash.as_ref(), &[ctx.bumps.receiver]];
        let decimals = ctx.accounts.mint.decimals;
        for (to, amount) in [(&ctx.accounts.treasury_token, fee), (&ctx.accounts.company_token, balance - fee)] {
            if amount == 0 { continue; }
            token::transfer_checked(CpiContext::new_with_signer(ctx.accounts.token_program.key(), TransferChecked {
                from: ctx.accounts.receiver_token.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                to: to.to_account_info(),
                authority: ctx.accounts.receiver.to_account_info(),
            }, &[seeds]), amount, decimals)?;
        }
        // The whole balance went out: the receiver's token account closes, its rent back to the operator.
        close_receiver_token(&ctx.accounts.receiver_token, &ctx.accounts.receiver, &ctx.accounts.operator, &ctx.accounts.token_program, seeds)?;
        emit!(Released { payment_id: terms.payment_id, receiver: ctx.accounts.receiver.key(), mint: terms.mint, to_company: balance - fee, fee });
        Ok(())
    }

    /// Refunds `amount` of any token the receiver holds to the payer the terms are bound to, plus `fee` to the Treasury.
    /// An unbound refund is signed by an admin (`refund_signed`).
    pub fn refund(ctx: Context<Refund>, terms: PaymentTerms, amount: u64, fee: u64, _op_id: [u8; 32]) -> Result<()> {
        require!(terms.refund_to != Pubkey::default(), EscrowError::RefundMustBeScheduled);
        require_keys_eq!(ctx.accounts.to.key(), terms.refund_to, EscrowError::RefundDestinationBound);
        let a = &ctx.accounts;
        send_refund(&terms, amount, fee, ctx.bumps.receiver, &a.operator, &a.receiver, &a.mint, &a.receiver_token, &a.to, &a.to_token,
            &a.treasury, &a.treasury_token, &a.token_program, &a.associated_token_program, &a.system_program)
    }

    /// An admin's approval of one refund (`refund_action`), in a transaction of its own — a refund with the Passkey
    /// check in the same transaction exceeds Solana's 1 232 bytes. The `["approval", action]` account it opens or
    /// renews (the payer pays its rent) is spent by `refund_signed` / `refund_signed_sol` before `valid_until`. The
    /// action is `refund_action` of the given receiver, mint, destination, amount and fee — what the admin signed — and
    /// only that refund finds the account.
    pub fn approve_refund(
        ctx: Context<ApproveRefund>, receiver: Pubkey, mint: Pubkey, to: Pubkey, amount: u64, fee: u64, signature: AdminSignature,
    ) -> Result<()> {
        // The action is computed here from the refund's fields, never taken as given: an admin's signature of another
        // action (an operator change, an admin list) cannot be spent as an approval (audit/INTERNAL_REVIEW.md R3-15).
        let action = refund_action(&receiver, &mint, &to, amount, fee);
        use_admin_signature(&mut ctx.accounts.admins, &ctx.accounts.instructions, &action, &signature)?;
        // At most a day ahead, and bound to the admin who signed it: removing that admin (a new list) voids every
        // approval it left behind — a stolen key could otherwise pre-approve refunds of unpaid invoices for good (R3-17).
        require!(signature.valid_until <= Clock::get()?.unix_timestamp + REFUND_APPROVAL_TTL, EscrowError::ApprovalTooLong);
        ctx.accounts.approval.valid_until = signature.valid_until;
        ctx.accounts.approval.admin = admin_key_id(&signature.key);
        Ok(())
    }

    /// A refund an admin approved (`approve_refund`) — at once, to the address the admin chose (a bound payment: only
    /// its payer). Anyone sends it; the approval closes to the sender (`payer`).
    pub fn refund_signed(ctx: Context<RefundSigned>, terms: PaymentTerms, amount: u64, fee: u64, _op_id: [u8; 32]) -> Result<()> {
        signed_destination(&terms, &ctx.accounts.to.key())?;
        require!(Clock::get()?.unix_timestamp <= ctx.accounts.approval.valid_until, EscrowError::AdminSignatureExpired);
        require_approving_admin(&ctx.accounts.admins, &ctx.accounts.approval)?;
        let a = &ctx.accounts;
        send_refund(&terms, amount, fee, ctx.bumps.receiver, &a.payer, &a.receiver, &a.mint, &a.receiver_token, &a.to, &a.to_token,
            &a.treasury, &a.treasury_token, &a.token_program, &a.associated_token_program, &a.system_program)
    }

    /// Releases the receiver's whole SOL balance of a SOL invoice (its mint the default pubkey): `fee` to the Treasury,
    /// the rest to the company.
    pub fn release_sol(ctx: Context<ReleaseSol>, terms: PaymentTerms, fee: u64, _op_id: [u8; 32]) -> Result<()> {
        require_keys_eq!(terms.mint, Pubkey::default(), EscrowError::WrongMint);
        require_keys_eq!(ctx.accounts.company.key(), terms.company, EscrowError::InvalidAddress);
        require_keys_eq!(ctx.accounts.treasury.key(), terms.treasury, EscrowError::InvalidAddress);
        let balance = ctx.accounts.receiver.lamports();
        require!(balance > 0, EscrowError::NothingToRelease);
        require!(fee <= balance && fee <= terms.max_fee, EscrowError::FeeAboveCap);
        let a = &ctx.accounts;
        send_sol(&terms, ctx.bumps.receiver, &a.receiver, &a.treasury, fee, &a.system_program)?;
        send_sol(&terms, ctx.bumps.receiver, &a.receiver, &a.company, balance - fee, &a.system_program)?;
        emit!(Released { payment_id: terms.payment_id, receiver: a.receiver.key(), mint: Pubkey::default(), to_company: balance - fee, fee });
        Ok(())
    }

    /// Refunds `amount` of the receiver's SOL to the bound payer, at once (any invoice: SOL sent by mistake too); an
    /// unbound one — `refund_signed_sol`.
    pub fn refund_sol(ctx: Context<RefundSol>, terms: PaymentTerms, amount: u64, fee: u64, _op_id: [u8; 32]) -> Result<()> {
        require!(terms.refund_to != Pubkey::default(), EscrowError::RefundMustBeScheduled);
        require_keys_eq!(ctx.accounts.to.key(), terms.refund_to, EscrowError::RefundDestinationBound);
        let a = &ctx.accounts;
        refund_sol_to(&terms, amount, fee, ctx.bumps.receiver, &a.receiver, &a.to, &a.treasury, &a.system_program)
    }

    /// An admin-approved SOL refund (as `refund_signed`, the mint the default pubkey).
    pub fn refund_signed_sol(ctx: Context<RefundSignedSol>, terms: PaymentTerms, amount: u64, fee: u64, _op_id: [u8; 32]) -> Result<()> {
        signed_destination(&terms, &ctx.accounts.to.key())?;
        require!(Clock::get()?.unix_timestamp <= ctx.accounts.approval.valid_until, EscrowError::AdminSignatureExpired);
        require_approving_admin(&ctx.accounts.admins, &ctx.accounts.approval)?;
        let a = &ctx.accounts;
        refund_sol_to(&terms, amount, fee, ctx.bumps.receiver, &a.receiver, &a.to, &a.treasury, &a.system_program)
    }

    /// The operator closes the `op` marks of finished calls, their rent back to it: `op_ids` in the order of the
    /// remaining accounts, each that call's `["op", op_id]`. Only once no copy of a call can land any more (its outcome
    /// final, and longer ago than any blockhash lives) — the open mark is what refuses a replay.
    pub fn close_operations<'info>(ctx: Context<'info, CloseOperations<'info>>, op_ids: Vec<[u8; 32]>) -> Result<()> {
        require!(op_ids.len() == ctx.remaining_accounts.len(), EscrowError::InvalidAddress);
        let operator = ctx.accounts.operator.to_account_info();
        for (op_id, account) in op_ids.iter().zip(ctx.remaining_accounts.iter()) {
            let (expected, _) = Pubkey::find_program_address(&[b"op", op_id.as_ref()], &crate::ID);
            require_keys_eq!(account.key(), expected, EscrowError::InvalidAddress);
            require_keys_eq!(*account.owner, crate::ID, EscrowError::InvalidAddress);
            let lamports = account.lamports();
            **operator.try_borrow_mut_lamports()? += lamports;
            **account.try_borrow_mut_lamports()? = 0;
            account.assign(&system_program::ID);
            account.resize(0)?;
        }
        Ok(())
    }

}

/// Where an admin-signed refund may go: anywhere when the payer is unbound; a bound payment only to its payer.
fn signed_destination(terms: &PaymentTerms, to: &Pubkey) -> Result<()> {
    require!(*to != Pubkey::default(), EscrowError::InvalidAddress);
    if terms.refund_to != Pubkey::default() {
        require_keys_eq!(*to, terms.refund_to, EscrowError::RefundDestinationBound);
    }
    Ok(())
}

/// What an admin signs to refund: `keccak256("REFUND" ‖ receiver ‖ mint ‖ to ‖ amount (u256) ‖ fee (u256))`.
pub fn refund_action(receiver: &Pubkey, mint: &Pubkey, to: &Pubkey, amount: u64, fee: u64) -> [u8; 32] {
    let mut amount_word = [0u8; 32];
    amount_word[24..].copy_from_slice(&amount.to_be_bytes());
    let mut fee_word = [0u8; 32];
    fee_word[24..].copy_from_slice(&fee.to_be_bytes());
    keccak::hashv(&[b"REFUND".as_ref(), receiver.as_ref(), mint.as_ref(), to.as_ref(), amount_word.as_ref(), fee_word.as_ref()]).to_bytes()
}

/// An admin's WebAuthn challenge: `keccak256(ADMIN_DOMAIN ‖ CHAIN_ID (u64) ‖ program id ‖ nonce (u64) ‖ valid_until (i64)
/// ‖ action)`.
pub fn admin_digest(nonce: u64, valid_until: i64, action: &[u8; 32]) -> [u8; 32] {
    keccak::hashv(&[
        ADMIN_DOMAIN, CHAIN_ID.to_be_bytes().as_ref(), crate::ID.as_ref(), nonce.to_be_bytes().as_ref(), valid_until.to_be_bytes().as_ref(), action.as_ref(),
    ]).to_bytes()
}

/// `keccak256` of the keys, each `x ‖ y`, in order — what an announced list commits to.
pub fn admins_hash(keys: &[P256Key]) -> [u8; 32] {
    let parts: Vec<&[u8]> = keys.iter().flat_map(|key| [key.x.as_ref(), key.y.as_ref()]).collect();
    keccak::hashv(&parts).to_bytes()
}

/// 1..`MAX_ADMINS` keys, none zero, none twice — checked when a list is announced and when it is set.
fn check_admin_keys(keys: &[P256Key]) -> Result<()> {
    require!(!keys.is_empty() && keys.len() <= MAX_ADMINS, EscrowError::InvalidAdmins);
    for (index, key) in keys.iter().enumerate() {
        require!(key.x != [0; 32] || key.y != [0; 32], EscrowError::InvalidAdmins);
        require!(!keys[..index].iter().any(|other| other.x == key.x && other.y == key.y), EscrowError::InvalidAdmins);
    }
    Ok(())
}

fn set_admin_keys(admins: &mut Admins, keys: Vec<P256Key>) -> Result<()> {
    check_admin_keys(&keys)?;
    admins.keys = keys;
    emit!(AdminsChanged { keys: admins.keys.clone() });
    Ok(())
}

fn schedule_admins(admins: &mut Admins, keys: &[P256Key], by_owner: bool) -> Result<()> {
    check_admin_keys(keys)?;
    let hash = admins_hash(keys);
    let ready_at = Clock::get()?.unix_timestamp + ADMIN_DELAY;
    admins.pending_hash = hash;
    admins.pending_ready_at = ready_at;
    admins.pending_by_owner = by_owner;
    emit!(AdminsChangeScheduled { admins_hash: hash, ready_at });
    Ok(())
}

fn cancel_admins(admins: &mut Admins) -> Result<()> {
    require!(admins.pending_ready_at != 0, EscrowError::NothingPending);
    emit!(AdminsChangeCancelled { admins_hash: admins.pending_hash });
    admins.pending_hash = [0; 32];
    admins.pending_ready_at = 0;
    admins.pending_by_owner = false;
    Ok(())
}

/// An admin's signature of `action`, used once: an admin's key, not expired, WebAuthn over `admin_digest` verified by
/// the secp256r1 instruction right before this one, with user presence and verification.
fn use_admin_signature(admins: &mut Admins, instructions: &AccountInfo, action: &[u8; 32], signature: &AdminSignature) -> Result<()> {
    require!(admins.keys.iter().any(|key| key.x == signature.key.x && key.y == signature.key.y), EscrowError::NotAnAdmin);
    require!(Clock::get()?.unix_timestamp <= signature.valid_until, EscrowError::AdminSignatureExpired);
    let nonce = admins.nonce;
    let digest = admin_digest(nonce, signature.valid_until, action);
    verify_webauthn(instructions, &signature.key, &digest, &signature.webauthn)?;
    admins.nonce = nonce + 1;
    emit!(AdminActionSigned { key: signature.key.clone(), nonce });
    Ok(())
}

/// The secp256r1 instruction right before this one verified `key` over `authenticatorData ‖ SHA-256(clientDataJSON)`
/// (all data inside that instruction), and the assertion is a `webauthn.get` of `challenge` with UP and UV — the wallet
/// program's `verify_webauthn`.
fn verify_webauthn(instructions: &AccountInfo, key: &P256Key, challenge: &[u8; 32], webauthn: &WebAuthnAssertion) -> Result<()> {
    let current = instructions_sysvar::load_current_index_checked(instructions)?;
    require!(current > 0, EscrowError::InvalidAdminSignature);
    let verify = instructions_sysvar::load_instruction_at_checked(current as usize - 1, instructions)?;
    require_keys_eq!(verify.program_id, SECP256R1_PROGRAM, EscrowError::InvalidAdminSignature);
    let data = &verify.data;
    require!(data.len() >= 16 && data[0] == 1, EscrowError::InvalidAdminSignature);
    let field = |index: usize| u16::from_le_bytes([data[2 + index * 2], data[3 + index * 2]]) as usize;
    let (signature_offset, signature_ix, key_offset, key_ix, message_offset, message_size, message_ix) =
        (field(0), field(1), field(2), field(3), field(4), field(5), field(6));
    require!(signature_ix == 0xffff && key_ix == 0xffff && message_ix == 0xffff, EscrowError::InvalidAdminSignature);
    require!(signature_offset + 64 <= data.len() && key_offset + 33 <= data.len() && message_offset + message_size <= data.len(), EscrowError::InvalidAdminSignature);
    require!(data[signature_offset + 32..signature_offset + 64] <= P256_N_HALF[..], EscrowError::InvalidAdminSignature);
    let mut compressed = [0u8; 33];
    compressed[0] = if key.y[31] & 1 == 1 { 3 } else { 2 };
    compressed[1..].copy_from_slice(&key.x);
    require!(data[key_offset..key_offset + 33] == compressed, EscrowError::InvalidAdminSignature);
    let client_hash = sha256(&webauthn.client_data_json).to_bytes();
    let message = &data[message_offset..message_offset + message_size];
    let auth = &webauthn.authenticator_data;
    require!(message.len() == auth.len() + 32 && message[..auth.len()] == auth[..] && message[auth.len()..] == client_hash, EscrowError::InvalidAdminSignature);
    require!(auth.len() >= 37 && auth[32] & 0x05 == 0x05, EscrowError::InvalidAdminSignature);
    let client = &webauthn.client_data_json;
    require!(contains(client, br#""type":"webauthn.get""#), EscrowError::InvalidAdminSignature);
    let mut expected = br#""challenge":""#.to_vec();
    expected.extend_from_slice(&base64url(challenge));
    expected.push(b'"');
    require!(contains(client, &expected), EscrowError::InvalidAdminSignature);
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

/// A refund's network fee: only in the invoice's own mint (SOL: the default pubkey), within `max_fee`, and only by the
/// refund that empties the receiver of it (`total` = `amount + fee` is all of `balance`) — otherwise refunds of one
/// unit each could take `max_fee` every time.
fn check_refund_fee(terms: &PaymentTerms, mint: &Pubkey, fee: u64, total: u64, balance: u64) -> Result<()> {
    if fee == 0 { return Ok(()); }
    require_keys_eq!(*mint, terms.mint, EscrowError::FeeInOtherToken);
    require!(fee <= terms.max_fee, EscrowError::FeeAboveCap);
    require!(total == balance, EscrowError::FeeOnlyWhenEmptied);
    Ok(())
}

/// Sends `amount` of the receiver's `mint` to `to`'s associated token account (opened if missing) and `fee` to the
/// treasury's; closes the receiver's token account when it is emptied.
#[allow(clippy::too_many_arguments)]
fn send_refund<'info>(
    terms: &PaymentTerms, amount: u64, fee: u64, receiver_bump: u8, operator: &Signer<'info>, receiver: &UncheckedAccount<'info>,
    mint: &Account<'info, Mint>, receiver_token: &Account<'info, TokenAccount>, to: &UncheckedAccount<'info>, to_token: &UncheckedAccount<'info>,
    treasury: &UncheckedAccount<'info>, treasury_token: &UncheckedAccount<'info>,
    token_program: &Program<'info, Token>, associated_token_program: &Program<'info, AssociatedToken>, system_program: &Program<'info, System>,
) -> Result<()> {
    require!(to.key() != Pubkey::default(), EscrowError::InvalidAddress);
    require_keys_eq!(treasury.key(), terms.treasury, EscrowError::InvalidAddress);
    let total = amount.checked_add(fee).ok_or(EscrowError::AmountAboveBalance)?;
    require!(amount > 0 && total <= receiver_token.amount, EscrowError::AmountAboveBalance);
    check_refund_fee(terms, &mint.key(), fee, total, receiver_token.amount)?;
    open_token_account(operator, to, to_token, mint, associated_token_program, system_program, token_program)?;
    require_keys_eq!(to_token.key(), associated_token::get_associated_token_address(&to.key(), &mint.key()), EscrowError::InvalidAddress);
    if fee > 0 {
        open_token_account(operator, treasury, treasury_token, mint, associated_token_program, system_program, token_program)?;
        require_keys_eq!(treasury_token.key(), associated_token::get_associated_token_address(&terms.treasury, &mint.key()), EscrowError::InvalidAddress);
    }
    let hash = terms_hash(terms);
    let seeds: &[&[u8]] = &[b"receiver", hash.as_ref(), &[receiver_bump]];
    for (destination, part) in [(to_token, amount), (treasury_token, fee)] {
        if part == 0 { continue; }
        token::transfer_checked(CpiContext::new_with_signer(token_program.key(), TransferChecked {
            from: receiver_token.to_account_info(),
            mint: mint.to_account_info(),
            to: destination.to_account_info(),
            authority: receiver.to_account_info(),
        }, &[seeds]), part, mint.decimals)?;
    }
    // The last of it went out: the token account closes, its rent back to the operator.
    if total == receiver_token.amount {
        close_receiver_token(receiver_token, receiver, operator, token_program, seeds)?;
    }
    emit!(Refunded { payment_id: terms.payment_id, receiver: receiver.key(), mint: mint.key(), to: to.key(), amount });
    if fee > 0 {
        emit!(Refunded { payment_id: terms.payment_id, receiver: receiver.key(), mint: mint.key(), to: terms.treasury, amount: fee });
    }
    Ok(())
}

/// Closes the receiver's emptied token account (the receiver PDA signs), its rent to the operator.
fn close_receiver_token<'info>(
    receiver_token: &Account<'info, TokenAccount>, receiver: &UncheckedAccount<'info>, operator: &Signer<'info>,
    token_program: &Program<'info, Token>, seeds: &[&[u8]],
) -> Result<()> {
    token::close_account(CpiContext::new_with_signer(token_program.key(), CloseAccount {
        account: receiver_token.to_account_info(),
        destination: operator.to_account_info(),
        authority: receiver.to_account_info(),
    }, &[seeds]))
}

/// Sends `amount` lamports from the receiver PDA (system-owned) to `to`; nothing for 0.
fn send_sol<'info>(
    terms: &PaymentTerms, receiver_bump: u8, receiver: &UncheckedAccount<'info>, to: &UncheckedAccount<'info>, amount: u64,
    system_program: &Program<'info, System>,
) -> Result<()> {
    if amount == 0 { return Ok(()); }
    let hash = terms_hash(terms);
    let seeds: &[&[u8]] = &[b"receiver", hash.as_ref(), &[receiver_bump]];
    system_program::transfer(CpiContext::new_with_signer(system_program.key(), system_program::Transfer {
        from: receiver.to_account_info(),
        to: to.to_account_info(),
    }, &[seeds]), amount)
}

fn refund_sol_to<'info>(
    terms: &PaymentTerms, amount: u64, fee: u64, receiver_bump: u8, receiver: &UncheckedAccount<'info>, to: &UncheckedAccount<'info>,
    treasury: &UncheckedAccount<'info>, system_program: &Program<'info, System>,
) -> Result<()> {
    require!(to.key() != Pubkey::default(), EscrowError::InvalidAddress);
    require_keys_eq!(treasury.key(), terms.treasury, EscrowError::InvalidAddress);
    let total = amount.checked_add(fee).ok_or(EscrowError::AmountAboveBalance)?;
    require!(amount > 0 && total <= receiver.lamports(), EscrowError::AmountAboveBalance);
    check_refund_fee(terms, &Pubkey::default(), fee, total, receiver.lamports())?;
    send_sol(terms, receiver_bump, receiver, to, amount, system_program)?;
    send_sol(terms, receiver_bump, receiver, treasury, fee, system_program)?;
    emit!(Refunded { payment_id: terms.payment_id, receiver: receiver.key(), mint: Pubkey::default(), to: to.key(), amount });
    if fee > 0 {
        emit!(Refunded { payment_id: terms.payment_id, receiver: receiver.key(), mint: Pubkey::default(), to: terms.treasury, amount: fee });
    }
    Ok(())
}

/// An announced change may apply now: announced, due, and still in its window.
fn check_change_due(ready_at: i64) -> Result<()> {
    require!(ready_at != 0, EscrowError::NothingPending);
    let now = Clock::get()?.unix_timestamp;
    require!(now >= ready_at, EscrowError::ChangeNotDue);
    require!(now <= ready_at + ADMIN_WINDOW, EscrowError::ChangeExpired);
    Ok(())
}

/// `keccak256(paymentId ‖ mint ‖ company ‖ treasury ‖ maxFee (u256) ‖ refundTo)` — the receiver's seed.
pub fn terms_hash(terms: &PaymentTerms) -> [u8; 32] {
    let mut max_fee = [0u8; 32];
    max_fee[24..].copy_from_slice(&terms.max_fee.to_be_bytes());
    keccak::hashv(&[
        terms.payment_id.as_ref(), terms.mint.as_ref(), terms.company.as_ref(), terms.treasury.as_ref(), max_fee.as_ref(), terms.refund_to.as_ref(),
    ]).to_bytes()
}

/// Opens `owner`'s associated token account of `mint` if missing (the operator pays the rent).
fn open_token_account<'info>(
    payer: &Signer<'info>, owner: &UncheckedAccount<'info>, account: &UncheckedAccount<'info>, mint: &Account<'info, Mint>,
    associated_token_program: &Program<'info, AssociatedToken>, system_program: &Program<'info, System>, token_program: &Program<'info, Token>,
) -> Result<()> {
    if !account.data_is_empty() { return Ok(()); }
    associated_token::create_idempotent(CpiContext::new(associated_token_program.key(), associated_token::Create {
        payer: payer.to_account_info(),
        associated_token: account.to_account_info(),
        authority: owner.to_account_info(),
        mint: mint.to_account_info(),
        system_program: system_program.to_account_info(),
        token_program: token_program.to_account_info(),
    }))
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct PaymentTerms {
    /// The payment's id (unique per payment).
    pub payment_id: [u8; 32],
    /// The invoice token (the default pubkey for SOL); only it is released.
    pub mint: Pubkey,
    /// Release destination: the company.
    pub company: Pubkey,
    /// Fee destination: the Treasury.
    pub treasury: Pubkey,
    /// Fee cap of each release and of each refund's fee, in mint units (not a cap on their sum).
    pub max_fee: u64,
    /// Bound refund destination (the payer), or the default key — an admin decides at refund time.
    pub refund_to: Pubkey,
}

#[account]
#[derive(InitSpace)]
pub struct Config {
    pub owner: Pubkey,
    pub operator: Pubkey,
}

/// An announced change of the owner (`["admin-change"]`); a zero `owner_ready_at` — none. The operator fields are not
/// used by the program (an admin changes the operator at once) and stay for the account's layout.
#[account]
#[derive(InitSpace)]
pub struct AdminChange {
    pub operator: Pubkey,
    pub operator_ready_at: i64,
    pub owner: Pubkey,
    pub owner_ready_at: i64,
}

/// The admins (`["admins"]`): their Passkeys, the next signed action's nonce, an announced list (its
/// `admins_hash`) and when it can be applied (0 — none).
#[account]
#[derive(InitSpace)]
pub struct Admins {
    #[max_len(8)]
    pub keys: Vec<P256Key>,
    pub nonce: u64,
    pub pending_hash: [u8; 32],
    pub pending_ready_at: i64,
    /// The announced list is the owner's: only the owner cancels or replaces it (R3-7). Last, so an account written
    /// before it reads `false` from its zeroed spare space.
    pub pending_by_owner: bool,
}

/// An admin's approval of one refund (`["approval", refund_action]`): until when it may run, and the admin who gave it
/// (`admin_key_id`) — it runs only while that key is an admin.
#[account]
#[derive(InitSpace)]
pub struct RefundApproval {
    pub valid_until: i64,
    pub admin: [u8; 32],
}

/// How far ahead an admin's refund approval may run: a day.
pub const REFUND_APPROVAL_TTL: i64 = 24 * 60 * 60;

/// An admin key's id: `keccak256(x ‖ y)`.
pub fn admin_key_id(key: &P256Key) -> [u8; 32] {
    keccak::hashv(&[key.x.as_ref(), key.y.as_ref()]).to_bytes()
}

/// The approval's admin is still one of the escrow's admins.
fn require_approving_admin(admins: &Admins, approval: &RefundApproval) -> Result<()> {
    require!(admins.keys.iter().any(|key| admin_key_id(key) == approval.admin), EscrowError::NotAnAdmin);
    Ok(())
}

/// A P-256 public key (an admin's Passkey).
#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct P256Key {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

/// A browser's WebAuthn assertion (its signature is in the secp256r1 instruction before).
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct WebAuthnAssertion {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

/// An admin's signature of one action: its key, its deadline (unix seconds), the assertion.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct AdminSignature {
    pub key: P256Key,
    pub valid_until: i64,
    pub webauthn: WebAuthnAssertion,
}

/// When the operator was last disabled or named (`["operator-since"]`); written, not read by the program.
#[account]
#[derive(InitSpace)]
pub struct OperatorSince {
    pub since: i64,
}

/// An executed release or refund (its existence is the mark).
#[account]
#[derive(InitSpace)]
pub struct Operation {}

#[derive(Accounts)]
pub struct Initialize<'info> {
    /// The program's upgrade authority (checked against its ProgramData), who also pays the config's rent.
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(init, payer = payer, space = 8 + Config::INIT_SPACE, seeds = [b"config".as_ref()], bump)]
    pub config: Account<'info, Config>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ EscrowError::OnlyUpgradeAuthority)]
    pub program: Program<'info, crate::program::WelsentEscrow>,
    #[account(constraint = program_data.upgrade_authority_address == Some(payer.key()) @ EscrowError::OnlyUpgradeAuthority)]
    pub program_data: Account<'info, ProgramData>,
    pub system_program: Program<'info, System>,
}

/// The owner announces a new owner (`set_owner`) and pays the `admin-change` account's rent once.
#[derive(Accounts)]
pub struct SetOperator<'info> {
    #[account(mut)]
    pub owner: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = owner @ EscrowError::OnlyOwner)]
    pub config: Account<'info, Config>,
    #[account(init_if_needed, payer = owner, space = 8 + AdminChange::INIT_SPACE, seeds = [b"admin-change".as_ref()], bump)]
    pub change: Account<'info, AdminChange>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AcceptOwner<'info> {
    pub new_owner: Signer<'info>,
    #[account(mut, seeds = [b"config".as_ref()], bump)]
    pub config: Account<'info, Config>,
    #[account(mut, seeds = [b"admin-change".as_ref()], bump)]
    pub change: Account<'info, AdminChange>,
}

#[derive(Accounts)]
pub struct CancelChange<'info> {
    pub owner: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = owner @ EscrowError::OnlyOwner)]
    pub config: Account<'info, Config>,
    #[account(mut, seeds = [b"admin-change".as_ref()], bump)]
    pub change: Account<'info, AdminChange>,
}

#[derive(Accounts)]
#[instruction(terms: PaymentTerms, fee: u64, op_id: [u8; 32])]
pub struct ReleaseSol<'info> {
    #[account(mut)]
    pub operator: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = operator @ EscrowError::OnlyOperator)]
    pub config: Account<'info, Config>,
    #[account(init, payer = operator, space = 8 + Operation::INIT_SPACE, seeds = [b"op".as_ref(), op_id.as_ref()], bump)]
    pub op: Account<'info, Operation>,
    /// CHECK: the payment's receiver PDA (system-owned, no data); holds the SOL and signs the transfers.
    #[account(mut, seeds = [b"receiver".as_ref(), terms_hash(&terms).as_ref()], bump)]
    pub receiver: UncheckedAccount<'info>,
    /// CHECK: the terms' company (checked against them).
    #[account(mut)]
    pub company: UncheckedAccount<'info>,
    /// CHECK: the terms' treasury (checked against them).
    #[account(mut)]
    pub treasury: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(terms: PaymentTerms, amount: u64, fee: u64, op_id: [u8; 32])]
pub struct RefundSol<'info> {
    #[account(mut)]
    pub operator: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = operator @ EscrowError::OnlyOperator)]
    pub config: Account<'info, Config>,
    #[account(init, payer = operator, space = 8 + Operation::INIT_SPACE, seeds = [b"op".as_ref(), op_id.as_ref()], bump)]
    pub op: Account<'info, Operation>,
    /// CHECK: the payment's receiver PDA (system-owned, no data); signs the transfer.
    #[account(mut, seeds = [b"receiver".as_ref(), terms_hash(&terms).as_ref()], bump)]
    pub receiver: UncheckedAccount<'info>,
    /// CHECK: the bound payer (checked against the terms).
    #[account(mut)]
    pub to: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: the terms' treasury (checked against them): the refund's network fee.
    #[account(mut)]
    pub treasury: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(terms: PaymentTerms, fee: u64, op_id: [u8; 32])]
pub struct Release<'info> {
    #[account(mut)]
    pub operator: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = operator @ EscrowError::OnlyOperator)]
    pub config: Account<'info, Config>,
    #[account(init, payer = operator, space = 8 + Operation::INIT_SPACE, seeds = [b"op".as_ref(), op_id.as_ref()], bump)]
    pub op: Account<'info, Operation>,
    /// CHECK: the payment's receiver PDA (system-owned, no data); signs the transfers.
    #[account(seeds = [b"receiver".as_ref(), terms_hash(&terms).as_ref()], bump)]
    pub receiver: UncheckedAccount<'info>,
    pub mint: Account<'info, Mint>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = receiver)]
    pub receiver_token: Account<'info, TokenAccount>,
    /// CHECK: the terms' company (checked against them).
    pub company: UncheckedAccount<'info>,
    /// CHECK: the company's associated token account, opened if missing; checked by address.
    #[account(mut)]
    pub company_token: UncheckedAccount<'info>,
    /// CHECK: the terms' treasury (checked against them).
    pub treasury: UncheckedAccount<'info>,
    /// CHECK: the treasury's associated token account, opened if missing; checked by address.
    #[account(mut)]
    pub treasury_token: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(terms: PaymentTerms, amount: u64, fee: u64, op_id: [u8; 32])]
pub struct Refund<'info> {
    #[account(mut)]
    pub operator: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = operator @ EscrowError::OnlyOperator)]
    pub config: Account<'info, Config>,
    #[account(init, payer = operator, space = 8 + Operation::INIT_SPACE, seeds = [b"op".as_ref(), op_id.as_ref()], bump)]
    pub op: Account<'info, Operation>,
    /// CHECK: the payment's receiver PDA (system-owned, no data); signs the transfer.
    #[account(seeds = [b"receiver".as_ref(), terms_hash(&terms).as_ref()], bump)]
    pub receiver: UncheckedAccount<'info>,
    /// Any token the receiver holds (the invoice asset, or one sent by mistake).
    pub mint: Account<'info, Mint>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = receiver)]
    pub receiver_token: Account<'info, TokenAccount>,
    /// CHECK: the refund destination: the bound payer (checked against the terms).
    pub to: UncheckedAccount<'info>,
    /// CHECK: its associated token account, opened if missing; checked by address.
    #[account(mut)]
    pub to_token: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    /// CHECK: the terms' treasury (checked against them): the refund's network fee.
    pub treasury: UncheckedAccount<'info>,
    /// CHECK: the treasury's associated token account, opened if missing when there is a fee; checked by address.
    #[account(mut)]
    pub treasury_token: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct CloseOperations<'info> {
    #[account(mut)]
    pub operator: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = operator @ EscrowError::OnlyOperator)]
    pub config: Account<'info, Config>,
}

#[derive(Accounts)]
pub struct DisableOperator<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    #[account(mut, seeds = [b"config".as_ref()], bump)]
    pub config: Account<'info, Config>,
    #[account(init_if_needed, payer = signer, space = 8 + OperatorSince::INIT_SPACE, seeds = [b"operator-since".as_ref()], bump)]
    pub since: Account<'info, OperatorSince>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitializeAdmins<'info> {
    /// The program's upgrade authority (checked against its ProgramData), who also pays the admins' rent.
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump)]
    pub config: Account<'info, Config>,
    #[account(init, payer = payer, space = 8 + Admins::INIT_SPACE, seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ EscrowError::OnlyUpgradeAuthority)]
    pub program: Program<'info, crate::program::WelsentEscrow>,
    #[account(constraint = program_data.upgrade_authority_address == Some(payer.key()) @ EscrowError::OnlyUpgradeAuthority)]
    pub program_data: Account<'info, ProgramData>,
    pub system_program: Program<'info, System>,
}

/// An admin-signed change (the admin list): anyone sends it.
#[derive(Accounts)]
pub struct AdminSigned<'info> {
    pub payer: Signer<'info>,
    #[account(mut, seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct SetOperatorSigned<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, seeds = [b"config".as_ref()], bump)]
    pub config: Account<'info, Config>,
    #[account(mut, seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
    #[account(init_if_needed, payer = payer, space = 8 + OperatorSince::INIT_SPACE, seeds = [b"operator-since".as_ref()], bump)]
    pub since: Account<'info, OperatorSince>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AdminsByOwner<'info> {
    pub owner: Signer<'info>,
    #[account(seeds = [b"config".as_ref()], bump, has_one = owner @ EscrowError::OnlyOwner)]
    pub config: Account<'info, Config>,
    #[account(mut, seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
}

#[derive(Accounts)]
pub struct ApplyAdmins<'info> {
    #[account(mut, seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
}

#[derive(Accounts)]
#[instruction(terms: PaymentTerms, amount: u64, fee: u64, op_id: [u8; 32])]
pub struct RefundSigned<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(init, payer = payer, space = 8 + Operation::INIT_SPACE, seeds = [b"op".as_ref(), op_id.as_ref()], bump)]
    pub op: Account<'info, Operation>,
    /// CHECK: the payment's receiver PDA (system-owned, no data); signs the transfer.
    #[account(seeds = [b"receiver".as_ref(), terms_hash(&terms).as_ref()], bump)]
    pub receiver: UncheckedAccount<'info>,
    /// Any token the receiver holds (the invoice asset, or one sent by mistake).
    pub mint: Account<'info, Mint>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = receiver)]
    pub receiver_token: Account<'info, TokenAccount>,
    /// CHECK: the destination the admin signed.
    pub to: UncheckedAccount<'info>,
    /// Exactly this refund, approved by an admin; spent here.
    #[account(mut, close = payer, seeds = [b"approval".as_ref(), refund_action(&receiver.key(), &mint.key(), &to.key(), amount, fee).as_ref()], bump)]
    pub approval: Account<'info, RefundApproval>,
    /// The escrow's admins: the approval's admin must still be one (R3-17).
    #[account(seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
    /// CHECK: its associated token account, opened if missing; checked by address.
    #[account(mut)]
    pub to_token: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    /// CHECK: the terms' treasury (checked against them): the refund's network fee.
    pub treasury: UncheckedAccount<'info>,
    /// CHECK: the treasury's associated token account, opened if missing when there is a fee; checked by address.
    #[account(mut)]
    pub treasury_token: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(terms: PaymentTerms, amount: u64, fee: u64, op_id: [u8; 32])]
pub struct RefundSignedSol<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(init, payer = payer, space = 8 + Operation::INIT_SPACE, seeds = [b"op".as_ref(), op_id.as_ref()], bump)]
    pub op: Account<'info, Operation>,
    /// CHECK: the payment's receiver PDA (system-owned, no data); signs the transfer.
    #[account(mut, seeds = [b"receiver".as_ref(), terms_hash(&terms).as_ref()], bump)]
    pub receiver: UncheckedAccount<'info>,
    /// CHECK: the destination the admin signed.
    #[account(mut)]
    pub to: UncheckedAccount<'info>,
    /// Exactly this refund, approved by an admin; spent here.
    #[account(mut, close = payer, seeds = [b"approval".as_ref(), refund_action(&receiver.key(), &Pubkey::default(), &to.key(), amount, fee).as_ref()], bump)]
    pub approval: Account<'info, RefundApproval>,
    /// The escrow's admins: the approval's admin must still be one (R3-17).
    #[account(seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
    pub system_program: Program<'info, System>,
    /// CHECK: the terms' treasury (checked against them): the refund's network fee.
    #[account(mut)]
    pub treasury: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(receiver: Pubkey, mint: Pubkey, to: Pubkey, amount: u64, fee: u64)]
pub struct ApproveRefund<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, seeds = [b"admins".as_ref()], bump)]
    pub admins: Account<'info, Admins>,
    /// CHECK: the instructions sysvar (the secp256r1 verification before this instruction).
    #[account(address = instructions_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
    /// An approval left unused (a refund that did not run) is renewed by the next one.
    #[account(init_if_needed, payer = payer, space = 8 + RefundApproval::INIT_SPACE, seeds = [b"approval".as_ref(), refund_action(&receiver, &mint, &to, amount, fee).as_ref()], bump)]
    pub approval: Account<'info, RefundApproval>,
    pub system_program: Program<'info, System>,
}

#[event]
pub struct AdminsChanged { pub keys: Vec<P256Key> }
#[event]
pub struct AdminsChangeScheduled { pub admins_hash: [u8; 32], pub ready_at: i64 }
#[event]
pub struct AdminsChangeCancelled { pub admins_hash: [u8; 32] }
#[event]
pub struct AdminActionSigned { pub key: P256Key, pub nonce: u64 }
#[event]
pub struct Released { pub payment_id: [u8; 32], pub receiver: Pubkey, pub mint: Pubkey, pub to_company: u64, pub fee: u64 }
#[event]
pub struct Refunded { pub payment_id: [u8; 32], pub receiver: Pubkey, pub mint: Pubkey, pub to: Pubkey, pub amount: u64 }
#[event]
pub struct OperatorChanged { pub operator: Pubkey }
#[event]
pub struct OwnerChanged { pub owner: Pubkey }
#[event]
pub struct OwnerChangeScheduled { pub owner: Pubkey, pub ready_at: i64 }
#[event]
pub struct ChangeCancelled { pub operator: bool }
#[event]
pub struct OperatorDisabled { pub operator: Pubkey }

#[error_code]
pub enum EscrowError {
    #[msg("Only the owner")]
    OnlyOwner,
    #[msg("Only the operator")]
    OnlyOperator,
    #[msg("Nothing to release")]
    NothingToRelease,
    #[msg("The fee is above the payment's cap")]
    FeeAboveCap,
    #[msg("This payment can be refunded only to the payer it is bound to")]
    RefundDestinationBound,
    #[msg("Invalid address")]
    InvalidAddress,
    #[msg("The amount is above the receiver's balance")]
    AmountAboveBalance,
    #[msg("Only the invoice token is released")]
    WrongMint,
    #[msg("Only the program's upgrade authority initializes the escrow")]
    OnlyUpgradeAuthority,
    #[msg("A refund to an unbound address needs an admin's signature")]
    RefundMustBeScheduled,
    #[msg("Only the owner or the operator")]
    OnlyOwnerOrOperator,
    #[msg("Nothing to apply, accept or cancel, or no operator to disable")]
    NothingPending,
    #[msg("The announced change is not due yet")]
    ChangeNotDue,
    #[msg("The announced change's window has passed")]
    ChangeExpired,
    #[msg("Only the announced owner accepts the escrow")]
    OnlyPendingOwner,
    #[msg("A refund's network fee is taken only in the invoice token")]
    FeeInOtherToken,
    #[msg("Not an admin of this escrow")]
    NotAnAdmin,
    #[msg("The admin's signature does not match")]
    InvalidAdminSignature,
    #[msg("The admin's signature has expired")]
    AdminSignatureExpired,
    #[msg("Invalid admin list (1 to 8 different keys)")]
    InvalidAdmins,
    #[msg("This is not the announced admin list")]
    AdminsMismatch,
    #[msg("The owner announced the admin list: only the owner cancels or replaces it")]
    OwnerAdminsPending,
    #[msg("A refund takes a fee only when it empties the receiver")]
    FeeOnlyWhenEmptied,
    #[msg("A refund approval runs at most a day ahead")]
    ApprovalTooLong,
}

/// `chain_id`: no accounts.
#[derive(Accounts)]
pub struct ChainId {}
