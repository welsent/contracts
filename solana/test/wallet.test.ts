// welsent_wallet in LiteSVM with the encodings of signing/ (@welsent/signing/solana): mandates (SOL and token items,
// fee legs, every refusal), the Passkey checks (precompile tricks, flags, type, challenge), root operations (single and
// multi-network, replay, expiry, the root key only) under the owner's delay (audit/INTERNAL_REVIEW.md X-1: signer
// removals and cancellations at once, everything else scheduled and run unsigned after the delay), the scheduled
// transfer, and recovery (2 of 3, the recovery delay, cancel, replay) (audit/INTERNAL_REVIEW.md SW-3).
import { createHash } from 'node:crypto';
import { Keypair, PublicKey, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { mandateChallenge, merkleTree } from '@welsent/signing/mandate';
import {
  approveRecoveryInstruction, approveCancelInstruction, cancelRecoveryInstruction, approveResolveInstruction, resolveInstruction, recoveryKeysHash,
  solanaCancelChallenge, solanaResolveChallenge, executeRootProposeSafeInstruction, applySafeAddressInstruction, exitToSafeInstruction, solanaGuardAddress,
  decodeGuardAccount, createWalletV2Instruction, solanaWalletAddressV2, solanaExecutorsAddress, decodeExecutorsAccount,
  initializeExecutorRegistryInstruction, setRegistryExecutorInstructions, syncExecutorInstruction, solanaExecutorRegistryAddress, solanaRegistryAdminDigest,
  solanaSetExecutorAction, decodeExecutorRegistry, cancelRegistryAdminsSignedInstructions, proposeRegistryAdminsSignedInstructions, solanaCancelRegistryAdminsAction, solanaProposeRegistryAdminsAction, proposeRegistryAdminsByOwnerInstruction, applyRegistryAdminsInstruction,
  type SolanaCancelRequest, type SolanaResolveRequest, associatedTokenAddress, createWalletInstruction, solanaKnownRecipientAddress, solanaSettingsAddress, solanaSignerPolicyAddress, executeRecoveryInstruction, executeRootCancelScheduledInstruction,
  executeRootScheduleInstruction, executeRootSetDelayInstruction, executeRootMigrateInstruction, executeRootCancelMigrationInstruction, migrateSolInstruction, migrateTokenInstruction, registryAdminInstruction, registryInitializeInstruction, solanaMigrationAddress, solanaMigrationDestination, executeScheduledInstruction, solanaRootDelayAddress, decodeRootDelayAccount, decodeScheduledAccount, solanaScheduledAddress, executeScheduledTransferInstruction, initiateRecoveryInstruction, solanaActionsHash,
  closeMandateInstruction, closeUsedItemInstruction, solanaUsedItemAddress, TOKEN_PROGRAM, TOKEN_2022_PROGRAM, solanaAllowancesAddress, allowanceProposeInstruction,
  allowanceCancelInstruction, allowanceApplyInstruction, decodeAllowancesAccount,
  forgetKnownRecipientInstruction, mandateInstruction, memoInstruction, registerMandateInstruction, rootInstruction, rootInstructionV2, rootTransferInstruction, secp256r1Instruction,
  solanaItemLeaf, solanaMandateAddress, solanaRecoveryAddress, solanaRecoveryChallenge, solanaRootDigest, solanaVaultAddress,
  solanaWalletAddress, decodeRecoveryAccount, type SolanaMandateItem, type SolanaRecoveryRequest, type SolanaRootAction, type SolanaWebAuthn,
} from '@welsent/signing/solana';
import { hashMessage, keccak256, toHex, type Hex } from 'viem';
import { generateServerSignerKey, signServerAssertion } from '@welsent/signing/server-signer';
import { Bench, CHAIN_ID, Passkey, WALLET_PROGRAM, extension, finish, hex32, ok, refused } from './harness.ts';
import { chainIdInstruction } from '../finalize.ts';

const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const bench = new Bench([{ id: WALLET_PROGRAM, file: 'welsent_wallet.so' }]);
const program = WALLET_PROGRAM;
const executor = Keypair.generate();
const stranger = Keypair.generate();
bench.fund(executor.publicKey, 50_000_000_000n);
bench.fund(stranger.publicKey, 10_000_000_000n);

const owner = new Passkey();
/** The treasury: every new wallet is created with it, part of its address (audit/INTERNAL_REVIEW.md R2-2). */
const treasury = Keypair.generate().publicKey;
let walletIndex = 0n;
function newWallet(root: Passkey = owner) {
  walletIndex += 1n;
  const wallet = solanaWalletAddress(program, walletIndex, executor.publicKey, treasury, root.point);
  const created = bench.send([
    createWalletInstruction(program, bench.payer.publicKey, walletIndex, executor.publicKey, treasury, root.point),
  ], [bench.payer]);
  const vault = solanaVaultAddress(program, wallet);
  bench.fund(vault, 20_000_000_000n);
  return { created: created.ok, wallet, vault };
}

/** The wallet's root nonce, read from its account (8 discriminator, bump, vault bump, index, executor, root x, root y). */
const nonceOf = (wallet: PublicKey) => bench.data(wallet).readBigUInt64LE(8 + 1 + 1 + 32 + 32 + 32 + 32);
const rootKeyOf = (wallet: PublicKey) => `0x${bench.data(wallet).subarray(8 + 1 + 1 + 32 + 32, 8 + 1 + 1 + 32 + 32 + 32).toString('hex')}`;

let itemCounter = 0;
function solItem(recipient: PublicKey, amount: bigint, extra: Partial<SolanaMandateItem> = {}): SolanaMandateItem {
  itemCounter += 1;
  return {
    mint: null, recipient, amount, feeRecipient: recipient, feeAmount: 0n, validUntil: Number(bench.now()) + 3600,
    itemId: keccak256(toHex(`item-${itemCounter}`)), ...extra,
  };
}

/** Registers a mandate of `items` signed by `signer` for `wallet` (secp256r1 + register_mandate). */
function register(wallet: PublicKey, items: SolanaMandateItem[], signer: Passkey = owner, webAuthn?: SolanaWebAuthn) {
  const tree = merkleTree(items.map((item) => solanaItemLeaf(program, CHAIN_ID, wallet, item)));
  const assertion = webAuthn ?? signer.assert(mandateChallenge(tree.root));
  const result = bench.send([
    secp256r1Instruction(signer.point, assertion),
    registerMandateInstruction({ program, executor: executor.publicKey, wallet, root: tree.root, signer: signer.point, webAuthn: assertion }),
  ], [executor]);
  return { ...result, tree };
}

/**
 * The fee cap's allowances written directly (`["allowances"]`; the instructions are tested with the registry
 * below): SOL 0.08 — above the program's maximum, 0.05.
 */
function setAllowances(entries: Array<[PublicKey, bigint]>) {
  const data = Buffer.alloc(8 + 4 + 16 * 56);
  createHash('sha256').update('account:Allowances').digest().copy(data, 0, 0, 8);
  data.writeUInt32LE(entries.length, 8);
  entries.forEach(([mint, amount], i) => {
    mint.toBuffer().copy(data, 12 + i * 56);
    data.writeBigUInt64LE(amount, 12 + i * 56 + 32);
  });
  bench.programAccount(solanaAllowancesAddress(program), program, data);
}
setAllowances([[PublicKey.default, 80_000_000n]]);

/** A Token-2022 TransferFeeConfig: `bps` now, `newer` from a later epoch (maximum fee 10^12). */
function transferFeeConfig(bps: number, newer = bps): Buffer {
  const value = Buffer.alloc(108);
  value.writeBigUInt64LE(10n ** 12n, 80);
  value.writeUInt16LE(bps, 88);
  value.writeBigUInt64LE(10n ** 12n, 98);
  value.writeUInt16LE(newer, 106);
  return extension(1, value);
}
/** A Token-2022 account's TransferFeeAmount (none withheld): what an account of a mint with a transfer fee carries. */
const transferFeeAmount = extension(2, Buffer.alloc(8));

const execute = (wallet: PublicKey, item: SolanaMandateItem, root: Hex, proof: Hex[], by: Keypair = executor) =>
  bench.send([mandateInstruction({ program, chainId: CHAIN_ID, executor: by.publicKey, wallet, item, root, proof })], [by]);

type RootOptions = { signer?: Passkey; validUntil?: number; nonce?: bigint; v2?: boolean };
const DAY = 24 * 3600;
/** The default (non-mainnet) build's default root delay and recovery delay (the `mainnet` feature: 24 hours). */
const DELAY = 5 * 60;

/**
 * A root operation as the owner gets it done under the timelock: cancellations signed at once; anything else signed as
 * a schedule, then — 24 hours later — run by a stranger without a signature.
 */
function root(wallet: PublicKey, actions: SolanaRootAction[], options: RootOptions = {}) {
  if (actions.every((action) => action.kind === 'RemoveSigner' || action.kind === 'CancelRecovery')) return signedRoot(wallet, actions, options);
  const scheduled = schedule(wallet, actions, options);
  if (!scheduled.ok) return scheduled;
  bench.warp(DAY);
  return runScheduled(wallet, actions);
}

/** `execute_root_schedule` of `actions` (their hash) signed by `signer` over the wallet's current nonce. */
function schedule(wallet: PublicKey, actions: SolanaRootAction[], options: RootOptions = {}) {
  const actionsHash = solanaActionsHash(actions);
  const validUntil = options.validUntil ?? Number(bench.now()) + 600;
  const signer = options.signer ?? owner;
  const assertion = signer.assert(solanaRootDigest(program, CHAIN_ID, wallet, options.nonce ?? nonceOf(wallet), validUntil, [{ kind: 'Schedule', actionsHash }]));
  return bench.send([secp256r1Instruction(signer.point, assertion),
    executeRootScheduleInstruction({ program, payer: stranger.publicKey, wallet, actionsHash, validUntil, merkleProof: [], webAuthn: assertion })], [stranger]);
}

/** Runs scheduled `actions` (a lone Transfer through `execute_scheduled_transfer`) — no signature; `by` pays. */
function runScheduled(wallet: PublicKey, actions: SolanaRootAction[], by: Keypair = stranger) {
  const [first] = actions;
  const instruction = actions.length === 1 && first?.kind === 'Transfer'
    ? executeScheduledTransferInstruction({ program, payer: by.publicKey, wallet, transfer: first })
    : executeScheduledInstruction({ program, payer: by.publicKey, wallet, actions });
  return bench.send([instruction], [by]);
}

/**
 * A root operation of exactly `actions` signed by `signer` over the wallet's current nonce (`v2`: through
 * `execute_root_v2`, with the recovery account).
 */
function signedRoot(wallet: PublicKey, actions: SolanaRootAction[], options: RootOptions = {}) {
  const validUntil = options.validUntil ?? Number(bench.now()) + 600;
  const digest = solanaRootDigest(program, CHAIN_ID, wallet, options.nonce ?? nonceOf(wallet), validUntil, actions);
  const assertion = (options.signer ?? owner).assert(digest);
  const instruction = options.v2 === false
    ? rootInstruction({ program, wallet, actions, validUntil, merkleProof: [], webAuthn: assertion })
    : rootInstructionV2({ program, payer: stranger.publicKey, wallet, actions, validUntil, merkleProof: [], webAuthn: assertion });
  return bench.send([secp256r1Instruction((options.signer ?? owner).point, assertion), instruction], [stranger]);
}

// ------------------------------------------------------------------ mandates

{
  const { created, wallet } = newWallet();
  ok('wallet created by anyone at the address its index, executor and root key give', created);
  const alice = Keypair.generate().publicKey;
  const items = [solItem(alice, 1_000_000_000n), solItem(alice, 2_000_000_000n, { feeRecipient: treasury, feeAmount: 10_000_000n }), solItem(alice, 3_000_000_000n)];
  const registered = register(wallet, items);
  ok('a mandate of three items registered with one Passkey signature', registered.ok);
  const [first, second, third] = items as [SolanaMandateItem, SolanaMandateItem, SolanaMandateItem];
  const proofs = registered.tree.proofs;
  ok('the second item pays first: items run in any order', execute(wallet, second, registered.tree.root, proofs[1]!).ok);
  ok('… with its fee leg', bench.balance(alice) === 2_000_000_000n && bench.balance(treasury) === 10_000_000n);
  ok('the same item again refused (used)', refused(execute(wallet, second, registered.tree.root, proofs[1]!), 'already in use'));
  ok('only the executor sends items (a stranger refused)', refused(execute(wallet, first, registered.tree.root, proofs[0]!, stranger), 'OnlyExecutor'));
  ok('another amount than signed refused', refused(execute(wallet, { ...first, amount: first.amount + 1n }, registered.tree.root, proofs[0]!), 'MandateMismatch'));
  ok('another recipient than signed refused', refused(execute(wallet, { ...first, recipient: stranger.publicKey }, registered.tree.root, proofs[0]!), 'MandateMismatch'));
  ok('another item\'s proof refused', refused(execute(wallet, first, registered.tree.root, proofs[2]!), 'MandateMismatch'));

  // The account passed as recipient must be the signed one, whatever the instruction data says.
  const swapped = mandateInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item: first, root: registered.tree.root, proof: proofs[0]! });
  swapped.keys[5] = { pubkey: stranger.publicKey, isSigner: false, isWritable: true };
  ok('a recipient account other than the signed recipient refused', refused(bench.send([swapped], [executor]), 'RecipientMismatch'));

  // Another wallet of the same Passkey: its mandate account is not this wallet's.
  const other = newWallet().wallet;
  const foreign = mandateInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet: other, item: first, root: registered.tree.root, proof: proofs[0]! });
  foreign.keys[2] = { pubkey: solanaMandateAddress(program, wallet, registered.tree.root), isSigner: false, isWritable: false };
  ok('another wallet\'s registered mandate refused', refused(bench.send([foreign], [executor]), 'MandateMismatch'));

  ok('first item pays', execute(wallet, first, registered.tree.root, proofs[0]!).ok && bench.balance(alice) === 3_000_000_000n);
  bench.warp(3601);
  ok('an expired item refused', refused(execute(wallet, third, registered.tree.root, proofs[2]!), 'MandateExpired'));
}

{
  // Rent back: a used mark closes once its item expired, a mandate once its items are done — by the
  // executor only; the rent returns to it. Never earlier: an open used mark is what refuses a replay.
  const { wallet, vault } = newWallet();
  const mint = Keypair.generate().publicKey;
  bench.mint(mint);
  bench.tokenAccount(associatedTokenAddress(vault, mint), mint, vault, 100_000_000n);
  const carol = Keypair.generate().publicKey;
  const token = solItem(carol, 1_000_000n, { mint });
  const coin = solItem(carol, 1_000_000_000n);
  const later = solItem(carol, 2_000_000_000n, { validUntil: Number(bench.now()) + 7200 });
  const registered = register(wallet, [token, coin, later]);
  const root = registered.tree.root;
  ok('a token item and a SOL item paid', execute(wallet, token, root, registered.tree.proofs[0]!).ok && execute(wallet, coin, root, registered.tree.proofs[1]!).ok);
  const close = (item: SolanaMandateItem, by: Keypair = executor) => bench.send([closeUsedItemInstruction({ program, chainId: CHAIN_ID, executor: by.publicKey, wallet, item })], [by]);
  ok('a used mark refused to close before its item expired', refused(close(token), 'ItemNotExpired'));
  bench.warp(3601);
  ok('… and by anyone but the executor', refused(close(token, stranger), 'OnlyExecutor'));
  const forged = closeUsedItemInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item: token });
  forged.keys[2]!.pubkey = solanaUsedItemAddress(program, CHAIN_ID, wallet, coin);
  ok('… or with one item\'s fields for another item\'s mark', refused(bench.send([forged], [executor]), 'NotTheItem'));
  const before = bench.balance(executor.publicKey);
  ok('the token item\'s mark closes once expired, its rent back to the executor', close(token).ok
    && !bench.exists(solanaUsedItemAddress(program, CHAIN_ID, wallet, token)) && bench.balance(executor.publicKey) > before);
  ok('the SOL item\'s too (the default mint)', close(coin).ok && !bench.exists(solanaUsedItemAddress(program, CHAIN_ID, wallet, coin)));
  ok('an expired item still refused without its mark', refused(execute(wallet, coin, root, registered.tree.proofs[1]!), 'MandateExpired'));
  const closeMandate = (by: Keypair = executor) => bench.send([closeMandateInstruction({ program, executor: by.publicKey, wallet, root })], [by]);
  ok('a mandate closes by the executor only', refused(closeMandate(stranger), 'OnlyExecutor'));
  const rent = bench.balance(solanaMandateAddress(program, wallet, root));
  const beforeMandate = bench.balance(executor.publicKey);
  ok('the mandate closes, its rent back to the executor', closeMandate().ok && !bench.exists(solanaMandateAddress(program, wallet, root))
    && bench.balance(executor.publicKey) - beforeMandate === rent - 5_000n);
  ok('its open item refused without the mandate', !execute(wallet, later, root, registered.tree.proofs[2]!).ok);
}

{
  // Token items: the recipient's token account is created by the program; amounts by transfer_checked from the vault.
  const { wallet, vault } = newWallet();
  const mint = Keypair.generate().publicKey;
  bench.mint(mint);
  bench.tokenAccount(associatedTokenAddress(vault, mint), mint, vault, 100_000_000n);
  const bob = Keypair.generate().publicKey;
  const item = solItem(bob, 5_000_000n, { mint, feeRecipient: treasury, feeAmount: 50_000n });
  const registered = register(wallet, [item]);
  const paid = execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!);
  ok('a token item pays with a new recipient token account and a fee leg', paid.ok
    && bench.tokenBalance(associatedTokenAddress(bob, mint)) === 5_000_000n && bench.tokenBalance(associatedTokenAddress(treasury, mint)) === 50_000n
    && bench.tokenBalance(associatedTokenAddress(vault, mint)) === 100_000_000n - 5_050_000n);
  const otherMint = Keypair.generate().publicKey;
  bench.mint(otherMint);
  bench.tokenAccount(associatedTokenAddress(vault, otherMint), otherMint, vault, 100_000_000n);
  const another = solItem(bob, 5_000_000n, { mint });
  const second = register(wallet, [another]);
  ok('another mint than signed refused', refused(execute(wallet, { ...another, mint: otherMint }, second.tree.root, second.tree.proofs[0]!), 'MandateMismatch'));
  // The allowance set for the mint (50 tokens) is bounded by ten whole tokens of its decimals.
  setAllowances([[PublicKey.default, 80_000_000n], [mint, 50_000_000n]]);
  const capped = (feeAmount: bigint) => {
    const fee = solItem(bob, 2_000_000n, { mint, feeRecipient: treasury, feeAmount });
    const signed = register(wallet, [fee]);
    return execute(wallet, fee, signed.tree.root, signed.tree.proofs[0]!);
  };
  ok('a token fee above a twentieth plus ten whole tokens refused', refused(capped(10_100_001n), 'InvalidFee'));
  ok('… up to it, it pays', capped(10_100_000n).ok);
  setAllowances([[PublicKey.default, 80_000_000n]]);
}

{
  // Token-2022: a mint without a transfer fee or hook pays; one with either is refused in payouts.
  const { wallet, vault } = newWallet();
  const pay = (mint: PublicKey, tokenProgram = TOKEN_2022_PROGRAM) => {
    const to = Keypair.generate().publicKey;
    const item = solItem(to, 1_000_000n, { mint });
    const registered = register(wallet, [item]);
    const result = bench.send([mandateInstruction({
      program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item, root: registered.tree.root, proof: registered.tree.proofs[0]!, tokenProgram,
    })], [executor]);
    return { to, result };
  };
  const plain = Keypair.generate().publicKey;
  bench.mint(plain, 6, TOKEN_2022_PROGRAM);
  bench.tokenAccount(associatedTokenAddress(vault, plain, TOKEN_2022_PROGRAM), plain, vault, 10_000_000n, TOKEN_2022_PROGRAM);
  const paid = pay(plain);
  ok('a plain Token-2022 mint pays (its token accounts by its program)', paid.result.ok
    && bench.tokenBalance(associatedTokenAddress(paid.to, plain, TOKEN_2022_PROGRAM)) === 1_000_000n);
  ok('… named with the other token program refused', !pay(plain, TOKEN_PROGRAM).result.ok);
  const withFee = Keypair.generate().publicKey;
  bench.mint(withFee, 6, TOKEN_2022_PROGRAM, [transferFeeConfig(100)]);
  bench.tokenAccount(associatedTokenAddress(vault, withFee, TOKEN_2022_PROGRAM), withFee, vault, 10_000_000n, TOKEN_2022_PROGRAM, [transferFeeAmount]);
  ok('a mint with a transfer fee refused', refused(pay(withFee).result, 'UnsupportedMint'));
  const feeLater = Keypair.generate().publicKey;
  bench.mint(feeLater, 6, TOKEN_2022_PROGRAM, [transferFeeConfig(0, 50)]);
  ok('… a fee from a later epoch too', refused(pay(feeLater).result, 'UnsupportedMint'));
  const zeroFee = Keypair.generate().publicKey;
  bench.mint(zeroFee, 6, TOKEN_2022_PROGRAM, [transferFeeConfig(0)]);
  bench.tokenAccount(associatedTokenAddress(vault, zeroFee, TOKEN_2022_PROGRAM), zeroFee, vault, 10_000_000n, TOKEN_2022_PROGRAM, [transferFeeAmount]);
  ok('… a fee config of zero pays', pay(zeroFee).result.ok);
  const hooked = Keypair.generate().publicKey;
  const hook = Buffer.alloc(64);
  Keypair.generate().publicKey.toBuffer().copy(hook, 32);
  bench.mint(hooked, 6, TOKEN_2022_PROGRAM, [extension(14, hook)]);
  ok('a mint with a transfer hook refused', refused(pay(hooked).result, 'UnsupportedMint'));
}

{
  // A memo: signed with the item, paid only in a transaction carrying a Memo instruction of exactly it.
  const { wallet, vault } = newWallet();
  const mint = Keypair.generate().publicKey;
  bench.mint(mint);
  bench.tokenAccount(associatedTokenAddress(vault, mint), mint, vault, 100_000_000n);
  const exchange = Keypair.generate().publicKey;
  const item = solItem(exchange, 1_000_000n, { mint, memo: '583920' });
  const registered = register(wallet, [item]);
  const pay = (memo: string | null, signedMemo = '583920') => bench.send([
    ...(memo ? [memoInstruction(memo)] : []),
    mandateInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item: { ...item, memo: signedMemo }, root: registered.tree.root, proof: registered.tree.proofs[0]! }),
  ], [executor]);
  ok('without the Memo instruction refused', refused(pay(null), 'MemoMissing'));
  ok('with another memo in the transaction refused', refused(pay('583921'), 'MemoMissing'));
  ok('another memo than signed refused', refused(pay('583921', '583921'), 'MandateMismatch'));
  ok('paid with its Memo instruction', pay('583920').ok && bench.tokenBalance(associatedTokenAddress(exchange, mint)) === 1_000_000n);
  ok('once (with the memo or without)', !pay('583920').ok && !execute(wallet, { ...item, memo: null }, registered.tree.root, registered.tree.proofs[0]!).ok);
  // The executor strips the memo (audit/INTERNAL_REVIEW.md R3-6): the item without it, the memo's hash as a proof sibling.
  // Under the old leaf keccak256(leaf ‖ keccak256(memo)) that was a Merkle node whenever the plain leaf sorts below the
  // memo's hash, so the item paid once without its memo and once with it; the tagged leaf never is.
  const memoHash = keccak256(toHex('tag 9'));
  let tagged = solItem(exchange, 1_000_000n, { mint, memo: 'tag 9' });
  while (BigInt(solanaItemLeaf(program, CHAIN_ID, wallet, { ...tagged, memo: null })) > BigInt(memoHash)) tagged = solItem(exchange, 1_000_000n, { mint, memo: 'tag 9' });
  const taggedRegistered = register(wallet, [tagged]);
  ok('the item without its memo, its hash as a sibling, refused',
    !execute(wallet, { ...tagged, memo: null }, taggedRegistered.tree.root, [memoHash, ...taggedRegistered.tree.proofs[0]!]).ok);
  const sol = solItem(exchange, 2_000_000n, { memo: 'tag 7' });
  const solRegistered = register(wallet, [sol]);
  bench.fund(vault, bench.balance(vault) + 10_000_000n);
  const before = bench.balance(exchange);
  ok('a SOL item with its memo', bench.send([
    memoInstruction('tag 7'),
    mandateInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item: sol, root: solRegistered.tree.root, proof: solRegistered.tree.proofs[0]! }),
  ], [executor]).ok && bench.balance(exchange) - before === 2_000_000n);
}

// ---------------------------------------------------------- signing window, fee leg (audit/INTERNAL_REVIEW.md X-1)

{
  const { wallet } = newWallet();
  const dave = Keypair.generate().publicKey;
  const signedOn = (items: SolanaMandateItem[], origin: string, extra: { crossOrigin?: boolean | null; extra?: Record<string, string> } = {}) => {
    const tree = merkleTree(items.map((item) => solanaItemLeaf(program, CHAIN_ID, wallet, item)));
    return register(wallet, items, owner, owner.assert(mandateChallenge(tree.root), { origin, ...extra }));
  };
  const payOn = (origin: string, amount: bigint, extra: { crossOrigin?: boolean | null; extra?: Record<string, string> } = {}, to = dave) => {
    const item = solItem(to, amount);
    const registered = signedOn([item], origin, extra);
    return execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!);
  };
  ok('a new recipient from a mandate signed in the cabinet refused', refused(payOn('https://app.welsent.com', 1_000_000n), 'NotSignedInSigningWindow'));
  ok('… not known afterwards', bench.data(solanaKnownRecipientAddress(program, wallet, dave)).length === 0);
  ok('a new recipient from a mandate signed in the signing window pays', payOn('https://sign.welsent.com', 1_000_000n).ok && bench.balance(dave) === 1_000_000n);
  ok('… and is known from then on: the cabinet\'s signature pays it', payOn('https://app.welsent.com', 2_000_000n).ok && bench.balance(dave) === 3_000_000n);
  for (const origin of ['https://sign.welsent.com.evil.com', 'https://sign.welsent.co', 'http://sign.welsent.com', 'https://evil.sign.welsent.com', 'https://sign.welsent.com:443']) {
    ok(`not the signing window: ${origin}`, refused(payOn(origin, 1_000_000n, {}, Keypair.generate().publicKey), 'NotSignedInSigningWindow'));
  }
  ok('the signing window framed in another page refused', refused(payOn('https://sign.welsent.com', 1_000_000n, { crossOrigin: true, extra: { topOrigin: 'https://evil.test' } }, Keypair.generate().publicKey), 'NotSignedInSigningWindow'));
  ok('the signing window without crossOrigin (Safari) pays', payOn('https://sign.welsent.com', 1_000_000n, { crossOrigin: null }, Keypair.generate().publicKey).ok);
  ok('the staging and local windows of the testnet build pay', payOn('https://sign.welsent.dev', 1_000_000n, {}, Keypair.generate().publicKey).ok
    && payOn('http://localhost:5190', 1_000_000n, { extra: { other_keys_can_be_added_here: 'do not compare clientDataJSON against a template' } }, Keypair.generate().publicKey).ok);

  const feeItem = (feeRecipient: PublicKey, feeAmount: bigint) => {
    const item = solItem(dave, 100_000_000n, { feeRecipient, feeAmount });
    const registered = signedOn([item], 'https://sign.welsent.com');
    return execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!);
  };
  ok('a fee leg to anyone but the treasury refused', refused(feeItem(stranger.publicKey, 1_000_000n), 'InvalidFee'));
  // A twentieth (0.005 SOL) plus SOL's allowance — 0.05, the program's maximum, though 0.08 is set.
  ok('a fee leg above a twentieth plus the allowance refused', refused(feeItem(treasury, 55_000_001n), 'InvalidFee'));
  ok('… up to it, a small payout carries its network fee', feeItem(treasury, 55_000_000n).ok);
  const before = bench.balance(treasury);
  ok('a fee leg of a twentieth to the treasury pays', feeItem(treasury, 5_000_000n).ok && bench.balance(treasury) - before === 5_000_000n);

  // Property (docs/THREAT_MODEL.md W4, W3): random amounts and fees — a fee leg up to a twentieth plus SOL's allowance
  // (0.05) pays exactly that, above it nothing moves, and no item pays twice. A fixed seed: the same cases every run.
  const vault = solanaVaultAddress(program, wallet);
  bench.fund(vault, 200_000_000_000n);
  let seed = 0x5eed2026n;
  const random = (bound: bigint) => {
    seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 64n);
    return seed % bound;
  };
  const broken: string[] = [];
  for (let i = 0; i < 48; i += 1) {
    const amount = 1n + random(2_000_000_000n);
    const fee = random(200_000_000n);
    const item = solItem(dave, amount, fee === 0n ? {} : { feeRecipient: treasury, feeAmount: fee });
    const registered = signedOn([item], 'https://sign.welsent.com');
    const [treasuryBefore, daveBefore] = [bench.balance(treasury), bench.balance(dave)];
    const paid = execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!).ok;
    const within = fee <= amount / 20n + 50_000_000n;
    const exact = within
      ? paid && bench.balance(treasury) - treasuryBefore === fee && bench.balance(dave) - daveBefore === amount
      : !paid && bench.balance(treasury) === treasuryBefore && bench.balance(dave) === daveBefore;
    const again = execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!).ok;
    if (!exact || again) broken.push(`amount ${amount}, fee ${fee}: paid ${paid}, again ${again}`);
  }
  ok(`property: 48 random fee legs paid exactly up to the cap, refused above it, never twice${broken.length ? ` — ${broken.join('; ')}` : ''}`, broken.length === 0);

  // The treasury is part of the address (audit/INTERNAL_REVIEW.md R2-2) — another treasury is another wallet; nobody
  // writes it but create_wallet.
  ok('the wallet\'s settings hold the treasury it was created with', bench.data(solanaSettingsAddress(program, wallet)).subarray(8 + 32, 8 + 64).equals(treasury.toBuffer()));
  ok('the same owner and index with another treasury is another wallet', !solanaWalletAddress(program, walletIndex, executor.publicKey, stranger.publicKey, owner.point).equals(wallet));
  ok('a wallet cannot be created again with another treasury at its address', refused(bench.send([{
    ...createWalletInstruction(program, stranger.publicKey, walletIndex, executor.publicKey, stranger.publicKey, owner.point),
    keys: createWalletInstruction(program, stranger.publicKey, walletIndex, executor.publicKey, stranger.publicKey, owner.point).keys
      .map((key, i) => (i === 1 ? { ...key, pubkey: wallet } : i === 2 ? { ...key, pubkey: solanaSettingsAddress(program, wallet) } : key)),
  } as TransactionInstruction], [stranger]), 'ConstraintSeeds'));
  // There is no `init_settings` instruction: the settings are written only by create_wallet and scheduled actions.
  const initSettings = new TransactionInstruction({
    programId: program, data: Buffer.concat([createHash('sha256').update('global:init_settings').digest().subarray(0, 8), stranger.publicKey.toBuffer()]),
    keys: [{ pubkey: executor.publicKey, isSigner: true, isWritable: true }, { pubkey: wallet, isSigner: false, isWritable: false },
      { pubkey: solanaSettingsAddress(program, wallet), isSigner: false, isWritable: true }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }],
  });
  ok('the executor has no way to set it any more', refused(bench.send([initSettings], [executor]), 'InstructionFallbackNotFound'));
  ok('a treasury of the default key refused', refused(bench.send([createWalletInstruction(program, stranger.publicKey, 999n, executor.publicKey, PublicKey.default, owner.point)], [stranger]), 'InvalidFee'));
  const next = Keypair.generate().publicKey;
  bench.fund(next, 1_000_000_000n);
  ok('a new treasury only by a scheduled root action', refused(signedRoot(wallet, [{ kind: 'SetTreasury', treasury: next }]), 'MustBeScheduled')
    && root(wallet, [{ kind: 'SetTreasury', treasury: next }]).ok);
  ok('fee legs go to the new treasury', feeItem(next, 1_000_000n).ok && refused(feeItem(treasury, 1_000_000n), 'InvalidFee'));
}

// ------------------------------------------------------------------ known-only signers

{
  // A company's server key writes its own clientDataJSON: it can claim the signing window's origin. Added as known-only
  // it pays only recipients the wallet has paid.
  const { wallet } = newWallet();
  const server = new Passkey();
  const erin = Keypair.generate().publicKey;
  const payBy = (signer: Passkey, to: PublicKey, origin = 'https://sign.welsent.com') => {
    const item = solItem(to, 1_000_000n);
    const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, item)]);
    const registered = register(wallet, [item], signer, signer.assert(mandateChallenge(tree.root), { origin }));
    return registered.ok ? execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!) : registered;
  };
  ok('a known-only signer only by a scheduled root action', refused(signedRoot(wallet, [{ kind: 'AddKnownOnlySigner', key: server.point }]), 'MustBeScheduled')
    && root(wallet, [{ kind: 'AddKnownOnlySigner', key: server.point }]).ok);
  ok('… kept in the wallet\'s signer policy', bench.data(solanaSignerPolicyAddress(program, wallet)).length > 0);
  ok('it never pays a new recipient, even claiming the signing window', refused(payBy(server, erin), 'KnownRecipientsOnly'));
  ok('the owner pays the recipient in the signing window', payBy(owner, erin).ok);
  ok('… then the known-only signer pays it', payBy(server, erin, 'https://api.example.com').ok && bench.balance(erin) === 2_000_000n);
  // The SDK's own key and assertion (@welsent/signing/server-signer): accepted as a signer, still known-only.
  const sdk = generateServerSignerKey();
  const sdkSigner = { point: sdk.publicKey } as unknown as Passkey;
  const sdkPay = (to: PublicKey) => {
    const item = solItem(to, 1_000_000n);
    const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, item)]);
    const registered = register(wallet, [item], sdkSigner, signServerAssertion(sdk.privateKey, mandateChallenge(tree.root)));
    return registered.ok ? execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!) : registered;
  };
  ok('the SDK\'s key added as known-only', root(wallet, [{ kind: 'AddKnownOnlySigner', key: sdk.publicKey }]).ok);
  ok('… its assertion pays a known recipient', sdkPay(erin).ok && bench.balance(erin) === 3_000_000n);
  ok('… and never a new one', refused(sdkPay(Keypair.generate().publicKey), 'KnownRecipientsOnly'));
  ok('removed at once, it pays nothing', signedRoot(wallet, [{ kind: 'RemoveSigner', key: server.point }]).ok
    && refused(payBy(server, erin), 'UnknownSigner'));
  ok('added again as an ordinary signer, the flag is gone', root(wallet, [{ kind: 'AddSigner', key: server.point }]).ok
    && payBy(server, Keypair.generate().publicKey).ok);
  // Another wallet's policy is no use: the payout checks the account's address.
  const other = newWallet().wallet;
  ok('a known-only signer on another wallet', root(other, [{ kind: 'AddKnownOnlySigner', key: server.point }]).ok);
  const fresh = Keypair.generate().publicKey;
  const item = solItem(fresh, 1_000_000n);
  const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, item)]);
  register(wallet, [item], server, server.assert(mandateChallenge(tree.root), { origin: 'https://sign.welsent.com' }));
  const swapped = mandateInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item, root: tree.root, proof: tree.proofs[0]! });
  swapped.keys[swapped.keys.length - 1] = { pubkey: solanaSignerPolicyAddress(program, Keypair.generate().publicKey), isSigner: false, isWritable: false };
  ok('a signer policy account other than the wallet\'s refused', refused(bench.send([swapped], [executor]), 'ConstraintSeeds'));
}

// ------------------------------------------------------------------ Passkey checks (register_mandate)

{
  const { wallet } = newWallet();
  const carol = Keypair.generate().publicKey;
  const items = [solItem(carol, 1_000_000n)];
  const leafRoot = merkleTree(items.map((item) => solanaItemLeaf(program, CHAIN_ID, wallet, item))).root;
  const challenge = mandateChallenge(leafRoot);
  const registerOnly = (assertion: SolanaWebAuthn, signer = owner) => registerMandateInstruction({ program, executor: executor.publicKey, wallet, root: leafRoot, signer: signer.point, webAuthn: assertion });

  ok('a Passkey that is not a signer of the wallet refused', refused(register(wallet, items, new Passkey()), 'UnknownSigner'));
  ok('no secp256r1 verification before the instruction refused', refused(bench.send([registerOnly(owner.assert(challenge))], [executor]), 'SignatureMissing'));
  const attacker = new Passkey();
  const attackerAssertion = attacker.assert(challenge);
  ok('the precompile verified another key (the attacker\'s) — refused',
    !bench.send([secp256r1Instruction(attacker.point, attackerAssertion), registerOnly(attackerAssertion)], [executor]).ok);
  ok('without user verification (flags UP only) refused', refused(register(wallet, items, owner, owner.assert(challenge, { flags: 0x01 })), 'InvalidSignature'));
  ok('a webauthn.create assertion refused', refused(register(wallet, items, owner, owner.assert(challenge, { type: 'webauthn.create' })), 'InvalidSignature'));
  ok('a signature of another challenge refused', refused(register(wallet, items, owner, owner.assert(mandateChallenge(hex32(1n)))), 'InvalidSignature'));

  // The precompile reads its data from instruction 0 (itself) instead of "this instruction": it still verifies, but the
  // program only accepts data inside the verification instruction (index 0xffff).
  const assertion = owner.assert(challenge);
  const indexed = secp256r1Instruction(owner.point, assertion);
  const data = Buffer.from(indexed.data);
  for (const field of [1, 3, 6]) data.writeUInt16LE(0, 2 + field * 2);
  ok('verification data taken from another instruction refused', refused(bench.send([new TransactionInstruction({ ...indexed, data }), registerOnly(assertion)], [executor]), 'SignatureMissing'));

  // High S: the same signature with s → n − s.
  const high = Buffer.from(secp256r1Instruction(owner.point, assertion).data);
  const s = BigInt(`0x${high.subarray(16 + 33 + 32, 16 + 33 + 64).toString('hex')}`);
  Buffer.from((P256_N - s).toString(16).padStart(64, '0'), 'hex').copy(high, 16 + 33 + 32);
  ok('a high-S signature refused', refused(bench.send([new TransactionInstruction({ programId: indexed.programId, keys: [], data: high }), registerOnly(assertion)], [executor]), 'InstructionError(0'));

  // Two signatures in one verification instruction (both the same, so the precompile passes): the program wants one.
  const single = secp256r1Instruction(owner.point, assertion).data;
  const body = single.subarray(16);
  const shift = 14;
  const double = Buffer.alloc(2 + 14 * 2 + body.length);
  double.writeUInt8(2, 0);
  for (const entry of [0, 1]) {
    for (let field = 0; field < 7; field += 1) {
      const value = single.readUInt16LE(2 + field * 2);
      double.writeUInt16LE([0, 2, 4].includes(field) ? value + shift : value, 2 + entry * 14 + field * 2);
    }
  }
  body.copy(double, 2 + 14 * 2);
  ok('a verification instruction with two signatures refused', refused(bench.send([new TransactionInstruction({ programId: indexed.programId, keys: [], data: double }), registerOnly(assertion)], [executor]), 'SignatureMissing'));
  ok('the genuine assertion still registers', register(wallet, items, owner, assertion).ok);
}

// ------------------------------------------------------------------ root operations

{
  const { wallet, vault } = newWallet();
  const second = new Passkey();
  ok('a root operation adds a signer (anyone submits)', root(wallet, [{ kind: 'AddSigner', key: second.point }]).ok);
  const dave = Keypair.generate().publicKey;
  const item = solItem(dave, 1_000_000_000n);
  const registered = register(wallet, [item], second);
  ok('the new signer\'s mandate pays', registered.ok && execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!).ok);

  const nonce = nonceOf(wallet);
  const validUntil = Number(bench.now()) + 600;
  const actions: SolanaRootAction[] = [{ kind: 'RemoveSigner', key: second.point }];
  const assertion = owner.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonce, validUntil, actions));
  const instruction = rootInstruction({ program, wallet, actions, validUntil, merkleProof: [], webAuthn: assertion });
  ok('the signer removed', bench.send([secp256r1Instruction(owner.point, assertion), instruction], [stranger]).ok);
  ok('the same signed root operation again refused (the nonce moved)', refused(bench.send([secp256r1Instruction(owner.point, assertion), instruction], [stranger]), 'InvalidSignature'));
  const later = solItem(dave, 1_000_000_000n);
  const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, later)]);
  ok('a removed signer cannot register', refused(register(wallet, [later], second), 'UnknownSigner'));
  ok('a mandate registered before the removal stops paying', (() => {
    root(wallet, [{ kind: 'AddSigner', key: second.point }]);
    const anotherItem = solItem(dave, 500_000_000n);
    const reg = register(wallet, [anotherItem], second);
    root(wallet, [{ kind: 'RemoveSigner', key: second.point }]);
    return reg.ok && !execute(wallet, anotherItem, reg.tree.root, reg.tree.proofs[0]!).ok;
  })());
  void tree;

  ok('a root operation signed by a signer that is not the root key refused', (() => {
    root(wallet, [{ kind: 'AddSigner', key: second.point }]);
    return !root(wallet, [{ kind: 'SetExecutor', executor: stranger.publicKey }], { signer: second }).ok;
  })());
  ok('an expired root operation refused', refused(root(wallet, [{ kind: 'SetExecutor', executor: stranger.publicKey }], { validUntil: Number(bench.now()) - 1 }), 'OperationExpired'));
  ok('a root operation for another nonce refused', refused(root(wallet, [{ kind: 'SetExecutor', executor: stranger.publicKey }], { nonce: nonceOf(wallet) + 1n }), 'InvalidSignature'));
  // The root key never cancels a recovery (the recovery keys do), with or without the recovery account.
  ok('the root key cannot cancel a recovery', refused(signedRoot(wallet, [{ kind: 'CancelRecovery' }], { v2: false }), 'RootCannotCancelRecovery')
    && refused(signedRoot(wallet, [{ kind: 'CancelRecovery' }]), 'RootCannotCancelRecovery'));

  // Several networks at once: the Passkey signs the EIP-191 hash of the Merkle root of every network's digest.
  const newSigner = new Passkey();
  const multiActions: SolanaRootAction[] = [{ kind: 'AddSigner', key: newSigner.point }];
  const multiHash = solanaActionsHash(multiActions);
  const multiUntil = Number(bench.now()) + 600;
  const digest = solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), multiUntil, [{ kind: 'Schedule', actionsHash: multiHash }]);
  const multi = merkleTree([digest, keccak256(toHex('an EVM user operation hash')), keccak256(toHex('a TRON root digest'))]);
  const multiAssertion = owner.assert(hashMessage({ raw: multi.root }));
  const multiRun = bench.send([secp256r1Instruction(owner.point, multiAssertion),
    executeRootScheduleInstruction({ program, payer: stranger.publicKey, wallet, actionsHash: multiHash, validUntil: multiUntil, merkleProof: multi.proofs[0]!, webAuthn: multiAssertion })], [stranger]);
  bench.warp(DAY);
  ok('a multi-network root operation adds a signer (scheduled, run 24 hours later)', multiRun.ok && runScheduled(wallet, multiActions).ok);

  // Root transfer: the owner withdraws without the executor — scheduled, then anyone submits and pays.
  const erin = Keypair.generate().publicKey;
  const transfer = { kind: 'Transfer' as const, mint: PublicKey.default, to: erin, amount: 1_500_000_000n };
  ok('a root transfer under a signature alone refused (it must be scheduled)', (() => {
    const until = Number(bench.now()) + 600;
    const assertion = owner.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), until, [transfer]));
    return refused(bench.send([secp256r1Instruction(owner.point, assertion),
      rootTransferInstruction({ program, payer: stranger.publicKey, wallet, transfer, validUntil: until, merkleProof: [], webAuthn: assertion })], [stranger]), 'MustBeScheduled');
  })());
  ok('a scheduled transfer of SOL run by a stranger paying for it, with no signature', root(wallet, [transfer]).ok && bench.balance(erin) === 1_500_000_000n);
  ok('a Transfer through execute_scheduled refused', schedule(wallet, [transfer]).ok && (bench.warp(DAY), refused(bench.send([
    executeScheduledInstruction({ program, payer: stranger.publicKey, wallet, actions: [transfer] })], [stranger]), 'TransferAlone')));
  const pair: SolanaRootAction[] = [{ kind: 'AddSigner', key: new Passkey().point }, transfer];
  ok('a Transfer with another action refused', schedule(wallet, pair).ok && (bench.warp(DAY), refused(runScheduled(wallet, pair), 'TransferAlone')));
  const wrongTo = executeScheduledTransferInstruction({ program, payer: stranger.publicKey, wallet, transfer });
  wrongTo.keys[3] = { pubkey: stranger.publicKey, isSigner: false, isWritable: true };
  ok('a scheduled transfer to an account other than the signed recipient refused', refused(bench.send([wrongTo], [stranger]), 'RecipientMismatch'));

  const newOwner = new Passkey();
  ok('SetRootKey hands the root to a new Passkey', root(wallet, [{ kind: 'SetRootKey', key: newOwner.point }]).ok && rootKeyOf(wallet) === newOwner.x);
  ok('the old root key refused afterwards', refused(root(wallet, [{ kind: 'SetExecutor', executor: stranger.publicKey }]), 'InvalidSignature'));
  ok('the new root key works', root(wallet, [{ kind: 'AddSigner', key: new Passkey().point }], { signer: newOwner }).ok);
  void vault;
}

// ------------------------------------------------------------------ the root timelock (audit/INTERNAL_REVIEW.md X-1)

{
  const { wallet } = newWallet();
  const signer = new Passkey();
  ok('a signature alone adds no signer (it must be scheduled)', refused(signedRoot(wallet, [{ kind: 'AddSigner', key: signer.point }]), 'MustBeScheduled'));
  ok('a cancellation does not carry anything along', refused(signedRoot(wallet, [{ kind: 'RemoveSigner', key: signer.point }, { kind: 'SetExecutor', executor: stranger.publicKey }]), 'MustBeScheduled'));
  const add: SolanaRootAction[] = [{ kind: 'AddSigner', key: signer.point }];
  ok('scheduled', schedule(wallet, add).ok);
  bench.warp(DELAY - 60);
  ok('not before the delay', refused(runScheduled(wallet, add), 'ScheduleNotDue'));
  ok('other actions than the scheduled ones never run', refused(runScheduled(wallet, [{ kind: 'AddSigner', key: new Passkey().point }]), 'AccountNotInitialized'));
  bench.warp(60);
  ok('after the delay anyone runs it without a signature', runScheduled(wallet, add).ok);
  ok('once', refused(runScheduled(wallet, add), 'AccountNotInitialized'));

  const executorChange: SolanaRootAction[] = [{ kind: 'SetExecutor', executor: stranger.publicKey }];
  schedule(wallet, executorChange);
  bench.warp(DELAY + 7 * DAY + 1);
  ok('not after its 7-day window', refused(runScheduled(wallet, executorChange), 'ScheduleExpired'));

  const later: SolanaRootAction[] = [{ kind: 'SetExecutor', executor: Keypair.generate().publicKey }];
  schedule(wallet, later);
  const cancelUntil = Number(bench.now()) + 600;
  const laterHash = solanaActionsHash(later);
  const cancelAssertion = owner.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), cancelUntil, [{ kind: 'CancelScheduled', actionsHash: laterHash }]));
  ok('the owner cancels it at once', bench.send([secp256r1Instruction(owner.point, cancelAssertion),
    executeRootCancelScheduledInstruction({ program, payer: stranger.publicKey, wallet, actionsHash: laterHash, validUntil: cancelUntil, merkleProof: [], webAuthn: cancelAssertion })], [stranger]).ok);
  bench.warp(DAY);
  ok('a cancelled operation never runs', refused(runScheduled(wallet, later), 'AccountNotInitialized'));

  // What the old key planned dies with a new root key.
  const planned: SolanaRootAction[] = [{ kind: 'Transfer', mint: PublicKey.default, to: Keypair.generate().publicKey, amount: 1_000_000n }];
  schedule(wallet, planned);
  const heir = new Passkey();
  ok('a new root key (itself scheduled) …', root(wallet, [{ kind: 'SetRootKey', key: heir.point }]).ok);
  ok('… voids what the earlier key scheduled', refused(runScheduled(wallet, planned), 'ScheduleVoided'));

  // Payouts never wait.
  const item = solItem(Keypair.generate().publicKey, 1_000_000n);
  const reg = register(wallet, [item]);
  ok('a payout runs at once, no timelock', reg.ok && execute(wallet, item, reg.tree.root, reg.tree.proofs[0]!).ok);
}

// ------------------------------------------------------------------ the owner's delay

{
  const { wallet } = newWallet();
  const setDelay = (delay: number, signer: Passkey = owner) => {
    const validUntil = Number(bench.now()) + 600;
    const assertion = signer.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), validUntil, [{ kind: 'SetRootDelay', delay }]));
    return bench.send([secp256r1Instruction(signer.point, assertion),
      executeRootSetDelayInstruction({ program, payer: stranger.publicKey, wallet, delay, validUntil, merkleProof: [], webAuthn: assertion })], [stranger]);
  };
  const readyAt = (actions: SolanaRootAction[]) => decodeScheduledAccount(bench.data(solanaScheduledAddress(program, wallet, solanaActionsHash(actions)))).readyAt;
  const delayOf = () => decodeRootDelayAccount(bench.data(solanaRootDelayAddress(program, wallet)));

  const first: SolanaRootAction[] = [{ kind: 'SetExecutor', executor: Keypair.generate().publicKey }];
  ok('no delay account: the default', schedule(wallet, first).ok && readyAt(first) === Number(bench.now()) + DELAY);
  ok('a raise applies at once', setDelay(2 * DAY).ok && delayOf() === 2 * DAY);
  ok('… another Passkey cannot', refused(setDelay(3 * DAY, new Passkey()), 'InvalidSignature'));
  ok('… never above 72 hours', refused(setDelay(3 * DAY + 1), 'DelayTooLong'));
  const second: SolanaRootAction[] = [{ kind: 'SetExecutor', executor: Keypair.generate().publicKey }];
  ok('a new plan takes the new delay', schedule(wallet, second).ok && readyAt(second) === Number(bench.now()) + 2 * DAY);
  ok('a shorter delay is not a signature away', refused(setDelay(3600), 'MustBeScheduled'));
  ok('… nor through execute_root', refused(signedRoot(wallet, [{ kind: 'SetRootDelay', delay: 0 }]), 'MustBeScheduled'));
  const lowest: SolanaRootAction[] = [{ kind: 'SetRootDelay', delay: DELAY }];
  ok('lowering it is scheduled under the current 48 hours', schedule(wallet, lowest).ok && readyAt(lowest) === Number(bench.now()) + 2 * DAY);
  bench.warp(2 * DAY - 60);
  ok('… not before', refused(runScheduled(wallet, lowest), 'ScheduleNotDue'));
  bench.warp(60);
  ok('… then anyone runs it', runScheduled(wallet, lowest).ok && delayOf() === DELAY);
  // Never below the minimum (5 minutes in the default build; 1 hour with the `mainnet` feature).
  const zero: SolanaRootAction[] = [{ kind: 'SetRootDelay', delay: 0 }];
  ok('zero is refused when it runs', schedule(wallet, zero).ok && (bench.warp(DELAY), refused(runScheduled(wallet, zero), 'DelayTooShort')));
  const transfer: SolanaRootAction[] = [{ kind: 'Transfer', mint: PublicKey.default, to: Keypair.generate().publicKey, amount: 1_000_000n }];
  ok('at the minimum a transfer still waits it', schedule(wallet, transfer).ok && refused(runScheduled(wallet, transfer), 'ScheduleNotDue'));
  ok('raising it back applies at once', setDelay(DAY).ok && delayOf() === DAY);
}

// ------------------------------------------------------------------ recovery

{
  const { wallet } = newWallet();
  const keys = [new Passkey(), new Passkey(), new Passkey()];
  ok('2 of 3 recovery keys set by the root key', root(wallet, [{ kind: 'SetRecoveryKeys', threshold: 2, keys: keys.map((key) => key.point), scopeModule: hex32(0n), scopeAccount: hex32(0n) }]).ok);
  const newOwner = new Passkey();
  let requestCounter = 0;
  const request = (): SolanaRecoveryRequest => ({
    requestId: keccak256(toHex(`request-${(requestCounter += 1)}`)), newX: newOwner.x, newY: newOwner.y,
    authenticatorIdHash: keccak256(toHex('credential')), validUntil: Number(bench.now()) + 3600,
  });
  const approve = (req: SolanaRecoveryRequest, key: Passkey) => {
    const assertion = key.assert(solanaRecoveryChallenge(null, wallet, req));
    return bench.send([secp256r1Instruction(key.point, assertion), approveRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: key.point, webAuthn: assertion })], [stranger]);
  };
  const initiate = (req: SolanaRecoveryRequest) => bench.send([initiateRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req })], [stranger]);
  const executeRecovery = () => bench.send([executeRecoveryInstruction({ program, wallet })], [stranger]);

  const first = request();
  ok('a key that is not a recovery key cannot approve', refused(approve(first, new Passkey()), 'NotARecoveryKey'));
  ok('one approval', approve(first, keys[0]!).ok);
  ok('one of two approvals cannot start the recovery', refused(initiate(first), 'NotEnoughApprovals'));
  ok('the same key approving twice still counts once', approve(first, keys[0]!).ok && !initiate(first).ok);
  ok('a second key approves, the timelock starts', approve(first, keys[2]!).ok && initiate(first).ok);
  ok('the same request cannot start again', approve(first, keys[0]!).ok && approve(first, keys[1]!).ok && refused(initiate(first), 'already in use'));
  ok('execution before the delay refused', refused(executeRecovery(), 'TimelockNotElapsed'));

  // The root key cannot cancel it; the recovery keys (any two) do. A pending request is never replaced.
  ok('the root key cannot cancel the pending recovery', refused(signedRoot(wallet, [{ kind: 'CancelRecovery' }]), 'RootCannotCancelRecovery'));
  const replacement = request();
  ok('a pending request is never replaced', approve(replacement, keys[0]!).ok && approve(replacement, keys[1]!).ok && refused(initiate(replacement), 'RecoveryPending'));
  const cancel: SolanaCancelRequest = { requestId: first.requestId, validUntil: Number(bench.now()) + 3600 };
  const approveCancel = (req: SolanaCancelRequest, key: Passkey) => {
    const assertion = key.assert(solanaCancelChallenge(null, wallet, req));
    return bench.send([secp256r1Instruction(key.point, assertion), approveCancelInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: key.point, webAuthn: assertion })], [stranger]);
  };
  const cancelRecovery = (req: SolanaCancelRequest) => bench.send([cancelRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req })], [stranger]);
  ok('one recovery key does not cancel', approveCancel(cancel, keys[1]!).ok && refused(cancelRecovery(cancel), 'NotEnoughApprovals'));
  ok('two recovery keys (not those that started it) cancel', approveCancel(cancel, keys[1]!).ok && approveCancel(cancel, keys[2]!).ok
    && cancelRecovery(cancel).ok && decodeRecoveryAccount(bench.data(solanaRecoveryAddress(program, wallet))).pending === null);
  bench.warp(DELAY + 1);
  ok('nothing to execute after a cancel', refused(executeRecovery(), 'NoPendingRecovery'));

  const second = request();
  ok('a new request with two approvals starts', approve(second, keys[1]!).ok && approve(second, keys[2]!).ok && initiate(second).ok);
  bench.warp(DELAY - 60);
  ok('still refused a minute before the delay', refused(executeRecovery(), 'TimelockNotElapsed'));
  bench.warp(61);
  ok('after the delay anyone executes: the new Passkey is the root key', executeRecovery().ok && rootKeyOf(wallet) === newOwner.x);
  ok('the previous root key refused', refused(root(wallet, [{ kind: 'SetExecutor', executor: stranger.publicKey }]), 'InvalidSignature'));
  const frank = Keypair.generate().publicKey;
  const oldItem = solItem(frank, 1_000_000n);
  ok('the previous owner can no longer register mandates', refused(register(wallet, [oldItem]), 'UnknownSigner'));
  const newItem = solItem(frank, 1_000_000n);
  const reg = register(wallet, [newItem], newOwner);
  ok('the new owner is the only mandate signer and pays', reg.ok && execute(wallet, newItem, reg.tree.root, reg.tree.proofs[0]!).ok);

  // One recovery key signs another request under the same id (another new owner; audit/INTERNAL_REVIEW.md SW-4). The
  // other keys' approvals of the genuine request stay; the stray request collects its own and cannot start alone.
  {
    const { wallet: target } = newWallet();
    const guards = [new Passkey(), new Passkey(), new Passkey()];
    root(target, [{ kind: 'SetRecoveryKeys', threshold: 2, keys: guards.map((key) => key.point), scopeModule: hex32(0n), scopeAccount: hex32(0n) }]);
    const genuine: SolanaRecoveryRequest = {
      requestId: keccak256(toHex('shared-id')), newX: newOwner.x, newY: newOwner.y, authenticatorIdHash: keccak256(toHex('genuine')), validUntil: Number(bench.now()) + 3600,
    };
    const intruder = new Passkey();
    const stray: SolanaRecoveryRequest = { ...genuine, newX: intruder.x, newY: intruder.y };
    const approveOn = (req: SolanaRecoveryRequest, key: Passkey) => {
      const assertion = key.assert(solanaRecoveryChallenge(null, target, req));
      return bench.send([secp256r1Instruction(key.point, assertion), approveRecoveryInstruction({ program, payer: stranger.publicKey, wallet: target, request: req, key: key.point, webAuthn: assertion })], [stranger]);
    };
    approveOn(genuine, guards[0]!);
    ok('a recovery key approving another request under the same id is kept apart', approveOn(stray, guards[2]!).ok);
    ok('the stray request cannot start on one approval',
      refused(bench.send([initiateRecoveryInstruction({ program, payer: stranger.publicKey, wallet: target, request: stray })], [stranger]), 'NotEnoughApprovals'));
    approveOn(genuine, guards[1]!);
    ok('the genuine request still starts with its two approvals',
      bench.send([initiateRecoveryInstruction({ program, payer: stranger.publicKey, wallet: target, request: genuine })], [stranger]).ok
      && decodeRecoveryAccount(bench.data(solanaRecoveryAddress(program, target))).pending?.newX === newOwner.x);
  }

  // No key change while a recovery is pending (not even a plan); afterwards old keys stop counting.
  const third = request();
  approve(third, keys[0]!);
  approve(third, keys[1]!);
  initiate(third);
  const fresh = [new Passkey()];
  const setFresh: SolanaRootAction[] = [{ kind: 'SetRecoveryKeys', threshold: 1, keys: fresh.map((key) => key.point), scopeModule: hex32(0n), scopeAccount: hex32(0n) }];
  ok('the recovery keys do not change while a recovery is pending', refused(schedule(wallet, setFresh, { signer: newOwner }), 'RecoveryPending'));
  const cancelThird: SolanaCancelRequest = { requestId: third.requestId, validUntil: Number(bench.now()) + 3600 };
  approveCancel(cancelThird, keys[0]!);
  approveCancel(cancelThird, keys[2]!);
  ok('… cancelled by the recovery keys, then they change', cancelRecovery(cancelThird).ok && root(wallet, setFresh, { signer: newOwner }).ok);
  ok('an old recovery key no longer approves', refused(approve(request(), keys[2]!), 'NotARecoveryKey'));
  ok('only fixed policies: 2 of 2 refused', refused(root(wallet, [{ kind: 'SetRecoveryKeys', threshold: 2, keys: [keys[0]!.point, keys[1]!.point], scopeModule: hex32(0n), scopeAccount: hex32(0n) }], { signer: newOwner }), 'InvalidPolicy'));
  ok('a half scope (module without account) refused', refused(root(wallet, [{ kind: 'SetRecoveryKeys', threshold: 1, keys: [keys[0]!.point], scopeModule: hex32(1n), scopeAccount: hex32(0n) }], { signer: newOwner }), 'InvalidScope'));
}

// ------------------------------------------------------------------ recovery above root, the exit address

{
  const recoveryKey = new Passkey();
  const newOwner = new Passkey();
  let counter = 0;
  const setup = () => {
    const { wallet, vault } = newWallet();
    root(wallet, [{ kind: 'SetRecoveryKeys', threshold: 1, keys: [recoveryKey.point], scopeModule: hex32(0n), scopeAccount: hex32(0n) }]);
    return { wallet, vault };
  };
  const recoveryRequest = (owner_: Passkey): SolanaRecoveryRequest => ({
    requestId: keccak256(toHex(`v11-request-${(counter += 1)}`)), newX: owner_.x, newY: owner_.y, authenticatorIdHash: keccak256(toHex('credential')),
    validUntil: Number(bench.now()) + 3600,
  });
  const start = (wallet: PublicKey, owner_: Passkey = new Passkey(), key: Passkey = recoveryKey) => {
    const req = recoveryRequest(owner_);
    const assertion = key.assert(solanaRecoveryChallenge(null, wallet, req));
    const approved = bench.send([secp256r1Instruction(key.point, assertion), approveRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: key.point, webAuthn: assertion })], [stranger]);
    return { req, approved, result: bench.send([initiateRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req })], [stranger]) };
  };
  const cancelBy = (wallet: PublicKey, requestId: Hex, key: Passkey = recoveryKey) => {
    const req: SolanaCancelRequest = { requestId, validUntil: Number(bench.now()) + 3600 };
    const assertion = key.assert(solanaCancelChallenge(null, wallet, req));
    bench.send([secp256r1Instruction(key.point, assertion), approveCancelInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: key.point, webAuthn: assertion })], [stranger]);
    return bench.send([cancelRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req })], [stranger]);
  };
  const pay = (wallet: PublicKey, signer: Passkey = owner) => {
    const item = solItem(Keypair.generate().publicKey, 1_000_000n);
    const reg = register(wallet, [item], signer);
    return reg.ok ? execute(wallet, item, reg.tree.root, reg.tree.proofs[0]!) : reg;
  };

  // Starting a recovery voids the root plans and stops payouts; the root key may only remove a signer or cancel a plan.
  {
    const { wallet } = setup();
    const plan: SolanaRootAction[] = [{ kind: 'Transfer', mint: PublicKey.default, to: Keypair.generate().publicKey, amount: 1_000_000n }];
    ok('a plan before the recovery', schedule(wallet, plan).ok);
    const { req, result } = start(wallet);
    ok('a recovery starts', result.ok && decodeGuardAccount(bench.data(solanaGuardAddress(program, wallet))).plansEpoch === 1n);
    bench.warp(DAY);
    ok('… the plan made before it is void', refused(runScheduled(wallet, plan), 'ScheduleVoided'));
    ok('… payouts stop meanwhile', refused(pay(wallet), 'RecoveryPending'));
    ok('… no new plan', refused(schedule(wallet, [{ kind: 'SetExecutor', executor: stranger.publicKey }]), 'RecoveryPending'));
    const signer = new Passkey();
    ok('… the root key may still remove a signer', refused(signedRoot(wallet, [{ kind: 'RemoveSigner', key: signer.point }]), 'SignerNotFound'));
    ok('the recovery keys cancel it: payouts resume, the plan stays void', cancelBy(wallet, req.requestId).ok && pay(wallet).ok
      && refused(runScheduled(wallet, plan), 'ScheduleVoided'));
  }

  // The root key and the recovery keys together decide at once: a new root key and new recovery keys, the pending
  // recovery cancelled. One kind of key alone never.
  {
    const { wallet } = setup();
    const { req: hostile } = start(wallet);
    const nextKey = new Passkey();
    const request: SolanaResolveRequest = {
      requestId: keccak256(toHex('v11-resolve')), newX: newOwner.x, newY: newOwner.y, authenticatorIdHash: keccak256(toHex('new')),
      threshold: 1, keysHash: recoveryKeysHash([nextKey.point]), validUntil: Number(bench.now()) + 3600,
    };
    const approveResolveOf = (req: SolanaResolveRequest, key: Passkey, origin?: string) => {
      const assertion = key.assert(solanaResolveChallenge(null, wallet, req), origin ? { origin } : {});
      return bench.send([secp256r1Instruction(key.point, assertion), approveResolveInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: key.point, webAuthn: assertion })], [stranger]);
    };
    const approveResolve = (key: Passkey, origin?: string) => approveResolveOf(request, key, origin);
    const resolve = (keys = [nextKey.point]) => bench.send([resolveInstruction({ program, payer: stranger.publicKey, wallet, request, keys })], [stranger]);
    // Never blind (audit/INTERNAL_REVIEW.md R3-9): the root key's approval comes from the signing window, and no recovery
    // key is the root key, a signer or the new root key.
    ok('the root key\'s approval outside the signing window refused', refused(approveResolve(owner, 'https://app.tampered.example'), 'NotSignedInSigningWindow'));
    const heirAsKey: SolanaResolveRequest = { ...request, requestId: keccak256(toHex('heir-as-key')), keysHash: recoveryKeysHash([newOwner]) };
    ok('the new root key as a recovery key refused', approveResolveOf(heirAsKey, recoveryKey).ok && approveResolveOf(heirAsKey, owner).ok
      && refused(bench.send([resolveInstruction({ program, payer: stranger.publicKey, wallet, request: heirAsKey, keys: [newOwner] })], [stranger]), 'KeyHoldsAnotherRole'));
    ok('a stranger cannot approve a decision', refused(approveResolve(new Passkey()), 'NotARecoveryKey'));
    ok('the recovery key alone does not decide', approveResolve(recoveryKey).ok && refused(resolve(), 'NotTheRootKey'));
    ok('with the root key, other keys than signed refused', approveResolve(owner).ok && refused(resolve([new Passkey().point]), 'KeysMismatch'));
    ok('the root key and the recovery key decide at once', resolve().ok);
    const state = decodeRecoveryAccount(bench.data(solanaRecoveryAddress(program, wallet)));
    ok('… the pending recovery is cancelled, the new recovery key is the only one', state.pending === null && state.keys.length === 1 && state.keys[0]!.x === nextKey.x);
    ok('… the new Passkey is the root key and the only signer', rootKeyOf(wallet) === newOwner.x && refused(pay(wallet), 'UnknownSigner') && pay(wallet, newOwner).ok);
    ok('… the old recovery key approves nothing any more', refused(start(wallet, new Passkey(), recoveryKey).approved, 'NotARecoveryKey'));
    void hostile;
  }

  // The exit address: proposed only signed in the signing window, never through a plan; in effect after the delay; an
  // exit to it runs at once, also during a recovery.
  {
    const { wallet, vault } = setup();
    const safe = Keypair.generate().publicKey;
    const propose = (origin = 'https://sign.welsent.com', signer: Passkey = owner) => {
      const validUntil = Number(bench.now()) + 600;
      const assertion = signer.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), validUntil, [{ kind: 'ProposeSafeAddress', safe }]), { origin });
      return bench.send([secp256r1Instruction(signer.point, assertion),
        executeRootProposeSafeInstruction({ program, payer: stranger.publicKey, wallet, safe, validUntil, merkleProof: [], webAuthn: assertion })], [stranger]);
    };
    const apply = () => bench.send([applySafeAddressInstruction({ program, wallet })], [stranger]);
    const exit = (mint: PublicKey, amount: bigint, to = safe, signer: Passkey = owner, tokenProgram?: PublicKey) => {
      const action = { kind: 'Exit' as const, mint, amount };
      const validUntil = Number(bench.now()) + 600;
      const assertion = signer.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), validUntil, [action]));
      return bench.send([secp256r1Instruction(signer.point, assertion),
        exitToSafeInstruction({ program, payer: stranger.publicKey, wallet, safe: to, exit: action, validUntil, merkleProof: [], webAuthn: assertion, tokenProgram })], [stranger]);
    };
    ok('no exit before there is an exit address', refused(exit(PublicKey.default, 1n), 'AccountNotInitialized'));
    ok('a proposal signed outside the signing window refused', refused(propose('https://app.welsent.com'), 'NotSignedInSigningWindow'));
    const plan: SolanaRootAction[] = [{ kind: 'ProposeSafeAddress', safe }];
    ok('… nor through a plan', schedule(wallet, plan).ok && (bench.warp(DAY), refused(runScheduled(wallet, plan), 'ScheduleAlone')));
    ok('proposed in the window', propose().ok);
    ok('… not in effect before the delay', refused(apply(), 'ScheduleNotDue'));
    bench.warp(DELAY);
    ok('… then anyone applies it', apply().ok && decodeGuardAccount(bench.data(solanaGuardAddress(program, wallet))).safe?.equals(safe) === true);

    const mint = Keypair.generate().publicKey;
    bench.mint(mint);
    bench.tokenAccount(associatedTokenAddress(vault, mint), mint, vault, 7_000_000n);
    ok('SOL to the exit address at once', exit(PublicKey.default, 2_000_000_000n).ok && bench.balance(safe) === 2_000_000_000n);
    ok('a token at once (its account opened)', exit(mint, 3_000_000n).ok && bench.tokenBalance(associatedTokenAddress(safe, mint)) === 3_000_000n);
    ok('to another address refused', refused(exit(PublicKey.default, 1n, Keypair.generate().publicKey), 'RecipientMismatch'));
    ok('another Passkey cannot exit', refused(exit(PublicKey.default, 1n, safe, new Passkey()), 'InvalidSignature'));
    // A Token-2022 mint with a transfer fee — refused in payouts — still leaves by the exit (less its fee).
    const withFee = Keypair.generate().publicKey;
    bench.mint(withFee, 6, TOKEN_2022_PROGRAM, [transferFeeConfig(100)]);
    bench.tokenAccount(associatedTokenAddress(vault, withFee, TOKEN_2022_PROGRAM), withFee, vault, 5_000_000n, TOKEN_2022_PROGRAM, [transferFeeAmount]);
    ok('a Token-2022 token with a transfer fee exits (1% withheld)', exit(withFee, 5_000_000n, safe, owner, TOKEN_2022_PROGRAM).ok
      && bench.tokenBalance(associatedTokenAddress(safe, withFee, TOKEN_2022_PROGRAM)) === 4_950_000n);

    const { req } = start(wallet);
    ok('during a recovery the exit still runs', exit(mint, 4_000_000n).ok && bench.tokenBalance(associatedTokenAddress(safe, mint)) === 7_000_000n);
    ok('… a new exit address does not', refused(propose(), 'RecoveryPending'));
    cancelBy(wallet, req.requestId);
    ok('a proposal made before a recovery …', propose().ok);
    start(wallet);
    bench.warp(DAY);
    ok('… is void once it starts', refused(apply(), 'NoSafeProposal'));
    // R3-13: the recovery installs the new root key and clears the exit address (a thief's would outlive him).
    ok('the recovery clears the exit address', bench.send([executeRecoveryInstruction({ program, wallet })], [stranger]).ok
      && !decodeGuardAccount(bench.data(solanaGuardAddress(program, wallet))).safe);
  }
}

// ------------------------------------------------------------------ the executor from an executor registry

{
  const authority = Keypair.generate();
  const cold = Keypair.generate();
  for (const key of [authority, cold]) bench.fund(key.publicKey, 10_000_000_000n);
  bench.setUpgradeAuthority(program, authority.publicKey);
  const admin = new Passkey();
  const REGISTRY = 1;
  const registry = solanaExecutorRegistryAddress(program, REGISTRY);
  ok('only the upgrade authority sets up an executors registry', refused(bench.send([initializeExecutorRegistryInstruction(program, stranger.publicKey, REGISTRY, cold.publicKey, executor.publicKey, [admin.point])], [stranger]), 'OnlyUpgradeAuthority'));
  ok('the upgrade authority sets it up: owner, executor, admins', bench.send([initializeExecutorRegistryInstruction(program, authority.publicKey, REGISTRY, cold.publicKey, executor.publicKey, [admin.point])], [authority]).ok
    && decodeExecutorRegistry(bench.data(registry)).executor.equals(executor.publicKey));
  const setExecutor = (next: PublicKey, signer = admin) => {
    const state = decodeExecutorRegistry(bench.data(registry));
    const validUntil = Number(bench.now()) + 600;
    const assertion = signer.assert(solanaRegistryAdminDigest(program, CHAIN_ID, registry, state.nonce, validUntil, solanaSetExecutorAction(next)), { origin: 'https://admin.welsent.test' });
    return bench.send(setRegistryExecutorInstructions(program, stranger.publicKey, REGISTRY, next, { key: signer.point, validUntil, webAuthn: assertion }), [stranger]);
  };
  // The wallet's link now (its `executors` account's `backup`; none — the default key), as the instruction takes it.
  const linkOf = (wallet: PublicKey) => bench.exists(solanaExecutorsAddress(program, wallet))
    ? decodeExecutorsAccount(bench.data(solanaExecutorsAddress(program, wallet))).backup : PublicKey.default;
  const sync = (wallet: PublicKey, id = REGISTRY) => bench.send([syncExecutorInstruction(program, stranger.publicKey, wallet, id, linkOf(wallet))], [stranger]);
  const payBy = (wallet: PublicKey, by: Keypair) => {
    const item = solItem(Keypair.generate().publicKey, 1_000_000n);
    const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, item)]);
    const assertion = owner.assert(mandateChallenge(tree.root));
    const registered = bench.send([secp256r1Instruction(owner.point, assertion),
      registerMandateInstruction({ program, executor: by.publicKey, wallet, root: tree.root, signer: owner.point, webAuthn: assertion })], [by]);
    return registered.ok ? execute(wallet, item, tree.root, tree.proofs[0]!, by) : registered;
  };

  // A wallet made with the registry in its `backup` place is linked from the start; an earlier one adopts it.
  walletIndex += 1n;
  const linked = solanaWalletAddressV2(program, walletIndex, executor.publicKey, registry, treasury, owner.point);
  ok('a wallet made with the registry is linked to it', bench.send([
    createWalletV2Instruction(program, bench.payer.publicKey, walletIndex, executor.publicKey, registry, treasury, owner.point),
  ], [bench.payer]).ok && decodeExecutorsAccount(bench.data(solanaExecutorsAddress(program, linked))).backup.equals(registry));
  bench.fund(solanaVaultAddress(program, linked), 20_000_000_000n);
  const { wallet: earlier } = newWallet();
  bench.fund(solanaVaultAddress(program, earlier), 20_000_000_000n);
  ok('an earlier wallet adopts the registry whose executor is its own (anyone)', sync(earlier).ok
    && decodeExecutorsAccount(bench.data(solanaExecutorsAddress(program, earlier))).backup.equals(registry));
  ok('the executor pays', payBy(linked, executor).ok);

  const next = Keypair.generate();
  bench.fund(next.publicKey, 10_000_000_000n);
  ok('a key that is not an admin\'s cannot change the executor', refused(setExecutor(next.publicKey, new Passkey()), 'NotAnAdmin'));
  ok('an admin changes it at once', setExecutor(next.publicKey).ok && decodeExecutorRegistry(bench.data(registry)).executor.equals(next.publicKey));
  ok('… a wallet takes it when synced (anyone): the old executor refused, the new one pays', sync(linked).ok
    && refused(payBy(linked, executor), 'OnlyExecutor') && payBy(linked, next).ok);
  ok('… every linked wallet the same way', sync(earlier).ok && payBy(earlier, next).ok);
  // SOL-3 (R3-11): another registry naming the same executor (another environment's, whose admin set it so) takes
  // neither the wallet made with this registry nor the one that adopted it.
  const OTHER = 2;
  ok('another registry names the same executor', bench.send([initializeExecutorRegistryInstruction(program, authority.publicKey, OTHER, cold.publicKey, next.publicKey, [admin.point])], [authority]).ok);
  ok('… a wallet linked to this registry is never moved to it', refused(sync(linked, OTHER), 'LinkedToAnotherRegistry') && refused(sync(earlier, OTHER), 'LinkedToAnotherRegistry')
    && linkOf(linked).equals(registry) && linkOf(earlier).equals(registry));
  ok('… nor with a link account other than its own', refused(bench.send([syncExecutorInstruction(program, stranger.publicKey, linked, OTHER)], [stranger]), 'ConstraintAddress'));
  const { wallet: stray } = newWallet(); // its executor is no longer the registry's
  ok('a wallet whose executor is not the registry\'s does not adopt it', refused(sync(stray), 'NotItsRegistry'));
  ok('the owner names no executor any more', refused(root(linked, [{ kind: 'SetExecutor', executor: executor.publicKey }]), 'ExecutorByAdmins'));

  // The registry's owner (the reserve when the admin keys are lost): a new admin list, 24 hours later.
  const second = new Passkey();
  const registrySigned = (action: Hex) => {
    const validUntil = Number(bench.now()) + 600;
    const state = decodeExecutorRegistry(bench.data(registry));
    return { key: admin.point, validUntil, webAuthn: admin.assert(solanaRegistryAdminDigest(program, CHAIN_ID, registry, state.nonce, validUntil, action), { origin: 'https://admin.welsent.test' }) };
  };
  ok('the owner announces a list, applied 24 hours later', bench.send([proposeRegistryAdminsByOwnerInstruction(program, cold.publicKey, REGISTRY, [second.point])], [cold]).ok
    && refused(bench.send([applyRegistryAdminsInstruction(program, REGISTRY, [second.point])], [stranger]), 'ScheduleNotDue'));
  // The admin it removes (stolen) neither cancels nor replaces the owner's list (R3-7).
  ok('… the admin it removes cannot cancel it', refused(bench.send(cancelRegistryAdminsSignedInstructions(program, stranger.publicKey, REGISTRY,
    registrySigned(solanaCancelRegistryAdminsAction(decodeExecutorRegistry(bench.data(registry)).pendingHash))), [stranger]), 'OwnerAdminsPending'));
  ok('… nor replace it', refused(bench.send(proposeRegistryAdminsSignedInstructions(program, stranger.publicKey, REGISTRY, [admin.point],
    registrySigned(solanaProposeRegistryAdminsAction([admin.point]))), [stranger]), 'OwnerAdminsPending'));
  ok('… applied 24 hours later', (bench.warp(DAY), bench.send([applyRegistryAdminsInstruction(program, REGISTRY, [second.point])], [stranger]).ok));
  ok('… the removed admin refused, the new one changes the executor', refused(setExecutor(executor.publicKey), 'NotAnAdmin') && setExecutor(executor.publicKey, second).ok);
}

void SystemProgram;
// ------------------------------------------------------------------ a newer version: the registry and the move

{
  const authority = Keypair.generate();
  const cold = Keypair.generate();
  for (const key of [authority, cold]) bench.fund(key.publicKey, 10_000_000_000n);
  bench.setUpgradeAuthority(program, authority.publicKey);
  ok('only the upgrade authority sets the registry up', refused(bench.send([registryInitializeInstruction(program, stranger.publicKey, cold.publicKey, DAY)], [stranger]), 'OnlyUpgradeAuthority'));
  ok('the upgrade authority sets it up with Welsent\'s cold key', bench.send([registryInitializeInstruction(program, authority.publicKey, cold.publicKey, DAY)], [authority]).ok);
  // The fee cap's allowances — the registry owner proposes, the registry's delay, anyone applies.
  const usdc = Keypair.generate().publicKey;
  const allowanceOf = (mint: PublicKey) => decodeAllowancesAccount(bench.data(solanaAllowancesAddress(program))).find((entry) => entry.mint.equals(mint));
  const proposeAllowance = (amount: bigint, by: Keypair = cold) => bench.send([allowanceProposeInstruction(program, by.publicKey, usdc, amount)], [by]);
  const applyAllowance = () => bench.send([allowanceApplyInstruction(program, usdc)], [stranger]);
  ok('only the cold key proposes an allowance', refused(proposeAllowance(3_000_000n, stranger), 'RegistryOnlyOwner'));
  ok('the cold key proposes one', proposeAllowance(3_000_000n).ok);
  ok('… not in effect before the registry\'s delay', refused(applyAllowance(), 'ScheduleNotDue') && allowanceOf(usdc)?.amount === 0n);
  bench.warp(DAY);
  ok('… then anyone applies it', applyAllowance().ok && allowanceOf(usdc)?.amount === 3_000_000n);
  ok('a cancelled proposal never applies', proposeAllowance(9_000_000n).ok
    && bench.send([allowanceCancelInstruction(program, cold.publicKey, usdc)], [cold]).ok && (bench.warp(DAY), refused(applyAllowance(), 'NothingProposed'))
    && allowanceOf(usdc)?.amount === 3_000_000n);
  ok('an allowance set to zero leaves the list', proposeAllowance(0n).ok && (bench.warp(DAY), applyAllowance().ok) && allowanceOf(usdc) === undefined);
  const newProgram = Keypair.generate().publicKey; // a newer program: only its address matters here
  const admin = (name: 'registry_propose' | 'registry_cancel', by: Keypair = cold) => bench.send([registryAdminInstruction(program, by.publicKey, name, newProgram)], [by]);
  ok('only the cold key proposes', refused(admin('registry_propose', stranger), 'RegistryOnlyOwner'));

  const { wallet, vault } = newWallet();
  const mint = Keypair.generate().publicKey;
  bench.mint(mint);
  bench.tokenAccount(associatedTokenAddress(vault, mint), mint, vault, 5_000_000n);
  const migrate = (signer: Passkey = owner) => {
    const validUntil = Number(bench.now()) + 600;
    const assertion = signer.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), validUntil, [{ kind: 'MigrateTo', program: newProgram }]));
    return bench.send([secp256r1Instruction(signer.point, assertion),
      executeRootMigrateInstruction({ program, payer: stranger.publicKey, wallet, newProgram, validUntil, merkleProof: [], webAuthn: assertion })], [stranger]);
  };
  const destination = solanaMigrationDestination(newProgram, walletIndex, executor.publicKey, treasury, owner.point);
  const moveSol = (to = destination) => bench.send([migrateSolInstruction({ program, wallet, destination: to })], [stranger]);
  const moveToken = () => bench.send([migrateTokenInstruction({ program, payer: stranger.publicKey, wallet, mint, destination })], [stranger]);

  ok('nothing to move to before the program is proposed', refused(migrate(), 'VersionNotApproved'));
  ok('the cold key proposes the newer program', admin('registry_propose').ok);
  ok('… not approved before its delay', refused(migrate(), 'VersionNotApproved'));
  bench.warp(DAY);
  ok('another Passkey cannot move the wallet', refused(migrate(new Passkey()), 'InvalidSignature'));
  ok('the move is no ordinary root action', refused(signedRoot(wallet, [{ kind: 'MigrateTo', program: newProgram }]), 'MustBeScheduled'));
  ok('the owner\'s signature points the wallet at it', migrate().ok);
  ok('… to the vault that program derives for the same index, executor, treasury and root key',
    bench.data(solanaMigrationAddress(program, wallet)).subarray(8 + 64, 8 + 96).equals(destination.toBuffer()));
  // SOL-5 (R3-15): the owner stops an approved move at once with the root Passkey.
  const cancelMigration = (signer: Passkey = owner) => {
    const validUntil = Number(bench.now()) + 600;
    const assertion = signer.assert(solanaRootDigest(program, CHAIN_ID, wallet, nonceOf(wallet), validUntil, [{ kind: 'CancelMigration' }]));
    return bench.send([secp256r1Instruction(signer.point, assertion),
      executeRootCancelMigrationInstruction({ program, payer: stranger.publicKey, wallet, validUntil, merkleProof: [], webAuthn: assertion })], [stranger]);
  };
  ok('another Passkey cannot cancel the move', refused(cancelMigration(new Passkey()), 'InvalidSignature'));
  ok('the owner cancels the move at once: its account is gone, nothing moves', cancelMigration().ok
    && !bench.exists(solanaMigrationAddress(program, wallet)) && (bench.warp(DELAY), !moveSol().ok));
  ok('… and points it again', migrate().ok);
  // The new program's wallet has none of this wallet's recovery keys — the move waits the owner's delay.
  ok('nothing moves before the owner\'s delay', refused(moveSol(), 'ScheduleNotDue'));
  bench.warp(DELAY);
  const sol = bench.balance(vault);
  ok('anyone moves the SOL there — nowhere else', refused(moveSol(Keypair.generate().publicKey), 'RecipientMismatch') && moveSol().ok
    && bench.balance(destination) === sol && bench.balance(vault) === 0n);
  ok('… and each token', moveToken().ok && bench.tokenBalance(associatedTokenAddress(destination, mint)) === 5_000_000n);
  ok('… nothing twice', refused(moveToken(), 'NothingToMigrate'));
  bench.fund(vault, 1_000_000_000n); // a late deposit follows the same way
  ok('a late deposit follows', moveSol().ok && bench.balance(destination) === sol + 1_000_000_000n);
  ok('a revoked program takes nothing more', admin('registry_cancel').ok && (bench.fund(vault, 1_000_000_000n), refused(moveSol(), 'VersionNotApproved')));

  // A recovery voids a pending move, and no move starts while one is pending.
  admin('registry_propose');
  bench.warp(DAY);
  const guardKey = new Passkey();
  const heir = new Passkey(); // the new root key — never a recovery key (R3-18)
  root(wallet, [{ kind: 'SetRecoveryKeys', threshold: 1, keys: [guardKey.point], scopeModule: hex32(0n), scopeAccount: hex32(0n) }]);
  bench.fund(vault, 1_000_000_000n);
  ok('a move pointed again', migrate().ok);
  const req: SolanaRecoveryRequest = {
    requestId: keccak256(toHex('move-race')), newX: heir.x, newY: heir.y, authenticatorIdHash: keccak256(toHex('c')), validUntil: Number(bench.now()) + 3600,
  };
  const assertion = guardKey.assert(solanaRecoveryChallenge(null, wallet, req));
  bench.send([secp256r1Instruction(guardKey.point, assertion), approveRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: guardKey.point, webAuthn: assertion })], [stranger]);
  bench.send([initiateRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req })], [stranger]);
  bench.warp(DAY);
  ok('… a recovery voids it', refused(moveSol(), 'ScheduleVoided'));
  ok('… and no move starts while it is pending', refused(migrate(), 'RecoveryPending'));
}


// ------------------------------------------------------------------ known recipients added and forgotten

{
  // An item of amount 0 adds a recipient the wallet does not know yet, without paying it (the signing window; the fee
  // leg to the treasury). An item of the mint 0x00…01, amount 0 and fee 0, forgets its recipient: any signer, no window.
  const { wallet, vault } = newWallet();
  const server = new Passkey();
  root(wallet, [{ kind: 'AddKnownOnlySigner', key: server.point }]);
  const FORGET_MINT = new PublicKey(Buffer.from(`${'00'.repeat(31)}01`, 'hex'));
  const knownOf = (to: PublicKey) => solanaKnownRecipientAddress(program, wallet, to);
  const signed = (items: SolanaMandateItem[], signer: Passkey = owner, origin = 'https://sign.welsent.com') => {
    const tree = merkleTree(items.map((item) => solanaItemLeaf(program, CHAIN_ID, wallet, item)));
    return register(wallet, items, signer, signer.assert(mandateChallenge(tree.root), { origin }));
  };
  const payItem = (item: SolanaMandateItem, signer: Passkey = owner, origin = 'https://sign.welsent.com') => {
    const registered = signed([item], signer, origin);
    return registered.ok ? execute(wallet, item, registered.tree.root, registered.tree.proofs[0]!) : registered;
  };
  /** `forget_known_recipient` as built by @welsent/signing (`forgetKnownRecipientInstruction`). */
  const forgetInstruction = (item: SolanaMandateItem, rootHash: Hex, proof: Hex[], by: Keypair = executor) => forgetKnownRecipientInstruction({
    program, chainId: CHAIN_ID, executor: by.publicKey, wallet, item, root: rootHash, proof,
  });
  const forgetItem = (to: PublicKey, extra: Partial<SolanaMandateItem> = {}) => solItem(to, 0n, { mint: FORGET_MINT, feeRecipient: PublicKey.default, ...extra });
  const forget = (item: SolanaMandateItem, signer: Passkey = owner, origin = 'https://app.welsent.com', by: Keypair = executor) => {
    const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, item)]);
    const registered = register(wallet, [item], signer, signer.assert(mandateChallenge(tree.root), { origin }));
    return registered.ok ? bench.send([forgetInstruction(item, tree.root, tree.proofs[0]!, by)], [by]) : registered;
  };

  // Added in SOL: the fee leg to the treasury (amount 0 — the allowance alone), nothing to the recipient.
  const frank = Keypair.generate().publicKey;
  const treasuryBefore = bench.balance(treasury);
  ok('an item of amount 0 outside the signing window refused', refused(payItem(solItem(frank, 0n), owner, 'https://app.welsent.com'), 'NotSignedInSigningWindow'));
  ok('… and from a known-only signer, even claiming the window', refused(payItem(solItem(frank, 0n), server), 'KnownRecipientsOnly'));
  ok('… its fee above the allowance refused', refused(payItem(solItem(frank, 0n, { feeRecipient: treasury, feeAmount: 50_000_001n })), 'InvalidFee'));
  ok('an item of amount 0 in the window adds the recipient: fee to the treasury, no transfer',
    payItem(solItem(frank, 0n, { feeRecipient: treasury, feeAmount: 2_000_000n })).ok
    && bench.data(knownOf(frank)).length > 0 && bench.balance(frank) === 0n && bench.balance(treasury) - treasuryBefore === 2_000_000n);
  ok('… then the known-only signer pays it', payItem(solItem(frank, 1_000_000n), server, 'https://api.example.com').ok && bench.balance(frank) === 1_000_000n);
  ok('amount 0 to a known recipient refused', refused(payItem(solItem(frank, 0n)), 'AlreadyKnown'));
  const once = solItem(Keypair.generate().publicKey, 0n);
  const onceRegistered = signed([once]);
  ok('an adding item once', execute(wallet, once, onceRegistered.tree.root, onceRegistered.tree.proofs[0]!).ok
    && !execute(wallet, once, onceRegistered.tree.root, onceRegistered.tree.proofs[0]!).ok);

  // Added in a token: no token account opened for the recipient (no rent for nothing); the fee leg within the allowance.
  const mint = Keypair.generate().publicKey;
  bench.mint(mint);
  bench.tokenAccount(associatedTokenAddress(vault, mint), mint, vault, 100_000_000n);
  setAllowances([[PublicKey.default, 80_000_000n], [mint, 3_000_000n]]);
  const gina = Keypair.generate().publicKey;
  ok('a token item of amount 0 above the allowance refused', refused(payItem(solItem(gina, 0n, { mint, feeRecipient: treasury, feeAmount: 3_000_001n })), 'InvalidFee'));
  ok('a token item of amount 0 adds the recipient, the fee to the treasury, no token account for the recipient',
    payItem(solItem(gina, 0n, { mint, feeRecipient: treasury, feeAmount: 3_000_000n })).ok && bench.data(knownOf(gina)).length > 0
    && !bench.exists(associatedTokenAddress(gina, mint)) && bench.tokenBalance(associatedTokenAddress(treasury, mint)) === 3_000_000n
    && bench.tokenBalance(associatedTokenAddress(vault, mint)) === 97_000_000n);
  const hugo = Keypair.generate().publicKey;
  ok('… with no fee: no token account at all', payItem(solItem(hugo, 0n, { mint })).ok && bench.data(knownOf(hugo)).length > 0
    && !bench.exists(associatedTokenAddress(hugo, mint)));
  ok('… then the known-only signer pays it a token, its account opened then', payItem(solItem(gina, 1_000_000n, { mint }), server, 'https://api.example.com').ok
    && bench.tokenBalance(associatedTokenAddress(gina, mint)) === 1_000_000n);

  // Forgotten: by the owner's Passkey outside the window, the rent of the known account back to the executor.
  const rent = bench.balance(knownOf(frank));
  const item = forgetItem(frank);
  const tree = merkleTree([solanaItemLeaf(program, CHAIN_ID, wallet, item)]);
  register(wallet, [item], owner, owner.assert(mandateChallenge(tree.root), { origin: 'https://app.welsent.com' }));
  ok('a forgetting item never runs as a payout (no mint account at 0x00…01)', !execute(wallet, item, tree.root, tree.proofs[0]!).ok && bench.exists(knownOf(frank)));
  ok('… nor by anyone but the executor', refused(bench.send([forgetInstruction(item, tree.root, tree.proofs[0]!, stranger)], [stranger]), 'OnlyExecutor'));
  const executorBefore = bench.balance(executor.publicKey);
  const forgotten = bench.send([forgetInstruction(item, tree.root, tree.proofs[0]!)], [executor]);
  const usedRent = bench.balance(solanaUsedItemAddress(program, CHAIN_ID, wallet, item));
  ok('the owner forgets a recipient outside the window, the known account\'s rent back to the executor', forgotten.ok && !bench.exists(knownOf(frank))
    && rent > 0n && bench.balance(executor.publicKey) - executorBefore === rent - usedRent - 5_000n);
  ok('… once', refused(bench.send([forgetInstruction(item, tree.root, tree.proofs[0]!)], [executor]), 'already in use'));
  ok('… then a payout to it needs the window again', refused(payItem(solItem(frank, 1_000_000n), owner, 'https://app.welsent.com'), 'NotSignedInSigningWindow')
    && refused(payItem(solItem(frank, 1_000_000n), server, 'https://api.example.com'), 'KnownRecipientsOnly'));
  ok('… and amount 0 adds it again', payItem(solItem(frank, 0n)).ok && bench.data(knownOf(frank)).length > 0);

  // By the known-only signer, its own clientDataJSON; a recipient not known — nothing to close, the item still used.
  ok('the known-only signer forgets a recipient', forget(forgetItem(gina), server, 'https://api.example.com').ok && !bench.exists(knownOf(gina)));
  ok('… and the token payout to it is refused for that signer again', refused(payItem(solItem(gina, 1_000_000n, { mint }), server, 'https://api.example.com'), 'KnownRecipientsOnly'));
  const nobody = forgetItem(Keypair.generate().publicKey);
  ok('forgetting a recipient that is not known: nothing to close, the item used', forget(nobody).ok
    && bench.exists(solanaUsedItemAddress(program, CHAIN_ID, wallet, nobody)));
  ok('a forgetting item with an amount refused', refused(forget(forgetItem(hugo, { amount: 1n })), 'InvalidForget'));
  ok('… or with a fee', refused(forget(forgetItem(hugo, { feeRecipient: treasury, feeAmount: 1n })), 'InvalidForget'));
  ok('… hugo still known', bench.data(knownOf(hugo)).length > 0);
  ok('a removed signer forgets nothing', signedRoot(wallet, [{ kind: 'RemoveSigner', key: server.point }]).ok
    && refused(forget(forgetItem(hugo), server, 'https://api.example.com'), 'UnknownSigner'));
  ok('the expired forgetting item\'s mark closes as any other', (bench.warp(3601), bench.send([closeUsedItemInstruction({ program, chainId: CHAIN_ID, executor: executor.publicKey, wallet, item: nobody })], [executor]).ok)
    && !bench.exists(solanaUsedItemAddress(program, CHAIN_ID, wallet, nobody)));
  // Like every mandate item on every network, forgetting stops while a recovery is pending.
  const guardKey = new Passkey();
  const heir = new Passkey(); // the new root key — never a recovery key (R3-18)
  root(wallet, [{ kind: 'SetRecoveryKeys', threshold: 1, keys: [guardKey.point], scopeModule: hex32(0n), scopeAccount: hex32(0n) }]);
  const req: SolanaRecoveryRequest = {
    requestId: keccak256(toHex('forget-race')), newX: heir.x, newY: heir.y, authenticatorIdHash: keccak256(toHex('f')), validUntil: Number(bench.now()) + 3600,
  };
  const approval = guardKey.assert(solanaRecoveryChallenge(null, wallet, req));
  bench.send([secp256r1Instruction(guardKey.point, approval), approveRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req, key: guardKey.point, webAuthn: approval })], [stranger]);
  ok('a recovery started', bench.send([initiateRecoveryInstruction({ program, payer: stranger.publicKey, wallet, request: req })], [stranger]).ok);
  ok('… forgetting a recipient waits for it', refused(forget(forgetItem(hugo)), 'RecoveryPending') && bench.data(knownOf(hugo)).length > 0);
}

// R3-18 (SOL2-3): a recovery key never takes another role — not the new key of a recovery, not the owner's key change,
// not a new signer.
{
  const roles = new Bench([{ id: WALLET_PROGRAM, file: 'welsent_wallet.so' }]);
  const [runner, sender] = [Keypair.generate(), Keypair.generate()];
  for (const key of [runner, sender]) roles.fund(key.publicKey, 50_000_000_000n);
  const holder = new Passkey();
  const guard = new Passkey();
  const fee = Keypair.generate().publicKey;
  const target = solanaWalletAddress(WALLET_PROGRAM, 5n, runner.publicKey, fee, holder.point);
  roles.send([createWalletInstruction(WALLET_PROGRAM, roles.payer.publicKey, 5n, runner.publicKey, fee, holder.point)]);
  const nonce = () => roles.data(target).readBigUInt64LE(8 + 1 + 1 + 32 + 32 + 32 + 32);
  const planned = (actions: SolanaRootAction[]) => {
    const actionsHash = solanaActionsHash(actions);
    const validUntil = Number(roles.now()) + 600;
    const assertion = holder.assert(solanaRootDigest(WALLET_PROGRAM, CHAIN_ID, target, nonce(), validUntil, [{ kind: 'Schedule', actionsHash }]));
    roles.send([secp256r1Instruction(holder.point, assertion), executeRootScheduleInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, actionsHash, validUntil, merkleProof: [], webAuthn: assertion })], [sender]);
    roles.warp(DAY);
    return roles.send([executeScheduledInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, actions })], [sender]);
  };
  ok('a recovery key is set', planned([{ kind: 'SetRecoveryKeys', threshold: 1, keys: [guard.point], scopeModule: hex32(0n), scopeAccount: hex32(0n) }]).ok);
  ok('the owner\'s key change to it refused', refused(planned([{ kind: 'SetRootKey', key: guard.point }]), 'KeyHoldsAnotherRole'));
  ok('… and it as a new signer', refused(planned([{ kind: 'AddSigner', key: guard.point }]), 'KeyHoldsAnotherRole')
    && refused(planned([{ kind: 'AddKnownOnlySigner', key: guard.point }]), 'KeyHoldsAnotherRole'));
  const ontoGuard: SolanaRecoveryRequest = { requestId: keccak256(toHex('onto-guard')), newX: guard.x, newY: guard.y, authenticatorIdHash: keccak256(toHex('g')), validUntil: Number(roles.now()) + 3600 };
  const assertion = guard.assert(solanaRecoveryChallenge(null, target, ontoGuard));
  roles.send([secp256r1Instruction(guard.point, assertion), approveRecoveryInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, request: ontoGuard, key: guard.point, webAuthn: assertion })], [sender]);
  ok('a recovery onto the recovery key refused', refused(roles.send([initiateRecoveryInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, request: ontoGuard })], [sender]), 'KeyHoldsAnotherRole'));
}

// R3-20 (SOL2-2): a move approved by a root key that has since changed never runs — it would pay the new program's
// wallet of the old key.
{
  const moves = new Bench([{ id: WALLET_PROGRAM, file: 'welsent_wallet.so' }]);
  const [runner, sender, upgrader, coldKey] = [Keypair.generate(), Keypair.generate(), Keypair.generate(), Keypair.generate()];
  for (const key of [runner, sender, upgrader, coldKey]) moves.fund(key.publicKey, 50_000_000_000n);
  moves.setUpgradeAuthority(WALLET_PROGRAM, upgrader.publicKey);
  moves.send([registryInitializeInstruction(WALLET_PROGRAM, upgrader.publicKey, coldKey.publicKey, DAY)], [upgrader]);
  const newer = Keypair.generate().publicKey;
  moves.send([registryAdminInstruction(WALLET_PROGRAM, coldKey.publicKey, 'registry_propose', newer)], [coldKey]);
  moves.warp(DAY);
  const [oldRoot, newRoot] = [new Passkey(), new Passkey()];
  const fee = Keypair.generate().publicKey;
  const target = solanaWalletAddress(WALLET_PROGRAM, 77n, runner.publicKey, fee, oldRoot.point);
  moves.send([createWalletInstruction(WALLET_PROGRAM, moves.payer.publicKey, 77n, runner.publicKey, fee, oldRoot.point)]);
  moves.fund(solanaVaultAddress(WALLET_PROGRAM, target), 5_000_000_000n);
  const nonce = () => moves.data(target).readBigUInt64LE(8 + 1 + 1 + 32 + 32 + 32 + 32);
  const signed = (actions: SolanaRootAction[]) => {
    const validUntil = Number(moves.now()) + 600;
    return { validUntil, webAuthn: oldRoot.assert(solanaRootDigest(WALLET_PROGRAM, CHAIN_ID, target, nonce(), validUntil, actions)) };
  };
  const rotate: SolanaRootAction[] = [{ kind: 'SetRootKey', key: newRoot.point }];
  const plan = signed([{ kind: 'Schedule', actionsHash: solanaActionsHash(rotate) }]);
  moves.send([secp256r1Instruction(oldRoot.point, plan.webAuthn), executeRootScheduleInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, actionsHash: solanaActionsHash(rotate), validUntil: plan.validUntil, merkleProof: [], webAuthn: plan.webAuthn })], [sender]);
  const move = signed([{ kind: 'MigrateTo', program: newer }]);
  ok('a move approved by the old root key', moves.send([secp256r1Instruction(oldRoot.point, move.webAuthn),
    executeRootMigrateInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, newProgram: newer, validUntil: move.validUntil, merkleProof: [], webAuthn: move.webAuthn })], [sender]).ok);
  moves.warp(DAY);
  ok('the root key changes', moves.send([executeScheduledInstruction({ program: WALLET_PROGRAM, payer: sender.publicKey, wallet: target, actions: rotate })], [sender]).ok);
  const oldDestination = solanaMigrationDestination(newer, 77n, runner.publicKey, fee, oldRoot.point);
  ok('… the move no longer runs (ScheduleVoided), the funds stay', refused(moves.send([migrateSolInstruction({ program: WALLET_PROGRAM, wallet: target, destination: oldDestination })], [sender]), 'ScheduleVoided')
    && moves.balance(oldDestination) === 0n);
}

// R3-13: the build tells its cluster (`chain_id`, read by finalize.ts): a default build is devnet's, 103.
{
  const result = bench.send([chainIdInstruction(program)]);
  const line = result.logs.find((log) => log.startsWith(`Program return: ${program.toBase58()} `));
  ok('the wallet build tells its cluster: devnet (103)', result.ok && Buffer.from(line!.split(' ').at(-1)!, 'base64').readBigUInt64LE(0) === 103n);
}

finish();
