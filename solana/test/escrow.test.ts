// welsent_escrow in LiteSVM with the instructions of signing/ (@welsent/signing/solana-escrow): release split and fee
// cap per release (the emptied token account and the op marks closed, rent back), only the invoice mint, each operation
// once, operator and owner roles, bound refunds by the operator at once and unbound ones with an admin's Passkey
// signature at once, the admin list after 24 hours (audit/INTERNAL_REVIEW.md SW-3).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Keypair, PublicKey } from '@solana/web3.js';
import { associatedTokenAddress } from '@welsent/signing/solana';
import { keccak256, toHex } from 'viem';
import {
  decodeEscrowAdmins, escrowAcceptOwnerInstruction, escrowApplyAdminsInstruction, escrowCancelAdminsSignedInstructions, escrowInitializeAdminsInstruction,
  escrowInitializeInstruction, escrowProposeAdminsByOwnerInstruction, escrowProposeAdminsSignedInstructions, escrowRefundInstruction,
  escrowApproveRefundInstructions, escrowRefundSignedInstruction, escrowRefundSignedSolInstruction, escrowRefundSolInstruction, escrowReleaseInstruction, escrowReleaseSolInstruction,
  escrowSetOperatorSignedInstructions, escrowSetOwnerInstruction, escrowDisableOperatorInstruction, escrowCloseOperationsInstruction, solanaAdminDigest,
  solanaCancelAdminsAction, solanaEscrowAdminsAddress, solanaEscrowOpAddress, solanaProposeAdminsAction, solanaReceiverAddress, solanaRefundAction,
  solanaSetOperatorAction, type SolanaAdminKey, type SolanaAdminSignature, type SolanaPaymentTerms,
} from '@welsent/signing/solana-escrow';
import { chainIdInstruction, deployedIsBuild, finalizeInstruction, parseProgramData, programDataAddress } from '../finalize.ts';
import { Bench, CHAIN_ID, ESCROW_PROGRAM_IDS, finish, ok, Passkey, refused } from './harness.ts';

// The program as deployed: upgradeable, with the deployer as its upgrade authority — the only one who may initialize it.
const program = ESCROW_PROGRAM_IDS[0]!;
const bench = new Bench([{ id: program, file: 'welsent_escrow.so' }]);
const deployer = Keypair.generate();
const owner = Keypair.generate();
const operator = Keypair.generate();
for (const key of [deployer, owner, operator]) bench.fund(key.publicKey, 10_000_000_000n);
bench.setUpgradeAuthority(program, deployer.publicKey);
const intruder = Keypair.generate();
bench.fund(intruder.publicKey, 10_000_000_000n);
ok('someone else cannot initialize first and become owner and operator (SE-1)',
  refused(bench.send([escrowInitializeInstruction(program, intruder.publicKey, intruder.publicKey, intruder.publicKey)], [intruder]), 'OnlyUpgradeAuthority'));
const initialized = bench.send([escrowInitializeInstruction(program, deployer.publicKey, owner.publicKey, operator.publicKey)], [deployer]).ok;
ok('the upgrade authority initializes it with the owner and the operator', initialized);
// R3-13: the build tells its cluster (`chain_id`, read by finalize.ts): a default build is devnet's, 103.
{
  const result = bench.send([chainIdInstruction(program)]);
  const line = result.logs.find((log) => log.startsWith(`Program return: ${program.toBase58()} `));
  ok('the escrow build tells its cluster: devnet (103)', result.ok && Buffer.from(line!.split(' ').at(-1)!, 'base64').readBigUInt64LE(0) === 103n);
}
if (!initialized) finish();
// The admins — Passkeys that sign unbound refunds and operator changes.
const admin = new Passkey();
ok('someone else cannot set the admins', refused(bench.send([escrowInitializeAdminsInstruction(program, intruder.publicKey, [admin.point])], [intruder]), 'OnlyUpgradeAuthority'));
ok('the upgrade authority sets the admins', bench.send([escrowInitializeAdminsInstruction(program, deployer.publicKey, [admin.point])], [deployer]).ok);
ok('… once', !bench.send([escrowInitializeAdminsInstruction(program, deployer.publicKey, [admin.point])], [deployer]).ok);
const admins = () => decodeEscrowAdmins(bench.data(solanaEscrowAdminsAddress(program)));
/** `signer` signs `action` with the escrow's next nonce (or `nonce`), valid for an hour. */
function adminSign(signer: Passkey, action: `0x${string}`, nonce = admins().nonce): SolanaAdminSignature {
  const validUntil = Number(bench.now()) + 3600;
  return { key: signer.point, validUntil, webAuthn: signer.assert(solanaAdminDigest(program, CHAIN_ID, nonce, validUntil, action), { origin: 'https://admin.welsent.test' }) };
}

const stranger = Keypair.generate();
bench.fund(stranger.publicKey, 10_000_000_000n);
const mint = Keypair.generate().publicKey;
const otherMint = Keypair.generate().publicKey;
bench.mint(mint);
bench.mint(otherMint);
const company = Keypair.generate().publicKey;
const treasury = Keypair.generate().publicKey;
const payer = Keypair.generate().publicKey;

let counter = 0;
const opId = () => keccak256(toHex(`op-${(counter += 1)}`));
function terms(refundTo: PublicKey = PublicKey.default): SolanaPaymentTerms {
  return { paymentId: keccak256(toHex(`payment-${(counter += 1)}`)), mint, company, treasury, maxFee: 50_000n, refundTo };
}
/** The payer's transfer: tokens at the receiver's associated token account (before anything is deployed). */
function pay(paymentTerms: SolanaPaymentTerms, amount: bigint, token = mint) {
  const receiver = solanaReceiverAddress(program, paymentTerms);
  const account = associatedTokenAddress(receiver, token);
  bench.tokenAccount(account, token, receiver, bench.tokenBalance(account) + amount);
}
const release = (paymentTerms: SolanaPaymentTerms, fee: bigint, id = opId(), by = operator) =>
  bench.send([escrowReleaseInstruction(program, by.publicKey, paymentTerms, fee, id)], [by]);
const refund = (paymentTerms: SolanaPaymentTerms, token: PublicKey, to: PublicKey, amount: bigint, id = opId(), by = operator, fee = 0n) =>
  bench.send([escrowRefundInstruction(program, by.publicKey, paymentTerms, token, to, amount, fee, id)], [by]);
const tokens = (owner: PublicKey, token = mint) => bench.tokenBalance(associatedTokenAddress(owner, token));
const DAY = 24 * 60 * 60;
/** An admin's refund: `signer` signs it (for `signedTo`, by default `to`), `by` sends it. */
const signedRefund = (paymentTerms: SolanaPaymentTerms, token: PublicKey, to: PublicKey, amount: bigint, options: { fee?: bigint; signer?: Passkey; signedTo?: PublicKey; by?: Keypair; id?: `0x${string}` } = {}) => {
  const fee = options.fee ?? 0n;
  const action = solanaRefundAction(program, paymentTerms, token, options.signedTo ?? to, amount, fee);
  const by = options.by ?? operator;
  const approved = bench.send(escrowApproveRefundInstructions(program, by.publicKey, { terms: paymentTerms, mint: token, to: options.signedTo ?? to, amount, fee }, adminSign(options.signer ?? admin, action)), [by]);
  if (!approved.ok) return approved;
  return bench.send([escrowRefundSignedInstruction(program, by.publicKey, paymentTerms, token, to, amount, fee, options.id ?? opId())], [by]);
};
/** An admin names the operator, at once. */
const changeOperator = (next: Keypair | PublicKey, signer = admin) => {
  const key = next instanceof Keypair ? next.publicKey : next;
  return bench.send(escrowSetOperatorSignedInstructions(program, stranger.publicKey, key, adminSign(signer, solanaSetOperatorAction(key))), [stranger]).ok;
};

{
  const t = terms();
  pay(t, 5_000_000n);
  const id = opId();
  const receiverToken = associatedTokenAddress(solanaReceiverAddress(program, t), mint);
  const before = bench.balance(operator.publicKey);
  const rent = bench.balance(receiverToken);
  ok('release: the fee to the Treasury, the rest to the company, their token accounts opened',
    release(t, 30_000n, id).ok && tokens(treasury) === 30_000n && tokens(company) === 4_970_000n);
  // Nothing left behind but the op mark — the emptied token account closes, its rent to the operator; no state.
  // The operator paid the fee, the mark and the two token accounts it opened; it got the receiver's back.
  const opened = bench.balance(associatedTokenAddress(company, mint)) + bench.balance(associatedTokenAddress(treasury, mint));
  ok('the emptied receiver token account is closed, its rent to the operator', !bench.exists(receiverToken)
    && bench.balance(operator.publicKey) === before - 5_000n - bench.balance(solanaEscrowOpAddress(program, id)) - opened + rent);
  ok('a replay of it finds no token account: refused', !release(t, 0n).ok);
  pay(t, 5_000_000n); // the rest of the invoice later (the payer's wallet opens the token account again)
  ok('the same operation id again refused', refused(release(t, 0n, id), 'already in use'));
  ok('the second part released, its own fee within the cap', release(t, 20_000n).ok && tokens(treasury) === 50_000n && tokens(company) === 9_950_000n);
  ok('a fee above the cap refused', (pay(t, 1_000_000n), refused(release(t, 50_001n), 'FeeAboveCap')));
  ok('the op mark of a finished call: a stranger cannot close it', refused(bench.send([escrowCloseOperationsInstruction(program, stranger.publicKey, [id])], [stranger]), 'OnlyOperator'));
  const mark = solanaEscrowOpAddress(program, id);
  const markRent = bench.balance(mark);
  const operatorBefore = bench.balance(operator.publicKey);
  ok('the operator closes it, its rent back', bench.send([escrowCloseOperationsInstruction(program, operator.publicKey, [id])], [operator]).ok
    && !bench.exists(mark) && bench.balance(operator.publicKey) === operatorBefore + markRent - 5_000n);
  ok('closing an account that is no op mark refused', refused(bench.send([escrowCloseOperationsInstruction(program, operator.publicKey, [opId()])], [operator]), 'InvalidAddress'));
}

{
  const t = terms();
  pay(t, 1_000_000n);
  ok('a stranger cannot release', refused(release(t, 0n, opId(), stranger), 'OnlyOperator'));
  ok('the owner cannot release either (only the operator)', refused(release(t, 0n, opId(), owner), 'OnlyOperator'));
  ok('a fee above the balance refused', refused(release(t, 1_000_001n), 'FeeAboveCap'));
  const wrongMint = { ...t, mint: otherMint };
  pay(t, 1_000_000n, otherMint);
  ok('another mint than the terms\' cannot be released (other terms → another receiver)', !release(wrongMint, 0n).ok && tokens(company, otherMint) === 0n);
  ok('the invoice mint released', release(t, 0n).ok);
  ok('a token sent by mistake is refunded (unbound: where an admin decided, with that admin\'s signature)',
    signedRefund(t, otherMint, payer, 1_000_000n).ok && tokens(payer, otherMint) === 1_000_000n);
}

{
  const t = terms(payer);
  pay(t, 2_000_000n);
  ok('a bound refund elsewhere refused', refused(refund(t, mint, stranger.publicKey, 2_000_000n), 'RefundDestinationBound'));
  ok('more than the receiver holds refused', refused(refund(t, mint, payer, 2_000_001n), 'AmountAboveBalance'));
  ok('a stranger cannot refund', refused(refund(t, mint, payer, 2_000_000n, opId(), stranger), 'OnlyOperator'));
  ok('the bound refund goes to the payer', refund(t, mint, payer, 2_000_000n).ok && tokens(payer) === 2_000_000n);
}

{
  const newOperator = Keypair.generate();
  bench.fund(newOperator.publicKey, 10_000_000_000n);
  const foreign = new Passkey();
  ok('a key that is not an admin\'s cannot change the operator', refused(bench.send(escrowSetOperatorSignedInstructions(program, operator.publicKey, newOperator.publicKey,
    adminSign(foreign, solanaSetOperatorAction(newOperator.publicKey))), [operator]), 'NotAnAdmin'));
  ok('a signature for another operator refused', refused(bench.send(escrowSetOperatorSignedInstructions(program, operator.publicKey, newOperator.publicKey,
    adminSign(admin, solanaSetOperatorAction(stranger.publicKey))), [operator]), 'InvalidAdminSignature'));
  ok('an admin changes the operator at once', changeOperator(newOperator));
  const t = terms();
  pay(t, 1_000_000n);
  ok('the old operator refused afterwards', refused(release(t, 0n), 'OnlyOperator'));
  ok('the new operator releases', release(t, 0n, opId(), newOperator).ok);
  ok('initialize cannot run a second time, not even by the upgrade authority', refused(bench.send([escrowInitializeInstruction(program, deployer.publicKey, stranger.publicKey, stranger.publicKey)], [deployer]), 'already in use'));
  ok('an admin sets the first operator back', changeOperator(operator));
}
{
  // An unbound refund only with an admin's signature — at once, once, before its deadline, exactly what was signed.
  const t = terms();
  pay(t, 3_000_000n);
  const to = Keypair.generate().publicKey;
  const attacker = Keypair.generate().publicKey;
  ok('the operator alone cannot refund an unbound payment', refused(refund(t, mint, to, 3_000_000n), 'RefundMustBeScheduled'));
  ok('an approval for another destination does not refund here (no approval of this refund)', !signedRefund(t, mint, attacker, 3_000_000n, { signedTo: to }).ok && tokens(attacker) === 0n);
  ok('a key that is not an admin\'s refused', refused(signedRefund(t, mint, attacker, 3_000_000n, { signer: new Passkey() }), 'NotAnAdmin'));
  ok('more than the receiver holds refused', refused(signedRefund(t, mint, to, 3_000_001n), 'AmountAboveBalance'));
  const nonce = admins().nonce;
  ok('an admin\'s refund runs at once, sent by anyone', signedRefund(t, mint, to, 3_000_000n, { by: stranger }).ok && tokens(to) === 3_000_000n && admins().nonce === nonce + 1n);
  pay(t, 3_000_000n);
  ok('the approval is spent: the same refund again finds none', !bench.send([escrowRefundSignedInstruction(program, operator.publicKey, t, mint, to, 3_000_000n, 0n, opId())], [operator]).ok);
  const action = solanaRefundAction(program, t, mint, to, 3_000_000n, 0n);
  const used = adminSign(admin, action, nonce);
  ok('the same signature again refused (the nonce moved on)',
    refused(bench.send(escrowApproveRefundInstructions(program, operator.publicKey, { terms: t, mint, to, amount: 3_000_000n, fee: 0n }, used), [operator]), 'InvalidAdminSignature'));
  // SOL-6 (R3-15): an admin's signature of another action (an operator change) cannot be spent as a refund approval.
  {
    const next = Keypair.generate().publicKey;
    const operatorChange = adminSign(admin, solanaSetOperatorAction(next));
    const before = admins().nonce;
    ok('an operator change\'s signature is no refund approval, and it is not burned',
      refused(bench.send(escrowApproveRefundInstructions(program, stranger.publicKey, { terms: t, mint, to, amount: 1n, fee: 0n }, operatorChange), [stranger]), 'InvalidAdminSignature')
        && admins().nonce === before);
  }
  ok('an approval runs only until its deadline', bench.send(escrowApproveRefundInstructions(program, operator.publicKey, { terms: t, mint, to, amount: 3_000_000n, fee: 0n }, adminSign(admin, action)), [operator]).ok
    && (bench.warp(3601), refused(bench.send([escrowRefundSignedInstruction(program, operator.publicKey, t, mint, to, 3_000_000n, 0n, opId())], [operator]), 'AdminSignatureExpired')));
  ok('with its fee: the destination and the Treasury at once', (() => {
    const treasuryBefore = tokens(treasury);
    return signedRefund(t, mint, to, 2_980_000n, { fee: 20_000n }).ok && tokens(to) === 5_980_000n && tokens(treasury) - treasuryBefore === 20_000n;
  })());
}
{
  // The admin list — announced by an admin or the owner, applied by anyone 24 hours later, cancelled meanwhile.
  const second = new Passkey();
  const both: SolanaAdminKey[] = [admin.point, second.point];
  const proposeSigned = (keys: SolanaAdminKey[], signer: Passkey) =>
    bench.send(escrowProposeAdminsSignedInstructions(program, stranger.publicKey, keys, adminSign(signer, solanaProposeAdminsAction(keys))), [stranger]);
  const proposeByOwner = (keys: SolanaAdminKey[], by = owner) => bench.send([escrowProposeAdminsByOwnerInstruction(program, by.publicKey, keys)], [by]);
  const apply = (keys: SolanaAdminKey[]) => bench.send([escrowApplyAdminsInstruction(program, keys)], [stranger]);
  ok('nobody but the owner announces without a signature', refused(proposeByOwner(both, operator), 'OnlyOwner'));
  ok('a key that is not an admin\'s cannot announce', refused(proposeSigned(both, second), 'NotAnAdmin'));
  ok('an admin announces both', proposeSigned(both, admin).ok && admins().pendingReadyAt > 0);
  ok('… not applied before 24 hours', refused(apply(both), 'ChangeNotDue'));
  bench.warp(DAY);
  ok('… another list is not the announced one', refused(apply([second.point]), 'AdminsMismatch'));
  ok('… anyone applies it', apply(both).ok && admins().keys.length === 2);
  ok('the second admin changes the operator', changeOperator(operator, second));
  // The owner's reserve list removes the first admin: that admin (stolen) neither cancels nor replaces it (R3-7).
  ok('the owner\'s reserve announces a list; an admin cannot cancel it', proposeByOwner([second.point]).ok
    && refused(bench.send(escrowCancelAdminsSignedInstructions(program, stranger.publicKey, adminSign(admin, solanaCancelAdminsAction(admins().pendingHash))), [stranger]), 'OwnerAdminsPending')
    && admins().pendingReadyAt > 0);
  ok('… nor replace it', refused(proposeSigned(both, admin), 'OwnerAdminsPending'));
  ok('the owner\'s list applies 24 hours later', (bench.warp(DAY), apply([second.point]).ok) && admins().keys.length === 1);
  ok('the removed admin is refused', !changeOperator(operator, admin));
  ok('an empty or repeating list refused', refused(proposeByOwner([]), 'InvalidAdmins') && refused(proposeByOwner([second.point, second.point]), 'InvalidAdmins'));
  ok('the owner puts the first admin back', proposeByOwner([admin.point]).ok && (bench.warp(DAY), apply([admin.point]).ok));
}
{
  // The owner or the operator itself disables the operator at once; an admin names the next one.
  const t = terms();
  pay(t, 1_000_000n);
  const disable = (by: Keypair) => bench.send([escrowDisableOperatorInstruction(program, by.publicKey)], [by]);
  ok('a stranger cannot disable the operator', refused(disable(stranger), 'OnlyOwnerOrOperator'));
  ok('the operator disables itself at once', disable(operator).ok);
  ok('… again refused', refused(disable(owner), 'NothingPending'));
  ok('… it releases nothing', refused(release(t, 0n), 'OnlyOperator'));
  ok('an admin puts it back at once', changeOperator(operator) && release(t, 0n).ok);
  ok('the owner disables it too, and an admin puts it back', disable(owner).ok && changeOperator(operator));
}
{
  // A refund pays its network fee in the same instruction: the payer's amount, the fee to the Treasury.
  const t = terms(payer);
  pay(t, 1_000_000n);
  const elsewhere = Keypair.generate().publicKey;
  ok('bound: not even an admin sends it elsewhere',
    refused(signedRefund(t, mint, treasury, 10_000n), 'RefundDestinationBound') && refused(signedRefund(t, mint, elsewhere, 10_000n), 'RefundDestinationBound'));
  ok('bound: the Treasury is never the refund destination', refused(refund(t, mint, treasury, 10_000n), 'RefundDestinationBound'));
  ok('a fee above the cap refused', refused(refund(t, mint, payer, 900_000n, opId(), operator, 50_001n), 'FeeAboveCap'));
  ok('more than the receiver holds, fee included, refused', refused(refund(t, mint, payer, 990_000n, opId(), operator, 10_001n), 'AmountAboveBalance'));
  const treasuryBefore = tokens(treasury);
  const payerBefore = tokens(payer);
  ok('bound: the payer and the Treasury in one transaction, the emptied token account closed',
    refund(t, mint, payer, 990_000n, opId(), operator, 10_000n).ok && tokens(payer) - payerBefore === 990_000n
      && tokens(treasury) - treasuryBefore === 10_000n && !bench.exists(associatedTokenAddress(solanaReceiverAddress(program, t), mint)));
  // SOL-4 (R3-10): refunds of one unit, each with the whole fee cap, drained the payment into the Treasury.
  const drained = terms(payer);
  pay(drained, 1_000_000n);
  const drainedBefore = tokens(treasury);
  ok('a refund that leaves something in the receiver takes no fee',
    refused(refund(drained, mint, payer, 1n, opId(), operator, 50_000n), 'FeeOnlyWhenEmptied')
      && refused(refund(drained, mint, payer, 900_000n, opId(), operator, 50_000n), 'FeeOnlyWhenEmptied'));
  ok('… without a fee it goes back, and only the refund that empties the receiver takes one',
    refund(drained, mint, payer, 400_000n).ok && refund(drained, mint, payer, 550_000n, opId(), operator, 50_000n).ok
      && tokens(treasury) - drainedBefore === 50_000n && !bench.exists(associatedTokenAddress(solanaReceiverAddress(program, drained), mint)));
  const other = terms(payer);
  pay(other, 1_000_000n, otherMint);
  ok('a fee in another token than the invoice\'s refused', refused(refund(other, otherMint, payer, 900_000n, opId(), operator, 1n), 'FeeInOtherToken'));
  ok('… without a fee it goes back', refund(other, otherMint, payer, 1_000_000n).ok && tokens(payer, otherMint) >= 1_000_000n);
}
// SOL invoices: the payer sends SOL to the receiver itself.
{
  const solTerms = (refundTo: PublicKey = PublicKey.default): SolanaPaymentTerms =>
    ({ paymentId: keccak256(toHex(`payment-${(counter += 1)}`)), mint: PublicKey.default, company, treasury, maxFee: 50_000_000n, refundTo });
  const paySol = (t: SolanaPaymentTerms, lamports: bigint) => bench.fund(solanaReceiverAddress(program, t), bench.balance(solanaReceiverAddress(program, t)) + lamports);
  const releaseSol = (t: SolanaPaymentTerms, fee: bigint, by = operator) => bench.send([escrowReleaseSolInstruction(program, by.publicKey, t, fee, opId())], [by]);
  const t = solTerms();
  paySol(t, 2_000_000_000n);
  const [companyBefore, treasuryBefore] = [bench.balance(company), bench.balance(treasury)];
  ok('a stranger cannot release SOL', refused(releaseSol(t, 0n, stranger), 'OnlyOperator'));
  ok('a fee above the cap refused', refused(releaseSol(t, 50_000_001n), 'FeeAboveCap'));
  ok('SOL released: the fee to the treasury, the rest to the company',
    releaseSol(t, 20_000_000n).ok && bench.balance(treasury) - treasuryBefore === 20_000_000n && bench.balance(company) - companyBefore === 1_980_000_000n);
  ok('nothing left to release', refused(releaseSol(t, 0n), 'NothingToRelease'));
  ok('a token invoice is not released as SOL', (paySol(terms(), 0n), refused(releaseSol(terms(), 0n), 'WrongMint')));

  const bound = solTerms(payer);
  paySol(bound, 1_000_000_000n);
  const refundSol = (tt: SolanaPaymentTerms, to: PublicKey, amount: bigint, fee = 0n) => bench.send([escrowRefundSolInstruction(program, operator.publicKey, tt, to, amount, fee, opId())], [operator]);
  ok('a bound SOL refund elsewhere refused', refused(refundSol(bound, stranger.publicKey, 1_000_000_000n), 'RefundDestinationBound'));
  ok('a SOL refund fee above the cap refused', refused(refundSol(bound, payer, 900_000_000n, 50_000_001n), 'FeeAboveCap'));
  const solTreasuryBefore = bench.balance(treasury);
  ok('a bound SOL refund goes to the payer at once, its fee to the Treasury',
    refundSol(bound, payer, 990_000_000n, 10_000_000n).ok && bench.balance(payer) === 990_000_000n && bench.balance(treasury) - solTreasuryBefore === 10_000_000n);
  const solDrained = solTerms(payer);
  paySol(solDrained, 1_000_000_000n);
  ok('SOL: a refund that leaves something takes no fee (R3-10)', refused(refundSol(solDrained, payer, 1n, 50_000_000n), 'FeeOnlyWhenEmptied'));
  ok('SOL: the refund that empties the receiver takes it', refundSol(solDrained, payer, 400_000_000n).ok && refundSol(solDrained, payer, 550_000_000n, 50_000_000n).ok);
  const tokenBound = terms(payer);
  paySol(tokenBound, 1_000_000_000n);
  ok('SOL sent by mistake to a token invoice: no fee in SOL', refused(refundSol(tokenBound, payer, 900_000_000n, 1n), 'FeeInOtherToken'));

  const unbound = solTerms();
  paySol(unbound, 1_000_000_000n);
  const to = Keypair.generate().publicKey;
  ok('an unbound SOL refund cannot run at once', refused(refundSol(unbound, to, 1_000_000_000n), 'RefundMustBeScheduled'));
  const solAction = solanaRefundAction(program, unbound, PublicKey.default, to, 1_000_000_000n, 0n);
  ok('an admin\'s SOL refund runs at once', bench.send(escrowApproveRefundInstructions(program, operator.publicKey, { terms: unbound, mint: PublicKey.default, to, amount: 1_000_000_000n, fee: 0n }, adminSign(admin, solAction)), [operator]).ok
    && bench.send([escrowRefundSignedSolInstruction(program, operator.publicKey, unbound, to, 1_000_000_000n, 0n, opId())], [operator]).ok && bench.balance(to) === 1_000_000_000n);
}

// Made immutable (audit/INTERNAL_REVIEW.md SW-1 / SE-3, solana/finalize.ts): no upgrade authority, the escrow keeps
// working.
{
  const programData = () => parseProgramData(bench.data(programDataAddress(program)));
  ok('finalize.ts recognises the deployed code as the local build', deployedIsBuild(programData().elf, readFileSync(fileURLToPath(new URL('../target/deploy/welsent_escrow.so', import.meta.url)))));
  ok('a stranger cannot make it immutable', !bench.send([finalizeInstruction(program, stranger.publicKey)], [stranger]).ok && programData().authority?.equals(deployer.publicKey));
  ok('the upgrade authority makes it immutable', bench.send([finalizeInstruction(program, deployer.publicKey)], [deployer]).ok && programData().authority === null);
  ok('nobody holds the upgrade authority any more', !bench.send([finalizeInstruction(program, deployer.publicKey)], [deployer]).ok);
  const t = terms();
  pay(t, 1_000_000n);
  const other = Keypair.generate();
  bench.fund(other.publicKey, 10_000_000_000n);
  ok('an admin still changes the operator, who releases, after finalization',
    changeOperator(other) && release(t, 0n, opId(), other).ok);
}
// The owner hands the escrow over: announced, accepted by the new owner after the delay.
{
  const cold = Keypair.generate();
  bench.fund(cold.publicKey, 10_000_000_000n);
  ok('only the owner hands the escrow over', refused(bench.send([escrowSetOwnerInstruction(program, operator.publicKey, cold.publicKey)], [operator]), 'OnlyOwner'));
  ok('not to nobody', refused(bench.send([escrowSetOwnerInstruction(program, owner.publicKey, PublicKey.default)], [owner]), 'InvalidAddress'));
  const accept = (by: Keypair) => bench.send([escrowAcceptOwnerInstruction(program, by.publicKey)], [by]);
  ok('the owner names a new owner', bench.send([escrowSetOwnerInstruction(program, owner.publicKey, cold.publicKey)], [owner]).ok);
  ok('… who cannot take over before 24 hours', refused(accept(cold), 'ChangeNotDue'));
  bench.warp(DAY);
  ok('… nobody else accepts it', refused(accept(stranger), 'OnlyPendingOwner'));
  ok('… the new owner accepts it', accept(cold).ok);
  ok('the old owner no longer announces admin lists', refused(bench.send([escrowProposeAdminsByOwnerInstruction(program, owner.publicKey, [admin.point])], [owner]), 'OnlyOwner'));
  ok('the new owner does', bench.send([escrowProposeAdminsByOwnerInstruction(program, cold.publicKey, [admin.point])], [cold]).ok);
  ok('the new owner hands it back', bench.send([escrowSetOwnerInstruction(program, cold.publicKey, owner.publicKey)], [cold]).ok
    && (bench.warp(DAY), accept(owner).ok));
}
{
  const fresh = new Bench([{ id: program, file: 'welsent_escrow.so' }]);
  fresh.fund(deployer.publicKey, 10_000_000_000n);
  fresh.setUpgradeAuthority(program, deployer.publicKey);
  fresh.send([finalizeInstruction(program, deployer.publicKey)], [deployer]);
  ok('finalized before initialize, the escrow can never be set up — finalize.ts refuses that order',
    refused(fresh.send([escrowInitializeInstruction(program, deployer.publicKey, owner.publicKey, operator.publicKey)], [deployer]), 'OnlyUpgradeAuthority'));
}

// SOL2-1 (R3-17): an admin's refund approval runs at most a day ahead and only while its admin is one — a stolen key's
// pre-approval of an unpaid invoice dies with the key's removal.
{
  const fresh = new Bench([{ id: program, file: 'welsent_escrow.so' }]);
  const [deployer2, owner2, operator2, thief] = [Keypair.generate(), Keypair.generate(), Keypair.generate(), Keypair.generate()];
  for (const key of [deployer2, owner2, operator2, thief]) fresh.fund(key.publicKey, 10_000_000_000n);
  fresh.setUpgradeAuthority(program, deployer2.publicKey);
  fresh.send([escrowInitializeInstruction(program, deployer2.publicKey, owner2.publicKey, operator2.publicKey)], [deployer2]);
  const stolen = new Passkey();
  const next = new Passkey();
  fresh.send([escrowInitializeAdminsInstruction(program, deployer2.publicKey, [stolen.point])], [deployer2]);
  const invoiceMint = Keypair.generate().publicKey;
  fresh.mint(invoiceMint);
  const invoice: SolanaPaymentTerms = { paymentId: keccak256(toHex('pre-approved')), mint: invoiceMint, company: Keypair.generate().publicKey, treasury: Keypair.generate().publicKey, maxFee: 0n, refundTo: PublicKey.default };
  const amount = 7_000_000n;
  const approve = (days: number) => {
    const action = solanaRefundAction(program, invoice, invoiceMint, thief.publicKey, amount, 0n);
    const validUntil = Number(fresh.now()) + days * 86400;
    const nonce = decodeEscrowAdmins(fresh.data(solanaEscrowAdminsAddress(program))).nonce;
    const signature = { key: stolen.point, validUntil, webAuthn: stolen.assert(solanaAdminDigest(program, CHAIN_ID, nonce, validUntil, action), { origin: 'https://admin.welsent.test' }) };
    return fresh.send(escrowApproveRefundInstructions(program, thief.publicKey, { terms: invoice, mint: invoiceMint, to: thief.publicKey, amount, fee: 0n }, signature), [thief]);
  };
  ok('a refund approval a year ahead refused', refused(approve(365), 'ApprovalTooLong'));
  // The owner replaces the list; the stolen key approves while the new list waits its 24 hours.
  fresh.send([escrowProposeAdminsByOwnerInstruction(program, owner2.publicKey, [next.point])], [owner2]);
  fresh.warp(23 * 3600);
  ok('… a day ahead accepted, before the invoice is paid', approve(1).ok);
  fresh.warp(3600 + 1);
  ok('the new list applies', fresh.send([escrowApplyAdminsInstruction(program, [next.point])], [operator2]).ok);
  const receiver = solanaReceiverAddress(program, invoice);
  fresh.tokenAccount(associatedTokenAddress(receiver, invoiceMint), invoiceMint, receiver, amount);
  ok('the removed admin\'s approval no longer refunds', refused(fresh.send([escrowRefundSignedInstruction(program, thief.publicKey, invoice, invoiceMint, thief.publicKey, amount, 0n, keccak256(toHex('op-pre')))], [thief]), 'NotAnAdmin'));
}

// Property (docs/THREAT_MODEL.md E1, E2): payments arrive in random parts and the operator asks random fees — the
// treasury never gets more than the terms' maxFee, the company gets the rest, nothing goes anywhere else. Fixed seed.
{
  let seed = 0x5eed2026n;
  const random = (bound: bigint) => {
    seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 64n);
    return seed % bound;
  };
  const broken: string[] = [];
  for (let run = 0; run < 12; run += 1) {
    const t = terms();
    const receiverToken = associatedTokenAddress(solanaReceiverAddress(program, t), mint);
    const [treasuryBefore, companyBefore] = [tokens(treasury), tokens(company)];
    let paid = 0n;
    for (let part = 0; part < 4; part += 1) {
      const amount = 1n + random(5_000_000n);
      pay(t, amount);
      paid += amount;
      release(t, random(80_000n));
    }
    const [toTreasury, toCompany, left] = [tokens(treasury) - treasuryBefore, tokens(company) - companyBefore, bench.tokenBalance(receiverToken)];
    if (toTreasury > t.maxFee || toTreasury + toCompany + left !== paid) broken.push(`run ${run}: paid ${paid}, treasury ${toTreasury}, company ${toCompany}, left ${left}`);
  }
  ok(`property: 12 payments in random parts with random fees — the treasury within maxFee, the company the rest${broken.length ? ` — ${broken.join('; ')}` : ''}`, broken.length === 0);
}

finish();
