import { existsSync, readFileSync } from 'node:fs';
import { p256 } from '@noble/curves/nist.js';
import { encodeAbiParameters, encodeFunctionData, getAbiItem, keccak256, toEventSignature, toFunctionSelector, toHex, type Abi, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { assertionOrigin, verifyAssertion, type P256Key } from './assertion.js';
import { base64urlEncode, sha256 } from './encoding.js';
import { merkleTree, type MandateWebAuthn } from './mandate.js';
import {
  adminSignaturesArg, authorityHash, certificateDigest, checkTerms, escrowAdminActions, escrowAdminDigest, EscrowTermsError, evmReceiverImplementation,
  gasSurchargeCap, merchantEscrowAbi, refundGasCap, refundParts, noticeBucket, noticeReadyAt, receiverAddress, refundDigest, refundProofArg, releaseParts, saltOf, templateHash, templateLeaf,
  templatesChallenge, termsArg, verifyRefundSignature, verifyTemplateSignature, welsentFeeCap, ZERO_ADDRESS, ZERO_BYTES32,
  type EscrowDeployment, type EscrowTemplate, type EscrowTerms, type RefundInput,
} from './merchant-escrow.js';

/*
 * vectors/merchant-escrow.json is what this package computes; test/WelsentEscrowSigning.t.sol gives the same data to the
 * contract. After a wanted change of an encoding: `pnpm --filter @welsent/signing exec vitest run -u`, then `forge test`.
 */

const WINDOW = 'https://sign.welsent.com';
const ADMIN_PAGE = 'https://admin.welsent.com';
const NOW = 1_800_000_000;
const CHAIN = 8453;

// ---- Keys (P-256) and assertions, the same every run ----
const scalar = (name: string) => sha256(`welsent test key: ${name}`);
function keyOf(name: string): P256Key {
  const point = p256.getPublicKey(scalar(name), false);
  return { x: toHex(point.slice(1, 33)), y: toHex(point.slice(33)) };
}
function assertion(name: string, challenge: Hex, origin = WINDOW, options: { flags?: number; crossOrigin?: boolean } = {}): MandateWebAuthn {
  const clientDataJSON = JSON.stringify({ type: 'webauthn.get', challenge: base64urlEncode(Buffer.from(challenge.slice(2), 'hex')), origin, crossOrigin: options.crossOrigin ?? false });
  const authenticatorData = Buffer.concat([sha256('welsent.com'), Buffer.from([options.flags ?? 5, 0, 0, 0, 1])]);
  const signature = p256.sign(sha256(Buffer.concat([authenticatorData, sha256(clientDataJSON)])), scalar(name), { prehash: false, lowS: false });
  return { authenticatorData: toHex(authenticatorData), clientDataJSON, signatureDer: toHex(signature.toDERRawBytes()) };
}

// ---- Addresses and terms ----
const address = (name: string): Hex => `0x${keccak256(toHex(`welsent test address: ${name}`)).slice(-40)}`;
const word = (name: string): Hex => keccak256(toHex(`welsent test word: ${name}`));
const escrow = address('escrow');
const token = address('token');
const evm: EscrowDeployment = { family: 'EVM', environment: 'MAINNET', escrow, receiverImplementation: evmReceiverImplementation(escrow) };
const tron: EscrowDeployment = { ...evm, family: 'TRON' };
const template: EscrowTemplate = {
  mode: 0, token, merchant: address('merchant'), authority: authorityHash(keyOf('merchant')), treasury: address('treasury'), welsentBps: 100,
  platform: address('platform'), platformBps: 250, maxGasPerRelease: 5_000_000n, maxGasPerRefund: 3_000_000n, holdPeriod: 604_800,
};
const batch: EscrowTerms = { template, index: `0x${'00'.repeat(31)}01`, refundTo: ZERO_ADDRESS };
const bound: EscrowTerms = { template: { ...template, mode: 1 }, index: word('payment'), refundTo: address('payer') };

function randomTerms(i: number): EscrowTerms {
  const number = (name: string, below: number) => Number(BigInt(word(`${i} ${name}`)) % BigInt(below));
  const mode = number('mode', 2) as 0 | 1;
  const platform = number('platform', 3) > 0;
  return {
    template: {
      mode, token: number('native', 4) === 0 ? ZERO_ADDRESS : address(`${i} token`), merchant: address(`${i} merchant`), authority: number('authority', 5) === 0 ? ZERO_BYTES32 : word(`${i} authority`),
      treasury: address(`${i} treasury`), welsentBps: number('bps', 201), platform: platform ? address(`${i} platform`) : ZERO_ADDRESS,
      platformBps: platform ? 1 + number('platform bps', 5_000) : 0, maxGasPerRelease: i === 0 ? (1n << 128n) - 1n : BigInt(word(`${i} gas`)) >> BigInt(128 + number('gas size', 128)),
      maxGasPerRefund: i === 1 ? (1n << 128n) - 1n : BigInt(word(`${i} refund gas`)) >> BigInt(128 + number('refund gas size', 128)),
      holdPeriod: 259_200 + number('hold', 345_601),
    },
    index: word(`${i} index`), refundTo: mode === 1 && number('bound', 2) === 0 ? address(`${i} payer`) : ZERO_ADDRESS,
  };
}
const valid = [batch, bound, ...Array.from({ length: 40 }, (_, i) => randomTerms(i))];

const withTemplate = (change: Partial<EscrowTemplate>, terms = batch): EscrowTerms => ({ ...terms, template: { ...terms.template, ...change } });
const invalid: Array<[string, EscrowTerms]> = [
  ['INVALID_TERMS', withTemplate({ mode: 2 as 1 })],
  ['INVALID_TERMS', withTemplate({ merchant: ZERO_ADDRESS })], ['INVALID_TERMS', withTemplate({ treasury: ZERO_ADDRESS })],
  ['INVALID_TERMS', withTemplate({ merchant: template.treasury })], ['INVALID_TERMS', withTemplate({ platform: template.merchant })], ['INVALID_TERMS', withTemplate({ platform: template.treasury })],
  ...(['merchant', 'treasury', 'platform'] as const).flatMap((who): Array<[string, EscrowTerms]> => [['INVALID_TERMS', withTemplate({ [who]: token })], ['INVALID_TERMS', withTemplate({ [who]: escrow })]]),
  ['INVALID_SHARES', withTemplate({ welsentBps: 201 })], ['INVALID_SHARES', withTemplate({ platformBps: 5_001 })],
  ['INVALID_SHARES', withTemplate({ platformBps: 0 })], ['INVALID_SHARES', withTemplate({ platform: ZERO_ADDRESS })],
  ['INVALID_HOLD', withTemplate({ holdPeriod: 259_199 })], ['INVALID_HOLD', withTemplate({ holdPeriod: 604_801 })],
  ['INVALID_REFUND_ADDRESS', { ...batch, refundTo: address('payer') }],
  ...[template.merchant, template.treasury, template.platform, token, escrow].map((refundTo): [string, EscrowTerms] => ['INVALID_REFUND_ADDRESS', { ...bound, refundTo }]),
];

// ---- Signed calls, in the order the contract's test sends them ----
const receiverOfAbi = getAbiItem({ abi: merchantEscrowAbi, name: 'receiverOf' });
const encodeTerms = (terms: EscrowTerms) => encodeAbiParameters(receiverOfAbi.inputs, [termsArg(terms)]);
const receiver = receiverAddress(evm, batch);
const until = NOW + 3_600;
const refundBase: RefundInput = { chainId: CHAIN, escrow, receiver, token, to: address('buyer'), amount: 30_000_000n, gas: 2_800_000n, refundId: word('refund 1'), validUntil: until };
const byMerchant = { key: keyOf('merchant'), webAuthn: assertion('merchant', refundDigest(refundBase)) };
const serverRefund: RefundInput = { ...refundBase, amount: 10_000_000n, gas: 0n, refundId: word('refund 2') };
const certifiedUntil = NOW + 300 * 86_400;
const certificate = { validUntil: certifiedUntil, authority: keyOf('merchant'),
  webAuthn: assertion('merchant', certificateDigest({ chainId: CHAIN, escrow, templateHash: templateHash(template), delegate: keyOf('server'), validUntil: certifiedUntil })) };
const byServer = { key: keyOf('server'), webAuthn: assertion('server', refundDigest(serverRefund), 'welsent:server-signer'), certificate };

const admins = ['admin 1', 'admin 2', 'admin 3'];
const newAdmins = ['admin 4'];
let nonce = 0n;
const sign = (names: string[], action: Hex) => {
  const challenge = escrowAdminDigest({ chainId: CHAIN, escrow, nonce, validUntil: until, action });
  nonce += 1n;
  return adminSignaturesArg(names.map((name) => ({ key: keyOf(name), validUntil: until, webAuthn: assertion(name, challenge, ADMIN_PAGE) })));
};
const reason = word('reason');
const quorum = ['admin 1', 'admin 3'];
const upgradeTo = address('next implementation');
const upgradeReadyAt = BigInt(NOW + 691_200);
const call = (functionName: string, args: readonly unknown[]) => encodeFunctionData({ abi: merchantEscrowAbi as Abi, functionName, args });
const arg = termsArg(batch);
const parts = releaseParts(template, 40_000_019n, 400_000n, 123_456n);
const calls = {
  release: call('release', [arg, token, 40_000_019n, 400_000n, 123_456n, 0n]),
  refundByMerchant: call('refundSigned', [arg, token, refundBase.to, refundBase.amount, refundBase.gas, refundBase.refundId, until, refundProofArg(byMerchant)]),
  refundByServer: call('refundSigned', [arg, token, serverRefund.to, serverRefund.amount, serverRefund.gas, serverRefund.refundId, until, refundProofArg(byServer)]),
  freeze: call('freeze', [arg, token, 5_000_000n, reason, sign(quorum, escrowAdminActions.freeze(receiver, token, 5_000_000n, reason))]),
  releaseFrozen: call('releaseFrozen', [arg, token, 2_000_000n, reason, sign(quorum, escrowAdminActions.releaseFrozen(receiver, token, 2_000_000n, reason))]),
  setOperator: call('setOperator', [address('operator 2'), sign(quorum, escrowAdminActions.setOperator(address('operator 2')))]),
  cancelUpgrade: call('cancelUpgrade', [sign(quorum, escrowAdminActions.cancelUpgrade(upgradeTo, upgradeReadyAt))]),
  proposeAdmins: call('proposeAdmins', [newAdmins.map(keyOf), 1n, sign(quorum, escrowAdminActions.proposeAdmins(newAdmins.map(keyOf), 1))]),
  cancelAdmins: call('cancelAdmins', [sign(quorum, escrowAdminActions.cancelAdmins(keccak256(encodeAbiParameters(
    [{ type: 'tuple[]', components: [{ type: 'bytes32', name: 'x' }, { type: 'bytes32', name: 'y' }] }, { type: 'uint256' }], [newAdmins.map(keyOf), 1n]))))]),
};

describe('the encodings of WelsentEscrow', () => {
  it('are the ones the contract is tested with', async () => {
    const vectors = {
      chainId: CHAIN, now: NOW, escrow, token, receiverImplementation: evm.receiverImplementation, operator: address('operator'), payer: address('payer'), buyer: address('buyer'),
      upgradeTo, operator2: address('operator 2'), adminX: admins.map((name) => keyOf(name).x), adminY: admins.map((name) => keyOf(name).y),
      terms: valid.map(encodeTerms), templateHashes: valid.map((terms) => templateHash(terms.template)), salts: valid.map(saltOf),
      receivers: valid.map((terms) => receiverAddress(evm, terms)), tronReceivers: valid.map((terms) => receiverAddress(tron, terms)),
      invalid: invalid.map(([, terms]) => encodeTerms(terms)), problems: invalid.map(([problem]) => problem),
      parts: [parts.toMerchant, parts.toPlatform, parts.toTreasury].map(String), noticeReadyAt: noticeReadyAt(noticeBucket(NOW, 'MAINNET'), template.holdPeriod, 'MAINNET'),
      refundDigest: refundDigest(refundBase), certificateDigest: certificateDigest({ chainId: CHAIN, escrow, templateHash: templateHash(template), delegate: keyOf('server'), validUntil: certifiedUntil }),
      certifiedUntil, delegateHash: authorityHash(keyOf('server')), calls,
    };
    await expect(`${JSON.stringify(vectors, null, 1)}\n`).toMatchFileSnapshot('../vectors/merchant-escrow.json');
  });

  it('refuse the terms the contract refuses', () => {
    for (const terms of valid) expect(() => checkTerms(terms, escrow, 'MAINNET')).not.toThrow();
    for (const [problem, terms] of invalid) {
      expect(() => receiverAddress(evm, terms)).toThrow(EscrowTermsError);
      try { checkTerms(terms, escrow, 'MAINNET'); } catch (error) { expect((error as EscrowTermsError).problem).toBe(problem); }
    }
    expect(() => checkTerms(withTemplate({ holdPeriod: 300 }), escrow, 'TESTNET')).not.toThrow();
    expect(() => checkTerms(withTemplate({ holdPeriod: 299 }), escrow, 'TESTNET')).toThrow(EscrowTermsError);
  });

  // The contracts are built by Foundry, not by this package: checked where `forge build` has run.
  const artifact = new URL('../../out/WelsentEscrow.sol/WelsentEscrow.json', import.meta.url);
  it.skipIf(!existsSync(artifact))('have the ABI of the built contract', () => {
    const signature = (item: { type: string; name?: string }) => {
      const full = item as never;
      if (item.type === 'event') return `event ${toEventSignature(full)} ${(item as unknown as { inputs: Array<{ indexed?: boolean }> }).inputs.map((input) => Boolean(input.indexed)).join()}`;
      const outputs = (item as unknown as { outputs?: unknown[] }).outputs ?? [];
      return `${item.type} ${item.name} ${toFunctionSelector({ ...item, type: 'function' } as never)} ${JSON.stringify(outputs.map((output) => (output as { type: string }).type))}`;
    };
    const named = (abi: ReadonlyArray<{ type: string; name?: string }>) => abi.filter((item) => item.name && item.type !== 'constructor');
    const built = new Set(named((JSON.parse(readFileSync(artifact, 'utf8')) as { abi: Array<{ type: string; name: string }> }).abi).map(signature));
    const ours = named(merchantEscrowAbi).map(signature);
    // The receiver's two errors and the reentrancy guard's are not in the escrow's own ABI.
    expect(ours.filter((item) => !built.has(item) && !/^error (OnlyEscrow|MovedAnotherAmount|Reentrancy) /.test(item))).toEqual([]);
    expect([...built].filter((item) => /^(event|error) /.test(item) && !ours.includes(item))).toEqual([]);
  });
});

describe('the shares', () => {
  it('never exceed the caps and always add up', () => {
    for (const amount of [1n, 9n, 99n, 100n, 10_001n, 40_000_019n, 10n ** 24n]) {
      const fee = welsentFeeCap(template, amount);
      const gas = gasSurchargeCap(template, amount);
      const { toMerchant, toPlatform, toTreasury } = releaseParts(template, amount, fee, gas);
      expect(toMerchant + toPlatform + toTreasury).toBe(amount);
      expect(() => releaseParts(template, amount, fee + 1n, 0n)).toThrow('fee');
      expect(() => releaseParts(template, amount, 0n, gas + 1n)).toThrow('surcharge');
    }
    expect(gasSurchargeCap(template, 1_000_000_000n)).toBe(5_000_000n);
    expect(gasSurchargeCap(template, 1_000_000n)).toBe(200_000n);
    expect(() => releaseParts(template, 0n, 0n, 0n)).toThrow();
  });

  it('of a refund are the payer\'s and the network fee, at most 20% and the cap of the terms', () => {
    expect(refundParts(template, 100_000_000n, 2_800_000n)).toEqual({ toPayer: 97_200_000n, toTreasury: 2_800_000n });
    expect(refundGasCap(template, 100_000_000n)).toBe(3_000_000n);
    expect(refundGasCap(template, 10_000_004n)).toBe(2_000_000n);
    expect(() => refundParts(template, 100_000_000n, 3_000_001n)).toThrow('cap');
    expect(() => refundParts(template, 10_000_000n, 2_000_001n)).toThrow('cap');
    expect(() => refundParts(template, 0n, 0n)).toThrow();
  });
});

describe('a merchant\'s template', () => {
  const ton = { chainId: 239, escrow: word('TON escrow'), templateHash: word('TON template') };
  const leaves = [{ chainId: CHAIN, escrow, templateHash: templateHash(template) }, { chainId: 728_126_428, escrow, templateHash: templateHash(template) }, ton];
  const { challenge, proofs } = templatesChallenge(leaves.map(templateLeaf));
  const webAuthn = assertion('merchant', challenge);
  const signatureOf = (i: number) => ({ key: keyOf('merchant'), proof: proofs[i]!, webAuthn });
  const check = (change: Partial<Parameters<typeof verifyTemplateSignature>[0]> = {}, i = 0) => verifyTemplateSignature({
    leaf: leaves[i]!, authority: template.authority, expectedAuthority: template.authority, signature: signatureOf(i), origins: [WINDOW], ...change,
  });

  it('is signed for several networks by one touch', () => {
    leaves.forEach((_, i) => expect(check({}, i)).toBe(true));
    const one = templatesChallenge([templateLeaf(leaves[0]!)]);
    expect(check({ signature: { key: keyOf('merchant'), proof: [], webAuthn: assertion('merchant', one.challenge) } })).toBe(true);
  });

  it('is refused when anything in it is not what was signed', () => {
    expect(check({ leaf: { ...leaves[0]!, chainId: 1 } })).toBe(false);
    expect(check({ leaf: { ...leaves[0]!, escrow: address('another escrow') } })).toBe(false);
    expect(check({ leaf: { ...leaves[0]!, templateHash: templateHash({ ...template, merchant: address('thief') }) } })).toBe(false);
    expect(check({ signature: signatureOf(1) })).toBe(false);
  });

  it('is refused when it is signed by another key, even one it names itself', () => {
    const own = { ...template, merchant: address('thief'), authority: authorityHash(keyOf('thief')) };
    const leaf = { chainId: CHAIN, escrow, templateHash: templateHash(own) };
    const forged = { key: keyOf('thief'), proof: [], webAuthn: assertion('thief', templatesChallenge([templateLeaf(leaf)]).challenge) };
    expect(check({ leaf, authority: own.authority, signature: forged })).toBe(false);
    expect(check({ leaf, signature: forged })).toBe(false);
    expect(check({ leaf, authority: own.authority, expectedAuthority: own.authority, signature: forged })).toBe(true);
    expect(check({ authority: ZERO_BYTES32, expectedAuthority: ZERO_BYTES32 })).toBe(false);
  });

  it('is refused when it is signed outside the signing window', () => {
    expect(check({ signature: { ...signatureOf(0), webAuthn: assertion('merchant', challenge, 'https://app.welsent.com') } })).toBe(false);
    expect(check({ signature: { ...signatureOf(0), webAuthn: assertion('merchant', challenge, WINDOW, { crossOrigin: true }) } })).toBe(false);
  });

  it('cannot be a payout mandate, which a root of the same shape would be', () => {
    expect(challenge).not.toBe(merkleTree(leaves.map(templateLeaf)).root);
    expect(check({ signature: { ...signatureOf(0), webAuthn: assertion('merchant', merkleTree(leaves.map(templateLeaf)).root) } })).toBe(false);
  });

  it('cannot be a refund signature or a certificate', () => {
    expect(new Set([challenge, refundDigest(refundBase), templateLeaf(leaves[0]!), certificateDigest({ ...leaves[0]!, delegate: keyOf('server'), validUntil: certifiedUntil })]).size).toBe(4);
  });
});

describe('a refund signature', () => {
  const check = (change: Partial<Parameters<typeof verifyRefundSignature>[0]> = {}) => verifyRefundSignature({
    refund: refundBase, gasCap: refundGasCap(template, refundBase.amount), templateHash: templateHash(template), authority: template.authority, signature: byMerchant, origins: [WINDOW], now: NOW, ...change,
  });
  const server = (change: Partial<typeof certificate> = {}, now = NOW) => check({ refund: serverRefund, signature: { ...byServer, certificate: { ...certificate, ...change } }, now });

  it('is accepted from the merchant and from a certified key', () => {
    expect(check()).toBe(true);
    expect(server()).toBe(true);
  });

  it('is refused when the network fee is above the cap', () => {
    expect(refundBase.gas).toBeGreaterThan(0n);
    expect(check({ gasCap: refundBase.gas })).toBe(true);
    expect(check({ gasCap: refundBase.gas - 1n })).toBe(false);
    expect(check({ gasCap: 0n })).toBe(false);
  });

  it('is refused for another refund, key, page or time', () => {
    for (const change of [{ to: address('thief') }, { amount: 30_000_001n }, { refundId: word('another') }, { receiver: address('another') }, { token: ZERO_ADDRESS }, { chainId: 1 }, { escrow: address('another') }, { validUntil: until + 1 }]) {
      expect(check({ refund: { ...refundBase, ...change } })).toBe(false);
    }
    expect(check({ authority: ZERO_BYTES32 })).toBe(false);
    expect(check({ authority: authorityHash(keyOf('server')) })).toBe(false);
    expect(check({ now: until + 1 })).toBe(false);
    expect(check({ signature: { ...byMerchant, webAuthn: assertion('merchant', refundDigest(refundBase), 'https://app.welsent.com') } })).toBe(false);
  });

  it('needs a valid certificate from the authority for another key', () => {
    expect(check({ refund: serverRefund, signature: { key: byServer.key, webAuthn: byServer.webAuthn } })).toBe(false);
    expect(server({ authority: keyOf('server') })).toBe(false);
    expect(server({ validUntil: certifiedUntil + 1 })).toBe(false);
    expect(server({}, certifiedUntil + 1)).toBe(false);
    expect(check({ refund: serverRefund, signature: byServer, templateHash: word('another template') })).toBe(false);
    const selfSigned = assertion('server', certificateDigest({ chainId: CHAIN, escrow, templateHash: templateHash(template), delegate: keyOf('server'), validUntil: certifiedUntil }));
    expect(server({ webAuthn: selfSigned })).toBe(false);
    const tooLong = NOW + 31_536_001;
    const long = assertion('merchant', certificateDigest({ chainId: CHAIN, escrow, templateHash: templateHash(template), delegate: keyOf('server'), validUntil: tooLong }));
    expect(server({ validUntil: tooLong, webAuthn: long })).toBe(false);
    expect(server({ validUntil: tooLong, webAuthn: long }, NOW + 1)).toBe(true); // Exactly one year.
  });
});

describe('an assertion', () => {
  const challenge = word('challenge');
  const good = assertion('merchant', challenge);
  const check = (webAuthn: MandateWebAuthn, origins: string[] | undefined = [WINDOW]) => verifyAssertion({ challenge, key: keyOf('merchant'), webAuthn, ...(origins ? { origins } : {}) });

  it('is checked whole', () => {
    expect(check(good)).toBe(true);
    expect(check({ ...good, authenticatorData: good.authenticatorData.replace(/05(.{8})$/, '01$1') as Hex })).toBe(false);
    expect(check(assertion('merchant', challenge, WINDOW, { flags: 1 }))).toBe(false);
    expect(check(assertion('merchant', challenge, WINDOW, { flags: 4 }))).toBe(false);
    expect(check(assertion('merchant', word('another')))).toBe(false);
    expect(check(assertion('thief', challenge))).toBe(false);
    expect(check({ ...good, signatureDer: '0x1234' })).toBe(false);
    expect(check({ ...good, authenticatorData: '0x05' })).toBe(false);
    expect(verifyAssertion({ challenge: '0x12', key: keyOf('merchant'), webAuthn: good })).toBe(false);
    expect(verifyAssertion({ challenge, key: { x: ZERO_BYTES32, y: ZERO_BYTES32 }, webAuthn: good })).toBe(false);
  });

  it('names the page it was made on as the contract reads it', () => {
    const json = (rest: string) => `{"type":"webauthn.get","challenge":"${'A'.repeat(43)}"${rest}`;
    expect(assertionOrigin(json(`,"origin":"${WINDOW}"}`))).toBe(WINDOW);
    expect(assertionOrigin(json(`,"origin":"${WINDOW}","crossOrigin":false}`))).toBe(WINDOW);
    expect(assertionOrigin(json(`,"origin":"${WINDOW}","crossOrigin":false,"other":1}`))).toBe(WINDOW);
    expect(assertionOrigin(json(`,"origin":"${WINDOW}","crossOrigin":true}`))).toBeNull();
    expect(assertionOrigin(json(`,"origin":"${WINDOW}","topOrigin":"https://evil.example"}`))).toBeNull();
    expect(assertionOrigin(json(`,"other":"x","origin":"${WINDOW}"}`))).toBeNull();
    expect(assertionOrigin(json(',"origin":""}'))).toBeNull();
    expect(assertionOrigin(`{"origin":"${WINDOW}"}`)).toBeNull();
  });
});
