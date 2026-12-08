import { describe, expect, it } from 'vitest';
import { EXECUTOR_APPROVAL_STUB, EXECUTOR_SPONSORED_TYPEHASH, executorSponsoredDigest, mandateValidatorTakesExecutorApproval, withExecutorApproval } from './root-operation.js';

// Reference values from `cast keccak` / `cast abi-encode` — what WelsentRootValidator v13 computes on chain.
describe('the executor approval of a root operation (RootValidator v13)', () => {
  it('signs the contract digest', () => {
    expect(EXECUTOR_SPONSORED_TYPEHASH).toBe('0x19e471738d3f9d99563e40abb2c62f3f93d884419fd59073d9d07c8ba224a2c1');
    expect(executorSponsoredDigest('0x8868CAC6E9801b96492943f52cb40F6545182cBd', `0x${'11'.repeat(32)}`))
      .toBe('0xc2355363e01e6a6c23e2d15108a16e19fe79200160ba233ba7f7608c71516105');
  });

  it('prefixes the signature with 0x03 and the 65-byte approval', () => {
    expect(withExecutorApproval(EXECUTOR_APPROVAL_STUB)).toBe(`0x03${'ff'.repeat(64)}1b`);
    expect(withExecutorApproval(EXECUTOR_APPROVAL_STUB, '0x01abcd')).toBe(`0x03${'ff'.repeat(64)}1b01abcd`);
    expect(() => withExecutorApproval('0x1234')).toThrow();
  });

  it('is v13 only', () => {
    expect(mandateValidatorTakesExecutorApproval('0xf3ae93a0E51a0D394a51fa71E3Dd53aC5Aca0E4d')).toBe(true);
    expect(mandateValidatorTakesExecutorApproval('0xF3adEDcDE5A585EdA60F4938EDad7D3724b02313')).toBe(true);
    expect(mandateValidatorTakesExecutorApproval('0x71A81C7e0D8BB96fB0436aa50346458249053042')).toBe(false);
  });
});
