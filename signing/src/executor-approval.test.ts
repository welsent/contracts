import { describe, expect, it } from 'vitest';
import { EXECUTOR_APPROVAL_STUB, EXECUTOR_SPONSORED_TYPEHASH, executorSponsoredDigest, mandateValidatorTakesExecutorApproval, withExecutorApproval } from './root-operation.js';

// Reference values from `cast keccak` / `cast abi-encode` — what WelsentRootValidator v13 computes on chain.
describe('the executor approval of a root operation (RootValidator v13)', () => {
  it('signs the contract digest', () => {
    expect(EXECUTOR_SPONSORED_TYPEHASH).toBe('0x19e471738d3f9d99563e40abb2c62f3f93d884419fd59073d9d07c8ba224a2c1');
    expect(executorSponsoredDigest('0xed2a9191BD988a80c761A1bdbBBBEf284C17598b', `0x${'11'.repeat(32)}`))
      .toBe('0xb8c03859a3339f38e5ab4be6dff808c29ea06e3c19d091d8311cecb552764f60');
  });

  it('prefixes the signature with 0x03 and the 65-byte approval', () => {
    expect(withExecutorApproval(EXECUTOR_APPROVAL_STUB)).toBe(`0x03${'ff'.repeat(64)}1b`);
    expect(withExecutorApproval(EXECUTOR_APPROVAL_STUB, '0x01abcd')).toBe(`0x03${'ff'.repeat(64)}1b01abcd`);
    expect(() => withExecutorApproval('0x1234')).toThrow();
  });

  it('is v13 only', () => {
    expect(mandateValidatorTakesExecutorApproval('0x18651c4090586084D1F48593cFB9E10e49c86236')).toBe(true);
    expect(mandateValidatorTakesExecutorApproval('0x93469bB1aF83F0Dbf5e38583E195f9B82447b55f')).toBe(true);
    expect(mandateValidatorTakesExecutorApproval('0x71A81C7e0D8BB96fB0436aa50346458249053042')).toBe(false);
  });
});
