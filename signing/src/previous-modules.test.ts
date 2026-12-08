import { describe, expect, it } from 'vitest';
import { previousMandateValidators } from './root-operation.js';

const MAINNET_V13 = '0xF3adEDcDE5A585EdA60F4938EDad7D3724b02313';
const MAINNET_V12 = '0x71A81C7e0D8BB96fB0436aa50346458249053042';

describe('the modules a mandate module replaced', () => {
  it('lists only older modules of the same environment, newest first', () => {
    expect(previousMandateValidators(MAINNET_V13)).toEqual([MAINNET_V12, '0x8d02f6D853e8Dd2eb593210CB1d134756750e8D3', '0x8a1205Bfc98D0E0C4006027594b4e81aa3F2bFB8']);
    // While `prd` still runs v12 with the v13 row already listed: v13 is not one of v12's predecessors.
    expect(previousMandateValidators(MAINNET_V12)).toEqual(['0x8d02f6D853e8Dd2eb593210CB1d134756750e8D3', '0x8a1205Bfc98D0E0C4006027594b4e81aa3F2bFB8']);
  });

  it('knows nothing before an unknown module', () => {
    expect(previousMandateValidators(`0x${'12'.repeat(20)}`)).toEqual([]);
  });
});
