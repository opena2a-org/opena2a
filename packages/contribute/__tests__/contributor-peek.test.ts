import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync } from 'node:fs';
import { getContributorToken, peekContributorToken } from '../src/contributor.js';
import { useScratchHome } from './scratch-home.js';

const scratch = useScratchHome();

// `telemetry status` reports the contributor token, and a status command must
// not write anything: the peek reads the salt and never creates it.
describe('peekContributorToken', () => {
  it('returns null in an empty directory and creates nothing', () => {
    expect(peekContributorToken()).toBeNull();
    expect(readdirSync(scratch())).toEqual([]);
  });

  it('returns the token getContributorToken created, without changing it', () => {
    const token = getContributorToken();
    expect(existsSync(scratch('contributor-salt'))).toBe(true);
    expect(peekContributorToken()).toBe(token);
    expect(getContributorToken()).toBe(token);
  });
});
