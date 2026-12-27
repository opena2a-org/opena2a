import { describe, it, expect } from 'vitest';
import { existsSync } from 'node:fs';
import { getContributorToken } from '../src/contributor.js';
import { useScratchHome } from './scratch-home.js';

const scratch = useScratchHome();

describe('contributor token', () => {
  it('returns a 64-char hex string (SHA-256)', () => {
    const token = getContributorToken();
    expect(token).toMatch(/^[a-f0-9]{64}$/);
  });

  it('returns the same token on repeated calls (stable)', () => {
    const token1 = getContributorToken();
    const token2 = getContributorToken();
    expect(token1).toBe(token2);
  });

  it('creates the salt file if missing', () => {
    expect(existsSync(scratch('contributor-salt'))).toBe(false);
    expect(getContributorToken()).toMatch(/^[a-f0-9]{64}$/);
    expect(existsSync(scratch('contributor-salt'))).toBe(true);
  });
});
