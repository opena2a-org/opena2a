import { describe, it, expect } from 'vitest';
import { writeFileSync } from 'node:fs';
import { isContributeEnabled } from '../src/config.js';
import { useScratchHome } from './scratch-home.js';

const scratch = useScratchHome();

describe('isContributeEnabled', () => {
  it('returns false when config file does not exist', () => {
    expect(isContributeEnabled()).toBe(false);
  });

  it('returns false when contribute.enabled is false', () => {
    writeFileSync(scratch('config.json'), JSON.stringify({ contribute: { enabled: false } }), { mode: 0o600 });
    expect(isContributeEnabled()).toBe(false);
  });

  it('returns true when contribute.enabled is true', () => {
    writeFileSync(scratch('config.json'), JSON.stringify({ contribute: { enabled: true } }), { mode: 0o600 });
    expect(isContributeEnabled()).toBe(true);
  });

  it('returns false when config is malformed JSON', () => {
    writeFileSync(scratch('config.json'), 'not json', { mode: 0o600 });
    expect(isContributeEnabled()).toBe(false);
  });

  it('returns false when contribute key is missing', () => {
    writeFileSync(scratch('config.json'), JSON.stringify({ version: 1 }), { mode: 0o600 });
    expect(isContributeEnabled()).toBe(false);
  });
});
