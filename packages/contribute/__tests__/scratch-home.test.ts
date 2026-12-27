/**
 * No test of this package reads, writes or empties the files under the real
 * home. This file asks for no scratch home of its own: what it sees is what
 * every test file gets before its first line runs, from `setup-home.ts`.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { existsSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { homedir, tmpdir, userInfo } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { opena2aHome } from '../src/home.js';
import { clearQueue, getQueuedEvents, queueEvent } from '../src/queue.js';
import { getContributorToken } from '../src/contributor.js';

const TESTS = __dirname;
const atLoad = { home: opena2aHome(), variable: process.env.OPENA2A_HOME };

/** The home of whoever runs the tests, whatever `HOME` says. */
function realHome(): string {
  return userInfo().homedir;
}

/** A directory the setup file or `useScratchHome` made: `contribute-home-*` in the temp directory. */
function isScratch(dir: string): boolean {
  return basename(dir).startsWith('contribute-home-') && realpathSync(dirname(dir)) === realpathSync(tmpdir());
}

describe('a test file that asks for nothing', () => {
  const saved = process.env.OPENA2A_HOME;

  afterEach(() => {
    if (saved === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = saved;
  });

  it('has a scratch OPENA2A_HOME before its first line runs', () => {
    expect(atLoad.variable).toBeTruthy();
    expect(isScratch(atLoad.home), atLoad.home).toBe(true);
    expect(atLoad.home).not.toBe(join(realHome(), '.opena2a'));
  });

  it('queues, clears and makes a token in that directory', () => {
    queueEvent({ type: 'scan_ping', tool: 'test-tool', toolVersion: '1.0.0', timestamp: '2026-01-01T00:00:00.000Z' });
    expect(getContributorToken()).toMatch(/^[a-f0-9]{64}$/);

    const dir = opena2aHome();
    expect(dir).toBe(atLoad.home);
    expect(readdirSync(dir).sort()).toEqual(['contribute-queue.json', 'contributor-salt']);

    clearQueue();
    expect(getQueuedEvents()).toEqual([]);
    expect(JSON.parse(readFileSync(join(dir, 'contribute-queue.json'), 'utf-8'))).toEqual({ events: [] });
  });

  it('still has a scratch home after it unsets OPENA2A_HOME', () => {
    delete process.env.OPENA2A_HOME;

    expect(isScratch(homedir()), homedir()).toBe(true);
    expect(realpathSync(homedir())).not.toBe(realpathSync(realHome()));
    expect(opena2aHome()).toBe(join(homedir(), '.opena2a'));
    expect(homedir()).not.toBe(atLoad.home);
  });
});

describe('the test files of this package', () => {
  const files = readdirSync(TESTS).filter((name) => name.endsWith('.test.ts'));

  it('are run by a config that loads setup-home.ts before each of them', () => {
    const config = readFileSync(join(TESTS, '..', 'vitest.config.ts'), 'utf-8');
    expect(config).toMatch(/setupFiles:\s*\[\s*'\.\/__tests__\/setup-home\.ts'\s*\]/);
    expect(existsSync(join(TESTS, 'setup-home.ts'))).toBe(true);
    expect(files.length).toBeGreaterThan(1);
  });

  it('give every test an empty home of its own when they queue, clear, build a batch or make a token', () => {
    const writes = /\b(queueEvent|clearQueue|removeSentEvents|buildBatch|getContributorToken|contribute\.\w+)\(/;
    const asksForOne = /^(const \w+ = )?useScratchHome\(\);$/m;
    const without = files.filter((name) => {
      if (name === basename(__filename)) return false;
      const source = readFileSync(join(TESTS, name), 'utf-8');
      return writes.test(source) && !asksForOne.test(source);
    });
    expect(without).toEqual([]);
  });
});
