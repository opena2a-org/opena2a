// The local record of shared scans and answered lookups in
// ~/.opena2a/history.json: what one share writes, the cap of 100, the two
// lookup counts, and how a lookup finds the reader's own share.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  appendScanEntry,
  findSharedScan,
  getSharedScanSummary,
  loadScanHistory,
  recordLookups,
  recordSharedScan,
  type SharedScanEntry,
} from './history.js';

const ENDPOINT = 'https://api.oa2a.org/api/v1/trust/publish';

let home: string;
let savedHome: string | undefined;

function historyPath(): string {
  return join(home, '.opena2a', 'history.json');
}

function onDisk(): Record<string, unknown> {
  return JSON.parse(readFileSync(historyPath(), 'utf-8')) as Record<string, unknown>;
}

function share(over: Partial<SharedScanEntry> = {}): SharedScanEntry {
  return {
    timestamp: '2026-03-04T10:00:00.000Z',
    packageName: 'example-server',
    packageVersion: '1.2.3',
    ecosystem: 'npm',
    tool: 'HackMyAgent',
    endpoint: ENDPOINT,
    ...over,
  };
}

beforeEach(() => {
  savedHome = process.env.HOME;
  home = mkdtempSync(join(tmpdir(), 'opena2a-history-'));
  process.env.HOME = home;
});

afterEach(() => {
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  rmSync(home, { recursive: true, force: true });
});

describe('the record of a shared scan', () => {
  it('starts empty and creates no file when it is only read', () => {
    expect(getSharedScanSummary()).toEqual({ shared: 0, lastSharedAt: null, lookups: 0, lookupsWithSharedScans: 0 });
    expect(findSharedScan('example-server')).toBeNull();
    expect(existsSync(join(home, '.opena2a'))).toBe(false);
  });

  it('keeps the time, package name, version, ecosystem, tool and endpoint, and nothing else', () => {
    recordSharedScan({ ...share(), score: 90, findings: ['a finding'] } as SharedScanEntry);

    expect(onDisk()).toEqual({
      version: 1,
      entries: [],
      shared: [share()],
      sharedTotal: 1,
    });
    expect(getSharedScanSummary()).toMatchObject({ shared: 1, lastSharedAt: '2026-03-04T10:00:00.000Z' });
  });

  it('writes and counts nothing for an entry with no package name or no readable time', () => {
    recordSharedScan(share({ packageName: '' }));
    recordSharedScan(share({ packageName: undefined as unknown as string }));
    recordSharedScan(share({ timestamp: 'not a time' }));

    expect(existsSync(historyPath())).toBe(false);
    expect(getSharedScanSummary().shared).toBe(0);
  });

  it('leaves out a version and an ecosystem the request did not name', () => {
    recordSharedScan(share({ packageVersion: undefined, ecosystem: undefined }));
    expect((onDisk().shared as unknown[])[0]).toEqual({
      timestamp: '2026-03-04T10:00:00.000Z',
      packageName: 'example-server',
      tool: 'HackMyAgent',
      endpoint: ENDPOINT,
    });
  });

  it('writes the file for its owner only', () => {
    recordSharedScan(share());
    expect(statSync(historyPath()).mode & 0o777).toBe(0o600);
  });

  it('keeps the last 100 shares and still counts every one', () => {
    for (let i = 0; i < 103; i++) {
      recordSharedScan(share({ packageName: `package-${i}`, timestamp: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString() }));
    }

    const shared = loadScanHistory().shared ?? [];
    expect(shared).toHaveLength(100);
    expect(shared[0].packageName).toBe('package-3');
    expect(shared[99].packageName).toBe('package-102');
    expect(getSharedScanSummary().shared).toBe(103);
    expect(findSharedScan('package-0')).toBeNull();
  });

  it('leaves the scan entries as they were, and a scan entry leaves the shares as they were', () => {
    recordSharedScan(share());
    appendScanEntry({
      timestamp: '2026-03-05T10:00:00.000Z',
      command: 'detect',
      target: '.',
      findings: { critical: 0, high: 0, medium: 0, low: 0 },
      duration: 12,
      contributed: true,
    });
    recordSharedScan(share({ packageName: 'second-server' }));

    const history = loadScanHistory();
    expect(history.entries).toHaveLength(1);
    expect(history.shared?.map((s) => s.packageName)).toEqual(['example-server', 'second-server']);
    expect(history.sharedTotal).toBe(2);
  });
});

describe('the count of answered lookups', () => {
  it('counts each answer, and separately each answer that carried a shared scan', () => {
    recordLookups([0, 4, 1]);
    recordLookups([0]);

    expect(onDisk().lookups).toEqual({ answered: 4, withSharedScans: 2 });
    expect(getSharedScanSummary()).toMatchObject({ lookups: 4, lookupsWithSharedScans: 2 });
  });

  it('writes nothing for no answer', () => {
    recordLookups([]);
    expect(existsSync(historyPath())).toBe(false);
  });

  it('keeps no package name', () => {
    recordLookups([3]);
    expect(Object.keys(onDisk().lookups as object).sort()).toEqual(['answered', 'withSharedScans']);
  });
});

describe('finding the reader\'s own share of a looked-up package', () => {
  it('gives the time of the latest share of the package', () => {
    recordSharedScan(share({ timestamp: '2026-03-04T10:00:00.000Z' }));
    recordSharedScan(share({ packageName: 'other-server', timestamp: '2026-03-05T10:00:00.000Z' }));
    recordSharedScan(share({ timestamp: '2026-03-06T10:00:00.000Z' }));

    expect(findSharedScan('example-server')).toBe('2026-03-06T10:00:00.000Z');
    expect(findSharedScan('other-server')).toBe('2026-03-05T10:00:00.000Z');
    expect(findSharedScan('example')).toBeNull();
    expect(findSharedScan('Example-Server')).toBeNull();
  });

  it('does not give a scan of an npm package for a PyPI package of the same name', () => {
    recordSharedScan(share({ ecosystem: 'npm' }));

    expect(findSharedScan('example-server', { ecosystem: 'npm' })).toBe('2026-03-04T10:00:00.000Z');
    expect(findSharedScan('example-server', { ecosystem: 'pypi' })).toBeNull();
  });

  it('gives no share recorded without an ecosystem to a lookup that names one', () => {
    recordSharedScan(share({ ecosystem: undefined }));

    expect(findSharedScan('example-server', { ecosystem: 'npm' })).toBeNull();
    expect(findSharedScan('example-server')).toBe('2026-03-04T10:00:00.000Z');
  });

  it('gives only a share sent to the Registry the lookup asked', () => {
    recordSharedScan(share());

    expect(findSharedScan('example-server', { registryUrl: 'https://API.oa2a.org/' })).toBe('2026-03-04T10:00:00.000Z');
    expect(findSharedScan('example-server', { registryUrl: 'https://registry.example.test' })).toBeNull();
    expect(findSharedScan('example-server', { registryUrl: 'not a url' })).toBeNull();
  });
});

describe('a history file that is not what this package writes', () => {
  function write(content: string): void {
    mkdirSync(join(home, '.opena2a'), { recursive: true });
    writeFileSync(historyPath(), content);
  }

  it.each([
    ['text that is not JSON', 'not json'],
    ['a list', '[]'],
    ['null', 'null'],
    ['a number', '7'],
  ])('reads %s as an empty history', (_what, content) => {
    write(content);
    expect(loadScanHistory()).toEqual({ version: 1, entries: [] });
    expect(getSharedScanSummary().shared).toBe(0);
  });

  it('leaves out the parts that are damaged and keeps the rest', () => {
    write(JSON.stringify({
      version: 1,
      entries: 'none',
      shared: [share(), { packageName: 'no-time' }, 'text', null, share({ timestamp: 'not a time' })],
      sharedTotal: -4,
      lookups: { answered: 2, withSharedScans: 9 },
    }));

    expect(loadScanHistory()).toEqual({
      version: 1,
      entries: [],
      shared: [share()],
      sharedTotal: 0,
      lookups: { answered: 2, withSharedScans: 2 },
    });
    expect(getSharedScanSummary()).toEqual({
      shared: 1,
      lastSharedAt: '2026-03-04T10:00:00.000Z',
      lookups: 2,
      lookupsWithSharedScans: 2,
    });
  });

  it('a history written before shares were recorded reads with none', () => {
    write(JSON.stringify({ version: 1, entries: [] }));
    expect(getSharedScanSummary()).toEqual({ shared: 0, lastSharedAt: null, lookups: 0, lookupsWithSharedScans: 0 });
    recordSharedScan(share());
    expect(getSharedScanSummary().shared).toBe(1);
  });
});
