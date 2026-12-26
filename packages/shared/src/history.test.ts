import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  appendScanEntry,
  getLastSharedScan,
  getSharingSummary,
  loadScanHistory,
  recordLookups,
  recordSharedScan,
  type SharedScan,
} from './history.js';

let home: string;
let savedHome: string | undefined;
let savedProfile: string | undefined;

const historyPath = (): string => join(home, '.opena2a', 'history.json');

function share(over: Partial<SharedScan> = {}): SharedScan {
  return {
    timestamp: '2026-11-03T10:15:00.000Z',
    packageName: 'example-server',
    packageVersion: '1.2.3',
    tool: 'HackMyAgent',
    endpoint: 'https://api.oa2a.org/api/v1/trust/publish',
    ...over,
  };
}

beforeEach(() => {
  savedHome = process.env.HOME;
  savedProfile = process.env.USERPROFILE;
  home = mkdtempSync(join(tmpdir(), 'opena2a-history-'));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
});

afterEach(() => {
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  if (savedProfile === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = savedProfile;
  rmSync(home, { recursive: true, force: true });
});

describe('the record of shared scans', () => {
  it('starts empty', () => {
    expect(getSharingSummary()).toEqual({
      sharedCount: 0,
      lastSharedAt: null,
      lookupsAnswered: 0,
      lookupsWithSharedScans: 0,
    });
    expect(getLastSharedScan('example-server')).toBeNull();
  });

  it('keeps the time, package name, version, tool and endpoint of a share, and nothing else', () => {
    recordSharedScan({ ...share(), extra: 'not kept' } as SharedScan);

    const stored = JSON.parse(readFileSync(historyPath(), 'utf-8'));
    expect(stored.shared).toEqual([{
      timestamp: '2026-11-03T10:15:00.000Z',
      packageName: 'example-server',
      packageVersion: '1.2.3',
      tool: 'HackMyAgent',
      endpoint: 'https://api.oa2a.org/api/v1/trust/publish',
    }]);
    expect(stored.sharedCount).toBe(1);
    expect(getSharingSummary()).toMatchObject({ sharedCount: 1, lastSharedAt: '2026-11-03T10:15:00.000Z' });
  });

  it('leaves the version out when the scan named none', () => {
    recordSharedScan(share({ packageVersion: undefined }));
    expect(loadScanHistory().shared?.[0]).not.toHaveProperty('packageVersion');
  });

  it('writes the file for its owner only', () => {
    recordSharedScan(share());
    if (process.platform !== 'win32') {
      expect(statSync(historyPath()).mode & 0o777).toBe(0o600);
    }
  });

  it('finds the most recent share of a package by name', () => {
    recordSharedScan(share({ timestamp: '2026-11-01T00:00:00.000Z' }));
    recordSharedScan(share({ packageName: 'other-server', timestamp: '2026-11-02T00:00:00.000Z' }));
    recordSharedScan(share({ timestamp: '2026-11-05T00:00:00.000Z' }));

    expect(getLastSharedScan('example-server')?.timestamp).toBe('2026-11-05T00:00:00.000Z');
    expect(getLastSharedScan('other-server')?.timestamp).toBe('2026-11-02T00:00:00.000Z');
    expect(getLastSharedScan('never-shared')).toBeNull();
  });

  it('lists at most 100 shares and goes on counting past them', () => {
    for (let i = 0; i < 103; i++) {
      recordSharedScan(share({ packageName: `pkg-${i}` }));
    }

    const history = loadScanHistory();
    expect(history.shared).toHaveLength(100);
    expect(history.shared?.[0].packageName).toBe('pkg-3');
    expect(history.shared?.[99].packageName).toBe('pkg-102');
    expect(getSharingSummary().sharedCount).toBe(103);
    expect(getLastSharedScan('pkg-0')).toBeNull();
  });

  it('keeps the scan entries beside the shares, still capped at 100', () => {
    recordSharedScan(share());
    for (let i = 0; i < 101; i++) {
      appendScanEntry({
        timestamp: '2026-11-03T10:15:00.000Z',
        command: 'detect',
        target: `target-${i}`,
        findings: { critical: 0, high: 0, medium: 0, low: 0 },
        duration: 1,
        contributed: false,
      });
    }

    const history = loadScanHistory();
    expect(history.entries).toHaveLength(100);
    expect(history.shared).toHaveLength(1);
  });

  it('counts lookups and those answered with shared scans', () => {
    recordLookups(3, 1);
    recordLookups(2, 2);
    recordLookups(0, 0);

    expect(getSharingSummary()).toMatchObject({ lookupsAnswered: 5, lookupsWithSharedScans: 3 });
    expect(loadScanHistory().lookups).toEqual({ answered: 5, withSharedScans: 3 });
  });

  it('never counts more lookups with shared scans than lookups', () => {
    recordLookups(1, 4);
    expect(getSharingSummary()).toMatchObject({ lookupsAnswered: 1, lookupsWithSharedScans: 1 });
  });

  it('reads a file that is not a history as an empty one, and records over it', () => {
    mkdirSync(join(home, '.opena2a'), { recursive: true });
    for (const content of ['not json', '[]', 'null', '{"version":1}', '{"version":1,"entries":[],"shared":"x","sharedCount":"y"}']) {
      writeFileSync(historyPath(), content);
      expect(getSharingSummary().sharedCount).toBe(0);
      expect(getLastSharedScan('example-server')).toBeNull();
    }

    recordSharedScan(share());
    expect(getSharingSummary().sharedCount).toBe(1);
  });
});
