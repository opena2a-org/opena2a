/**
 * The record of what was shared, kept in ~/.opena2a/history.json and nowhere
 * else: an accepted share adds its time, package name, package version, tool
 * and endpoint; `opena2a config contribute` counts the record; a lookup of a
 * package in the record can say so in the check block. The record adds no
 * field to a request body, no request, and no line at share time.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const registry = vi.hoisted(() => ({
  publishScan: vi.fn(async (_body: unknown, _signer?: unknown) => ({ accepted: true, publishId: 'published-0001' })),
  batchQuery: vi.fn(),
  RegistryApiError: class extends Error {
    statusCode?: number;
  },
}));

const queue = vi.hoisted(() => ({
  scanResult: vi.fn(async (_event: unknown) => undefined),
}));

vi.mock('@opena2a/registry-client', () => ({
  RegistryClient: class {
    publishScan = registry.publishScan;
    batchQuery = registry.batchQuery;
  },
  RegistryApiError: registry.RegistryApiError,
  firstPartySignerFromEnv: () => undefined,
}));

vi.mock('@opena2a/contribute', () => ({
  contribute: { scanResult: queue.scanResult },
}));

import { getLastSharedScan } from '@opena2a/shared';
import { renderCheckBlock } from '@opena2a/cli-ui';
import { submitScanReport, type ScanReport } from '../../src/util/report-submission.js';
import { enrichFromRegistry, mcpServerAsset } from '../../src/util/registry-enrichment.js';
import { runConfig } from '../../src/commands/config.js';

const REGISTRY_URL = 'https://api.oa2a.org';
const PACKAGE = '@modelcontextprotocol/server-filesystem';

function report(over: Partial<ScanReport> = {}): ScanReport {
  return {
    packageName: PACKAGE,
    packageVersion: '2.1.0',
    packageType: 'mcp_server',
    ecosystem: 'npm',
    scannerName: 'HackMyAgent',
    scannerVersion: '0.30.0',
    overallScore: 90,
    scanDurationMs: 5,
    criticalCount: 0,
    highCount: 0,
    mediumCount: 1,
    lowCount: 0,
    infoCount: 0,
    verdict: 'pass',
    findings: [{ checkId: 'HMA-001', severity: 'medium', category: 'config', title: 'A finding' }],
    ...over,
  };
}

let home: string;
let savedHome: string | undefined;
let out: string;
let err: string;

const historyPath = (): string => join(home, '.opena2a', 'history.json');

function refuse(): void {
  registry.publishScan.mockImplementationOnce(async () => {
    throw Object.assign(new registry.RegistryApiError('refused'), { statusCode: 422 });
  });
}

/** The publish endpoint answers 2xx once, with a body that does not say the scan was accepted. */
function answerOnce(body: Record<string, unknown>): void {
  registry.publishScan.mockImplementationOnce(async () => body as { accepted: boolean; publishId: string });
}

function answer404Once(): void {
  registry.publishScan.mockImplementationOnce(async () => {
    throw Object.assign(new registry.RegistryApiError('not found'), { statusCode: 404 });
  });
}

async function status(): Promise<string> {
  out = '';
  expect(await runConfig('contribute', undefined, undefined)).toBe(0);
  return out;
}

beforeEach(() => {
  savedHome = process.env.HOME;
  home = mkdtempSync(join(tmpdir(), 'opena2a-share-record-'));
  process.env.HOME = home;
  out = '';
  err = '';
  registry.publishScan.mockClear();
  registry.batchQuery.mockReset();
  queue.scanResult.mockClear();
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: any) => { out += String(chunk); return true; });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: any) => { err += String(chunk); return true; });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  rmSync(home, { recursive: true, force: true });
});

describe('opena2a config contribute counts what this machine shared', () => {
  it('prints zero scans and zero lookups before anything is shared', async () => {
    expect(await status()).toBe(
      'Contribute: disabled\n' +
      'Shared from this machine: 0 scans\n' +
      'Lookups answered with shared scans: 0 of 0\n',
    );
    // Reading the status writes no record.
    expect(existsSync(historyPath())).toBe(false);
  });

  it('prints one scan and its day after an accepted share', async () => {
    expect(await submitScanReport(REGISTRY_URL, report())).toBe(true);

    const today = new Date().toISOString().slice(0, 10);
    const text = await status();
    expect(text).toContain('Shared from this machine: 1 scan, last on ');
    expect(text).toMatch(/^Shared from this machine: 1 scan, last on \d{4}-\d{2}-\d{2}$/m);
    const day = /last on (\d{4}-\d{2}-\d{2})/.exec(text)![1];
    // The day is today's, or yesterday's when midnight UTC passed in between.
    expect(Date.parse(today) - Date.parse(day)).toBeLessThanOrEqual(24 * 60 * 60 * 1000);
  });

  it('prints zero scans after a refused share', async () => {
    refuse();
    expect(await submitScanReport(REGISTRY_URL, report())).toBe(false);

    expect(await status()).toContain('Shared from this machine: 0 scans\n');
    expect(existsSync(historyPath())).toBe(false);
  });

  it('counts each accepted share and skips the refused ones between them', async () => {
    await submitScanReport(REGISTRY_URL, report());
    refuse();
    await submitScanReport(REGISTRY_URL, report({ packageName: 'refused-server' }));
    await submitScanReport(REGISTRY_URL, report({ packageName: 'second-server' }));

    expect(await status()).toContain('Shared from this machine: 2 scans, last on ');
    expect(getLastSharedScan('refused-server')).toBeNull();
  });

  it('prints zero scans after an answer that says accepted: false', async () => {
    answerOnce({ accepted: false, publishId: 'published-0002' });
    await submitScanReport(REGISTRY_URL, report());

    expect(registry.publishScan).toHaveBeenCalledTimes(1);
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
    expect(getLastSharedScan(PACKAGE)).toBeNull();
    expect(existsSync(historyPath())).toBe(false);
  });

  it.each([
    ['leaves accepted out', { publishId: 'published-0003' }],
    ['says accepted: null', { accepted: null }],
    ['says accepted in a string', { accepted: 'true' }],
    ['says accepted: 1', { accepted: 1 }],
  ])('prints zero scans after an answer that %s', async (_what, body) => {
    answerOnce(body);
    await submitScanReport(REGISTRY_URL, report());

    expect(await status()).toContain('Shared from this machine: 0 scans\n');
    expect(existsSync(historyPath())).toBe(false);
  });

  it('counts the accepted shares and skips an answer that says accepted: false between them', async () => {
    await submitScanReport(REGISTRY_URL, report());
    answerOnce({ accepted: false });
    await submitScanReport(REGISTRY_URL, report({ packageName: 'not-accepted-server' }));
    await submitScanReport(REGISTRY_URL, report({ packageName: 'second-server' }));

    expect(await status()).toContain('Shared from this machine: 2 scans, last on ');
    expect(getLastSharedScan('not-accepted-server')).toBeNull();
    const stored = JSON.parse(readFileSync(historyPath(), 'utf-8'));
    expect(stored.shared.map((share: { packageName: string }) => share.packageName)).toStrictEqual([PACKAGE, 'second-server']);
  });

  it('does not count a report that is not sent', async () => {
    expect(await submitScanReport(REGISTRY_URL, report({ packageName: '' }))).toBe(false);
    expect(await submitScanReport(REGISTRY_URL, report({ packageType: 'governance' }))).toBe(false);

    expect(registry.publishScan).not.toHaveBeenCalled();
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
  });

  it('prints the two lines for contribute only', async () => {
    out = '';
    expect(await runConfig('llm', undefined, undefined)).toBe(0);
    expect(out).toMatch(/^LLM features: (enabled|disabled)\n/);
    expect(out).not.toContain('Shared from this machine');
    expect(out).not.toContain('Lookups answered');
  });
});

describe('the record of an accepted share', () => {
  it('holds the time, package name, version, tool and endpoint, and nothing else', async () => {
    await submitScanReport(REGISTRY_URL, report());

    const stored = JSON.parse(readFileSync(historyPath(), 'utf-8'));
    const sent = registry.publishScan.mock.calls[0][0] as { scanTimestamp: string };
    expect(stored.shared).toStrictEqual([{
      timestamp: sent.scanTimestamp,
      packageName: PACKAGE,
      packageVersion: '2.1.0',
      tool: 'HackMyAgent',
      endpoint: 'https://api.oa2a.org/api/v1/trust/publish',
    }]);
    // No finding, score or verdict is kept.
    expect(JSON.stringify(stored)).not.toContain('HMA-001');
  });

  it('names the second endpoint when that is the one that accepted the scan', async () => {
    const fetchMock = vi.fn(async (_url: string, _init: { body: string }) => ({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);
    answer404Once();

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(true);

    expect(getLastSharedScan(PACKAGE)?.endpoint).toBe('https://api.oa2a.org/api/v1/trust/scan-report');
    expect(await status()).toContain('Shared from this machine: 1 scan, last on ');
  });

  it('keeps nothing when the second endpoint refuses too', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false })));
    answer404Once();

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(false);
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
  });

  it('prints no line at share time, verbose or not', async () => {
    await submitScanReport(REGISTRY_URL, report());
    expect(out).toBe('');
    expect(err).toBe('');

    // Verbose prints the one line it always printed, and no other.
    await submitScanReport(REGISTRY_URL, report(), true);
    expect(out).toBe('');
    expect(err.trim().split('\n')).toHaveLength(1);
    expect(err).toContain('Published to registry (publishe)');
  });

  it('says why a share failed with --verbose, and nothing without it', async () => {
    const tooMany = (): void => {
      registry.publishScan.mockImplementationOnce(async () => {
        throw Object.assign(new registry.RegistryApiError('Registry API returned 429'), {
          statusCode: 429,
          retryAfterSeconds: 30,
        });
      });
    };

    tooMany();
    expect(await submitScanReport(REGISTRY_URL, report())).toBe(false);
    expect(err).toBe('');

    tooMany();
    expect(await submitScanReport(REGISTRY_URL, report(), true)).toBe(false);
    expect(out).toBe('');
    expect(err).toBe('Scan report not shared: Registry API returned 429. Retry after 30 seconds.\n');
  });

  it('still reports the share as accepted when the record cannot be written', async () => {
    // HOME names a file, so ~/.opena2a cannot be created under it.
    process.env.HOME = join(home, 'missing', '\0');

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(true);
    expect(err).toBe('');
  });
});

describe('the record changes no request', () => {
  const withoutTime = (body: unknown): Record<string, unknown> => {
    const { scanTimestamp, ...rest } = body as Record<string, unknown>;
    expect(typeof scanTimestamp).toBe('string');
    return rest;
  };

  it('publishes the same body with and without a record, in one request each time', async () => {
    await submitScanReport(REGISTRY_URL, report());
    expect(existsSync(historyPath())).toBe(true);
    await submitScanReport(REGISTRY_URL, report());

    expect(registry.publishScan).toHaveBeenCalledTimes(2);
    const [first, second] = registry.publishScan.mock.calls.map((call) => call[0]);
    expect(withoutTime(second)).toStrictEqual(withoutTime(first));
    expect(withoutTime(first)).toStrictEqual({
      name: PACKAGE,
      version: '2.1.0',
      projectType: 'mcp_server',
      ecosystem: 'npm',
      score: 90,
      maxScore: 100,
      tool: 'HackMyAgent',
      toolVersion: '0.30.0',
      findings: [{ checkId: 'HMA-001', name: 'HMA-001', severity: 'medium', passed: false, message: '', category: 'config' }],
      verdict: 'pass',
    });
    // The signer argument is as it was: none outside the project's own CI.
    expect(registry.publishScan.mock.calls.map((call) => call[1])).toStrictEqual([undefined, undefined]);
  });

  it('queues the same event with and without a record', async () => {
    await submitScanReport(REGISTRY_URL, report());
    await submitScanReport(REGISTRY_URL, report());

    expect(queue.scanResult).toHaveBeenCalledTimes(2);
    const [first, second] = queue.scanResult.mock.calls.map((call) => call[0]);
    expect(second).toStrictEqual(first);
    expect(JSON.stringify(first)).not.toContain('endpoint');
  });

  it('posts the same body to the second endpoint with and without a record', async () => {
    const fetchMock = vi.fn(async (_url: string, _init: { body: string }) => ({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    answer404Once();
    await submitScanReport(REGISTRY_URL, report());
    answer404Once();
    await submitScanReport(REGISTRY_URL, report());

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [first, second] = fetchMock.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(withoutTime(second)).toStrictEqual(withoutTime(first));
    expect(Object.keys(first).sort()).toStrictEqual([
      'ecosystem', 'findings', 'maxScore', 'name', 'projectType', 'scanTimestamp', 'score', 'tool', 'toolVersion', 'verdict', 'version',
    ]);
  });

  it('asks the Registry the same lookup with and without a record', async () => {
    registry.batchQuery.mockImplementation(async (packages: { name: string; type: string }[]) => ({
      results: packages.map((p) => ({ name: p.name, packageType: p.type, trustScore: 0.8, trustLevel: 3, verdict: 'passed', communityScans: 3 })),
    }));

    await enrichFromRegistry([mcpServerAsset(PACKAGE)], REGISTRY_URL);
    await submitScanReport(REGISTRY_URL, report());
    await enrichFromRegistry([mcpServerAsset(PACKAGE)], REGISTRY_URL);

    expect(registry.batchQuery).toHaveBeenCalledTimes(2);
    expect(registry.batchQuery.mock.calls[1]).toStrictEqual(registry.batchQuery.mock.calls[0]);
    expect(registry.batchQuery.mock.calls[0]).toStrictEqual([[{ name: PACKAGE, type: 'mcp_server' }]]);
  });
});

describe('lookups answered with shared scans', () => {
  it('counts the lookups the Registry answered and those that carried shared scans', async () => {
    registry.batchQuery.mockImplementation(async () => ({
      results: [
        { name: 'with-scans', packageType: 'mcp_server', trustScore: 0.8, trustLevel: 3, verdict: 'passed', communityScans: 4 },
        { name: 'no-scans', packageType: 'mcp_server', trustScore: 0.5, trustLevel: 1, verdict: 'listed', communityScans: 0 },
        { name: 'count-withheld', packageType: 'mcp_server', trustScore: 0.5, trustLevel: 1, verdict: 'listed' },
        // Not in the Registry: no answer to count.
        { name: 'unknown', trustScore: 0, trustLevel: 0, verdict: 'unknown' },
      ],
    }));

    await enrichFromRegistry(
      ['with-scans', 'no-scans', 'count-withheld', 'unknown'].map((name) => mcpServerAsset(name)),
      REGISTRY_URL,
    );

    expect(await status()).toContain('Lookups answered with shared scans: 1 of 3\n');
  });

  it('counts nothing for a lookup that failed', async () => {
    registry.batchQuery.mockRejectedValue(new Error('unreachable'));

    await enrichFromRegistry([mcpServerAsset('with-scans')], REGISTRY_URL);

    expect(await status()).toContain('Lookups answered with shared scans: 0 of 0\n');
  });
});

describe('the check block of a package in the local record', () => {
  const lookup = { name: PACKAGE, trustLevel: 3, trustScore: 0.8, verdict: 'passed', scanStatus: 'completed', communityScans: 5 };
  const scansRow = (yourScanAt: string | undefined): string =>
    renderCheckBlock({ ...lookup, yourScanAt }).lines.find((l) => l.label === 'Scans')!.value;

  it('says the count includes your scan, with its day', async () => {
    await submitScanReport(REGISTRY_URL, report());

    const shared = getLastSharedScan(PACKAGE);
    expect(shared).not.toBeNull();
    expect(scansRow(shared?.timestamp)).toBe(
      `5 shared scans (unverified), includes your scan of ${shared!.timestamp.slice(0, 10)}`,
    );
  });

  it('says nothing of the kind for a package whose share was answered with accepted: false', async () => {
    answerOnce({ accepted: false });
    await submitScanReport(REGISTRY_URL, report());

    expect(getLastSharedScan(PACKAGE)).toBeNull();
    expect(scansRow(getLastSharedScan(PACKAGE)?.timestamp)).toBe('5 shared scans (unverified)');
  });

  it('says nothing of the kind for a package that is not in the record', async () => {
    await submitScanReport(REGISTRY_URL, report({ packageName: 'another-server' }));

    expect(getLastSharedScan(PACKAGE)).toBeNull();
    expect(scansRow(getLastSharedScan(PACKAGE)?.timestamp)).toBe('5 shared scans (unverified)');
  });
});
