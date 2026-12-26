// The local record of what was shared, from the share to the status command.
//
// An accepted share writes one entry to ~/.opena2a/history.json and
// `opena2a config contribute` counts it; a refused share writes none. The
// record adds nothing to a request: the bodies of the share and of the
// lookups are the same with an empty record and with a full one.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { tmpdir } from 'node:os';

const registry = vi.hoisted(() => ({
  publishScan: vi.fn(),
  batchQuery: vi.fn(),
  constructed: [] as unknown[],
  ApiError: class extends Error {
    statusCode?: number;
    constructor(statusCode?: number) {
      super(`status ${statusCode}`);
      this.statusCode = statusCode;
    }
  },
}));

const queue = vi.hoisted(() => ({
  scanResult: vi.fn(async () => undefined),
}));

vi.mock('@opena2a/registry-client', () => ({
  RegistryClient: class {
    constructor(options: unknown) {
      registry.constructed.push(options);
    }
    publishScan = registry.publishScan;
    batchQuery = registry.batchQuery;
  },
  RegistryApiError: registry.ApiError,
  firstPartySignerFromEnv: () => undefined,
}));

vi.mock('@opena2a/contribute', () => ({
  contribute: { scanResult: queue.scanResult },
}));

import { renderCheckBlock } from '@opena2a/cli-ui';
import { submitScanReport, type ScanReport } from '../../src/util/report-submission.js';
import { enrichFromRegistry } from '../../src/util/registry-enrichment.js';
import {
  COUNTED_LOOKUP_COMMANDS,
  UNCOUNTED_LOOKUP_COMMANDS,
  findOwnShare,
  ownScanSuffix,
  shareSummaryLines,
} from '../../src/util/share-record.js';
import { trust } from '../../src/commands/trust.js';
import { runConfig } from '../../src/commands/config.js';

const REGISTRY_URL = 'https://api.oa2a.org';
const PUBLISH_URL = `${REGISTRY_URL}/api/v1/trust/publish`;

let home: string;
let savedHome: string | undefined;
let out: string;
let err: string;
let fetchCalls: Array<{ url: string; body: unknown }>;
let fetchStatus: number;
let savedFetch: typeof fetch;

function report(over: Partial<ScanReport> = {}): ScanReport {
  return {
    packageName: '@modelcontextprotocol/server-filesystem',
    packageVersion: '1.4.0',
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
    findings: [{ findingId: 'HMA-001', severity: 'medium', category: 'config', title: 'A finding' }],
    ...over,
  };
}

function historyPath(): string {
  return join(home, '.opena2a', 'history.json');
}

function recorded(): Array<Record<string, unknown>> {
  if (!existsSync(historyPath())) return [];
  return (JSON.parse(readFileSync(historyPath(), 'utf-8')).shared ?? []) as Array<Record<string, unknown>>;
}

/** What `opena2a config contribute` prints. */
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
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: any) => { out += String(chunk); return true; });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: any) => { err += String(chunk); return true; });

  registry.publishScan.mockReset();
  registry.publishScan.mockImplementation(async () => ({ accepted: true, publishId: 'published-0001' }));
  registry.batchQuery.mockReset();
  registry.constructed.length = 0;
  queue.scanResult.mockClear();

  fetchCalls = [];
  fetchStatus = 200;
  savedFetch = globalThis.fetch;
  globalThis.fetch = (async (input: unknown, init?: { body?: unknown }) => {
    fetchCalls.push({ url: String(input), body: init?.body === undefined ? undefined : JSON.parse(String(init.body)) });
    return new Response('{}', { status: fetchStatus });
  }) as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = savedFetch;
  vi.restoreAllMocks();
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  rmSync(home, { recursive: true, force: true });
});

describe('an accepted share', () => {
  it('is counted by the status command, with the day it was shared', async () => {
    const before = new Date().toISOString().slice(0, 10);
    expect(await submitScanReport(REGISTRY_URL, report())).toBe(true);
    const after = new Date().toISOString().slice(0, 10);

    const text = await status();
    expect(text).toMatch(/^Contribute: disabled\n/);
    expect(text).toContain('Shared from this machine: 1 scan, last on ');
    expect([before, after].map((day) => `Shared from this machine: 1 scan, last on ${day}\n`).some((line) => text.includes(line))).toBe(true);
    expect(text).toContain('Lookups answered with shared scans: 0 of 0\n');
  });

  it('writes the time, package name, version, ecosystem, tool and endpoint, and nothing else', async () => {
    await submitScanReport(REGISTRY_URL, report());

    const entries = recorded();
    expect(entries).toHaveLength(1);
    expect(Object.keys(entries[0]).sort()).toEqual(['ecosystem', 'endpoint', 'packageName', 'packageVersion', 'timestamp', 'tool']);
    expect(entries[0]).toMatchObject({
      packageName: '@modelcontextprotocol/server-filesystem',
      packageVersion: '1.4.0',
      ecosystem: 'npm',
      tool: 'HackMyAgent',
      endpoint: PUBLISH_URL,
    });
    expect(Number.isNaN(Date.parse(String(entries[0].timestamp)))).toBe(false);
  });

  it('prints no line at share time', async () => {
    await submitScanReport(REGISTRY_URL, report());
    expect(out).toBe('');
    expect(err).toBe('');
  });

  it('counts each share, two for two', async () => {
    await submitScanReport(REGISTRY_URL, report());
    await submitScanReport(REGISTRY_URL, report({ packageName: 'second-server' }));
    expect(await status()).toContain('Shared from this machine: 2 scans, last on ');
  });

  it('is recorded with the legacy endpoint when the Registry has only that one', async () => {
    registry.publishScan.mockImplementation(async () => { throw new registry.ApiError(404); });

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(true);

    expect(recorded().map((e) => e.endpoint)).toEqual([`${REGISTRY_URL}/api/v1/trust/scan-report`]);
    expect(await status()).toContain('Shared from this machine: 1 scan, last on ');
  });
});

describe('a share that was not accepted', () => {
  it('counts 0 when the Registry answers that it did not accept the scan', async () => {
    registry.publishScan.mockImplementation(async () => ({ accepted: false }));

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(false);

    expect(registry.publishScan).toHaveBeenCalledTimes(1);
    expect(recorded()).toEqual([]);
    const text = await status();
    expect(text).toContain('Shared from this machine: 0 scans\n');
    expect(text).not.toContain('last on');
  });

  it('counts 0 when the Registry refuses the request', async () => {
    registry.publishScan.mockImplementation(async () => { throw new registry.ApiError(403); });

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(false);

    expect(recorded()).toEqual([]);
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
  });

  it('counts 0 when the legacy endpoint refuses it too', async () => {
    registry.publishScan.mockImplementation(async () => { throw new registry.ApiError(404); });
    fetchStatus = 403;

    expect(await submitScanReport(REGISTRY_URL, report())).toBe(false);

    expect(fetchCalls).toHaveLength(1);
    expect(recorded()).toEqual([]);
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
  });

  it('counts 0 for a report that is not sent at all', async () => {
    expect(await submitScanReport(REGISTRY_URL, report({ packageType: 'governance' }))).toBe(false);

    expect(registry.publishScan).not.toHaveBeenCalled();
    expect(existsSync(historyPath())).toBe(false);
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
  });

  it('keeps the count of an earlier accepted share', async () => {
    await submitScanReport(REGISTRY_URL, report());
    registry.publishScan.mockImplementation(async () => ({ accepted: false }));
    await submitScanReport(REGISTRY_URL, report({ packageName: 'second-server' }));

    expect(await status()).toContain('Shared from this machine: 1 scan, last on ');
  });
});

describe('the status command', () => {
  it('prints the two counts as 0 on a machine that shared nothing, and creates no file', async () => {
    expect(await status()).toBe([
      'Contribute: disabled',
      'Shared from this machine: 0 scans',
      'Lookups answered with shared scans: 0 of 0',
      'Both numbers are counted in ~/.opena2a/history.json on this machine and that file is never sent.',
      'They count what opena2a sends itself: scans shared by detect and scan --json, and lookups by detect --registry, mcp audit, mcp verify and verify.',
      'Lookups by trust and claim are not counted: their answers carry no count of shared scans.',
      'A scan or lookup sent by a scanner that opena2a hands a command to, as opena2a check <package> does, is not counted.',
      '',
    ].join('\n'));
    expect(existsSync(historyPath())).toBe(false);
  });

  it('sends nothing when it reads the record', async () => {
    await submitScanReport(REGISTRY_URL, report());
    registry.publishScan.mockClear();
    registry.constructed.length = 0;
    queue.scanResult.mockClear();

    await status();

    expect(registry.constructed).toEqual([]);
    expect(registry.publishScan).not.toHaveBeenCalled();
    expect(queue.scanResult).not.toHaveBeenCalled();
    expect(fetchCalls).toEqual([]);
  });

  it('prints the counts for contribute only, not for llm', async () => {
    out = '';
    expect(await runConfig('llm', undefined, undefined)).toBe(0);
    expect(out).toBe('LLM features: disabled\n');
  });

  it('writes one scan and several scans, and leaves out a day it cannot read', () => {
    const lines = (shared: number, lastSharedAt: string | null) =>
      shareSummaryLines({ shared, lastSharedAt, lookups: 5, lookupsWithSharedScans: 2 });
    expect(lines(1, '2026-03-04T23:59:59.000Z')[0]).toBe('Shared from this machine: 1 scan, last on 2026-03-04');
    expect(lines(12, '2026-03-04T10:00:00.000Z')[0]).toBe('Shared from this machine: 12 scans, last on 2026-03-04');
    expect(lines(0, null)[0]).toBe('Shared from this machine: 0 scans');
    expect(lines(3, 'not a time')[0]).toBe('Shared from this machine: 3 scans');
    expect(lines(1, null)[1]).toBe('Lookups answered with shared scans: 2 of 5');
  });
});

describe('lookups the Registry answered', () => {
  const answer = (name: string, communityScans?: number) => ({
    name,
    packageType: 'mcp_server',
    trustScore: 0.8,
    trustLevel: 3,
    verdict: 'passed',
    scanStatus: 'completed',
    ...(communityScans === undefined ? {} : { communityScans }),
  });

  it('are counted, and those answered with shared scans are counted among them', async () => {
    registry.batchQuery.mockImplementation(async () => ({
      results: [answer('one', 4), answer('two', 0), answer('three'), { name: 'unknown-package' }],
    }));

    await enrichFromRegistry(['one', 'two', 'three', 'unknown-package'].map((name) => ({ name, type: 'mcp_server' })), REGISTRY_URL);

    expect(await status()).toContain('Lookups answered with shared scans: 1 of 3\n');
  });

  it('are not counted when the Registry gives no answer', async () => {
    registry.batchQuery.mockImplementation(async () => { throw new Error('unreachable'); });

    await enrichFromRegistry([{ name: 'one', type: 'mcp_server' }], REGISTRY_URL);

    expect(existsSync(historyPath())).toBe(false);
    expect(await status()).toContain('Lookups answered with shared scans: 0 of 0\n');
  });
});

// The row a person reads is tested where a command prints it:
// __tests__/commands/detect-own-scan.test.ts runs `detect --registry`. Here,
// the lookup of the record that every such row goes through.
describe('a lookup of a package in the local record', () => {
  const FILESYSTEM = '@modelcontextprotocol/server-filesystem';
  const here = { ecosystem: 'npm', registryUrl: REGISTRY_URL };

  it('finds the share of that package, in its ecosystem, at the Registry that was asked', async () => {
    await submitScanReport(REGISTRY_URL, report());

    expect(await findOwnShare(FILESYSTEM, here)).toBe(recorded()[0].timestamp);
    expect(await findOwnShare('another-server', here)).toBeNull();
    // The same name in another ecosystem is another package.
    expect(await findOwnShare(FILESYSTEM, { ...here, ecosystem: 'pypi' })).toBeNull();
    expect(await findOwnShare(FILESYSTEM, { ...here, registryUrl: 'https://registry.example.test' })).toBeNull();
  });

  it('finds nothing after a share the Registry did not accept', async () => {
    registry.publishScan.mockImplementation(async () => ({ accepted: false }));
    await submitScanReport(REGISTRY_URL, report());

    expect(await findOwnShare(FILESYSTEM, here)).toBeNull();
  });

  it('adds the words the check block adds, for the same times', () => {
    const now = Date.now();
    const day = 24 * 60 * 60 * 1000;
    const times = [
      new Date(now - 60_000).toISOString(),
      new Date(now - 89 * day).toISOString(),
      new Date(now - 91 * day).toISOString(),
      new Date(now + day).toISOString(),
      'not a time',
      '',
    ];
    for (const sharedAt of times) {
      const row = renderCheckBlock({
        name: FILESYSTEM,
        trustLevel: 3,
        trustScore: 0.82,
        verdict: 'passed',
        scanStatus: 'completed',
        communityScans: 4,
        ownScanSharedAt: sharedAt,
      }).lines.find((line) => line.label === 'Scans')!.value;

      expect(`4 shared scans (unverified)${ownScanSuffix(sharedAt)}`, sharedAt).toBe(row);
    }
    expect(ownScanSuffix(times[0])).toBe(` · includes your scan of ${times[0].slice(0, 10)}`);
    expect(ownScanSuffix(undefined)).toBe('');
    expect(ownScanSuffix(null)).toBe('');
  });
});

// A command that sends a package lookup itself is either counted or named in
// the note as not counted. A new sender fails here until it is one of the two.
describe('every command that sends a package lookup itself', () => {
  const SRC = join(__dirname, '..', '..', 'src');
  const LOOKUP = /trust\/(lookup|query|batch)\b|\.checkTrust\(|\.batchQuery\(/;
  const SENDERS: Record<string, { commands: string[]; counted: boolean }> = {
    'commands/claim.ts': { commands: ['claim'], counted: false },
    'commands/mcp-audit.ts': { commands: ['mcp audit', 'mcp verify'], counted: true },
    'commands/trust.ts': { commands: ['trust'], counted: false },
    'commands/verify.ts': { commands: ['verify'], counted: true },
    'util/registry-enrichment.ts': { commands: ['detect --registry'], counted: true },
  };

  function sourceFiles(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) return sourceFiles(full);
      return entry.name.endsWith('.ts') ? [full] : [];
    });
  }

  const commandsOf = (counted: boolean): string[] =>
    Object.values(SENDERS).filter((s) => s.counted === counted).flatMap((s) => s.commands).sort();

  it('is one of the files listed here', () => {
    const senders = sourceFiles(SRC)
      .filter((file) => LOOKUP.test(readFileSync(file, 'utf-8')))
      .map((file) => relative(SRC, file).split(sep).join('/'))
      .sort();

    expect(senders).toEqual(Object.keys(SENDERS).sort());
  });

  it('adds its answers to the counts when it is listed as counted, and only then', () => {
    for (const [file, sender] of Object.entries(SENDERS)) {
      const counts = readFileSync(join(SRC, file), 'utf-8').includes('recordAnsweredLookups(');
      expect(counts, file).toBe(sender.counted);
    }
  });

  it('is named in the note of the status command, as counted or as not counted', () => {
    expect([...COUNTED_LOOKUP_COMMANDS].sort()).toEqual(commandsOf(true));
    expect([...UNCOUNTED_LOOKUP_COMMANDS].sort()).toEqual(commandsOf(false));

    const lines = shareSummaryLines({ shared: 0, lastSharedAt: null, lookups: 0, lookupsWithSharedScans: 0 });
    const counted = lines.find((line) => line.startsWith('They count what opena2a sends itself'))!;
    const uncounted = lines.find((line) => line.endsWith('are not counted: their answers carry no count of shared scans.'))!;
    expect(counted).toContain('lookups by detect --registry, mcp audit, mcp verify and verify.');
    expect(uncounted).toBe('Lookups by trust and claim are not counted: their answers carry no count of shared scans.');
  });

  it('leaves the counts alone when trust answers a lookup', async () => {
    const answer = {
      agentId: 'a-1', name: 'express', source: 'npm', version: '4.18.2', publisher: 'expressjs',
      publisherVerified: true, trustScore: 0.9, trustLevel: 'scanned', profileUrl: 'https://opena2a.org/agents/a-1',
    };
    globalThis.fetch = (async (input: unknown) => {
      fetchCalls.push({ url: String(input), body: undefined });
      return new Response(JSON.stringify(answer), { status: 200 });
    }) as typeof fetch;

    expect(await trust({ packageName: 'express', source: 'npm', registryUrl: REGISTRY_URL, ci: true, format: 'json' })).toBe(0);

    expect(fetchCalls.map((call) => call.url)).toEqual([`${REGISTRY_URL}/v1/trust/lookup?package=express&source=npm`]);
    expect(await status()).toContain('Lookups answered with shared scans: 0 of 0\n');
  });
});

describe('a report with no package name', () => {
  it('is not written to the record, whatever the Registry answers', async () => {
    await submitScanReport(REGISTRY_URL, report({ packageName: undefined as unknown as string }));

    expect(recorded()).toEqual([]);
    expect(await status()).toContain('Shared from this machine: 0 scans\n');
  });
});

describe('no request body changed', () => {
  /** Everything one share hands the Registry client, the queue and fetch. */
  async function shareOnce(): Promise<{ published: unknown[]; queued: unknown[]; fetched: unknown[] }> {
    registry.publishScan.mockClear();
    queue.scanResult.mockClear();
    fetchCalls = [];
    await submitScanReport(REGISTRY_URL, report());
    const [body, ...rest] = registry.publishScan.mock.calls[0] as [Record<string, unknown>, ...unknown[]];
    return {
      published: [{ ...body, scanTimestamp: typeof body.scanTimestamp }, ...rest],
      queued: queue.scanResult.mock.calls.map((call) => call[0]),
      fetched: fetchCalls,
    };
  }

  it('the published scan carries the fields it carried before, and no field of the record', async () => {
    const first = await shareOnce();

    expect(first.published).toEqual([
      {
        name: '@modelcontextprotocol/server-filesystem',
        version: '1.4.0',
        projectType: 'mcp_server',
        ecosystem: 'npm',
        score: 90,
        maxScore: 100,
        tool: 'HackMyAgent',
        toolVersion: '0.30.0',
        findings: [{
          checkId: 'HMA-001',
          name: 'HMA-001',
          severity: 'medium',
          passed: false,
          message: '',
          category: 'config',
        }],
        scanTimestamp: 'string',
        verdict: 'pass',
      },
      undefined,
    ]);
    expect(first.queued).toEqual([{
      tool: 'HackMyAgent',
      toolVersion: '0.30.0',
      packageName: '@modelcontextprotocol/server-filesystem',
      packageVersion: '1.4.0',
      ecosystem: 'npm',
      totalChecks: 1,
      passed: 0,
      critical: 0,
      high: 0,
      medium: 1,
      low: 0,
      score: 90,
      verdict: 'pass',
      durationMs: 5,
      registryUrl: REGISTRY_URL,
      verbose: undefined,
    }]);
    expect(first.fetched).toEqual([]);
  });

  it('a share made with a record on disk sends what a share made with none sends', async () => {
    const withNoRecord = await shareOnce();
    expect(recorded()).toHaveLength(1);

    const withRecord = await shareOnce();
    expect(recorded()).toHaveLength(2);

    expect(withRecord).toEqual(withNoRecord);
  });

  it('the legacy request carries the scan the first request carried, as before', async () => {
    registry.publishScan.mockImplementation(async () => { throw new registry.ApiError(404); });
    await submitScanReport(REGISTRY_URL, report());
    await submitScanReport(REGISTRY_URL, report());

    expect(fetchCalls).toHaveLength(2);
    for (const call of fetchCalls) {
      expect(call.url).toBe(`${REGISTRY_URL}/api/v1/trust/scan-report`);
      const { scanTimestamp, ...rest } = call.body as Record<string, unknown>;
      expect(typeof scanTimestamp).toBe('string');
      expect(rest).toEqual({
        name: '@modelcontextprotocol/server-filesystem',
        version: '1.4.0',
        projectType: 'mcp_server',
        ecosystem: 'npm',
        score: 90,
        maxScore: 100,
        tool: 'HackMyAgent',
        toolVersion: '0.30.0',
        findings: [{
          checkId: 'HMA-001',
          name: 'HMA-001',
          severity: 'medium',
          passed: false,
          message: '',
          category: 'config',
        }],
        verdict: 'pass',
      });
    }
  });

  it('a lookup asks what it asked before, with a record on disk and with none', async () => {
    registry.batchQuery.mockImplementation(async () => ({ results: [] }));
    const assets = [
      { name: '@modelcontextprotocol/server-filesystem', type: 'mcp_server' },
      { name: 'mcp-server-fetch', type: 'mcp_server', ecosystem: 'pypi' as const },
    ];

    await enrichFromRegistry(assets, REGISTRY_URL);
    const withNoRecord = registry.batchQuery.mock.calls.map((call) => call);
    await submitScanReport(REGISTRY_URL, report());
    registry.batchQuery.mockClear();
    await enrichFromRegistry(assets, REGISTRY_URL);

    expect(registry.batchQuery.mock.calls).toEqual(withNoRecord);
    expect(withNoRecord).toEqual([
      [[{ name: '@modelcontextprotocol/server-filesystem', type: 'mcp_server' }]],
      [[{ name: 'mcp-server-fetch', type: 'mcp_server', ecosystem: 'pypi' }]],
    ]);
  });
});
