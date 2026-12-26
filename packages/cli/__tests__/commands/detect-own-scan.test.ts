// `opena2a detect --registry` prints, for each MCP server, how many shared
// scans the Registry counts for the package it runs. When this machine shared
// a scan of that package, the row says so: "includes your scan of <date>".
//
// Nothing here hands the date to the row: the share goes through
// submitScanReport, the lookup through the detect command, and the test reads
// what the command printed.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const registry = vi.hoisted(() => ({
  publishScan: vi.fn(),
  batchQuery: vi.fn(),
}));

vi.mock('@opena2a/registry-client', () => ({
  RegistryClient: class {
    publishScan = registry.publishScan;
    batchQuery = registry.batchQuery;
  },
  RegistryApiError: class extends Error {},
  firstPartySignerFromEnv: () => undefined,
}));

vi.mock('@opena2a/contribute', () => ({
  contribute: { scanResult: vi.fn(async () => undefined) },
}));

import { detect } from '../../src/commands/detect.js';
import { generateDetectHtml } from '../../src/report/detect-html.js';
import { getRegistryUrl, submitScanReport, type ScanReport } from '../../src/util/report-submission.js';
import { enrichFromRegistry, formatTrustLabel } from '../../src/util/registry-enrichment.js';

const FILESYSTEM = '@modelcontextprotocol/server-filesystem';
const POSTGRES = '@modelcontextprotocol/server-postgres';
const DAY_MS = 24 * 60 * 60 * 1000;

let home: string;
let project: string;
let savedHome: string | undefined;
let savedRegistryUrl: string | undefined;

function report(over: Partial<ScanReport> = {}): ScanReport {
  return {
    packageName: FILESYSTEM,
    packageVersion: '1.4.0',
    packageType: 'mcp_server',
    ecosystem: 'npm',
    scannerName: 'HackMyAgent',
    scannerVersion: '0.30.0',
    overallScore: 90,
    scanDurationMs: 5,
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    lowCount: 0,
    infoCount: 0,
    verdict: 'pass',
    findings: [],
    ...over,
  };
}

function historyPath(): string {
  return join(home, '.opena2a', 'history.json');
}

/** The day the one recorded share was accepted, as the history file holds it. */
function sharedDay(): string {
  return String(JSON.parse(readFileSync(historyPath(), 'utf-8')).shared[0].timestamp).slice(0, 10);
}

/** Moves the one recorded share to `daysAgo` days before now. */
function ageShare(daysAgo: number): void {
  const history = JSON.parse(readFileSync(historyPath(), 'utf-8'));
  history.shared[0].timestamp = new Date(Date.now() - daysAgo * DAY_MS).toISOString();
  writeFileSync(historyPath(), JSON.stringify(history));
}

/** Runs `opena2a detect --registry` on the project and returns what it printed. */
async function detectRegistry(format: 'text' | 'json' = 'text'): Promise<string> {
  let out = '';
  const spy = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: any) => {
    out += String(chunk);
    return true;
  });
  try {
    expect(await detect({ targetDir: project, format, ci: true, registry: true })).toBe(0);
  } finally {
    spy.mockRestore();
  }
  // eslint-disable-next-line no-control-regex
  return out.replace(/\x1b\[[0-9;]*m/g, '');
}

/** The line of the text output that holds the row of the server named `name`. */
function row(output: string, name: string): string {
  const lines = output.split('\n');
  const at = lines.findIndex((line) => line.includes(name));
  expect(at, `${name} in:\n${output}`).toBeGreaterThanOrEqual(0);
  return lines.slice(at, at + 4).join('\n');
}

beforeEach(() => {
  savedHome = process.env.HOME;
  savedRegistryUrl = process.env.OPENA2A_REGISTRY_URL;
  delete process.env.OPENA2A_REGISTRY_URL;
  home = mkdtempSync(join(tmpdir(), 'opena2a-own-scan-home-'));
  project = mkdtempSync(join(tmpdir(), 'opena2a-own-scan-project-'));
  process.env.HOME = home;
  mkdirSync(project, { recursive: true });
  writeFileSync(
    join(project, 'mcp.json'),
    JSON.stringify({
      mcpServers: {
        'filesystem-root': { command: 'npx', args: ['-y', FILESYSTEM, '/'] },
        'database-admin': { command: 'npx', args: ['-y', POSTGRES] },
      },
    }),
  );

  registry.publishScan.mockReset();
  registry.publishScan.mockImplementation(async () => ({ accepted: true, publishId: 'published-0001' }));
  registry.batchQuery.mockReset();
  registry.batchQuery.mockImplementation(async (queries: Array<{ name: string; type: string }>) => ({
    results: queries.map((q) => ({
      name: q.name,
      packageType: q.type,
      found: true,
      trustScore: 0.82,
      trustLevel: 3,
      verdict: 'passed',
      scanStatus: 'completed',
      communityScans: 4,
    })),
    total: queries.length,
    queriedAt: new Date().toISOString(),
  }));
});

afterEach(() => {
  vi.restoreAllMocks();
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  if (savedRegistryUrl === undefined) delete process.env.OPENA2A_REGISTRY_URL;
  else process.env.OPENA2A_REGISTRY_URL = savedRegistryUrl;
  rmSync(home, { recursive: true, force: true });
  rmSync(project, { recursive: true, force: true });
});

describe('detect --registry, for a package this machine shared a scan of', () => {
  it('prints "includes your scan of <date>" on the row of that package and on no other', async () => {
    expect(await submitScanReport(await getRegistryUrl(), report())).toBe(true);
    const day = sharedDay();

    const output = await detectRegistry();

    expect(row(output, 'filesystem-root')).toContain(`4 shared scans (unverified) · includes your scan of ${day}`);
    expect(row(output, 'database-admin')).toContain('4 shared scans (unverified)');
    expect(output.match(/includes your scan/g)).toHaveLength(1);
  });

  it('prints no such words when nothing was shared from this machine', async () => {
    const output = await detectRegistry();

    expect(row(output, 'filesystem-root')).toContain('4 shared scans (unverified)');
    expect(output).not.toContain('includes your scan');
  });

  it('prints no such words after a share the Registry did not accept', async () => {
    registry.publishScan.mockImplementation(async () => ({ accepted: false }));
    expect(await submitScanReport(await getRegistryUrl(), report())).toBe(false);

    expect(await detectRegistry()).not.toContain('includes your scan');
  });

  it('prints no such words for a share sent to another Registry', async () => {
    expect(await submitScanReport('https://registry.example.test', report())).toBe(true);

    expect(await detectRegistry()).not.toContain('includes your scan');
  });

  it('prints no such words for a share of the PyPI package of the same name', async () => {
    expect(await submitScanReport(await getRegistryUrl(), report({ packageType: 'pypi', ecosystem: 'pypi' }))).toBe(true);

    expect(await detectRegistry()).not.toContain('includes your scan');
  });

  it('prints no such words when the answer counts no shared scan', async () => {
    expect(await submitScanReport(await getRegistryUrl(), report())).toBe(true);
    registry.batchQuery.mockImplementation(async (queries: Array<{ name: string; type: string }>) => ({
      results: queries.map((q) => ({ name: q.name, packageType: q.type, found: true, trustScore: 0.82, trustLevel: 3, verdict: 'passed' })),
      total: queries.length,
      queriedAt: new Date().toISOString(),
    }));

    expect(await detectRegistry()).not.toContain('includes your scan');
  });

  it('prints no such words for a share older than the 90 days the count covers', async () => {
    expect(await submitScanReport(await getRegistryUrl(), report())).toBe(true);
    ageShare(91);

    expect(await detectRegistry()).not.toContain('includes your scan');

    ageShare(89);
    expect(await detectRegistry()).toContain('includes your scan');
  });

  it('carries the time in --json and the day in the HTML report', async () => {
    expect(await submitScanReport(await getRegistryUrl(), report())).toBe(true);
    const day = sharedDay();

    const result = JSON.parse(await detectRegistry('json'));
    const byName = Object.fromEntries(result.mcpServers.map((s: any) => [s.name, s]));

    expect(String(byName['filesystem-root'].registryData.ownScanSharedAt).slice(0, 10)).toBe(day);
    expect('ownScanSharedAt' in byName['database-admin'].registryData).toBe(false);
    // The report draws the badge in the page from the data it embeds: the
    // data holds the time, and the badge adds the words when it is there.
    const html = generateDetectHtml(result);
    expect(html).toContain(`"ownScanSharedAt":"${day}`);
    expect(html).toContain("if(sv.registryData.ownScanSharedAt){label+=' · includes your scan of '");
  });

  it('sends the same lookup with a share in the local record and with none', async () => {
    await detectRegistry();
    const before = JSON.stringify(registry.batchQuery.mock.calls);
    registry.batchQuery.mockClear();

    expect(await submitScanReport(await getRegistryUrl(), report())).toBe(true);
    expect(await detectRegistry()).toContain('includes your scan');

    expect(JSON.stringify(registry.batchQuery.mock.calls)).toBe(before);
  });
});

describe('the trust label of a lookup answer', () => {
  it('says the count includes your scan when the package is in the local record', async () => {
    const registryUrl = await getRegistryUrl();
    expect(await submitScanReport(registryUrl, report())).toBe(true);
    const day = sharedDay();

    const answers = await enrichFromRegistry(
      [{ name: FILESYSTEM, type: 'mcp_server' }, { name: POSTGRES, type: 'mcp_server' }],
      registryUrl,
    );

    expect(formatTrustLabel(answers.get(`${FILESYSTEM}:mcp_server`))).toBe(
      `Trust: 82/100 | 4 community scans · includes your scan of ${day}`,
    );
    expect(formatTrustLabel(answers.get(`${POSTGRES}:mcp_server`))).toBe('Trust: 82/100 | 4 community scans');
  });
});
