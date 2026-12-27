// Regression: the identity fields a scan report reaches the Registry with.
//
// submitScanReport sent the report's `packageType` as `type`, a field the
// Registry's publish endpoint does not read, so every stored report carried
// no package type; and it sent the same value as the ecosystem of the queued
// copy, which the Registry keeps only for the npm, pypi and github
// ecosystems, so a report typed `mcp_server` was skipped there. The Registry
// reads the package type from `projectType` and the ecosystem from
// `ecosystem`, and that is where each value now goes. A report carrying a
// value that is neither a Registry package type nor an ecosystem is not sent.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const registry = vi.hoisted(() => ({
  publishScan: vi.fn(async () => ({ accepted: true, publishId: 'published-0001' })),
  RegistryApiError: class extends Error {
    statusCode?: number;
  },
}));

const queue = vi.hoisted(() => ({
  scanResult: vi.fn(async () => undefined),
}));

vi.mock('@opena2a/registry-client', () => ({
  RegistryClient: class {
    publishScan = registry.publishScan;
  },
  RegistryApiError: registry.RegistryApiError,
  firstPartySignerFromEnv: () => undefined,
}));

// The contribution opt-in the CLI reads from @opena2a/shared.
const optIn = vi.hoisted(() => ({ enabled: false }));

vi.mock('@opena2a/shared', () => {
  const mod = { isContributeEnabled: () => optIn.enabled };
  return { ...mod, default: mod };
});

vi.mock('@opena2a/contribute', () => ({
  contribute: { scanResult: queue.scanResult },
}));

import { submitScanReport, isGovernanceReport, type ScanReport } from '../../src/util/report-submission.js';

const REGISTRY_URL = 'https://api.oa2a.org';

function report(identity: Pick<ScanReport, 'packageName' | 'packageType' | 'ecosystem'>): ScanReport {
  return {
    ...identity,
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
  };
}

function published(): Record<string, unknown> {
  expect(registry.publishScan).toHaveBeenCalledTimes(1);
  return registry.publishScan.mock.calls[0][0] as unknown as Record<string, unknown>;
}

function queued(): Record<string, unknown> {
  expect(queue.scanResult).toHaveBeenCalledTimes(1);
  return queue.scanResult.mock.calls[0][0] as unknown as Record<string, unknown>;
}

describe('submitScanReport identity fields', () => {
  beforeEach(() => {
    registry.publishScan.mockClear();
    queue.scanResult.mockClear();
  });

  it('a detect report of an MCP server publishes its type as projectType and npm as the ecosystem', async () => {
    const sent = await submitScanReport(REGISTRY_URL, report({
      packageName: '@modelcontextprotocol/server-filesystem',
      packageType: 'mcp_server',
      ecosystem: 'npm',
    }));

    expect(sent).toBe(true);
    const body = published();
    expect(body.name).toBe('@modelcontextprotocol/server-filesystem');
    expect(body.projectType).toBe('mcp_server');
    expect(body.ecosystem).toBe('npm');
    expect(body).not.toHaveProperty('type');
  });

  it('the queued copy of a detect report names npm as its ecosystem', async () => {
    await submitScanReport(REGISTRY_URL, report({
      packageName: '@modelcontextprotocol/server-filesystem',
      packageType: 'mcp_server',
      ecosystem: 'npm',
    }));

    const event = queued();
    expect(event.packageName).toBe('@modelcontextprotocol/server-filesystem');
    expect(event.ecosystem).toBe('npm');
  });

  // A report may carry the ecosystem in packageType, with no package type:
  // the Registry resolves the package by name, and that stays so.
  it('a report typed npm publishes npm as the ecosystem and no projectType', async () => {
    await submitScanReport(REGISTRY_URL, report({ packageName: 'revfix', packageType: 'npm' }));

    const body = published();
    expect(body.name).toBe('revfix');
    expect(body.ecosystem).toBe('npm');
    expect(body).not.toHaveProperty('projectType');
    expect(body).not.toHaveProperty('type');
    expect(queued().ecosystem).toBe('npm');
  });

  it('a report with no package type publishes neither projectType nor ecosystem', async () => {
    await submitScanReport(REGISTRY_URL, report({ packageName: 'revfix' }));

    const body = published();
    expect(body).not.toHaveProperty('projectType');
    expect(body).not.toHaveProperty('ecosystem');
    expect(body).not.toHaveProperty('type');
  });

  // A report parsed from a scanner's JSON output may carry null for a value
  // it lacks; null is no value.
  it('a report carrying null as its package type and ecosystem publishes neither field', async () => {
    const sent = await submitScanReport(REGISTRY_URL, report({
      packageName: 'revfix',
      packageType: null as unknown as string,
      ecosystem: null as unknown as string,
    }));

    expect(sent).toBe(true);
    const body = published();
    expect(body).not.toHaveProperty('projectType');
    expect(body).not.toHaveProperty('ecosystem');
  });

  // scan-soul and identity sent a kind of scan that names no package, as
  // projectType `governance` and `trust`. Neither command builds a report
  // now, and a report that arrives typed that way is not sent either.
  it('a report typed governance or trust is neither queued nor published', async () => {
    for (const kind of ['governance', 'trust']) {
      const sent = await submitScanReport(REGISTRY_URL, report({ packageName: 'SOUL.md', packageType: kind }));

      expect(sent, kind).toBe(false);
      expect(registry.publishScan, kind).not.toHaveBeenCalled();
      expect(queue.scanResult, kind).not.toHaveBeenCalled();
    }
  });

  // The values are checked where they are sent: a report the CLI parsed from
  // a scanner's output carries whatever that scanner printed.
  it('a report whose package type or ecosystem is not one of the values sent is neither queued nor published', async () => {
    for (const identity of [
      { packageType: 'detect' },
      { packageType: 'Node.js + MCP server' },
      { packageType: 42 as unknown as string },
      { packageType: 'mcp_server', ecosystem: 'Node.js' },
      { packageType: 'npm', ecosystem: 'unknown' },
      { ecosystem: 'mcp_server' },
    ]) {
      const sent = await submitScanReport(REGISTRY_URL, report({ packageName: 'revfix', ...identity }));

      expect(sent, JSON.stringify(identity)).toBe(false);
      expect(registry.publishScan, JSON.stringify(identity)).not.toHaveBeenCalled();
      expect(queue.scanResult, JSON.stringify(identity)).not.toHaveBeenCalled();
    }
  });

  it('the rest of the published scan is unchanged', async () => {
    await submitScanReport(REGISTRY_URL, report({
      packageName: '@modelcontextprotocol/server-filesystem',
      packageType: 'mcp_server',
      ecosystem: 'npm',
    }));

    const body = published();
    expect(body.score).toBe(90);
    expect(body.maxScore).toBe(100);
    expect(body.tool).toBe('HackMyAgent');
    expect(body.toolVersion).toBe('0.30.0');
    expect(body.verdict).toBe('pass');
    expect(body.findings).toEqual([{
      checkId: 'HMA-001',
      name: 'HMA-001',
      severity: 'medium',
      passed: false,
      message: '',
      category: 'config',
    }]);
  });
});

// Regression: the mapper read `findingId`, `title` and `description`, while
// `detect` passes the scanner's own findings, which carry `checkId` and
// `name`. The published finding had no check id and no name, and its message
// was the check's description. On a 404 the whole report, file paths
// included, was posted to the second endpoint.
describe('submitScanReport findings', () => {
  const fetchMock = vi.fn(async (_url: string, _init: { body: string }) => ({ ok: true }));

  const DESCRIPTION = 'A key is written into the source';
  const MESSAGE = 'Found a key on line 3';
  const FILE = 'src/private/config.ts';
  const scannerFinding = {
    checkId: 'CRED-001',
    name: 'Hardcoded key',
    description: DESCRIPTION,
    category: 'credentials',
    severity: 'critical',
    passed: false,
    message: MESSAGE,
    file: FILE,
    line: 3,
    fixable: true,
  };

  function reportWith(...findings: unknown[]): ScanReport {
    return {
      ...report({ packageName: 'revfix', packageType: 'mcp_server', ecosystem: 'npm' }),
      packageVersion: '1.0.0',
      findings: findings as ScanReport['findings'],
    };
  }

  function answer404Once(): void {
    registry.publishScan.mockImplementationOnce(async () => {
      throw Object.assign(new registry.RegistryApiError('not found'), { statusCode: 404 });
    });
  }

  beforeEach(() => {
    registry.publishScan.mockClear();
    queue.scanResult.mockClear();
    fetchMock.mockClear();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("the scanner's finding is published with its check id and none of its text", async () => {
    expect(await submitScanReport(REGISTRY_URL, reportWith(scannerFinding))).toBe(true);

    const body = published();
    expect(body.findings).toStrictEqual([{
      checkId: 'CRED-001',
      name: 'CRED-001',
      severity: 'critical',
      passed: false,
      message: '',
      category: 'credentials',
    }]);
    const sent = JSON.stringify(body);
    for (const text of [DESCRIPTION, MESSAGE, FILE, 'Hardcoded key']) expect(sent).not.toContain(text);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('passed and attackClass are the finding\'s own, and passed is false where it is not a boolean', async () => {
    await submitScanReport(REGISTRY_URL, reportWith(
      { ...scannerFinding, passed: true, attackClass: 'CRED-HARVEST' },
      { ...scannerFinding, passed: undefined },
      { ...scannerFinding, passed: 'true' },
    ));

    const findings = published().findings as Record<string, unknown>[];
    expect(findings.map(f => f.passed)).toEqual([true, false, false]);
    expect(findings[0].attackClass).toBe('CRED-HARVEST');
    expect(findings[1]).not.toHaveProperty('attackClass');
  });

  it('a finding with no check id is left out', async () => {
    await submitScanReport(REGISTRY_URL, reportWith(
      { ...scannerFinding, checkId: undefined },
      { ...scannerFinding, checkId: '' },
      scannerFinding,
    ));

    expect((published().findings as { checkId: string }[]).map(f => f.checkId)).toEqual(['CRED-001']);
  });

  it('a 404 posts the body that was published to the second endpoint, not the report', async () => {
    answer404Once();

    expect(await submitScanReport(REGISTRY_URL, reportWith(scannerFinding))).toBe(true);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(`${REGISTRY_URL}/api/v1/trust/scan-report`);
    const fallback = JSON.parse(init.body);
    const body = published();
    expect(Object.keys(fallback).sort()).toEqual(Object.keys(body).sort());
    expect(fallback).toEqual(body);
    for (const text of [DESCRIPTION, MESSAGE, FILE, 'Hardcoded key']) expect(init.body).not.toContain(text);
  });

  it('a report with no package name is neither queued nor published', async () => {
    // Were it published, the 404 would also reach the second endpoint.
    registry.publishScan.mockImplementation(async () => {
      throw Object.assign(new registry.RegistryApiError('not found'), { statusCode: 404 });
    });
    try {
      for (const packageName of [undefined, null, '']) {
        const unnamed = { ...reportWith(scannerFinding), packageName } as unknown as ScanReport;
        expect(await submitScanReport(REGISTRY_URL, unnamed), String(packageName)).toBe(false);
      }
      expect(queue.scanResult).not.toHaveBeenCalled();
      expect(registry.publishScan).not.toHaveBeenCalled();
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      registry.publishScan.mockImplementation(async () => ({ accepted: true, publishId: 'published-0001' }));
    }
  });
});

// Regression (#408): a report parsed from a scanner's JSON that carries no
// scanner version was queued and published as tool version 0.1.0, a version
// no CLI release has had; it now carries the version of the CLI that sent it.
describe('submitScanReport tool version', () => {
  beforeEach(() => {
    registry.publishScan.mockClear();
    queue.scanResult.mockClear();
  });

  it('a report with no scanner version is queued and published with the CLI version', async () => {
    const { getVersion } = await import('../../src/util/version.js');
    const noVersion = { ...report({ packageName: 'revfix', packageType: 'npm' }), scannerVersion: undefined } as unknown as ScanReport;

    await submitScanReport(REGISTRY_URL, noVersion);

    expect(getVersion()).not.toBe('0.1.0');
    expect(queued().toolVersion).toBe(getVersion());
    expect(published().toolVersion).toBe(getVersion());
  });
});

// The contributor salt is created on the contribution path and nowhere else:
// by the first scan contributed while contribution is enabled, after the
// opt-in check. `telemetry status`, `on` and `off` only read it.
describe('submitScanReport contributor salt', () => {
  let sandbox: string;
  let savedHome: string | undefined;
  let savedOpena2aHome: string | undefined;

  beforeEach(() => {
    registry.publishScan.mockClear();
    queue.scanResult.mockClear();
    sandbox = mkdtempSync(join(tmpdir(), 'opena2a-submit-salt-'));
    savedHome = process.env.HOME;
    savedOpena2aHome = process.env.OPENA2A_HOME;
    process.env.HOME = sandbox;
    delete process.env.OPENA2A_HOME;
    optIn.enabled = false;
  });

  afterEach(() => {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    if (savedOpena2aHome === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = savedOpena2aHome;
    rmSync(sandbox, { recursive: true, force: true });
    optIn.enabled = false;
  });

  const saltPath = (): string => join(sandbox, '.opena2a', 'contributor-salt');

  it('is not created while contribution is off', async () => {
    await submitScanReport(REGISTRY_URL, report({ packageName: 'revfix', packageType: 'npm' }));
    expect(existsSync(saltPath())).toBe(false);
    expect(existsSync(join(sandbox, '.opena2a'))).toBe(false);
  });

  it('is created by the first scan contributed with contribution on', async () => {
    optIn.enabled = true;

    await submitScanReport(REGISTRY_URL, report({ packageName: 'revfix', packageType: 'npm' }));

    expect(existsSync(saltPath())).toBe(true);
    expect(readFileSync(saltPath(), 'utf-8')).toMatch(/^[a-f0-9]{64}$/);
  });
});

// The router asks this before it sends a delegated scanner's JSON: a
// scan-soul result describes the user's own governance file, and is not sent.
describe('isGovernanceReport', () => {
  it('is true of a scan-soul result, which carries domains and a grade', () => {
    expect(isGovernanceReport({ file: 'SOUL.md', score: 40, grade: 'needs-attention', domains: [] })).toBe(true);
  });

  it('is false of a scan report, and of output that is not an object', () => {
    expect(isGovernanceReport({ overallScore: 90, findings: [] })).toBe(false);
    expect(isGovernanceReport({ grade: 'A' })).toBe(false);
    expect(isGovernanceReport({ domains: [] })).toBe(false);
    for (const value of [null, undefined, 'SOUL.md', 42, []]) {
      expect(isGovernanceReport(value), JSON.stringify(value)).toBe(false);
    }
  });
});

// The consent text lists what a published scan carries from a table of
// phrases in @opena2a/cli-ui. This holds the table to the body that is sent.
describe('the published scan and the phrases of the consent text', () => {
  beforeEach(() => {
    registry.publishScan.mockClear();
    queue.scanResult.mockClear();
  });

  /** Every key of a published body that holds a value, by its path. */
  function paths(body: Record<string, unknown>): string[] {
    const out = new Set<string>();
    for (const [key, value] of Object.entries(body)) {
      if (value === undefined) continue;
      out.add(key);
      if (!Array.isArray(value)) continue;
      for (const row of value as Array<Record<string, unknown>>) {
        for (const [member, held] of Object.entries(row)) {
          if (held !== undefined) out.add(`${key}[].${member}`);
        }
      }
    }
    return [...out];
  }

  it('a report with every field publishes exactly the keys that have a phrase', async () => {
    const { PUBLISHED_SCAN_KEY_PHRASES } = await import('@opena2a/cli-ui');
    const full: ScanReport = {
      ...report({ packageName: '@modelcontextprotocol/server-filesystem', packageType: 'mcp_server', ecosystem: 'npm' }),
      packageVersion: '1.2.3',
      findings: [{
        findingId: 'HMA-001',
        severity: 'medium',
        category: 'config',
        title: 'A finding',
        description: 'What the check found',
        cweId: 200,
        filePath: 'src/index.ts',
        lineNumber: 4,
        autoFixable: true,
        attackClass: 'prompt-injection',
      }],
      mcpTools: ['read_file'],
      a2aCapabilities: ['streaming'],
    };

    expect(await submitScanReport(REGISTRY_URL, full)).toBe(true);
    expect(paths(published()).sort()).toEqual(PUBLISHED_SCAN_KEY_PHRASES.map(([key]) => key).sort());
  });

  it('a report with the fewest fields publishes no key without a phrase', async () => {
    const { PUBLISHED_SCAN_KEY_PHRASES } = await import('@opena2a/cli-ui');
    const phrased = new Set(PUBLISHED_SCAN_KEY_PHRASES.map(([key]) => key));

    expect(await submitScanReport(REGISTRY_URL, report({ packageName: 'express' }))).toBe(true);
    for (const key of paths(published())) expect(phrased.has(key), key).toBe(true);
  });
});
