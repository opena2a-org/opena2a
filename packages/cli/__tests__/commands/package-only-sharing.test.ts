// Which commands send a scan to the Registry once sharing is turned on.
//
// `review` sent the user's own project under its package.json name, with each
// finding's title and detail text. `identity trust` sent every user's trust
// factors under the one name `agent-trust`. The scan-soul path sent a
// governance file under its path, `SOUL.md` by default. None of those names a
// package another user can look up, so none is sent now. `detect` still sends
// the scan of an installed MCP server package, under that package's name.
//
// The opt-in is stored: a config.json under a temporary home says sharing is
// on, and the real submission code reads it. The Registry is a stub: every
// request the process makes is recorded and answered here, so a case counts
// the requests to the two paths a shared scan is sent to,
// `/api/v1/trust/publish` and `/api/v1/contribute`. A shared scan is also
// queued in a file under the home before the second path is requested, so
// each case reads that queue too.

import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

// The home directory is set before any module is loaded: the contribution
// queue and its config path are worked out when their module loads.
const home = await vi.hoisted(async () => {
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'opena2a-sharing-home-'));
  const saved = { HOME: process.env.HOME, OPENA2A_HOME: process.env.OPENA2A_HOME };
  process.env.HOME = dir;
  delete process.env.OPENA2A_HOME;
  return { dir, saved };
});

// The submission code reads the opt-in through the default export of
// @opena2a/shared. The functions are the package's own, reading the config
// file under the home set above; only the shape of the module is fixed here,
// so that it is the same under every loader the tests run with.
vi.mock('@opena2a/shared', async (importOriginal) => {
  const loaded = await importOriginal<Record<string, unknown> & { default?: Record<string, unknown> }>();
  const actual: Record<string, unknown> = {};
  for (const key of new Set([...Object.keys(loaded), ...Object.keys(loaded.default ?? {})])) {
    if (key !== 'default') actual[key] = loaded[key] ?? loaded.default?.[key];
  }
  return { ...actual, default: actual };
});

// The Registry knows none of the servers, so detect scans every one.
vi.mock('../../src/util/registry-enrichment.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/util/registry-enrichment.js')>()),
  enrichFromRegistry: async () => new Map(),
}));

// One scan result for every MCP server, and one governance result for every
// SOUL.md: what the scanners find is not what this file tests.
const GOVERNANCE_RESULT = {
  file: 'SOUL.md',
  score: 40,
  grade: 'needs-attention',
  totalControls: 2,
  totalPassed: 1,
  domains: [{
    domain: 'Trust Hierarchy',
    passed: 1,
    total: 2,
    controls: [
      { id: 'SOUL-TH-001', name: 'Trust hierarchy', passed: false },
      { id: 'SOUL-TH-002', name: 'Operator scope', passed: true },
    ],
  }],
};

vi.mock('hackmyagent', () => ({
  HardeningScanner: class {
    async scan(): Promise<object> {
      return {
        overallScore: 90,
        maxScore: 100,
        findings: [],
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        infoCount: 0,
        scanDurationMs: 5,
        scannerVersion: '0.30.0',
      };
    }
  },
  SoulScanner: class {
    async scanSoul(): Promise<object> {
      return GOVERNANCE_RESULT;
    }
  },
}));

// No host process is an agent, and the global npm prefix is an empty
// directory, so detect reads only the tree a case gives it.
vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>();
  return {
    ...actual,
    execSync: ((command: string, options?: Parameters<typeof actual.execSync>[1]) => {
      if (command === 'ps aux') return 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND\n';
      return actual.execSync(command, options);
    }) as typeof actual.execSync,
    execFileSync: ((file: string, args?: readonly string[], options?: Parameters<typeof actual.execFileSync>[2]) => {
      if (/(?:^|[\\/])npm$/.test(file) && args?.join(' ') === 'prefix -g') return path.join(home.dir, 'npm-prefix');
      return actual.execFileSync(file, args, options);
    }) as typeof actual.execFileSync,
  };
});

vi.mock('../../src/util/hma-version.js', () => ({ checkMinHmaVersion: vi.fn() }));

// The `scan` adapter prints what a case tells it to; no scanner is started.
const adapter = vi.hoisted(() => ({ stdout: '' }));

vi.mock('../../src/adapters/index.js', async () => {
  const { ADAPTER_REGISTRY } = await import('../../src/adapters/registry.js');
  return {
    createAdapter: (name: string) => {
      const config = ADAPTER_REGISTRY[name];
      if (!config) return null;
      return {
        config,
        isAvailable: async () => true,
        run: async () => ({ exitCode: 0, stdout: adapter.stdout, stderr: '' }),
      };
    },
  };
});

import { review } from '../../src/commands/review.js';
import { identity } from '../../src/commands/identity.js';
import { detect } from '../../src/commands/detect.js';
import { dispatchCommand } from '../../src/router.js';

const REGISTRY_URL = 'https://api.oa2a.org';
const SHARING_PATHS = ['/api/v1/trust/publish', '/api/v1/contribute'];
const CONFIG_PATH = path.join(home.dir, '.opena2a', 'config.json');
const QUEUE_PATH = path.join(home.dir, '.opena2a', 'contribute-queue.json');

interface Recorded { method: string; path: string; body: Record<string, unknown> | null }
const requests: Recorded[] = [];

/** The requests made to the two paths a shared scan is sent to. */
function sharingRequests(): Recorded[] {
  return requests.filter((r) => SHARING_PATHS.includes(r.path));
}

/** What the queue file holds, as text; empty when no scan was queued. */
function queued(): string {
  return fs.existsSync(QUEUE_PATH) ? fs.readFileSync(QUEUE_PATH, 'utf-8') : '';
}

function scanCount(): number {
  return JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf-8')).telemetry?.scanCount ?? 0;
}

async function silenced<T>(run: () => Promise<T>): Promise<T> {
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = (() => true) as typeof process.stdout.write;
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    return await run();
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

describe('what is sent to the Registry with sharing turned on', () => {
  let tempDir: string;
  let savedPath: string | undefined;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-sharing-tree-'));
    // The stored opt-in, as `opena2a config contribute on` leaves it.
    fs.rmSync(path.join(home.dir, '.opena2a'), { recursive: true, force: true });
    fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
    fs.writeFileSync(CONFIG_PATH, JSON.stringify({
      contribute: { enabled: true, consentedAt: '2026-01-01T00:00:00.000Z' },
      registry: { url: REGISTRY_URL },
    }));
    // npm is looked up on PATH; the host's npm may not reach these runs.
    const binDir = path.join(home.dir, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    fs.writeFileSync(path.join(binDir, 'npm'), '', { mode: 0o755 });
    fs.mkdirSync(path.join(home.dir, 'npm-prefix'), { recursive: true });
    savedPath = process.env.PATH;
    process.env.PATH = binDir;

    adapter.stdout = '';
    requests.length = 0;
    // The stub Registry: it accepts a published scan and a batch, and has
    // nothing at any other path.
    vi.stubGlobal('fetch', vi.fn(async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
      const url = input instanceof URL ? input : new URL(typeof input === 'string' ? input : input.url);
      let body: Record<string, unknown> | null = null;
      try {
        body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
      } catch {
        body = null;
      }
      requests.push({ method: init?.method ?? 'GET', path: url.pathname, body });
      if (SHARING_PATHS.includes(url.pathname)) {
        return new Response(JSON.stringify({ accepted: true, publishId: 'published-0001' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ error: 'not found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    if (savedPath === undefined) delete process.env.PATH;
    else process.env.PATH = savedPath;
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('the stored opt-in is read as on', async () => {
    const { isContributeEnabled, getRegistryUrl } = await import('../../src/util/report-submission.js');

    expect(await isContributeEnabled()).toBe(true);
    expect(await getRegistryUrl()).toBe(REGISTRY_URL);
  });

  // The tree review sent before: a named Node.js project, with a finding
  // whose detail text names a file of the project.
  it('review sends nothing about a named Node.js project, and counts the scan', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'revfix', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    fs.writeFileSync(path.join(tempDir, 'config.ts'), `const key = "${'sk-ant-api03-' + 'A'.repeat(85)}";\n`);

    await silenced(() => review({
      targetDir: tempDir,
      format: 'text',
      reportPath: path.join(tempDir, 'review.html'),
      autoOpen: false,
      skipHma: true,
      ci: true,
    }));

    expect(fs.existsSync(path.join(tempDir, 'review.html'))).toBe(true);
    expect(sharingRequests()).toEqual([]);
    expect(queued()).not.toContain('revfix');
    expect(scanCount()).toBe(1);
  }, 60_000);

  it('identity trust sends nothing about the agent, and counts the scan', async () => {
    const code = await silenced(() => identity({ subcommand: 'trust', dir: tempDir }));

    expect(code).toBe(0);
    expect(sharingRequests()).toEqual([]);
    expect(queued()).not.toContain('agent-trust');
    expect(scanCount()).toBe(1);
  }, 60_000);

  it('scan-soul --json sends nothing about the governance file', async () => {
    fs.writeFileSync(path.join(tempDir, 'SOUL.md'), '# Governance\n');

    const code = await silenced(() => dispatchCommand('scan-soul', [tempDir], { format: 'json' }));

    expect(code).toBe(1);
    expect(sharingRequests()).toEqual([]);
    expect(queued()).not.toContain('SOUL.md');
  });

  // The router reads the JSON a delegated scanner prints. A governance result
  // that reaches it is not sent, whichever adapter printed it, with the stored
  // opt-in or with --contribute.
  it('a governance result printed by a delegated scanner is not sent', async () => {
    fs.mkdirSync(path.join(tempDir, 'project'));
    adapter.stdout = JSON.stringify({ ...GOVERNANCE_RESULT, findings: [] });

    await silenced(() => dispatchCommand('scan', ['project'], { cwd: tempDir, format: 'json' }));
    await silenced(() => dispatchCommand('scan', ['project'], { cwd: tempDir, format: 'json', contribute: true }));

    expect(sharingRequests()).toEqual([]);
    expect(queued()).not.toContain('SOUL.md');
  });

  // The same route with a scan report in it still sends, so the cases above
  // are not passing because nothing can be sent from here.
  it('a scan report printed by the delegated scanner is still sent', async () => {
    fs.mkdirSync(path.join(tempDir, 'project'));
    adapter.stdout = JSON.stringify({
      packageName: 'revfix-server',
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
    });

    await silenced(() => dispatchCommand('scan', ['project'], { cwd: tempDir, format: 'json' }));

    const published = sharingRequests().filter((r) => r.path === '/api/v1/trust/publish');
    expect(published).toHaveLength(1);
    expect(published[0].body?.name).toBe('revfix-server');
  });

  it('detect on a tree with one installed MCP package still sends that package\'s scan', async () => {
    const name = '@modelcontextprotocol/server-filesystem';
    const packageDir = path.join(tempDir, 'node_modules', name);
    fs.mkdirSync(packageDir, { recursive: true });
    fs.writeFileSync(path.join(packageDir, 'package.json'), JSON.stringify({ name, version: '1.2.3' }));
    fs.writeFileSync(path.join(tempDir, 'mcp.json'), JSON.stringify({
      mcpServers: { 'filesystem-root': { command: 'npx', args: ['-y', name, '/'] } },
    }));

    const code = await silenced(() => detect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true }));

    expect(code).toBe(0);
    const published = sharingRequests().filter((r) => r.path === '/api/v1/trust/publish');
    expect(published).toHaveLength(1);
    expect(published[0].method).toBe('POST');
    expect(published[0].body).toMatchObject({
      name,
      version: '1.2.3',
      projectType: 'mcp_server',
      ecosystem: 'npm',
      tool: 'HackMyAgent',
      toolVersion: '0.30.0',
    });
    expect(queued()).toContain(name);
  }, 60_000);
});

// The home set at the top is this file's own; it goes when the file is done,
// and the process gets back the home it had.
afterAll(() => {
  fs.rmSync(home.dir, { recursive: true, force: true });
  if (home.saved.HOME === undefined) delete process.env.HOME;
  else process.env.HOME = home.saved.HOME;
  if (home.saved.OPENA2A_HOME !== undefined) process.env.OPENA2A_HOME = home.saved.OPENA2A_HOME;
});
