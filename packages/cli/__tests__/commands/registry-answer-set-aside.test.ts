// What each command prints when the registry answers 200 with a body that is
// not a trust answer (it has no `name`).
//
// The registry client rejects such an answer with `invalid_response`, and a
// batch that holds one is rejected whole. The command then has no score and
// no verdict to show for the packages of that request. Each command that
// reads trust data through the client must say so: which lookups were set
// aside, why, and how many. A missing score with no reason reads as "the
// registry holds nothing", which is a different answer.
//
// Nothing here is a stub of the client or of a command: each case runs the
// command as the CLI does, with the real registry client, against an HTTP
// server on this machine that sends the answer. Only the registry URL is
// given: `verify` takes it as --registry-url, and for the other commands the
// resolver of the configured URL answers with the address of that server.

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { runInNewContext } from 'node:vm';
import type { AddressInfo } from 'node:net';

const registry = vi.hoisted(() => ({ url: '' }));

vi.mock('../../src/util/report-submission.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/util/report-submission.js')>()),
  getRegistryUrl: async () => registry.url,
}));

import { mcpCommand } from '../../src/commands/mcp-audit.js';
import { verify, _internals as verifyInternals } from '../../src/commands/verify.js';
import { detect } from '../../src/commands/detect.js';

interface Answer {
  status: number;
  body: unknown;
}

interface Asked {
  method: string;
  /** Path with the query string, as the client sent it. */
  url: string;
  /** The package asked about, for a single lookup. */
  name: string | null;
  /** The packages asked about, for a batch. */
  names: string[];
}

const NO_NAME = 'Registry returned an unexpected answer: answer has no name';

const FILESYSTEM = '@modelcontextprotocol/server-filesystem';
const POSTGRES = '@modelcontextprotocol/server-postgres';

function scored(name: string, trustScore: number): Record<string, unknown> {
  return { packageId: `id-of-${name}`, name, packageType: 'mcp_server', trustScore, trustLevel: 3, verdict: 'passed' };
}

async function run(fn: () => Promise<number>): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = ((chunk: unknown) => {
    out.push(String(chunk));
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => {
    err.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  try {
    const exitCode = await fn();
    return { exitCode, stdout: out.join(''), stderr: err.join('') };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

/** Run the detect report's own script against a stub page and return the markup it writes. */
function renderReport(html: string): string {
  const script = html.slice(html.lastIndexOf('<script>') + '<script>'.length, html.lastIndexOf('</script>'));
  const dataStart = html.indexOf('>', html.indexOf('id="detect-data"')) + 1;
  const payload = html.slice(dataStart, html.indexOf('</script>', dataStart));
  const page = { innerHTML: '' };
  const document = {
    getElementById: (id: string) => (id === 'detect-data' ? { textContent: payload } : page),
    createElement: () => {
      let text = '';
      return {
        set textContent(v: string) { text = String(v); },
        get innerHTML() { return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); },
      };
    },
  };
  // The evaluated string is the report our own generator just produced.
  runInNewContext(script, { document, window: {}, navigator: {} });
  return page.innerHTML;
}

describe('a 200 answer without a name: what each command says it set aside', () => {
  let server: http.Server;
  let registryUrl: string;
  let answer: (asked: Asked) => Answer;
  let asked: Asked[];

  let projectDir: string;
  let homeDir: string;
  const saved = { HOME: process.env.HOME, OPENA2A_HOME: process.env.OPENA2A_HOME };

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        let names: string[] = [];
        if (req.method === 'POST') {
          const sent = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as { packages?: { name: string }[] };
          names = (sent.packages ?? []).map((p) => p.name);
        }
        const request: Asked = {
          method: req.method ?? '',
          url: req.url ?? '',
          name: url.searchParams.get('name'),
          names,
        };
        asked.push(request);
        const { status, body } = answer(request);
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(body));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    registryUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    registry.url = registryUrl;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  beforeEach(() => {
    asked = [];
    answer = () => ({ status: 404, body: { error: 'not found' } });
    registry.url = registryUrl;
    projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-set-aside-project-'));
    homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-set-aside-home-'));
    // The commands read MCP configs under the home directory and write
    // signatures and counters to the user store; none of the host's may
    // reach these runs, and these runs may not reach the host's.
    process.env.HOME = homeDir;
    process.env.OPENA2A_HOME = path.join(homeDir, '.opena2a');
    fs.writeFileSync(
      path.join(projectDir, 'mcp.json'),
      JSON.stringify({
        mcpServers: {
          'filesystem-root': { command: 'npx', args: ['-y', FILESYSTEM, '/srv/data'] },
          'pg': { command: 'npx', args: ['-y', POSTGRES] },
        },
      }),
    );
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (saved.HOME === undefined) delete process.env.HOME;
    else process.env.HOME = saved.HOME;
    if (saved.OPENA2A_HOME === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = saved.OPENA2A_HOME;
    fs.rmSync(projectDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  });

  /** A single lookup: `{}` for the filesystem package, a score for every other. */
  function namelessForFilesystem(): void {
    answer = (request) => request.name === FILESYSTEM
      ? { status: 200, body: {} }
      : { status: 200, body: scored(request.name ?? '', 0.79) };
  }

  describe('opena2a mcp audit', () => {
    it('labels the row, counts the failed lookup and gives the reason', async () => {
      namelessForFilesystem();

      const { stdout } = await run(() => mcpCommand({ subcommand: 'audit', targetDir: projectDir, format: 'text' }));

      const row = (name: string) => stdout.split('\n').find((line) => line.trimStart().startsWith(`${name} `)) ?? '';
      expect(row('filesystem-root')).toContain('lookup failed');
      expect(row('filesystem-root')).not.toContain('not in registry');
      expect(row('pg')).toContain('trust: 79');
      expect(stdout).toContain('  Trust scores:      1 / 2 looked up; 1 lookup failed');
      expect(stdout).toContain(`  Lookup failed:     ${NO_NAME}`);
      expect(asked.map((a) => a.name).sort()).toEqual([FILESYSTEM, POSTGRES]);
    });

    it('gives the same in JSON: the lookup, its reason and the number that failed', async () => {
      namelessForFilesystem();

      const { stdout } = await run(() => mcpCommand({ subcommand: 'audit', targetDir: projectDir, format: 'json' }));

      const report = JSON.parse(stdout);
      const byName = Object.fromEntries(report.servers.map((s: { name: string }) => [s.name, s]));
      expect(byName['filesystem-root']).toMatchObject({
        registryName: FILESYSTEM,
        trustLookup: 'failed',
        trustScore: null,
        verdict: null,
      });
      expect(byName['filesystem-root'].trustLookupError).toContain(NO_NAME);
      expect(byName['pg']).toMatchObject({ trustLookup: 'scored', trustScore: 79, trustLookupError: null });
      expect(report.summary).toMatchObject({ lookedUp: 2, trustScores: 1, lookupsFailed: 1 });
    });
  });

  describe('opena2a mcp verify', () => {
    it('names the package whose lookup failed and gives the reason, in text and in JSON', async () => {
      namelessForFilesystem();
      const signed = await run(() =>
        mcpCommand({ subcommand: 'sign', server: 'filesystem-root', targetDir: projectDir, format: 'json' }),
      );
      expect(signed.exitCode).toBe(0);

      const text = await run(() =>
        mcpCommand({ subcommand: 'verify', server: 'filesystem-root', targetDir: projectDir, format: 'text' }),
      );
      // One server is verified, so one lookup is sent: the line names it.
      expect(text.stdout).toContain(`  Trust score:     lookup failed (${FILESYSTEM})`);
      expect(text.stdout).toContain(`                   ${NO_NAME}`);
      expect(text.stdout).not.toContain('not in registry');

      const json = await run(() =>
        mcpCommand({ subcommand: 'verify', server: 'filesystem-root', targetDir: projectDir, format: 'json' }),
      );
      const report = JSON.parse(json.stdout);
      expect(report).toMatchObject({ registryName: FILESYSTEM, trustLookup: 'failed', trustScore: null });
      expect(report.trustLookupError).toContain(NO_NAME);
      expect(asked.filter((a) => a.name === FILESYSTEM)).toHaveLength(2);
    });
  });

  describe('opena2a verify', () => {
    const TOOL = 'some-ai-tool';

    beforeEach(() => {
      // The package under check is a file in the temporary project, so the
      // run does not depend on what is installed beside the CLI.
      const mainFile = path.join(projectDir, 'index.js');
      fs.writeFileSync(mainFile, 'module.exports = {};\n');
      vi.spyOn(verifyInternals, 'resolvePackagePath').mockReturnValue({ mainFile, version: '1.2.3' });
    });

    it('says that the trust lookup failed, why, and how many did', async () => {
      answer = (request) => request.url.startsWith('/api/v1/trust/query')
        ? { status: 200, body: {} }
        : { status: 404, body: { error: 'not found' } };

      const text = await run(() => verify({ packageName: TOOL, registryUrl, format: 'text' }));

      expect(text.stdout).toContain(`Trust Score      lookup failed: ${NO_NAME}`);
      expect(text.stdout).not.toContain('Trust Verdict');
      expect(text.stdout).toMatch(/Summary: .*1 trust lookup failed/);

      const json = await run(() => verify({ packageName: TOOL, registryUrl, format: 'json' }));
      const report = JSON.parse(json.stdout);
      expect(report.trustLookupsFailed).toBe(1);
      expect(report.packages[0]).toMatchObject({ packageName: TOOL, trustScore: null, trustVerdict: null });
      expect(report.packages[0].trustLookupError).toContain(NO_NAME);
    });

    it('reports no failed lookup when the registry answers, with a record or with a 404', async () => {
      answer = (request) => request.url.startsWith('/api/v1/trust/query')
        ? { status: 200, body: scored(TOOL, 0.91) }
        : { status: 404, body: { error: 'not found' } };
      const withRecord = JSON.parse((await run(() => verify({ packageName: TOOL, registryUrl, format: 'json' }))).stdout);
      expect(withRecord.trustLookupsFailed).toBe(0);
      expect(withRecord.packages[0]).toMatchObject({ trustScore: 0.91, trustVerdict: 'passed', trustLookupError: null });

      answer = () => ({ status: 404, body: { error: 'not found' } });
      const noRecord = await run(() => verify({ packageName: TOOL, registryUrl, format: 'text' }));
      expect(noRecord.stdout).not.toContain('lookup failed');
      const noRecordJson = JSON.parse((await run(() => verify({ packageName: TOOL, registryUrl, format: 'json' }))).stdout);
      expect(noRecordJson.trustLookupsFailed).toBe(0);
      expect(noRecordJson.packages[0]).toMatchObject({ trustScore: null, trustLookupError: null });
    });
  });

  describe('opena2a detect --registry', () => {
    const BATCH_NO_NAME = 'Registry returned an unexpected answer: results[1] has no name';

    /** One batch answer: a score for the first package asked about, `{}` for the second. */
    function namelessInTheBatch(): void {
      answer = (request) => ({
        status: 200,
        body: {
          results: [scored(request.names[0], 0.9), {}],
          total: 2,
          queriedAt: '2026-01-01T00:00:00Z',
        },
      });
    }

    it('says which packages got no registry data, how many and why', async () => {
      namelessInTheBatch();

      const { stdout } = await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'text' }));

      // The client rejects the whole request, so both packages are named.
      expect(stdout).toContain(
        `  Registry lookup failed for 2 packages (${FILESYSTEM}, ${POSTGRES}): ${BATCH_NO_NAME}`,
      );
      expect(stdout).toContain('    No registry trust data is shown for them.');
      expect(stdout).not.toContain('Trust: 90/100');
      expect(asked).toHaveLength(1);
      expect(asked[0].names).toEqual([FILESYSTEM, POSTGRES]);
    });

    it('gives the same in JSON', async () => {
      namelessInTheBatch();

      const { stdout } = await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'json' }));

      const report = JSON.parse(stdout);
      expect(report.registryLookupsSetAside).toHaveLength(1);
      expect(report.registryLookupsSetAside[0]).toMatchObject({ count: 2, packages: [FILESYSTEM, POSTGRES] });
      expect(report.registryLookupsSetAside[0].reason).toContain(BATCH_NO_NAME);
      for (const s of report.mcpServers) expect(s.registryData).toBeUndefined();
    });

    it('says the same in the HTML report, where those packages have no trust badge', async () => {
      namelessInTheBatch();
      const reportPath = path.join(projectDir, 'report.html');

      await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'json', reportPath }));

      const rendered = renderReport(fs.readFileSync(reportPath, 'utf-8'));
      expect(rendered).toContain(
        `Registry lookup failed for 2 packages (${FILESYSTEM}, ${POSTGRES}): ${BATCH_NO_NAME}`,
      );
      expect(rendered).toContain('No registry trust data is shown for them.');
      expect(rendered).not.toContain('Trust: ');
    });

    it('says so as well when no request could be sent', async () => {
      // A configured URL the CLI refuses: plain HTTP to a host that is not this machine.
      registry.url = 'http://registry.internal.example';

      const text = await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'text' }));
      expect(text.stdout).toContain(
        `  Registry lookup failed for 2 packages (${FILESYSTEM}, ${POSTGRES}): Registry URL must use HTTPS: http://registry.internal.example/`,
      );

      const json = await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'json' }));
      expect(JSON.parse(json.stdout).registryLookupsSetAside).toMatchObject([
        { count: 2, packages: [FILESYSTEM, POSTGRES] },
      ]);
      expect(asked).toHaveLength(0);
    });

    it('sets nothing aside when every result is a trust answer', async () => {
      answer = (request) => ({
        status: 200,
        body: {
          results: request.names.map((name) => scored(name, 0.9)),
          total: request.names.length,
          queriedAt: '2026-01-01T00:00:00Z',
        },
      });

      const text = await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'text' }));
      expect(text.stdout).toContain('Trust: 90/100');
      expect(text.stdout).not.toContain('Registry lookup failed');

      const json = await run(() => detect({ targetDir: projectDir, registry: true, ci: true, format: 'json' }));
      const report = JSON.parse(json.stdout);
      expect(report.registryLookupsSetAside).toBeUndefined();
      expect(report.mcpServers.filter((s: { registryData?: unknown }) => s.registryData)).toHaveLength(2);
    });
  });
});
