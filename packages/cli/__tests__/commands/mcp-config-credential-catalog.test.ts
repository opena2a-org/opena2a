/**
 * `opena2a init` and `opena2a protect` match the env values of an MCP config
 * with the catalog entries the source walk uses.
 *
 * A dot-named MCP config (`.mcp.json`, `.cursor/mcp.json`, ...) is skipped by
 * the source walk and read by the MCP scan alone. That scan knew only the
 * local patterns, so a payment or messaging token in a server's env was
 * reported clean there while the same value in a source file was reported.
 *
 * Every case runs the built command (dist/index.js, so `npm run build`
 * first) on a project that holds only the config. HOME is a temporary
 * folder and the Registry request and telemetry are off, so nothing leaves
 * the machine and nothing is written under the real home. Every value is put
 * together from parts: no whole value stands in this file.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');
const CASE_TIMEOUT_MS = 90_000;

/** Payment category, which the catalog rates critical. */
const PAYMENT = ['sk_', 'live_', 'aBcdEfGhIjKlMnOpQrStUvWx'].join('');
/** The access key id of the AWS documentation, which the source walk drops as a published example. */
const AWS_DOCS_KEY_ID = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
/** The same local pattern, with a body that is no published example. */
const AWS_REAL_SHAPED = ['AKIA', 'Q7ZM2XK9', 'RT4WN8PB'].join('');

interface InitReport {
  credentialFindings: number;
  credentialFilesScanned: number;
  findings: { findingId: string; severity: string; title: string; locations: { file: string; line: number }[] }[];
  hygieneChecks: { label: string; status: string; detail: string; items?: string[] }[];
}

interface ProtectReport {
  totalFound: number;
  migrated: number;
  results: { credential: { filePath: string; line: number; findingId: string; severity: string; title: string } }[];
}

let scratch: string;
let home: string;
let tmp: string;
let project: string;
let projects = 0;

function runCli(args: string[]): { code: number | null; stdout: string; stderr: string } {
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: home,
    USERPROFILE: home,
    TMPDIR: tmp,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
  };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const result = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: project,
    env,
    encoding: 'utf-8',
    timeout: CASE_TIMEOUT_MS / 2,
  });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

function parse<T>(run: { code: number | null; stdout: string; stderr: string }, what: string): T {
  try {
    return JSON.parse(run.stdout) as T;
  } catch {
    throw new Error(`${what} printed no report (exit ${run.code}):\n${run.stdout}\n${run.stderr}`);
  }
}

function initJson(): { code: number | null; report: InitReport } {
  const run = runCli(['init', project, '--no-advisories', '--format', 'json']);
  return { code: run.code, report: parse<InitReport>(run, 'init --format json') };
}

function protectDryRun(): { code: number | null; report: ProtectReport } {
  const run = runCli(['protect', project, '--dry-run', '--ci', '--format', 'json']);
  return { code: run.code, report: parse<ProtectReport>(run, 'protect --dry-run') };
}

/** Writes a config with one server, `pay`, whose env holds `value`; returns the line the value is on. */
function writeConfig(relPath: string, value: string): number {
  const full = path.join(project, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  const content = JSON.stringify({
    mcpServers: { pay: { command: 'node', args: ['server.js'], env: { SERVICE_KEY: value } } },
  }, null, 2);
  fs.writeFileSync(full, content);
  return content.split('\n').findIndex(line => line.includes(value)) + 1;
}

function mcpCredentialChecks(report: InitReport): InitReport['hygieneChecks'] {
  return report.hygieneChecks.filter(c => c.label === 'MCP credentials');
}

beforeAll(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-mcp-catalog-cli-'));
  home = path.join(scratch, 'home');
  tmp = path.join(scratch, 'tmp');
  fs.mkdirSync(home);
  fs.mkdirSync(tmp);
});

afterAll(() => {
  fs.rmSync(scratch, { recursive: true, force: true });
});

beforeEach(() => {
  project = path.join(scratch, `project-${++projects}`);
  fs.mkdirSync(project);
});

describe('a payment-category value in the env of a server of .mcp.json', () => {
  it('init --format json lists the catalog finding and names the server', () => {
    const line = writeConfig('.mcp.json', PAYMENT);

    const { code, report } = initJson();

    const finding = report.findings.find(f => f.findingId === 'CRED-CAT-stripe');
    expect(finding, JSON.stringify(report.findings.map(f => f.findingId))).toBeDefined();
    expect(finding?.severity).toBe('critical');
    expect(finding?.locations.map(l => [path.basename(l.file), l.line])).toEqual([['.mcp.json', line]]);
    expect(report.credentialFindings).toBe(1);
    expect(report.credentialFilesScanned).toBe(1);
    expect(mcpCredentialChecks(report).map(c => c.items)).toEqual([['pay']]);
    expect(code).toBe(1);
  }, CASE_TIMEOUT_MS);

  it('protect --dry-run lists the catalog finding and changes nothing', () => {
    const line = writeConfig('.mcp.json', PAYMENT);
    const before = fs.readFileSync(path.join(project, '.mcp.json'), 'utf-8');

    const { report } = protectDryRun();

    expect(report.totalFound).toBe(1);
    expect(report.migrated).toBe(0);
    expect(report.results.map(r => r.credential)).toMatchObject([{
      findingId: 'CRED-CAT-stripe',
      severity: 'critical',
      title: 'Stripe Live Key (in MCP config)',
      line,
    }]);
    expect(path.basename(report.results[0].credential.filePath)).toBe('.mcp.json');
    expect(fs.readFileSync(path.join(project, '.mcp.json'), 'utf-8')).toBe(before);
  }, CASE_TIMEOUT_MS);

  for (const notAnObject of ['null', '[]']) {
    it(`both read .mcp.json when mcp.json holds ${notAnObject}`, () => {
      fs.writeFileSync(path.join(project, 'mcp.json'), notAnObject);
      writeConfig('.mcp.json', PAYMENT);

      const { report } = initJson();
      expect(report.findings.filter(f => f.findingId === 'CRED-CAT-stripe')).toHaveLength(1);
      expect(mcpCredentialChecks(report).map(c => c.items)).toEqual([['pay']]);

      expect(protectDryRun().report.results.map(r => r.credential.findingId)).toEqual(['CRED-CAT-stripe']);
    }, CASE_TIMEOUT_MS);
  }
});

describe('a value of the local AWS pattern in the env of a server of .mcp.json', () => {
  it('the key id of the AWS documentation is left out by init and by protect --dry-run', () => {
    writeConfig('.mcp.json', AWS_DOCS_KEY_ID);

    const { code, report } = initJson();
    expect(report.findings.filter(f => /^(CRED|DRIFT|MCP-CRED)/.test(f.findingId))).toEqual([]);
    expect(report.credentialFindings).toBe(0);
    expect(mcpCredentialChecks(report)).toEqual([]);
    expect(code).toBe(0);

    const preview = protectDryRun();
    expect(preview.report.totalFound).toBe(0);
    expect(preview.report.results).toEqual([]);
  }, CASE_TIMEOUT_MS);

  it('a real-shaped value is still reported by init and by protect --dry-run', () => {
    const line = writeConfig('.mcp.json', AWS_REAL_SHAPED);

    const { report } = initJson();
    const finding = report.findings.find(f => f.findingId === 'DRIFT-002');
    expect(finding?.locations.map(l => [path.basename(l.file), l.line])).toEqual([['.mcp.json', line]]);
    expect(report.credentialFindings).toBe(1);
    expect(mcpCredentialChecks(report).map(c => c.items)).toEqual([['pay']]);

    const preview = protectDryRun();
    expect(preview.report.results.map(r => [r.credential.findingId, r.credential.line])).toEqual([['DRIFT-002', line]]);
  }, CASE_TIMEOUT_MS);
});
