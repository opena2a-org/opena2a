/**
 * On an enrolled machine, init, review and protect are held to the policy
 * their first output line names.
 *
 * The pre-action step used to resolve the policy, print its source and drop
 * it: the commands then scanned exactly as on a machine that is not enrolled,
 * so "Policy: server ..." named a policy nothing applied. These cases run
 * the built CLI against a local stand-in for the organization's AIM server
 * (the contract in docs/enrollment.md; it checks the Ed25519 signature of
 * every policy read) on a project with one credential in `src/` and one in
 * `vendor/`, and read which of the two each command reports:
 *
 *   the server's policy leaves out `vendor`   -> only `src` is reported
 *   the server has no policy, and the
 *   repository file leaves out `src`          -> only `vendor` is reported
 *   the server fails after a policy was read  -> the cached policy: only `src`
 *   not enrolled                              -> both, as before
 *
 * The enrolment token and both credentials are fixtures.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { scanScope, describeScanScope } from '../../src/policy/scan-scope.js';

const CLI = resolve(__dirname, '..', '..', 'dist', 'index.js');
const FIXTURE_TOKEN = 'fixture-enrolment-token-not-a-secret';
const MACHINE_ID = 'machine-0001';
const CLOSED = 'http://127.0.0.1:9';
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf-8').digest('hex');
const SERVER_POLICY = JSON.stringify({ version: 1, scan: { exclude: ['vendor'] } });

const standIn = {
  mode: 'ok' as 'ok' | 'no-policy' | 'error',
  publicKey: null as string | null,
  policyReads: 0,
  badSignatures: 0,
};

function answer(res: ServerResponse, status: number, body?: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(body === undefined ? undefined : JSON.stringify(body));
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const path = req.url ?? '';
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; });
  req.on('end', () => {
    if (req.method === 'POST' && path === '/api/v1/machines/enroll') {
      if (req.headers.authorization !== `Bearer ${FIXTURE_TOKEN}`) return answer(res, 401, { error: 'invalid_token' });
      standIn.publicKey = String((JSON.parse(raw) as { publicKey: unknown }).publicKey);
      return answer(res, 201, { machineId: MACHINE_ID, organizationId: 'org-42', organizationName: 'Example Org' });
    }
    if (req.method === 'GET' && path === `/api/v1/machines/${MACHINE_ID}/policy`) {
      const timestamp = String(req.headers['x-opena2a-timestamp'] ?? '');
      const signature = String(req.headers['x-opena2a-signature'] ?? '');
      const signed = standIn.publicKey !== null && verify(
        null,
        Buffer.from(`GET\n${path}\n${timestamp}`, 'utf-8'),
        createPublicKey({ key: Buffer.from(standIn.publicKey, 'base64'), format: 'der', type: 'spki' }),
        Buffer.from(signature, 'base64'),
      );
      if (!signed) {
        standIn.badSignatures += 1;
        return answer(res, 401, { error: 'bad_signature' });
      }
      standIn.policyReads += 1;
      if (standIn.mode === 'no-policy') return answer(res, 204);
      if (standIn.mode === 'error') return answer(res, 500, { error: 'internal' });
      return answer(res, 200, { version: '7', sha256: sha256(SERVER_POLICY), body: SERVER_POLICY });
    }
    answer(res, 404, { error: 'not_found' });
  });
}

let server: Server;
let serverUrl: string;
let base: string;
let home: string;
let project: string;

interface Run { status: number | null; stdout: string; stderr: string }

/** Runs the built CLI in the project, with a home of its own and no way out but the stand-in. */
function cli(args: string[]): Promise<Run> {
  return new Promise((done) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: project,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        PATH: [dirname(process.execPath), '/usr/bin', '/bin'].join(':'),
        HOME: home,
        TMPDIR: base,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        OPENA2A_ADVISORIES: 'off',
        OPENA2A_AUTH_FORCE_FILE: '1',
        OPENA2A_ENROLL_TOKEN: FIXTURE_TOKEN,
        HTTPS_PROXY: CLOSED,
        HTTP_PROXY: CLOSED,
        NO_PROXY: '127.0.0.1,localhost,::1',
        NODE_USE_ENV_PROXY: '1',
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => done({ status, stdout: stdout.replace(STRIP_ANSI, ''), stderr: stderr.replace(STRIP_ANSI, '') }));
  });
}

/** The files, relative to the project, a JSON report names anywhere in it. */
function credentialFilesIn(report: string): string[] {
  return ['src/app.js', 'vendor/lib.js'].filter((file) => report.includes(file));
}

async function enrolled(): Promise<void> {
  const run = await cli(['enroll', '--server', serverUrl, '--ci']);
  expect(run.status, run.stdout + run.stderr).toBe(0);
}

/** init, review and protect as JSON: [name, arguments]. */
const COMMANDS: Array<[string, string[]]> = [
  ['init', ['init', '--format', 'json']],
  ['review', ['review', '--skip-hma', '--no-open', '--format', 'json']],
  ['protect', ['protect', '--dry-run', '--format', 'json']],
];

beforeAll(async () => {
  server = createServer(handle);
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((closed) => server.close(() => closed()));
  if (base) rmSync(base, { recursive: true, force: true });
});

beforeEach(() => {
  if (base) rmSync(base, { recursive: true, force: true });
  base = mkdtempSync(join(tmpdir(), 'opena2a-policy-applied-'));
  home = join(base, 'home');
  project = join(base, 'project');
  for (const dir of [join(home, '.opena2a'), join(home, '.secretless-ai'), join(project, 'src'), join(project, 'vendor')]) {
    mkdirSync(dir, { recursive: true });
  }
  // No vault is reachable, and the registry is the stand-in.
  writeFileSync(join(home, '.secretless-ai', 'config.json'), '{"backend":"vault"}\n');
  writeFileSync(join(home, '.opena2a', 'config.json'), `${JSON.stringify({ registry: { url: serverUrl } })}\n`);
  writeFileSync(join(project, 'package.json'), '{"name":"policy-applied","version":"1.0.0"}\n');
  writeFileSync(join(project, 'src', 'app.js'), `const key = "sk-ant-api03-${'Q'.repeat(85)}";\n`);
  writeFileSync(join(project, 'vendor', 'lib.js'), `const key = "sk-ant-api03-${'R'.repeat(85)}";\n`);
  // The repository file says the opposite of the server's policy.
  writeFileSync(join(project, '.opena2a.yaml'), 'version: 1\nscan:\n  exclude: [src]\n');
  Object.assign(standIn, { mode: 'ok', publicKey: null, policyReads: 0, badSignatures: 0 });
});

describe('an enrolled machine runs under the policy its first line names', () => {
  it.each(COMMANDS)('%s: the server policy leaves out vendor, and only src is reported', async (_name, args) => {
    await enrolled();
    const run = await cli(args);
    const lines = run.stderr.split('\n');
    expect(lines[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(lines[1]).toBe('  Credential checks read: ./; leaving out: vendor.');
    expect(credentialFilesIn(run.stdout)).toEqual(['src/app.js']);
    expect(standIn.badSignatures).toBe(0);
  }, 120_000);

  it.each(COMMANDS)('%s: the server has set no policy, and the repository file that leaves out src is applied', async (_name, args) => {
    await enrolled();
    standIn.mode = 'no-policy';
    const run = await cli(args);
    expect(run.stderr).toMatch(/^Policy: repository file, sha256:[0-9a-f]{64}\n {2}Server answer: the organization has set no policy\.\n {2}Credential checks read: \.\/; leaving out: src\.\n/);
    expect(credentialFilesIn(run.stdout)).toEqual(['vendor/lib.js']);
  }, 120_000);

  it.each(COMMANDS)('%s: the server fails after a policy was read, and the cached policy is applied', async (_name, args) => {
    await enrolled();
    standIn.mode = 'error';
    const run = await cli(args);
    expect(run.stderr).toMatch(/^Policy: last policy fetched from \S+ read .* ago \(.*\), version 7, sha256:[0-9a-f]{64}\n/);
    expect(run.stderr).toContain('  Credential checks read: ./; leaving out: vendor.');
    expect(credentialFilesIn(run.stdout)).toEqual(['src/app.js']);
  }, 120_000);

  it.each(COMMANDS)('%s: not enrolled, nothing is announced and both files are reported as before', async (_name, args) => {
    const run = await cli(args);
    expect(run.stderr).not.toContain('Policy:');
    expect(credentialFilesIn(run.stdout)).toEqual(['src/app.js', 'vendor/lib.js']);
    expect(standIn.policyReads).toBe(0);
  }, 120_000);

  it('init counts only the files the policy let it read', async () => {
    const before = JSON.parse((await cli(['init', '--format', 'json'])).stdout) as { credentialFindings: number; credentialFilesScanned: number };
    await enrolled();
    const after = JSON.parse((await cli(['init', '--format', 'json'])).stdout) as { credentialFindings: number; credentialFilesScanned: number };
    expect(before.credentialFindings).toBe(2);
    expect(after.credentialFindings).toBe(1);
    expect(after.credentialFilesScanned).toBe(before.credentialFilesScanned - 1);
  }, 120_000);
});

describe('scanScope', () => {
  const dir = resolve('/work/project');
  const at = (file: string): string => join(dir, file);

  it('is undefined without a policy or without a scan block: the scan reads by its own rules', () => {
    expect(scanScope(null, dir)).toBeUndefined();
    expect(scanScope(undefined, dir)).toBeUndefined();
    expect(scanScope({ version: 1 }, dir)).toBeUndefined();
    expect(describeScanScope({ version: 1 })).toBeNull();
  });

  it('a one-segment exclude leaves out that name at any depth; a longer one leaves out that path', () => {
    const inScope = scanScope({ version: 1, scan: { include: ['./'], exclude: ['vendor', 'packages/legacy/'] } }, dir)!;
    expect(inScope(at('src/app.js'))).toBe(true);
    expect(inScope(at('vendor/lib.js'))).toBe(false);
    expect(inScope(at('packages/a/vendor/lib.js'))).toBe(false);
    expect(inScope(at('packages/legacy/old.js'))).toBe(false);
    expect(inScope(at('other/packages/legacy/old.js'))).toBe(true);
    expect(inScope(at('vendored/lib.js'))).toBe(true);
  });

  it('include limits the scan to the paths it lists, and a file outside the directory is never in scope', () => {
    const inScope = scanScope({ version: 1, scan: { include: ['./src', 'apps/web'], exclude: [] } }, dir)!;
    expect(inScope(at('src/app.js'))).toBe(true);
    expect(inScope(at('apps/web/index.js'))).toBe(true);
    expect(inScope(at('apps/api/index.js'))).toBe(false);
    expect(inScope(at('srcs/app.js'))).toBe(false);
    expect(inScope(resolve(dir, '..', 'elsewhere', 'src', 'app.js'))).toBe(false);
  });

  it('prints a policy entry without its control characters', () => {
    expect(describeScanScope({ version: 1, scan: { include: ['./'], exclude: ['ven\x1b[2Jdor'] } }))
      .toBe('  Credential checks read: ./; leaving out: ven [2Jdor.');
  });
});
