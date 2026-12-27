/**
 * Every route that starts a command that reads scan policy runs it under the
 * organization's policy on an enrolled machine.
 *
 * init, review and protect are started from two places:
 *
 *   index.ts    the subcommand typed in full (`opena2a protect`). Its
 *               pre-action step resolves the policy and hands it over;
 *               __tests__/commands/enroll-policy-applied.test.ts runs the
 *               built CLI that way.
 *   router.ts   dispatchCommand(), which index.ts calls with the command
 *               guided mode returned, with the command a quoted phrase
 *               matched (`opena2a "migrate my credentials"`), and with the
 *               command an unquoted phrase matched (`opena2a assess my
 *               project`). It hands protect and init no policy.
 *
 * The second place used to run protect and init exactly as on a machine that
 * is not enrolled: no source line, no word to a suspended machine, and
 * protect rewrote files the policy leaves out. These cases start the commands
 * as index.ts does on those three routes (the command string split on spaces,
 * handed to dispatchCommand), with the strings the wizard and the intent map
 * produce, on a machine enrolled with a local stand-in for the AIM server
 * (the contract in docs/enrollment.md). Guided mode and the confirmation of a
 * matched phrase need a terminal, so the cases enter at dispatchCommand.
 *
 * The project has one credential in `src/` and one in `vendor/`; the server's
 * policy leaves out `vendor`. The enrolment token and both credentials are
 * fixtures.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

const FIXTURE_TOKEN = 'fixture-enrolment-token-not-a-secret';

/**
 * A throwaway HOME, with `security` and `secret-tool` stubs that exit 1 first
 * on PATH, set before any module that reads the home directory is loaded: no
 * case reaches the developer's keychain, vault, ~/.opena2a or ~/.secretless-ai.
 */
const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-enroll-routes-'));
  const home = path.join(root, 'home');
  const bin = path.join(root, 'bin');
  fs.mkdirSync(home);
  fs.mkdirSync(bin);
  for (const tool of ['security', 'secret-tool']) {
    fs.writeFileSync(path.join(bin, tool), '#!/bin/sh\nexit 1\n');
    fs.chmodSync(path.join(bin, tool), 0o755);
  }
  const set: Record<string, string | undefined> = {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
    OPENA2A_HOME: undefined,
    OPENA2A_AUTH_FORCE_FILE: '1',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_ADVISORIES: 'off',
    OPENA2A_ENROLL_TOKEN: 'fixture-enrolment-token-not-a-secret',
    NO_COLOR: '1',
  };
  const saved = Object.fromEntries(Object.keys(set).map((k) => [k, process.env[k]]));
  for (const [key, value] of Object.entries(set)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  return { root, home, saved };
});

// The store accepts every secret in memory: with the keychain tools stubbed
// the real one refuses each write, and protect would then migrate nothing.
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  class SecretStore {
    async setSecret(): Promise<void> { /* held in memory */ }
  }
  const mod = { ...real, SecretStore };
  return { ...mod, default: mod };
});

const { dispatchCommand } = await import('../../src/router.js');
const { enroll, POLICY_EXIT_CODE } = await import('../../src/commands/enroll.js');
const { init } = await import('../../src/commands/init.js');
const { review } = await import('../../src/commands/review.js');
const { protect } = await import('../../src/commands/protect.js');
const { matchIntent } = await import('../../src/natural/index.js');

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf-8').digest('hex');
const SERVER_POLICY = JSON.stringify({ version: 1, scan: { exclude: ['vendor'] } });
const SRC_KEY = `sk-ant-api03-${'Q'.repeat(85)}`;
const VENDOR_KEY = `sk-ant-api03-${'R'.repeat(85)}`;
const VENDOR_SOURCE = `const key = "${VENDOR_KEY}";\n`;
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

const standIn = { mode: 'ok' as 'ok' | 'suspended' | 'removed', policyReads: 0 };

function answer(res: ServerResponse, status: number, body?: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(body === undefined ? undefined : JSON.stringify(body));
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  req.resume();
  req.on('end', () => {
    if (req.method === 'POST' && req.url === '/api/v1/machines/enroll') {
      if (req.headers.authorization !== `Bearer ${FIXTURE_TOKEN}`) return answer(res, 401, { error: 'invalid_token' });
      return answer(res, 201, { machineId: 'machine-0001', organizationId: 'org-42', organizationName: 'Example Org' });
    }
    if (req.method === 'GET' && req.url === '/api/v1/machines/machine-0001/policy') {
      standIn.policyReads += 1;
      if (standIn.mode === 'suspended') return answer(res, 403, { error: 'machine_suspended', reason: 'laptop reported lost' });
      if (standIn.mode === 'removed') return answer(res, 410, { error: 'machine_removed', reason: 'left the organization' });
      return answer(res, 200, { version: '7', sha256: sha256(SERVER_POLICY), body: SERVER_POLICY });
    }
    answer(res, 404, { error: 'not_found' });
  });
}

let server: Server;
let serverUrl: string;
let project: string;

interface Captured { code: number; out: string; err: string; lines: string[] }

/** Runs `fn` and collects what it prints, the two streams apart and, in `lines`, in the order printed. */
async function captured(fn: () => Promise<number>): Promise<Captured> {
  let out = '';
  let err = '';
  let all = '';
  const toOut = (text: string): void => { out += text; all += text; };
  const toErr = (text: string): void => { err += text; all += text; };
  const spies = [
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => { toOut(String(chunk)); return true; }),
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => { toErr(String(chunk)); return true; }),
    vi.spyOn(console, 'log').mockImplementation((...args) => toOut(`${args.join(' ')}\n`)),
    vi.spyOn(console, 'error').mockImplementation((...args) => toErr(`${args.join(' ')}\n`)),
  ];
  try {
    const code = await fn();
    const clean = (text: string): string => text.replace(STRIP_ANSI, '');
    return { code, out: clean(out), err: clean(err), lines: clean(all).split('\n').filter((line) => line.trim() !== '') };
  } finally {
    for (const spy of spies) spy.mockRestore();
  }
}

/**
 * Starts `command` as index.ts does for guided mode and for a matched phrase:
 * `opena2a ` taken off, the rest split on spaces, handed to dispatchCommand.
 * `globals` stands for `program.opts()`, which on those routes holds the
 * defaults (no argument has been parsed).
 */
function startedAs(command: string, globals: Record<string, unknown> = { format: 'text' }): Promise<Captured> {
  const parts = command.replace('opena2a ', '').split(' ');
  return captured(() => dispatchCommand(parts[0], parts.slice(1), globals));
}

async function enrolled(): Promise<void> {
  const run = await captured(() => enroll({ server: serverUrl, ci: true }));
  expect(run.code, run.out + run.err).toBe(0);
  expect(run.out).toContain(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
}

/** The project's credential files a report names. */
function credentialFilesIn(report: string): string[] {
  return ['src/app.js', 'vendor/lib.js'].filter((file) => report.includes(file));
}

const read = (file: string): string => fs.readFileSync(path.join(project, file), 'utf-8');

// What each route hands dispatchCommand: the wizard's entry, and the commands
// the intent map gives a quoted phrase and an unquoted one.
const GUIDED_PROTECT = 'opena2a protect';
const PHRASE_PROTECT = matchIntent('migrate my credentials to the vault')!.command;
const PHRASE_PREVIEW = matchIntent('check for key drift')!.command;
const PHRASE_INIT = matchIntent('assess my project')!.command;

beforeAll(async () => {
  server = createServer(handle);
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((closed) => server.close(() => closed()));
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

beforeEach(() => {
  fs.rmSync(path.join(sandbox.home, '.opena2a'), { recursive: true, force: true });
  project = fs.mkdtempSync(path.join(sandbox.root, 'project-'));
  fs.mkdirSync(path.join(project, 'src'));
  fs.mkdirSync(path.join(project, 'vendor'));
  fs.writeFileSync(path.join(project, 'package.json'), '{"name":"enroll-routes","version":"1.0.0"}\n');
  fs.writeFileSync(path.join(project, 'src', 'app.js'), `const key = "${SRC_KEY}";\n`);
  fs.writeFileSync(path.join(project, 'vendor', 'lib.js'), VENDOR_SOURCE);
  Object.assign(standIn, { mode: 'ok', policyReads: 0 });
  // The routes start a command in the directory the person is in.
  vi.spyOn(process, 'cwd').mockReturnValue(project);
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(project, { recursive: true, force: true });
});

describe('the strings the routes hand dispatchCommand', () => {
  it('are protect and init commands', () => {
    expect(PHRASE_PROTECT).toBe('opena2a protect');
    expect(PHRASE_PREVIEW).toBe('opena2a protect . --dry-run');
    expect(PHRASE_INIT).toBe('opena2a init');
  });

  it('review is not started by dispatchCommand: it has no route but the subcommand', async () => {
    const run = await startedAs('opena2a review');
    expect(run.code).toBe(1);
    expect(run.err).toContain('Unknown command: review');
  });
});

describe('protect and init from guided mode or a matched phrase, on an enrolled machine', () => {
  it.each([
    ['guided mode', GUIDED_PROTECT],
    ['a matched phrase', PHRASE_PROTECT],
  ])('protect from %s: the source line comes first, and the run is held to the policy', async (_route, command) => {
    await enrolled();
    const run = await startedAs(`${command} ${project} --dry-run`);
    expect(run.lines[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(run.lines[1]).toBe('  Credential checks read: ./; leaving out: vendor.');
    expect(run.out + run.err).toContain('Found 1 credential');
    expect(credentialFilesIn(run.out + run.err)).toEqual(['src/app.js']);
    expect(standIn.policyReads).toBe(2);
  }, 60_000);

  it('protect from the key-drift phrase (`protect . --dry-run`) reports only what the policy lets it read', async () => {
    await enrolled();
    const run = await startedAs(PHRASE_PREVIEW, { format: 'json' });
    // Under JSON the lines go to standard error, and standard output is the report.
    expect(run.err.split('\n')[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(JSON.parse(run.out).totalFound).toBe(1);
    expect(credentialFilesIn(run.out)).toEqual(['src/app.js']);
  }, 60_000);

  it('protect migrates the credential in src and leaves the file the policy excludes as it was', async () => {
    await enrolled();
    const run = await startedAs(`${GUIDED_PROTECT} ${project} --ci`);
    expect(run.lines[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(run.lines[1]).toBe('  Credential checks read: ./; leaving out: vendor.');
    expect(read('src/app.js')).not.toContain(SRC_KEY);
    expect(read('vendor/lib.js')).toBe(VENDOR_SOURCE);
    expect(run.out + run.err).not.toContain('vendor/lib.js');
  }, 60_000);

  it('protect on a machine that is not enrolled migrates both, as before, and asks no server', async () => {
    const run = await startedAs(`${GUIDED_PROTECT} ${project} --ci`);
    expect(run.out + run.err).not.toContain('Policy:');
    expect(read('src/app.js')).not.toContain(SRC_KEY);
    expect(read('vendor/lib.js')).not.toContain(VENDOR_KEY);
    expect(standIn.policyReads).toBe(0);
  }, 60_000);

  it('init from a matched phrase: the source line comes first, and only src is reported', async () => {
    await enrolled();
    const text = await startedAs(PHRASE_INIT);
    expect(text.lines[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(text.lines[1]).toBe('  Credential checks read: ./; leaving out: vendor.');

    const json = await startedAs(PHRASE_INIT, { format: 'json' });
    expect(json.err.split('\n')[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(JSON.parse(json.out).credentialFindings).toBe(1);
    expect(credentialFilesIn(json.out)).toEqual(['src/app.js']);
  }, 60_000);

  it('init on a machine that is not enrolled reports both, as before, and asks no server', async () => {
    const json = await startedAs(PHRASE_INIT, { format: 'json' });
    expect(json.out + json.err).not.toContain('Policy:');
    expect(JSON.parse(json.out).credentialFindings).toBe(2);
    expect(standIn.policyReads).toBe(0);
  }, 60_000);
});

describe('a suspended or removed machine on those routes', () => {
  const SUSPENDED = '  Server answer: the server says this machine is suspended: laptop reported lost.';

  it('protect is told so with the reason, and still leaves the excluded file alone under the last policy fetched', async () => {
    await enrolled();
    standIn.mode = 'suspended';
    const run = await startedAs(`${GUIDED_PROTECT} ${project} --dry-run`);
    expect(run.lines[0]).toMatch(new RegExp(`^Policy: last policy fetched from ${serverUrl}, read .* ago \\(.*\\), version 7, sha256:${sha256(SERVER_POLICY)}$`));
    expect(run.lines[1]).toBe(SUSPENDED);
    expect(credentialFilesIn(run.out + run.err)).toEqual(['src/app.js']);
  }, 60_000);

  it('a removed machine is told so with the reason as well', async () => {
    await enrolled();
    standIn.mode = 'removed';
    const run = await startedAs(`${PHRASE_PROTECT} ${project} --dry-run`);
    expect(run.lines[1]).toBe('  Server answer: the server says this machine is removed: left the organization.');
    expect(credentialFilesIn(run.out + run.err)).toEqual(['src/app.js']);
  }, 60_000);

  it('protect with --ci stops with the policy exit status before it changes a file', async () => {
    await enrolled();
    standIn.mode = 'suspended';
    const run = await startedAs(`${GUIDED_PROTECT} ${project} --ci`);
    expect(run.code).toBe(POLICY_EXIT_CODE);
    expect(run.lines[1]).toBe(SUSPENDED);
    expect(run.err).toContain(`This machine is suspended at ${serverUrl}: laptop reported lost. Stopping, because --ci was given.`);
    expect(read('src/app.js')).toContain(SRC_KEY);
    expect(read('vendor/lib.js')).toBe(VENDOR_SOURCE);
  }, 60_000);

  it('init is told so with the reason, and in CI mode stops with the policy exit status', async () => {
    await enrolled();
    standIn.mode = 'suspended';
    const told = await startedAs(PHRASE_INIT);
    expect(told.lines[1]).toBe(SUSPENDED);

    const stopped = await startedAs(PHRASE_INIT, { format: 'text', ci: true });
    expect(stopped.code).toBe(POLICY_EXIT_CODE);
    expect(stopped.err).toContain(`This machine is suspended at ${serverUrl}: laptop reported lost. Stopping, because --ci was given.`);
    // Nothing of the assessment was printed.
    expect(stopped.out + stopped.err).not.toContain('src/app.js');
  }, 60_000);
});

describe('a command handed no policy resolves it itself, whoever calls it', () => {
  it.each([
    ['init', () => init({ targetDir: project, format: 'json' })],
    ['review', () => review({ targetDir: project, format: 'json', skipHma: true, autoOpen: false, advisories: false })],
    ['protect', () => protect({ targetDir: project, format: 'json', dryRun: true })],
  ] as Array<[string, () => Promise<number>]>)('%s', async (_name, call) => {
    await enrolled();
    const run = await captured(call);
    expect(run.err.split('\n')[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(credentialFilesIn(run.out)).toEqual(['src/app.js']);
  }, 120_000);

  it.each([
    ['init', () => init({ targetDir: project, format: 'json', ci: true })],
    ['review', () => review({ targetDir: project, format: 'json', skipHma: true, autoOpen: false, advisories: false, ci: true })],
    ['protect', () => protect({ targetDir: project, format: 'json', ci: true })],
  ] as Array<[string, () => Promise<number>]>)('%s on a suspended machine with ci stops before it runs', async (_name, call) => {
    await enrolled();
    standIn.mode = 'suspended';
    const run = await captured(call);
    expect(run.code).toBe(POLICY_EXIT_CODE);
    expect(run.out).toBe('');
    expect(read('src/app.js')).toContain(SRC_KEY);
  }, 120_000);

  it('a command handed the policy its caller resolved prints no second source line and asks no server', async () => {
    const run = await captured(() => protect({ targetDir: project, format: 'json', dryRun: true, policy: { version: 1, scan: { include: ['./'], exclude: ['vendor'] } } }));
    expect(run.out + run.err).not.toContain('Policy:');
    expect(credentialFilesIn(run.out)).toEqual(['src/app.js']);
    expect(standIn.policyReads).toBe(0);
  }, 60_000);
});

describe('the list of routes is whole', () => {
  it('only index.ts and router.ts start init, review or protect', () => {
    const src = path.resolve(__dirname, '..', '..', 'src');
    const starts = /import\(\s*['"]\.\/commands\/(?:init|review|protect)\.js['"]\s*\)|import\s*\{[^}]*\b(?:init|review|protect)\b[^}]*\}\s*from\s*['"](?:\.\.?\/)+(?:commands\/)?(?:init|review|protect)\.js['"]/;
    const starters: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.ts') && starts.test(fs.readFileSync(full, 'utf-8'))) starters.push(path.relative(src, full));
      }
    };
    walk(src);
    expect(starters.sort()).toEqual(['index.ts', 'router.ts']);
  });
});
