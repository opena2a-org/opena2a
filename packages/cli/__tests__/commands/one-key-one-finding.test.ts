/**
 * One credential gives one finding, in a source line and in an env value of a
 * server of `.mcp.json`, also when a local pattern and a catalog entry both
 * match it with spans of different length.
 *
 * The key of these cases is a project-scoped AI provider key whose body holds
 * `-` and `_` after twenty or more letters and digits: the local pattern takes
 * the whole key, the catalog entry of the same provider stops at the first `-`
 * and takes a shorter leading span. `opena2a protect` replaces the key whole
 * and leaves no result as not replaced.
 *
 * Two DIFFERENT credentials on one line, one a local pattern knows and one
 * only the catalog knows, are still two findings.
 *
 * protect stores what it migrates in secretless-ai's SecretStore and writes
 * under the home directory, so it runs in a throwaway HOME with `security`
 * and `secret-tool` stubs that exit 1 first on PATH and a store that holds
 * what it is given in memory (the same sandbox as protect.test.ts). Every
 * value is put together from parts: no whole value stands in this file.
 */
import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-one-key-home-'));
  const home = path.join(root, 'home');
  const bin = path.join(root, 'bin');
  fs.mkdirSync(home);
  fs.mkdirSync(bin);
  for (const tool of ['security', 'secret-tool']) {
    fs.writeFileSync(path.join(bin, tool), '#!/bin/sh\nexit 1\n');
    fs.chmodSync(path.join(bin, tool), 0o755);
  }
  const keys = ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'PATH'] as const;
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.XDG_CONFIG_HOME = path.join(home, '.config');
  process.env.PATH = `${bin}${path.delimiter}${process.env.PATH ?? ''}`;
  return { root, home, saved };
});

const store = vi.hoisted(() => ({ held: new Map<string, string>() }));
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  class SecretStore {
    async setSecret(name: string, value: string): Promise<void> { store.held.set(name, value); }
  }
  const mod = { ...real, SecretStore };
  return { ...mod, default: mod };
});

import { protect, type ProtectOptions } from '../../src/commands/protect.js';
import { scanMcpCredentials, loadMcpScanCatalog } from '../../src/util/ai-config.js';
import { quickCredentialScan, localFindingHolding, type CredentialMatch } from '../../src/util/credential-patterns.js';

/** The leading span the catalog entry takes: the prefix and 24 letters and digits. */
const KEY_HEAD = ['sk-', 'proj-', 'Qw7Rt2Yp9Lm4', 'Xc6Vb1Nz8Hk3'].join('');
/** The whole key, which only the local pattern takes: the body goes on after `-` and `_`. */
const KEY = [KEY_HEAD, '-', 'Jd5Fg0Sa7Pq2', '_', 'Mw4Eb9Tu6Ri1'].join('');
/** A second key of the same shape. */
const KEY_OTHER = ['sk-', 'proj-', 'Zp3Kd8Vn5Wq1', 'Gh6Ts0Lx2Bm9', '-', 'Ry4Cf7Ju1Eo5', '_', 'Na8Ik3Qb6Wd0'].join('');
/** A value a local pattern knows whole. */
const LOCAL = ['AKIA', 'Q7ZM2XK9', 'RT4WN8PB'].join('');
/** A value of the first local pattern, which the MCP scan takes before any other of an env value. */
const FIRST_LOCAL = ['sk-', 'ant-', 'api03-', 'Hy6Tg3Rf9Ed2Ws5Qa8Zx1Cv4'].join('');
/** A token only the catalog knows, and the same token with a tail the catalog entry does not take. */
const TOKEN = ['gho_', 'R4tY8uIo2pAs6dFg0hJk3lZx7cVb5nMq1wEr'].join('');
const TOKEN_WITH_TAIL = [TOKEN, '-', 'v2'].join('');
/** A different credential, of the payment category: only the catalog knows it. */
const PAYMENT = ['sk_', 'live_', 'aBcdEfGhIjKlMnOpQrStUvWx'].join('');

let project: string;

interface Report {
  totalFound: number;
  migrated: number;
  failed: number;
  skipped: number;
  verificationPassed: boolean;
  results: { credential: { findingId: string; envVar: string; filePath: string }; stored: boolean; replaced: boolean }[];
}

async function runProtect(options: Partial<ProtectOptions> = {}): Promise<{ exitCode: number; report: Report }> {
  const out: string[] = [];
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = ((chunk: unknown) => { out.push(String(chunk)); return true; }) as typeof process.stdout.write;
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    const exitCode = await protect({ targetDir: project, ci: true, format: 'json', skipGit: true, skipSign: true, ...options });
    return { exitCode, report: JSON.parse(out.join('')) as Report };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

function writeSource(line: string): string {
  const file = path.join(project, 'app.js');
  fs.writeFileSync(file, line + '\n');
  return file;
}

/** Writes `.mcp.json` with one server per value, each holding it in its env. */
function writeConfig(...values: string[]): string {
  const file = path.join(project, '.mcp.json');
  const mcpServers = Object.fromEntries(values.map((value, i) => [
    `server${i + 1}`,
    { command: 'node', args: ['server.js'], env: { SERVICE_KEY: value } },
  ]));
  fs.writeFileSync(file, JSON.stringify({ mcpServers }, null, 2) + '\n');
  return file;
}

beforeEach(() => {
  project = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-one-key-'));
  store.held.clear();
});

afterEach(() => {
  fs.rmSync(project, { recursive: true, force: true });
});

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

describe('the key of these cases', () => {
  it('is matched whole by the local pattern and in part by the catalog entry', async () => {
    const { CREDENTIAL_PATTERNS } = await import('../../src/util/credential-patterns.js');
    const { catalog } = await loadMcpScanCatalog();
    const local = CREDENTIAL_PATTERNS.find(p => p.id === 'CRED-002')!;
    const entry = catalog.find(p => p.id === 'openai-proj')!;
    expect(KEY.match(new RegExp(local.pattern.source))?.[0]).toBe(KEY);
    expect(KEY.match(new RegExp(entry.regex.source))?.[0]).toBe(KEY_HEAD);
    expect(KEY_HEAD.length).toBeLessThan(KEY.length);
  });
});

describe('one key with a longer local span and a shorter catalog span, in a source line', () => {
  it('is one finding of the scan init and review use', async () => {
    writeSource(`const client = connect(${JSON.stringify(KEY)});`);
    const found = await quickCredentialScan(project);
    expect(found.map(m => m.value)).toEqual([KEY]);
    expect(found.map(m => m.findingId)).toEqual(['CRED-002']);
  });

  it('is one finding of protect, which replaces it whole and leaves none not replaced', async () => {
    const file = writeSource(`const client = connect(${JSON.stringify(KEY)});`);

    const preview = await runProtect({ dryRun: true });
    expect(preview.report.totalFound).toBe(1);

    const { exitCode, report } = await runProtect();
    expect(report.totalFound).toBe(1);
    expect(report.results.map(r => r.credential.findingId)).toEqual(['CRED-002']);
    expect(report.migrated).toBe(1);
    expect(report.results.filter(r => !r.replaced)).toEqual([]);
    expect(report.failed).toBe(0);
    expect(report.skipped).toBe(0);
    expect(report.verificationPassed).toBe(true);
    expect(exitCode).toBe(0);

    // One name in the store, and it holds the whole key.
    const name = report.results[0].credential.envVar;
    expect([...store.held.entries()]).toEqual([[name, KEY]]);
    // The line refers to that name and holds no part of the key.
    const after = fs.readFileSync(file, 'utf-8');
    expect(after).toBe(`const client = connect(process.env.${name});\n`);
    expect(after).not.toContain(KEY_HEAD);
  });

  it('is one finding also on a second line that holds the same key', async () => {
    const line = `const client = connect(${JSON.stringify(KEY)});`;
    fs.writeFileSync(path.join(project, 'app.js'), `${line}\n// a comment\n${line}\n`);
    const found = await quickCredentialScan(project);
    expect(found.map(m => m.value)).toEqual([KEY]);
    expect((await runProtect({ dryRun: true })).report.totalFound).toBe(1);
  });
});

describe('one key with a longer local span and a shorter catalog span, in .mcp.json', () => {
  it('is one finding of the MCP config scan', async () => {
    writeConfig(KEY);
    const found = scanMcpCredentials(project, await loadMcpScanCatalog());
    expect(found.map(m => m.value)).toEqual([KEY]);
    expect(found.map(m => m.findingId)).toEqual(['CRED-002']);
  });

  it('is one finding of protect, which replaces it whole and leaves none not replaced', async () => {
    const file = writeConfig(KEY);

    const preview = await runProtect({ dryRun: true });
    expect(preview.report.totalFound).toBe(1);

    const { exitCode, report } = await runProtect();
    expect(report.totalFound).toBe(1);
    expect(report.results.map(r => r.credential.findingId)).toEqual(['CRED-002']);
    expect(report.migrated).toBe(1);
    expect(report.results.filter(r => !r.replaced)).toEqual([]);
    expect(report.failed).toBe(0);
    expect(report.skipped).toBe(0);
    expect(report.verificationPassed).toBe(true);
    expect(exitCode).toBe(0);

    const name = report.results[0].credential.envVar;
    expect([...store.held.entries()]).toEqual([[name, KEY]]);
    // The env of the server names the variable and holds no part of the key.
    const after = fs.readFileSync(file, 'utf-8');
    expect(JSON.parse(after).mcpServers.server1.env.SERVICE_KEY).toBe('${' + name + '}');
    expect(after).not.toContain(KEY_HEAD);
  });

  it('is one finding also when a second server holds the same key', async () => {
    writeConfig(KEY, KEY);
    const found = scanMcpCredentials(project, await loadMcpScanCatalog());
    expect(found.map(m => m.value)).toEqual([KEY]);
  });

  it('is still reported, in part, when the one local match of its env value is another key', async () => {
    // The MCP scan takes one local match per env value, of the first pattern
    // that has one: the other key. No local finding holds this key, so the
    // catalog match is not dropped and the key is not lost.
    writeConfig(`${FIRST_LOCAL} ${KEY}`);
    const found = scanMcpCredentials(project, await loadMcpScanCatalog());
    expect(found.map(m => [m.findingId, m.value])).toEqual([
      ['CRED-001', FIRST_LOCAL],
      ['CRED-CAT-openai-proj', KEY_HEAD],
    ]);
  });

  it('two such keys in two servers are two findings', async () => {
    writeConfig(KEY, KEY_OTHER);
    const found = scanMcpCredentials(project, await loadMcpScanCatalog());
    expect(found.map(m => m.value)).toEqual([KEY, KEY_OTHER]);
  });
});

describe('a token that is a part of the value a generic assignment holds', () => {
  it('is one finding, with the severity of the catalog entry and not the lower local one', async () => {
    writeSource(`const api_key = ${JSON.stringify(TOKEN_WITH_TAIL)};`);
    const found = await quickCredentialScan(project);
    expect(found.map(m => [m.findingId, m.value, m.severity])).toEqual([['CRED-004', TOKEN_WITH_TAIL, 'high']]);
  });

  it('is replaced whole by protect, which leaves none not replaced', async () => {
    const file = writeSource(`const api_key = ${JSON.stringify(TOKEN_WITH_TAIL)};`);
    const { report } = await runProtect();
    expect(report.totalFound).toBe(1);
    expect(report.migrated).toBe(1);
    expect(report.results.filter(r => !r.replaced)).toEqual([]);
    expect(report.verificationPassed).toBe(true);
    const name = report.results[0].credential.envVar;
    expect([...store.held.entries()]).toEqual([[name, TOKEN_WITH_TAIL]]);
    expect(fs.readFileSync(file, 'utf-8')).toBe(`const api_key = process.env.${name};\n`);
  });

  it('is its own finding on a line where no local pattern takes the value', async () => {
    // No name a local pattern knows stands before the value: only the catalog matches.
    writeSource(`const handle = ${JSON.stringify(TOKEN_WITH_TAIL)};`);
    const found = await quickCredentialScan(project);
    expect(found.map(m => [m.findingId, m.value])).toEqual([['CRED-CAT-github-oauth', TOKEN]]);
  });
});

describe('the rule: a local finding holds a catalog value that is a part of its value', () => {
  const file = '/x/app.js';
  const finding = (findingId: string, value: string, filePath = file): CredentialMatch =>
    ({ value, filePath, line: 1, findingId, envVar: 'NAME', severity: 'critical', title: 'A key' });

  it('holds it when a local pattern takes that value from the line', () => {
    const held = finding('CRED-002', KEY);
    expect(localFindingHolding(KEY_HEAD, `connect("${KEY}")`, file, [held])).toBe(held);
  });

  it('holds nothing when the line has no local match of the finding\'s value', () => {
    // The finding is of another line; this line holds the shorter value alone.
    expect(localFindingHolding(KEY_HEAD, `connect("${KEY_HEAD}")`, file, [finding('CRED-002', KEY)])).toBeUndefined();
  });

  it('holds nothing when the local match of the line is no finding', () => {
    // The local pass dropped it (a published example, an env-var reference).
    expect(localFindingHolding(KEY_HEAD, `connect("${KEY}")`, file, [])).toBeUndefined();
  });

  it('holds nothing across files, and a catalog finding holds nothing', () => {
    const line = `connect("${KEY}")`;
    expect(localFindingHolding(KEY_HEAD, line, file, [finding('CRED-002', KEY, '/x/other.js')])).toBeUndefined();
    expect(localFindingHolding(KEY_HEAD, line, file, [finding('CRED-CAT-openai-proj', KEY)])).toBeUndefined();
  });

  it('holds nothing for a value that is no part of the finding\'s value', () => {
    const line = `connect("${KEY}", "${PAYMENT}")`;
    expect(localFindingHolding(PAYMENT, line, file, [finding('CRED-002', KEY)])).toBeUndefined();
  });
});

describe('two different credentials on one line, one local and one only the catalog knows', () => {
  it.each([
    ['a key a local pattern takes whole', LOCAL, 'DRIFT-002'],
    ['the key the catalog takes in part', KEY, 'CRED-002'],
  ])('%s and a catalog-only value: both are reported in a source line', async (_kind, local, findingId) => {
    writeSource(`const clients = connect(${JSON.stringify(local)}, ${JSON.stringify(PAYMENT)});`);
    const found = await quickCredentialScan(project);
    expect(found.map(m => [m.findingId, m.value])).toEqual([
      [findingId, local],
      ['CRED-CAT-stripe', PAYMENT],
    ]);
    expect(found.every(m => m.line === 1)).toBe(true);

    const { report } = await runProtect({ dryRun: true });
    expect(report.totalFound).toBe(2);
    expect(report.results.map(r => r.credential.findingId)).toEqual([findingId, 'CRED-CAT-stripe']);
  });

  it.each([
    ['a key a local pattern takes whole', LOCAL, 'DRIFT-002'],
    ['the key the catalog takes in part', KEY, 'CRED-002'],
  ])('%s and a catalog-only value: both are reported in one env value', async (_kind, local, findingId) => {
    writeConfig(`${local} ${PAYMENT}`);
    const found = scanMcpCredentials(project, await loadMcpScanCatalog());
    expect(found.map(m => [m.findingId, m.value])).toEqual([
      [findingId, local],
      ['CRED-CAT-stripe', PAYMENT],
    ]);
  });
});
