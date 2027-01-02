/**
 * `opena2a protect` run a second time on a project it already migrated: a
 * value of a kind the first run stored gets the next free name of its base,
 * and the first run's name keeps the first run's value.
 *
 * protect named each match from the matches of its own run, so the second run
 * gave a new value the name the first run had given, and the store then held
 * the new value under it: the reference the first run wrote read the wrong
 * value and the first value was gone.
 *
 * The sandbox is the one of mcp-config-catalog-protect.test.ts: a throwaway
 * HOME, `security` and `secret-tool` stubs that exit 1 first on PATH, and a
 * store that holds what it is given in memory. protect asks the store for no
 * name: secretless-ai lists its names by reading every value it holds, and no
 * value is read to learn a name. The stand-in counts every read asked of it,
 * and the names in use come from the project's files alone.
 * Every value is put together from parts: no whole value stands in this file.
 */
import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-second-run-home-'));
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

const store = vi.hoisted(() => ({ held: new Map<string, string>(), reads: [] as string[] }));
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  class SecretStore {
    async setSecret(name: string, value: string): Promise<void> { store.held.set(name, value); }
    // What the real store reads values for. protect calls none of them.
    async getSecret(name: string): Promise<string | undefined> { store.reads.push('getSecret'); return store.held.get(name); }
    async listSecrets(): Promise<string[]> { store.reads.push('listSecrets'); return [...store.held.keys()].sort(); }
    async loadSecrets(): Promise<Record<string, string>> { store.reads.push('loadSecrets'); return Object.fromEntries(store.held); }
  }
  const mod = { ...real, SecretStore };
  return { ...mod, default: mod };
});

import { protect, type ProtectOptions } from '../../src/commands/protect.js';

/** A value the local AWS pattern knows, and two more of the same kind. */
const LOCAL = ['AKIA', 'Q7ZM2XK9', 'RT4WN8PB'].join('');
const LOCAL_OTHER = ['AKIA', 'M3HV6TD2', 'YK8PC5JW'].join('');
const LOCAL_THIRD = ['AKIA', 'D5WK9RB3', 'HN2XT7FC'].join('');
/** Payment category: only the catalog knows it. Two values of the kind. */
const PAYMENT = ['sk_', 'live_', 'aBcdEfGhIjKlMnOpQrStUvWx'].join('');
const PAYMENT_OTHER = ['sk_', 'live_', 'zYxwVuTsRqPoNmLkJiHgFeDc'].join('');

const KINDS: [string, string, string][] = [
  ['a local pattern knows', LOCAL, LOCAL_OTHER],
  ['only the catalog knows', PAYMENT, PAYMENT_OTHER],
];

interface Report {
  totalFound: number;
  migrated: number;
  results: { credential: { envVar: string; filePath: string }; stored: boolean; replaced: boolean }[];
}

let project: string;

async function captured(fn: () => Promise<number>): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = ((chunk: unknown) => { out.push(String(chunk)); return true; }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => { err.push(String(chunk)); return true; }) as typeof process.stderr.write;
  try {
    const exitCode = await fn();
    return { exitCode, stdout: out.join(''), stderr: err.join('') };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

/** Runs protect on the project; returns its report and everything it wrote to the two streams. */
async function runProtect(options: Partial<ProtectOptions> = {}): Promise<{ report: Report; printed: string }> {
  const run = await captured(() =>
    protect({ targetDir: project, ci: true, format: 'json', skipGit: true, skipSign: true, ...options }));
  return { report: JSON.parse(run.stdout) as Report, printed: run.stdout + run.stderr };
}

const inProject = (name: string): string => path.join(project, name);
const read = (name: string): string => fs.readFileSync(inProject(name), 'utf-8');

function writeSource(name: string, value: string): void {
  fs.writeFileSync(inProject(name), `const client = connect(${JSON.stringify(value)});\n`);
}

/** Writes `.mcp.json` with one server, `pay`, whose env holds `value`. */
function writeConfig(value: string): void {
  fs.writeFileSync(inProject('.mcp.json'), JSON.stringify({
    mcpServers: { pay: { command: 'node', args: ['server.js'], env: { SERVICE_KEY: value } } },
  }, null, 2) + '\n');
}

const configReference = (): string => JSON.parse(read('.mcp.json')).mcpServers.pay.env.SERVICE_KEY;

/** The name the report gives the one match of `file`. */
function nameIn(report: Report, file: string): string {
  const real = fs.realpathSync(inProject(file));
  const hits = report.results.filter(r => fs.realpathSync(r.credential.filePath) === real);
  expect(hits.length).toBe(1);
  return hits[0].credential.envVar;
}

/** The first run: one value in `app.js`. Returns the name it was stored under. */
async function firstRunOnSource(value: string): Promise<string> {
  writeSource('app.js', value);
  const { report } = await runProtect();
  expect(report.migrated).toBe(1);
  const name = nameIn(report, 'app.js');
  expect([...store.held.entries()]).toEqual([[name, value]]);
  expect(read('app.js')).toBe(`const client = connect(process.env.${name});\n`);
  return name;
}

beforeEach(() => {
  project = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-second-run-'));
  store.held.clear();
  store.reads.length = 0;
});

afterEach(() => {
  // No run, dry or real, read the store: a name is never learned from a value.
  expect(store.reads).toEqual([]);
  fs.rmSync(project, { recursive: true, force: true });
});

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

describe('a second protect run that finds a new value of a kind the first run stored', () => {
  it.each(KINDS)('a kind %s, new value in another source file: both values are held, each under its own name', async (_kind, first, second) => {
    const firstName = await firstRunOnSource(first);

    writeSource('worker.js', second);
    const { report, printed } = await runProtect();
    expect(report.totalFound).toBe(1);
    expect(report.migrated).toBe(1);
    const secondName = nameIn(report, 'worker.js');

    // The new value has the next free name of the base, and replaced nothing.
    expect(secondName).toBe(`${firstName}_2`);
    expect([...store.held.entries()].sort()).toEqual([[firstName, first], [secondName, second]]);

    // The first run's reference still names the first value's name; the new one names the new.
    expect(read('app.js')).toBe(`const client = connect(process.env.${firstName});\n`);
    expect(read('worker.js')).toBe(`const client = connect(process.env.${secondName});\n`);
    expect(read('.env.example').split('\n').filter(Boolean)).toEqual([`${firstName}=`, `${secondName}=`]);

    // No value is printed.
    for (const value of [first, second]) expect(printed).not.toContain(value);
  });

  it.each(KINDS)('a kind %s, new value in an MCP config: both values are held, each under its own name', async (_kind, first, second) => {
    const firstName = await firstRunOnSource(first);

    writeConfig(second);
    const { report, printed } = await runProtect();
    expect(report.totalFound).toBe(1);
    expect(report.migrated).toBe(1);
    const secondName = nameIn(report, '.mcp.json');

    expect(secondName).toBe(`${firstName}_2`);
    expect([...store.held.entries()].sort()).toEqual([[firstName, first], [secondName, second]]);

    expect(read('app.js')).toBe(`const client = connect(process.env.${firstName});\n`);
    expect(configReference()).toBe('${' + secondName + '}');

    for (const value of [first, second]) expect(printed).not.toContain(value);
  });

  it('a third run numbers after the two before it', async () => {
    const firstName = await firstRunOnSource(LOCAL);
    writeConfig(LOCAL_OTHER);
    await runProtect();

    writeSource('worker.js', LOCAL_THIRD);
    const { report } = await runProtect();
    expect(nameIn(report, 'worker.js')).toBe(`${firstName}_3`);
    expect([...store.held.entries()].sort()).toEqual([
      [firstName, LOCAL],
      [`${firstName}_2`, LOCAL_OTHER],
      [`${firstName}_3`, LOCAL_THIRD],
    ]);
    expect(read('app.js')).toBe(`const client = connect(process.env.${firstName});\n`);
    expect(configReference()).toBe('${' + firstName + '_2}');
  });

  it('two new values, in a source file and in an MCP config, are numbered one after the other', async () => {
    const firstName = await firstRunOnSource(LOCAL);

    writeSource('worker.js', LOCAL_OTHER);
    writeConfig(LOCAL_THIRD);
    const { report } = await runProtect();
    expect(report.migrated).toBe(2);
    expect(nameIn(report, 'worker.js')).toBe(`${firstName}_2`);
    expect(nameIn(report, '.mcp.json')).toBe(`${firstName}_3`);
    expect([...store.held.entries()].sort()).toEqual([
      [firstName, LOCAL],
      [`${firstName}_2`, LOCAL_OTHER],
      [`${firstName}_3`, LOCAL_THIRD],
    ]);
  });
});

describe('where a name in use is read from', () => {
  it('the reference the first run wrote into a source file, with no .env.example', async () => {
    const firstName = await firstRunOnSource(LOCAL);
    fs.rmSync(inProject('.env.example'));

    writeSource('worker.js', LOCAL_OTHER);
    const { report } = await runProtect();
    expect(nameIn(report, 'worker.js')).toBe(`${firstName}_2`);
    expect(store.held.get(firstName)).toBe(LOCAL);
  });

  it('the reference the first run wrote into an MCP config, with no .env.example', async () => {
    writeConfig(LOCAL);
    const first = await runProtect();
    const firstName = nameIn(first.report, '.mcp.json');
    expect(configReference()).toBe('${' + firstName + '}');
    fs.rmSync(inProject('.env.example'));

    writeSource('worker.js', LOCAL_OTHER);
    const { report } = await runProtect();
    expect(nameIn(report, 'worker.js')).toBe(`${firstName}_2`);
    expect([...store.held.entries()].sort()).toEqual([[firstName, LOCAL], [`${firstName}_2`, LOCAL_OTHER]]);
    expect(configReference()).toBe('${' + firstName + '}');
  });

  it('.env.example, with no reference left in the files', async () => {
    const firstName = await firstRunOnSource(LOCAL);
    fs.rmSync(inProject('app.js'));

    writeSource('worker.js', LOCAL_OTHER);
    const { report } = await runProtect();
    expect(nameIn(report, 'worker.js')).toBe(`${firstName}_2`);
    expect(store.held.get(firstName)).toBe(LOCAL);
  });

  it('a project no run has named anything in gives the base itself', async () => {
    writeSource('app.js', LOCAL);
    writeSource('worker.js', LOCAL_OTHER);
    const { report } = await runProtect();
    const names = [nameIn(report, 'app.js'), nameIn(report, 'worker.js')];
    expect(names[1]).toBe(`${names[0]}_2`);
    expect(names[0]).not.toMatch(/_\d+$/);
  });
});

describe('a dry run after a first run', () => {
  it('gives the names the real run after it gives, and stores nothing', async () => {
    const firstName = await firstRunOnSource(LOCAL);
    writeSource('worker.js', LOCAL_OTHER);
    writeConfig(LOCAL_THIRD);

    const preview = await runProtect({ dryRun: true });
    const previewNames = [nameIn(preview.report, 'worker.js'), nameIn(preview.report, '.mcp.json')];
    expect(previewNames).toEqual([`${firstName}_2`, `${firstName}_3`]);
    expect([...store.held.entries()]).toEqual([[firstName, LOCAL]]);

    const real = await runProtect();
    expect([nameIn(real.report, 'worker.js'), nameIn(real.report, '.mcp.json')]).toEqual(previewNames);
  });
});
