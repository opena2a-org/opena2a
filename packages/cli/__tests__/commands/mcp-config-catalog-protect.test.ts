/**
 * `opena2a protect` on a value only the credential catalog knows, in the env
 * of a server of `.mcp.json`: the config is rewritten as it is for a value a
 * local pattern knows, and the `MCP credentials` check of protect's score is
 * the one `opena2a init` gives the same project. A value in a source file and
 * a different value of the same kind in `.mcp.json` are stored under two
 * names, and the score after a migration is taken with the catalog too.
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-mcp-catalog-protect-home-'));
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

// The real checks, kept so a case can read what protect scored with.
vi.mock('../../src/util/hygiene.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/hygiene.js')>();
  return { ...actual, runScoringChecks: vi.fn(actual.runScoringChecks) };
});

import { protect, type ProtectOptions } from '../../src/commands/protect.js';
import { init } from '../../src/commands/init.js';
import { runScoringChecks } from '../../src/util/hygiene.js';

/** Payment category: only the catalog knows it. */
const PAYMENT = ['sk_', 'live_', 'aBcdEfGhIjKlMnOpQrStUvWx'].join('');
/** A value the local AWS pattern knows. */
const LOCAL = ['AKIA', 'Q7ZM2XK9', 'RT4WN8PB'].join('');
/** A different value of each of the two kinds. */
const PAYMENT_OTHER = ['sk_', 'live_', 'zYxwVuTsRqPoNmLkJiHgFeDc'].join('');
const LOCAL_OTHER = ['AKIA', 'M3HV6TD2', 'YK8PC5JW'].join('');
/** A third payment value. */
const PAYMENT_THIRD = ['sk_', 'live_', 'QwErTyUiOpAsDfGhJkLzXcVb'].join('');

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

function runProtect(options: Partial<ProtectOptions>) {
  return captured(() => protect({ targetDir: project, ci: true, format: 'json', skipGit: true, skipSign: true, ...options }));
}

/** Writes `.mcp.json` with one server, `pay`, whose env holds `value`; returns the content. */
function writeConfig(value: string): string {
  const content = JSON.stringify({
    mcpServers: { pay: { command: 'node', args: ['server.js'], env: { SERVICE_KEY: value } } },
  }, null, 2) + '\n';
  fs.writeFileSync(path.join(project, '.mcp.json'), content);
  return content;
}

beforeEach(() => {
  project = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-mcp-catalog-protect-'));
  store.held.clear();
  vi.mocked(runScoringChecks).mockClear();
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

describe('protect on a catalog-only value in .mcp.json', () => {
  /** Runs protect for real on a config holding `value`; returns what it left and reported. */
  async function migrate(value: string) {
    const before = writeConfig(value);
    const { stdout } = await runProtect({});
    const report = JSON.parse(stdout) as {
      totalFound: number;
      migrated: number;
      results: { credential: { findingId: string; envVar: string }; replacement?: string }[];
    };
    const after = fs.readFileSync(path.join(project, '.mcp.json'), 'utf-8');
    return { before, after, report };
  }

  it('rewrites the config as it does for a value a local pattern knows', async () => {
    const local = await migrate(LOCAL);
    expect(local.report.results.map(r => r.credential.findingId)).toEqual(['DRIFT-002']);
    expect(local.report.migrated).toBe(1);
    const localName = local.report.results[0].credential.envVar;
    expect(store.held.get(localName)).toBe(LOCAL);
    // What protect puts where the value stood, with the variable's name taken out.
    const written = (run: { before: string; after: string }, value: string, name: string): string => {
      const [head, tail] = run.before.split(value);
      expect(run.after.startsWith(head) && run.after.endsWith(tail)).toBe(true);
      return run.after.slice(head.length, run.after.length - tail.length).split(name).join('<NAME>');
    };
    const localWritten = written(local, LOCAL, localName);
    expect(localWritten).toContain('<NAME>');

    store.held.clear();
    const catalog = await migrate(PAYMENT);
    expect(catalog.report.results.map(r => r.credential.findingId)).toEqual(['CRED-CAT-stripe']);
    expect(catalog.report.totalFound).toBe(1);
    expect(catalog.report.migrated).toBe(1);
    const catalogName = catalog.report.results[0].credential.envVar;
    expect(store.held.get(catalogName)).toBe(PAYMENT);
    expect(catalog.after).not.toContain(PAYMENT);
    expect(written(catalog, PAYMENT, catalogName)).toBe(localWritten);
    // Still a config with the same server, whose env names the variable.
    expect(Object.keys(JSON.parse(catalog.after).mcpServers)).toEqual(['pay']);
  });
});

describe('protect on two different values of one kind, in a source file and in .mcp.json', () => {
  it.each([
    ['a local pattern knows', 'DRIFT-002', LOCAL, LOCAL_OTHER],
    ['only the catalog knows', 'CRED-CAT-stripe', PAYMENT, PAYMENT_OTHER],
  ])('a kind %s: each value is stored under its own name', async (_kind, findingId, inSource, inConfig) => {
    const sourcePath = path.join(project, 'app.js');
    const configPath = path.join(project, '.mcp.json');
    fs.writeFileSync(sourcePath, `const client = connect(${JSON.stringify(inSource)});\n`);
    writeConfig(inConfig);

    const { stdout } = await runProtect({});
    const report = JSON.parse(stdout) as {
      totalFound: number;
      migrated: number;
      results: { credential: { findingId: string; envVar: string; filePath: string } }[];
    };
    expect(report.results.map(r => r.credential.findingId)).toEqual([findingId, findingId]);
    expect(report.totalFound).toBe(2);
    expect(report.migrated).toBe(2);
    // Neither value replaced the other in the store.
    expect(store.held.size).toBe(2);

    // Two names, and the one of the source file is the one it has alone.
    const nameOf = (file: string): string =>
      report.results.filter(r => fs.realpathSync(r.credential.filePath) === fs.realpathSync(file))[0].credential.envVar;
    const sourceName = nameOf(sourcePath);
    const configName = nameOf(configPath);
    expect(configName).toBe(`${sourceName}_2`);

    // The store holds both values, each under its own name.
    expect([...store.held.entries()].sort()).toEqual([[sourceName, inSource], [configName, inConfig]]);

    // Each file refers to its own name, and holds neither value.
    const source = fs.readFileSync(sourcePath, 'utf-8');
    const config = fs.readFileSync(configPath, 'utf-8');
    expect(source).toBe(`const client = connect(process.env.${sourceName});\n`);
    expect(JSON.parse(config).mcpServers.pay.env.SERVICE_KEY).toBe('${' + configName + '}');
    for (const text of [source, config]) {
      expect(text).not.toContain(inSource);
      expect(text).not.toContain(inConfig);
    }
  });

  it('numbers a second value of the config after the one it renamed', async () => {
    fs.writeFileSync(path.join(project, 'app.js'), `const client = connect(${JSON.stringify(PAYMENT)});\n`);
    fs.writeFileSync(path.join(project, '.mcp.json'), JSON.stringify({
      mcpServers: {
        pay: { command: 'node', args: ['server.js'], env: { SERVICE_KEY: PAYMENT_OTHER } },
        refunds: { command: 'node', args: ['server.js'], env: { SERVICE_KEY: PAYMENT_THIRD } },
      },
    }, null, 2) + '\n');

    const { stdout } = await runProtect({});
    const report = JSON.parse(stdout) as { migrated: number; results: { credential: { envVar: string } }[] };
    expect(report.migrated).toBe(3);
    const base = report.results[0].credential.envVar;
    expect([...store.held.entries()].sort()).toEqual([
      [base, PAYMENT],
      [`${base}_2`, PAYMENT_OTHER],
      [`${base}_3`, PAYMENT_THIRD],
    ]);
    const env = (server: string): string =>
      JSON.parse(fs.readFileSync(path.join(project, '.mcp.json'), 'utf-8')).mcpServers[server].env.SERVICE_KEY;
    expect(env('pay')).toBe('${' + base + '_2}');
    expect(env('refunds')).toBe('${' + base + '_3}');
  });

  it('keeps one entry for a value that stands in both files', async () => {
    fs.writeFileSync(path.join(project, 'app.js'), `const client = connect(${JSON.stringify(PAYMENT)});\n`);
    writeConfig(PAYMENT);

    const { stdout } = await runProtect({ dryRun: true });
    const report = JSON.parse(stdout) as { totalFound: number; results: { credential: { filePath: string } }[] };
    expect(report.totalFound).toBe(1);
    expect(report.results.map(r => path.basename(r.credential.filePath))).toEqual(['app.js']);
  });
});

describe('the score protect takes after a migration', () => {
  it('is taken with the catalog, as the score before it is', async () => {
    writeConfig(PAYMENT);

    const { stdout } = await runProtect({});
    expect(JSON.parse(stdout).migrated).toBe(1);

    // Before and after: every call carries a catalog with at least one entry.
    const calls = vi.mocked(runScoringChecks).mock.calls;
    expect(calls.length).toBeGreaterThanOrEqual(2);
    for (const call of calls) {
      expect(call[2]?.catalog?.length ?? 0).toBeGreaterThan(0);
    }
  });
});

describe('the MCP credentials check of protect and of init', () => {
  it('is the same for a catalog-only value in .mcp.json', async () => {
    writeConfig(PAYMENT);

    const preview = await runProtect({ dryRun: true });
    expect(JSON.parse(preview.stdout).totalFound).toBe(1);
    const scored = vi.mocked(runScoringChecks).mock.results.map(r => r.value as ReturnType<typeof runScoringChecks>);
    expect(scored.length).toBeGreaterThan(0);
    const protectCheck = scored[0].filter(c => c.label === 'MCP credentials');

    const initRun = await captured(() => init({ targetDir: project, format: 'json', advisories: false }));
    const report = JSON.parse(initRun.stdout) as { hygieneChecks: { label: string }[] };
    const initCheck = report.hygieneChecks.filter(c => c.label === 'MCP credentials');

    expect(protectCheck).toEqual([
      { label: 'MCP credentials', status: 'warn', detail: 'hardcoded credentials in .mcp.json', items: ['pay'] },
    ]);
    expect(initCheck).toEqual(protectCheck);
  });
});
