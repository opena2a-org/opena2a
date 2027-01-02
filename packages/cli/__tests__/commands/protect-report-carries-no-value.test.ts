import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { protect, leftInSource, type MigrationResult, type ProtectOptions } from '../../src/commands/protect.js';

/**
 * `protect --format json` wrote each credential it found into the report with
 * its value: `results[].credential.value` held the whole string, in the
 * preview (`--dry-run`) and after a migration, and `livenessResults` used the
 * value of each drift finding as its key. A report is redirected to a file,
 * kept as a CI artifact and read by other programs, so the value protect had
 * just taken out of the source was written out again beside it.
 *
 * The fixture is a project holding two made-up values. Every run below
 * compares everything protect prints or writes with those two strings: stdout,
 * stderr, the HTML report and the files of the project, as a preview and as a
 * migration, with and without --ci, as JSON and as text.
 *
 * protect stores what it migrates and writes broker policies under the home
 * directory, so it runs in a throwaway HOME with `security` and `secret-tool`
 * stubs that exit 1 first on PATH (the same sandbox as protect.test.ts). No
 * test reaches the developer's keychain, vault or shell profile, and the
 * liveness check's `fetch` is a stub. protect runs that check only with
 * --check-liveness, so the cells that read what it reports pass
 * `checkLiveness: true`.
 *
 * A store that fails used to send the value to a second place: protect
 * appended `export NAME="<value>"` to ~/.zshrc or ~/.bashrc, replaced the
 * value in the source and called the credential migrated (#427). The last
 * block makes the store fail in each way protect tells apart and compares the
 * throwaway HOME and the source files with what they held before the run.
 */
const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-novalue-home-'));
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

// Without --ci, text mode asks before it migrates and then offers a vault
// backend. Both prompts are answered here: yes, and keep the local vault.
vi.mock('@inquirer/prompts', () => ({
  confirm: async () => true,
  select: async () => 'local',
}));

// The store holds what it is given in memory until a test sets
// `store.refuse`: 'write' fails the way a backend that echoes its input does,
// 'not-installed' the way an install without secretless-ai does, and 'no-cli'
// the way a backend whose command line tool is missing does. The real store
// has no backend that works here: the keychain tools on PATH exit 1.
type Refusal = false | 'write' | 'not-installed' | 'no-cli';
// `store.refuseName` fails the write of that one name and accepts the others.
const store = vi.hoisted(() => ({
  refuse: false as Refusal,
  refuseName: null as string | null,
  held: new Map<string, string>(),
}));
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  class SwitchedStore {
    constructor() {
      if (store.refuse === 'not-installed') throw new Error("Cannot find module 'secretless-ai'");
      if (store.refuse === 'no-cli') throw new Error('spawnSync op ENOENT');
    }
    async setSecret(name: string, value: string): Promise<void> {
      if (store.refuse || store.refuseName === name) throw new Error(`backend refused the write: put ${name} ${value}`);
      store.held.set(name, value);
    }
  }
  const mod = { ...real, SecretStore: SwitchedStore };
  return { ...mod, default: mod };
});

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

// Made-up values, assembled here so that no token-shaped literal is in this
// file. The first has the shape of a provider API key (CRED-001); the second
// has the shape of a key the liveness check sends to a provider (DRIFT-001),
// so a run with `checkLiveness` also carries a `livenessResults` entry for it.
const KEY_BODY = 'Zq7mW2'.repeat(8);
const KEY_VALUE = 'sk-ant-' + 'api03-' + KEY_BODY;
const DRIFT_BODY = 'Hd4Xy'.repeat(7);
const DRIFT_VALUE = 'AI' + 'za' + DRIFT_BODY;

/** Each value whole, and the part of it after the provider prefix. */
const SECRET_PIECES = [KEY_VALUE, KEY_BODY, DRIFT_VALUE, DRIFT_BODY];

function expectNoSecret(text: string, where: string): void {
  for (const piece of SECRET_PIECES) {
    expect(text.includes(piece), `${where} holds ${piece.length} characters of a credential value`).toBe(false);
  }
}

/** Every file under `dir` (not following links), as relative path -> content. */
function readTree(dir: string): Map<string, string> {
  const files = new Map<string, string>();
  const walk = (current: string) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) files.set(path.relative(dir, full), fs.readFileSync(full, 'latin1'));
    }
  };
  walk(dir);
  return files;
}

/** Every key and every string value of a parsed JSON document. */
function jsonStrings(node: unknown, at = '$'): Array<{ at: string; text: string }> {
  if (typeof node === 'string') return [{ at, text: node }];
  if (Array.isArray(node)) return node.flatMap((item, i) => jsonStrings(item, `${at}[${i}]`));
  if (node && typeof node === 'object') {
    return Object.entries(node).flatMap(([key, value]) => [
      { at: `${at} key`, text: key },
      ...jsonStrings(value, `${at}.${key}`),
    ]);
  }
  return [];
}

const mockFetch = vi.fn();

describe('protect writes no credential value to a stream or a report', () => {
  let projectDir: string;
  let outDir: string;
  let stdinTty: PropertyDescriptor | undefined;

  beforeEach(() => {
    projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-novalue-'));
    outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-novalue-out-'));
    fs.writeFileSync(path.join(projectDir, 'package.json'), '{"name": "two-values"}\n');
    fs.mkdirSync(path.join(projectDir, 'src'));
    fs.writeFileSync(
      path.join(projectDir, 'src', 'agent.ts'),
      `export const client = { apiKey: "${KEY_VALUE}" };\n`,
    );
    fs.writeFileSync(
      path.join(projectDir, 'src', 'maps.ts'),
      `export const mapsKey = "${DRIFT_VALUE}";\n`,
    );
    // The liveness check answers "access confirmed" unless a test says otherwise.
    vi.stubGlobal('fetch', mockFetch);
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ status: 200, json: async () => ({ models: [{ name: 'made-up-model' }] }) });
    stdinTty = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
  });

  afterEach(() => {
    store.refuse = false;
    store.refuseName = null;
    store.held.clear();
    if (stdinTty) Object.defineProperty(process.stdin, 'isTTY', stdinTty);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
    vi.unstubAllGlobals();
    fs.rmSync(projectDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  });

  /** Run protect on the fixture and return everything it printed and wrote. */
  async function run(options: Omit<ProtectOptions, 'targetDir' | 'report' | 'verbose'>) {
    // Without --ci protect needs a terminal on stdin to go past its consent gate.
    Object.defineProperty(process.stdin, 'isTTY', { value: !options.ci, configurable: true });
    const htmlPath = path.join(outDir, 'report.html');
    let stdout = '';
    let stderr = '';
    const text = (chunk: string | Uint8Array) =>
      typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf-8');
    const out = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stdout += text(chunk);
      return true;
    });
    const err = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stderr += text(chunk);
      return true;
    });
    let code: number;
    try {
      // --verbose adds one line per credential to the text output.
      code = await protect({ ...options, targetDir: projectDir, report: htmlPath, verbose: options.format === 'text' });
    } finally {
      out.mockRestore();
      err.mockRestore();
    }
    return { code, stdout, stderr, html: fs.readFileSync(htmlPath, 'utf-8') };
  }

  const modes = [
    { dryRun: true, ci: true },
    { dryRun: true, ci: false },
    { dryRun: false, ci: true },
    { dryRun: false, ci: false },
  ];

  for (const { dryRun, ci } of modes) {
    const name = `${dryRun ? 'preview (--dry-run)' : 'migration'} ${ci ? 'with' : 'without'} --ci`;

    it(`${name}, as JSON: the report names each credential and holds neither value`, async () => {
      const before = readTree(projectDir);
      const { code, stdout, stderr, html } = await run({ dryRun, ci, format: 'json', checkLiveness: true });

      expect(code).toBe(0);
      expectNoSecret(stdout, 'stdout');
      expectNoSecret(stderr, 'stderr');
      expectNoSecret(html, 'the HTML report');

      const report = JSON.parse(stdout);
      for (const { at, text } of jsonStrings(report)) expectNoSecret(text, `the JSON report at ${at}`);

      // Both findings are still reported, each by what it is and where it is.
      expect(report.totalFound).toBe(2);
      expect(report.results).toHaveLength(2);
      const byFinding = new Map<string, Record<string, unknown>>(
        report.results.map((r: { credential: Record<string, unknown> }) => [r.credential.findingId, r.credential]),
      );
      const key = byFinding.get('CRED-001')!;
      const drift = byFinding.get('DRIFT-001')!;
      expect(key).toMatchObject({ filePath: path.join(projectDir, 'src', 'agent.ts'), line: 1, envVar: 'ANTHROPIC_API_KEY' });
      expect(drift).toMatchObject({ filePath: path.join(projectDir, 'src', 'maps.ts'), line: 1, envVar: 'GOOGLE_API_KEY' });
      for (const credential of [key, drift]) {
        expect(Object.keys(credential)).not.toContain('value');
        expect(typeof credential.title).toBe('string');
        expect(typeof credential.severity).toBe('string');
      }

      // The liveness result is found by the name its finding has in `results`.
      expect(Object.keys(report.livenessResults)).toEqual(['GOOGLE_API_KEY']);
      expect(report.livenessResults.GOOGLE_API_KEY).toMatchObject({ findingId: 'DRIFT-001', live: true });

      const after = readTree(projectDir);
      if (dryRun) {
        // A preview changes no file of the project.
        expect(after).toEqual(before);
        expect(report.migrated).toBe(0);
      } else {
        // A migration leaves neither value in any file of the project.
        expect(report.migrated).toBe(2);
        for (const [file, content] of after) expectNoSecret(content, `the project file ${file}`);
      }
    });

    it(`${name}, as text: no stream and no written file holds either value`, async () => {
      const before = readTree(projectDir);
      // With the check on, so that the lines it prints are compared as well.
      const { code, stdout, stderr, html } = await run({ dryRun, ci, format: 'text', checkLiveness: true });

      expect(code).toBe(0);
      expectNoSecret(stdout, 'stdout');
      expectNoSecret(stderr, 'stderr');
      expectNoSecret(html, 'the HTML report');
      // The findings are still named: by variable name and by file and line.
      expect(stdout).toContain('ANTHROPIC_API_KEY');
      expect(stdout).toContain('GOOGLE_API_KEY');
      expect(stdout).toContain(`${path.join('src', 'agent.ts')}:1`);

      const after = readTree(projectDir);
      if (dryRun) {
        expect(after).toEqual(before);
      } else {
        expect(stdout).toContain('2 migrated');
        for (const [file, content] of after) expectNoSecret(content, `the project file ${file}`);
      }
    });
  }

  it('a liveness check that fails with the request it sent leaves the key out of the report', async () => {
    // A failed request can name its URL, and the key is part of that URL.
    mockFetch.mockImplementation(async (url: unknown) => {
      throw new Error(`request to ${String(url)} failed`);
    });

    for (const dryRun of [true, false]) {
      const { stdout, stderr } = await run({ dryRun, ci: true, format: 'json', checkLiveness: true });
      expectNoSecret(stdout, 'stdout');
      expectNoSecret(stderr, 'stderr');
      const report = JSON.parse(stdout);
      expect(Object.keys(report.livenessResults)).toEqual(['GOOGLE_API_KEY']);
      const { error } = report.livenessResults.GOOGLE_API_KEY;
      expect(error).toContain('request to https://');
      expect(error).toContain('[REDACTED]');
    }
    // The stub was reached with the key, so the text above did hold it.
    expect(String(mockFetch.mock.calls[0][0])).toContain(DRIFT_VALUE);
  });

  it('a store that fails with the value it was given leaves the value out of stderr and the report', async () => {
    store.refuse = 'write';
    const { stdout, stderr } = await run({ dryRun: false, ci: true, format: 'json' });

    // The reason the store gave is still printed, without the value in it.
    expect(stderr).toContain('backend refused the write: put ANTHROPIC_API_KEY [REDACTED]');
    expectNoSecret(stderr, 'stderr');
    expectNoSecret(stdout, 'stdout');
    const report = JSON.parse(stdout);
    for (const { at, text } of jsonStrings(report)) expectNoSecret(text, `the JSON report at ${at}`);
  });

  it('two drift findings of one kind, in a source file and in an MCP config, both keep their liveness result', async () => {
    // An MCP config is scanned apart from the source files and names its
    // variables on its own, so its key came with the name the source key has.
    // protect gives it the next free name: each value is stored under its
    // name, and two values under one name would leave one of them behind.
    const mcpBody = 'Mc9Rt'.repeat(7);
    const mcpValue = 'AI' + 'za' + mcpBody;
    const mcpConfig = JSON.stringify({ mcpServers: { maps: { command: 'node', env: { MAPS_KEY: mcpValue } } } }, null, 2) + '\n';
    const mcpLine = mcpConfig.split('\n').findIndex((line) => line.includes(mcpValue)) + 1;
    fs.writeFileSync(path.join(projectDir, '.mcp.json'), mcpConfig);

    const { stdout, stderr } = await run({ dryRun: true, ci: true, format: 'json', checkLiveness: true });
    expectNoSecret(stdout, 'stdout');
    expectNoSecret(stderr, 'stderr');
    expect(stdout.includes(mcpValue) || stdout.includes(mcpBody)).toBe(false);

    const report = JSON.parse(stdout);
    const drifts = report.results.filter((r: { credential: { findingId: string } }) => r.credential.findingId === 'DRIFT-001');
    expect(drifts.map((r: { credential: { envVar: string } }) => r.credential.envVar)).toEqual(['GOOGLE_API_KEY', 'GOOGLE_API_KEY_2']);
    // The second name is the one of the key in the config, at its line.
    expect(drifts[1].credential).toMatchObject({ filePath: path.join(projectDir, '.mcp.json'), line: mcpLine, envVar: 'GOOGLE_API_KEY_2' });
    // One result for each finding, each under the name that finding has in `results`.
    expect(Object.keys(report.livenessResults)).toEqual(['GOOGLE_API_KEY', 'GOOGLE_API_KEY_2']);
    for (const name of ['GOOGLE_API_KEY', 'GOOGLE_API_KEY_2']) {
      expect(typeof report.livenessResults[name].live).toBe('boolean');
    }
  });
});

describe('protect writes a credential nowhere when no store accepts it (#427)', () => {
  const PROFILES = ['.zshrc', '.bashrc', '.zprofile', '.bash_profile', '.profile'];
  const SOURCES = [path.join('src', 'agent.ts'), path.join('src', 'maps.ts')];
  let projectDir: string;
  let stdinTty: PropertyDescriptor | undefined;
  let savedShell: string | undefined;

  beforeEach(() => {
    projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-nostore-'));
    fs.writeFileSync(path.join(projectDir, 'package.json'), '{"name": "two-values"}\n');
    fs.mkdirSync(path.join(projectDir, 'src'));
    fs.writeFileSync(path.join(projectDir, SOURCES[0]), `export const client = { apiKey: "${KEY_VALUE}" };\n`);
    fs.writeFileSync(path.join(projectDir, SOURCES[1]), `export const mapsKey = "${DRIFT_VALUE}";\n`);
    // Every profile a shell reads exists, so an append to any of them shows.
    for (const name of PROFILES) fs.writeFileSync(path.join(sandbox.home, name), `# ${name} of the throwaway HOME\n`);
    vi.stubGlobal('fetch', mockFetch);
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ status: 403 });
    stdinTty = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
    savedShell = process.env.SHELL;
  });

  afterEach(() => {
    store.refuse = false;
    store.refuseName = null;
    store.held.clear();
    if (savedShell === undefined) delete process.env.SHELL;
    else process.env.SHELL = savedShell;
    if (stdinTty) Object.defineProperty(process.stdin, 'isTTY', stdinTty);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
    vi.unstubAllGlobals();
    for (const name of PROFILES) fs.rmSync(path.join(sandbox.home, name), { force: true });
    fs.rmSync(projectDir, { recursive: true, force: true });
  });

  async function run(options: Omit<ProtectOptions, 'targetDir'>) {
    Object.defineProperty(process.stdin, 'isTTY', { value: !options.ci, configurable: true });
    let stdout = '';
    let stderr = '';
    const text = (chunk: string | Uint8Array) =>
      typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf-8');
    const out = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stdout += text(chunk);
      return true;
    });
    const err = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stderr += text(chunk);
      return true;
    });
    let code: number;
    try {
      code = await protect({ ...options, targetDir: projectDir });
    } finally {
      out.mockRestore();
      err.mockRestore();
    }
    return { code, stdout, stderr };
  }

  // Signing the project's config files appends to an event log under HOME
  // whatever becomes of the credentials, so these runs leave it out: what is
  // left to change HOME is the store, its policy and a shell profile.
  const QUIET = { skipLiveness: true, skipSign: true, skipGit: true } as const;

  /** The two source files, as they are on disk. */
  const sources = () => SOURCES.map((rel) => fs.readFileSync(path.join(projectDir, rel), 'utf-8'));

  const refusals: Array<{ refuse: Exclude<Refusal, false>; says: RegExp }> = [
    { refuse: 'write', says: /Failed to store ANTHROPIC_API_KEY in vault: backend refused the write/ },
    { refuse: 'not-installed', says: /Secretless AI is not installed/ },
    { refuse: 'no-cli', says: /Failed to store ANTHROPIC_API_KEY: vault CLI tool not found/ },
  ];

  for (const { refuse, says } of refusals) {
    for (const shell of ['/bin/zsh', '/bin/bash']) {
      it(`the store fails (${refuse}) under ${shell}: nothing is written to HOME, the source is unchanged, exit 1`, async () => {
        store.refuse = refuse;
        process.env.SHELL = shell;
        const homeBefore = readTree(sandbox.home);
        const sourcesBefore = sources();

        const { code, stdout, stderr } = await run({ ci: true, format: 'json', ...QUIET });

        expect(code).toBe(1);
        // No file under HOME was added or changed: no shell profile, no policy.
        expect(readTree(sandbox.home)).toEqual(homeBefore);
        for (const name of PROFILES) {
          expect(fs.readFileSync(path.join(sandbox.home, name), 'utf-8')).toBe(`# ${name} of the throwaway HOME\n`);
        }
        // The value was stored nowhere, so it is still where it was found.
        expect(store.held.size).toBe(0);
        expect(sources()).toEqual(sourcesBefore);
        expect(sourcesBefore[0]).toContain(KEY_VALUE);

        // The reason, what became of the credential, and the backend command.
        expect(stderr).toMatch(says);
        expect(stderr).toContain('ANTHROPIC_API_KEY was not stored and stays in the source file.');
        expect(stderr).toContain('npx secretless-ai backend set keychain');
        expect(stderr).not.toMatch(/shell profile|\.zshrc|\.bashrc/i);
        expectNoSecret(stderr, 'stderr');
        expectNoSecret(stdout, 'stdout');

        const report = JSON.parse(stdout);
        expect(report).toMatchObject({ totalFound: 2, migrated: 0, failed: 0, skipped: 2 });
        for (const result of report.results) {
          expect(result).toMatchObject({ stored: false, storageLocation: 'none', replaced: false, policyCreated: false });
        }
        // Nothing left the source, so the report claims no gain: the score is
        // the one from before the run, and verification did not pass.
        expect(report.verificationPassed).toBe(false);
        expect(typeof report.scoreBefore).toBe('number');
        expect(report.scoreAfter).toBe(report.scoreBefore);
      });
    }
  }

  it('without --ci too the run exits 1, and the report names the backend command', async () => {
    store.refuse = 'write';
    const homeBefore = readTree(sandbox.home);
    const sourcesBefore = sources();

    const { code, stdout } = await run({ ci: false, format: 'text', ...QUIET });

    expect(code).toBe(1);
    expect(readTree(sandbox.home)).toEqual(homeBefore);
    expect(sources()).toEqual(sourcesBefore);
    expect(stdout).toContain('2 credential(s) not stored: no vault backend accepted them, so they stay in the source.');
    expect(stdout).toContain('npx secretless-ai backend set keychain');
    expect(stdout).toContain('2 skipped');
    expect(stdout).not.toMatch(/shell profile/i);
    expect(stdout).not.toMatch(/\d+ migrated/);
    // The score is printed as it stands, with no gain beside it.
    expect(stdout).toMatch(/Security Score: .*\d+.* \/ 100/);
    expect(stdout).not.toMatch(/\(\+-?\d+\)/);
    expect(stdout).not.toMatch(/credentials? (removed|migrated)/i);
  });

  for (const skipVerify of [false, true]) {
    it(`no store accepts a credential${skipVerify ? ' under --skip-verify' : ''}: verification fails and the score stays where it was`, async () => {
      store.refuse = 'write';

      const { code, stdout } = await run({ ci: true, format: 'json', skipVerify, ...QUIET });

      expect(code).toBe(1);
      const report = JSON.parse(stdout);
      expect(report).toMatchObject({ migrated: 0, skipped: 2, verificationPassed: false });
      expect(report.scoreAfter).toBe(report.scoreBefore);
    });

    it(`the store accepts one credential of two${skipVerify ? ' under --skip-verify' : ''}: the score counts the one left, and verification fails`, async () => {
      store.refuseName = 'ANTHROPIC_API_KEY';
      const { code, stdout } = await run({ ci: true, format: 'json', skipVerify, ...QUIET });

      expect(code).toBe(1);
      const report = JSON.parse(stdout);
      expect(report).toMatchObject({ totalFound: 2, migrated: 1, failed: 0, skipped: 1, verificationPassed: false });
      expect(sources()[0]).toContain(KEY_VALUE);
      expect(sources()[1]).not.toContain(DRIFT_VALUE);
      // One of two is out of the source: the score is better than before, and
      // it is the score the next run starts from, with the one that is left.
      expect(report.scoreAfter).toBeGreaterThan(report.scoreBefore);
      store.refuseName = null;
      const next = JSON.parse((await run({ ci: true, format: 'json', skipVerify, ...QUIET })).stdout);
      expect(next).toMatchObject({ totalFound: 1, migrated: 1, skipped: 0, verificationPassed: true });
      expect(report.scoreAfter).toBe(next.scoreBefore);
      expect(next.scoreAfter).toBeGreaterThan(report.scoreAfter);
    });
  }

  it('a store that accepts every credential passes verification and raises the score', async () => {
    for (const skipVerify of [false, true]) {
      fs.writeFileSync(path.join(projectDir, SOURCES[0]), `export const client = { apiKey: "${KEY_VALUE}" };\n`);
      fs.writeFileSync(path.join(projectDir, SOURCES[1]), `export const mapsKey = "${DRIFT_VALUE}";\n`);
      const { code, stdout } = await run({ ci: true, format: 'json', skipVerify, ...QUIET });

      expect(code).toBe(0);
      const report = JSON.parse(stdout);
      expect(report).toMatchObject({ migrated: 2, skipped: 0, verificationPassed: true });
      expect(report.scoreAfter).toBeGreaterThan(report.scoreBefore);
    }
  });

  it('leftInSource counts every result whose value protect did not take out of the source', () => {
    const credential = {
      findingId: 'CRED-001', title: 'Anthropic API Key', severity: 'critical',
      filePath: path.join(projectDir, SOURCES[0]), line: 1, envVar: 'ANTHROPIC_API_KEY',
    };
    const result = (fields: Partial<MigrationResult>): MigrationResult =>
      ({ credential, stored: false, replaced: false, policyCreated: false, ...fields });

    const migrated = result({ stored: true, storageLocation: 'vault', replaced: true, policyCreated: true });
    const notStored = result({ storageLocation: 'none' });
    const failed = result({ error: 'EACCES: permission denied' });
    // In the store, and still in the file: the replacement found nothing to change.
    const storedOnly = result({ stored: true, storageLocation: 'vault' });

    expect(leftInSource([migrated])).toEqual([]);
    expect(leftInSource([migrated, notStored, failed, storedOnly])).toEqual([notStored, failed, storedOnly]);
  });

  it('a store that accepts the value still migrates it, and exits 0', async () => {
    const { code, stdout } = await run({ ci: true, format: 'json', ...QUIET });

    expect(code).toBe(0);
    const report = JSON.parse(stdout);
    expect(report).toMatchObject({ migrated: 2, failed: 0, skipped: 0 });
    expect(report.results.map((r: { storageLocation: string }) => r.storageLocation)).toEqual(['vault', 'vault']);
    // The value is in the store and in no file: not the source, not a profile.
    expect(store.held.get('ANTHROPIC_API_KEY')).toBe(KEY_VALUE);
    for (const content of sources()) expectNoSecret(content, 'a source file');
    for (const name of PROFILES) {
      expect(fs.readFileSync(path.join(sandbox.home, name), 'utf-8')).toBe(`# ${name} of the throwaway HOME\n`);
    }
  });
});
