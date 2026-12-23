import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { protect, type ProtectOptions } from '../../src/commands/protect.js';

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
 * liveness check's `fetch` is a stub.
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

// The store is the real one, in the throwaway HOME, until a test sets
// `store.refuse`: then it fails the way a backend that echoes its input does.
const store = vi.hoisted(() => ({ refuse: false }));
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  const RealStore = real.SecretStore as new () => object;
  class SwitchedStore {
    constructor() {
      if (!store.refuse) return new RealStore();
    }
    async setSecret(name: string, value: string): Promise<void> {
      throw new Error(`backend refused the write: put ${name} ${value}`);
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
// so the report also carries a `livenessResults` entry for it.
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
      const { code, stdout, stderr, html } = await run({ dryRun, ci, format: 'json' });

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
      const { code, stdout, stderr, html } = await run({ dryRun, ci, format: 'text' });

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
      const { stdout, stderr } = await run({ dryRun, ci: true, format: 'json' });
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
    store.refuse = true;
    const { stdout, stderr } = await run({ dryRun: false, ci: true, format: 'json' });

    // The reason the store gave is still printed, without the value in it.
    expect(stderr).toContain('backend refused the write: put ANTHROPIC_API_KEY [REDACTED]');
    expectNoSecret(stderr, 'stderr');
    expectNoSecret(stdout, 'stdout');
    const report = JSON.parse(stdout);
    for (const { at, text } of jsonStrings(report)) expectNoSecret(text, `the JSON report at ${at}`);

    // The value went to the fallback store, the shell profile of the throwaway
    // HOME, and nowhere in the project.
    expect(report.results.map((r: { storageLocation: string }) => r.storageLocation)).toEqual(['shell-profile', 'shell-profile']);
    const profiles = ['.zshrc', '.bashrc']
      .map((name) => path.join(sandbox.home, name))
      .filter((file) => fs.existsSync(file))
      .map((file) => fs.readFileSync(file, 'utf-8'));
    expect(profiles.some((content) => content.includes(KEY_VALUE))).toBe(true);
    for (const [file, content] of readTree(projectDir)) expectNoSecret(content, `the project file ${file}`);
  });

  it('two drift findings that share a variable name both keep their liveness result', async () => {
    // An MCP config is scanned apart from the source files and names its
    // variables on its own, so its key gets the name the source key has.
    const mcpBody = 'Mc9Rt'.repeat(7);
    const mcpValue = 'AI' + 'za' + mcpBody;
    const mcpConfig = JSON.stringify({ mcpServers: { maps: { command: 'node', env: { MAPS_KEY: mcpValue } } } }, null, 2) + '\n';
    const mcpLine = mcpConfig.split('\n').findIndex((line) => line.includes(mcpValue)) + 1;
    fs.writeFileSync(path.join(projectDir, '.mcp.json'), mcpConfig);

    const { stdout, stderr } = await run({ dryRun: true, ci: true, format: 'json' });
    expectNoSecret(stdout, 'stdout');
    expectNoSecret(stderr, 'stderr');
    expect(stdout.includes(mcpValue) || stdout.includes(mcpBody)).toBe(false);

    const report = JSON.parse(stdout);
    const drifts = report.results.filter((r: { credential: { findingId: string } }) => r.credential.findingId === 'DRIFT-001');
    expect(drifts.map((r: { credential: { envVar: string } }) => r.credential.envVar)).toEqual(['GOOGLE_API_KEY', 'GOOGLE_API_KEY']);
    expect(Object.keys(report.livenessResults)).toEqual(['GOOGLE_API_KEY', `GOOGLE_API_KEY@.mcp.json:${mcpLine}`]);
  });
});
