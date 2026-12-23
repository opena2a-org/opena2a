import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import * as vm from 'node:vm';
import { createHash } from 'node:crypto';
import { protect, type ProtectOptions } from '../../src/commands/protect.js';

/**
 * protect rewrote `"Bearer <key>"` in a JavaScript file to `process.env.X`:
 * the program ran, exited 0 and sent the key with no `Bearer ` before it.
 *
 * Here protect itself runs on a fixture that hashes such a string. The
 * fixture is run before the migration and after it with the stored value in
 * its environment, and the two digests are compared. Where the text around
 * the credential cannot be kept, protect refuses: the file is left as it was,
 * nothing is stored, and the refusal is a failed migration that every reader
 * of the run can see.
 *
 * protect writes broker policies under the home directory, so it runs in a
 * throwaway HOME with `security` and `secret-tool` stubs that exit 1 first on
 * PATH (the same sandbox as protect.test.ts). The store is a stand-in that
 * records what it is given, and the liveness check's `fetch` is a stub.
 */
const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-rewrite-home-'));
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

/** What protect stored, by name: the vault a program is later run from. */
const vault = vi.hoisted(() => new Map<string, string>());
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  class RecordingStore {
    async setSecret(name: string, value: string): Promise<void> {
      vault.set(name, value);
    }
  }
  const mod = { ...real, readBackendConfig: () => 'local', SecretStore: RecordingStore };
  return { ...mod, default: mod };
});

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

// Made-up values, assembled here so that no token-shaped literal is in this file.
const KEY = 'sk-ant-' + 'api03-' + 'Zq7mW2'.repeat(8);
const OTHER = 'AI' + 'za' + 'Hd4Xy'.repeat(7);

/** A component file: JSX in a .js file, with the credential in an attribute. */
const JSX_SOURCE = `export const client = <Client name="main" auth="Bearer ${KEY}" />;\n`;

/** Run a fixture the way a program started from the vault runs: `out` is what it builds. */
function runFixture(source: string, env: Record<string, string>): { out: unknown; digest: string } {
  const context: { out: unknown; process: { env: Record<string, string> }; sha256: (text: string) => string } = {
    out: undefined,
    process: { env },
    sha256: (text) => createHash('sha256').update(text).digest('hex'),
  };
  vm.runInNewContext(source, context);
  const out = JSON.parse(JSON.stringify(context.out));
  return { out, digest: createHash('sha256').update(JSON.stringify(out)).digest('hex') };
}

interface Report {
  totalFound: number;
  migrated: number;
  failed: number;
  skipped: number;
  verificationPassed: boolean;
  scoreBefore?: number;
  scoreAfter?: number;
  results: Array<{
    credential: { envVar: string; filePath: string; line: number };
    stored: boolean;
    replaced: boolean;
    error?: string;
  }>;
}

describe('protect keeps the text around a credential, or refuses the rewrite', () => {
  let projectDir: string;
  let stdinTty: PropertyDescriptor | undefined;

  beforeEach(() => {
    projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-rewrite-'));
    fs.writeFileSync(path.join(projectDir, 'package.json'), '{"name": "fixture"}');
    vault.clear();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ status: 403 }));
    stdinTty = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
  });

  afterEach(() => {
    if (stdinTty) Object.defineProperty(process.stdin, 'isTTY', stdinTty);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    fs.rmSync(projectDir, { recursive: true, force: true });
  });

  function write(name: string, source: string): string {
    const file = path.join(projectDir, name);
    fs.writeFileSync(file, source);
    return file;
  }

  /** Run protect on the fixture project; git hygiene and signing are left out so only the migration moves the score. */
  async function run(options: Omit<ProtectOptions, 'targetDir'> = { ci: true, format: 'json' }) {
    // Without --ci protect needs a terminal on stdin to go past its consent gate.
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
    let exitCode: number;
    try {
      exitCode = await protect({ targetDir: projectDir, skipGit: true, skipSign: true, skipLiveness: true, ...options });
    } finally {
      out.mockRestore();
      err.mockRestore();
    }
    const report = options.format === 'json' ? (JSON.parse(stdout) as Report) : undefined;
    return { exitCode, stdout, stderr, report };
  }

  it('a program that hashes "Bearer <key>" builds the same digest from the vault', async () => {
    const source = `const header = "Bearer ${KEY}";\nout = { header, digest: sha256(header) };\n`;
    const file = write('client.js', source);
    const before = runFixture(source, {});
    expect(before.out).toMatchObject({ header: `Bearer ${KEY}` });

    const { exitCode, report } = await run();

    expect(exitCode).toBe(0);
    expect(report).toMatchObject({ totalFound: 1, migrated: 1, failed: 0, skipped: 0, verificationPassed: true });
    const envVar = report!.results[0].credential.envVar;
    // The vault holds the credential alone; the file keeps the text around it.
    expect([...vault]).toEqual([[envVar, KEY]]);
    const rewritten = fs.readFileSync(file, 'utf-8');
    expect(rewritten).not.toContain(KEY);
    expect(rewritten).toBe('const header = `Bearer ${process.env.' + envVar + '}`;\nout = { header, digest: sha256(header) };\n');

    const after = runFixture(rewritten, Object.fromEntries(vault));
    expect(after.out).toEqual(before.out);
    expect(after.digest).toBe(before.digest);
  });

  it('prefix, suffix, duplicate and several values in one file all keep their bytes', async () => {
    const source = [
      `const prefix = "Bearer ${KEY}";`,
      `const suffix = '${KEY}:x-oauth-basic';`,
      `const again = "${KEY}";`,
      `const both = "anthropic=${KEY}&google=${OTHER}&end";`,
      `const plain = "${OTHER}";`,
      'out = { prefix, suffix, again, both, plain, digest: sha256([prefix, suffix, again, both, plain].join("|")) };',
      '',
    ].join('\n');
    const file = write('several.js', source);
    const before = runFixture(source, {});

    const { exitCode, report } = await run();

    expect(exitCode).toBe(0);
    expect(report).toMatchObject({ totalFound: 2, migrated: 2, failed: 0, skipped: 0, verificationPassed: true });
    expect(new Set(vault.values())).toEqual(new Set([KEY, OTHER]));
    const rewritten = fs.readFileSync(file, 'utf-8');
    expect(rewritten).not.toContain(KEY);
    expect(rewritten).not.toContain(OTHER);

    const after = runFixture(rewritten, Object.fromEntries(vault));
    expect(after.out).toEqual(before.out);
    expect(after.digest).toBe(before.digest);
  });

  it('a string that is the key alone still becomes a bare reference (the control)', async () => {
    const source = `const key = "${KEY}";\nout = { key, digest: sha256(key) };\n`;
    const file = write('plain.js', source);
    const before = runFixture(source, {});

    const { exitCode, report } = await run();

    expect(exitCode).toBe(0);
    const envVar = report!.results[0].credential.envVar;
    const rewritten = fs.readFileSync(file, 'utf-8');
    expect(rewritten).toBe(`const key = process.env.${envVar};\nout = { key, digest: sha256(key) };\n`);
    expect(runFixture(rewritten, Object.fromEntries(vault)).digest).toBe(before.digest);
  });

  describe('a refused rewrite, when nothing else migrated', () => {
    it('--ci --format json: exit 1, failed 1 with file, line and reason, nothing stored, file untouched', async () => {
      const file = write('widget.js', '// a component\n' + JSX_SOURCE);

      const { exitCode, report, stdout } = await run({ ci: true, format: 'json' });

      expect(exitCode).toBe(1);
      expect(report).toMatchObject({ totalFound: 1, migrated: 0, failed: 1, skipped: 0, verificationPassed: false });
      const [result] = report!.results;
      expect(result).toMatchObject({ stored: false, replaced: false });
      expect(result.credential.line).toBe(2);
      expect(result.error).toMatch(/^widget\.js, line 2: .*JSX attribute/);
      expect(result.error).toContain('still in the file and was not stored');
      expect(stdout).not.toContain(KEY);
      // Decided before anything was stored: no vault entry, no .env.example, no rewrite.
      expect(vault.size).toBe(0);
      expect(fs.existsSync(path.join(projectDir, '.env.example'))).toBe(false);
      expect(fs.readFileSync(file, 'utf-8')).toBe('// a component\n' + JSX_SOURCE);
    });

    it('--ci --format json with --skip-verify: verificationPassed is still false', async () => {
      write('widget.js', JSX_SOURCE);
      const { exitCode, report } = await run({ ci: true, format: 'json', skipVerify: true });
      expect(exitCode).toBe(1);
      expect(report).toMatchObject({ migrated: 0, failed: 1, skipped: 0, verificationPassed: false });
    });

    it('--ci in text mode: exit 1, and the report names the file, the line and the reason', async () => {
      const file = write('widget.js', JSX_SOURCE);

      const { exitCode, stdout } = await run({ ci: true });

      expect(exitCode).toBe(1);
      expect(stdout).toContain('FAILED');
      expect(stdout).toMatch(/Error: widget\.js, line 1: .*JSX attribute/);
      expect(stdout).toContain('1 failed');
      expect(stdout).not.toContain('migrated');
      expect(vault.size).toBe(0);
      expect(fs.readFileSync(file, 'utf-8')).toBe(JSX_SOURCE);
    });

    it('without --ci: exit 1 all the same, in text and in json', async () => {
      const file = write('widget.js', JSX_SOURCE);

      const text = await run({});
      expect(text.exitCode).toBe(1);
      expect(text.stdout).toMatch(/Error: widget\.js, line 1: .*JSX attribute/);
      expect(text.stdout).toContain('1 failed');

      const json = await run({ format: 'json' });
      expect(json.exitCode).toBe(1);
      expect(json.report).toMatchObject({ migrated: 0, failed: 1, skipped: 0, verificationPassed: false });

      expect(vault.size).toBe(0);
      expect(fs.readFileSync(file, 'utf-8')).toBe(JSX_SOURCE);
    });

    it('the score counts the key as still in the source', async () => {
      write('widget.js', JSX_SOURCE);
      const refused = await run();
      expect(refused.report!.failed).toBe(1);
      expect(refused.report!.scoreBefore).toEqual(expect.any(Number));
      expect(refused.report!.scoreAfter).toBe(refused.report!.scoreBefore);

      // The same key where the rewrite is made: the score rises.
      fs.rmSync(path.join(projectDir, 'widget.js'));
      write('client.js', `const header = "Bearer ${KEY}";\n`);
      const migrated = await run();
      expect(migrated.report).toMatchObject({ migrated: 1, failed: 0 });
      expect(migrated.report!.scoreBefore).toBe(refused.report!.scoreBefore);
      expect(migrated.report!.scoreAfter!).toBeGreaterThan(refused.report!.scoreAfter!);
    });
  });

  it('a refused rewrite beside a migrated one: exit 1, one of each, verification not passed', async () => {
    const jsx = write('widget.js', JSX_SOURCE);
    const plain = write('maps.js', `const key = "${OTHER}";\n`);

    const { exitCode, report } = await run();

    expect(exitCode).toBe(1);
    expect(report).toMatchObject({ totalFound: 2, migrated: 1, failed: 1, skipped: 0, verificationPassed: false });
    expect([...vault.values()]).toEqual([OTHER]);
    expect(fs.readFileSync(jsx, 'utf-8')).toBe(JSX_SOURCE);
    expect(fs.readFileSync(plain, 'utf-8')).not.toContain(OTHER);
    const failed = report!.results.filter((r) => r.error);
    expect(failed).toHaveLength(1);
    expect(failed[0].error).toMatch(/^widget\.js, line 1: /);
  });

  it('a Python string that holds more than the key is refused the same way', async () => {
    const source = `header = "Bearer ${KEY}"\n`;
    const file = write('client.py', source);

    const { exitCode, report } = await run();

    expect(exitCode).toBe(1);
    expect(report).toMatchObject({ migrated: 0, failed: 1, skipped: 0, verificationPassed: false });
    expect(report!.results[0].error).toMatch(/^client\.py, line 1: .*other text/);
    expect(vault.size).toBe(0);
    expect(fs.readFileSync(file, 'utf-8')).toBe(source);
  });

  it.each([
    ['text.jsx', `export const el = <p>The header is: "Bearer ${KEY}".</p>;\n`, /^text\.jsx, line 1: .*JSX text/],
    ['tag.jsx', `export const el = (\n  <Client\n    // the key\n    auth="Bearer ${KEY}"\n  />\n);\n`, /^tag\.jsx, line 4: .*JSX attribute/],
    ['generic.tsx', `export const el = <Select<string> value="${KEY}" />;\n`, /^generic\.tsx, line 1: .*JSX attribute/],
    ['both.py', `key = "${KEY}"\nheader = "Bearer ${KEY}"\n`, /^both\.py, line 2: .*other text/],
    ['block.py', `text = """\nAuthorization: Bearer ${KEY}\n"""\n`, /^block\.py, line 2: .*other text/],
    ['raw.go', 'package main\n\nvar text = `\n{"key": "' + KEY + '"}\n`\n', /^raw\.go, line 4: .*other text/],
  ])('%s is refused: nothing stored, the file untouched, exit 1', async (name, source, error) => {
    const file = write(name, source);

    const { exitCode, report } = await run();

    expect(exitCode).toBe(1);
    expect(report).toMatchObject({ migrated: 0, failed: 1, skipped: 0, verificationPassed: false });
    expect(report!.results[0].error).toMatch(error);
    expect(vault.size).toBe(0);
    expect(fs.readFileSync(file, 'utf-8')).toBe(source);
  });

  it('every place a key stands in a Python file is rewritten, and none is left behind', async () => {
    const file = write('client.py', `import os\na = "${KEY}"\nb = '${KEY}'\n`);

    const { exitCode, report } = await run();

    expect(exitCode).toBe(0);
    expect(report).toMatchObject({ migrated: 1, failed: 0, verificationPassed: true });
    expect(fs.readFileSync(file, 'utf-8')).toBe(`import os\na = os.environ.get('ANTHROPIC_API_KEY')\nb = os.environ.get('ANTHROPIC_API_KEY')\n`);
  });

  it('a string under a comment line is migrated, as it was before', async () => {
    const file = write('keys.js', `const keys = [\n  // the first key\n  "${KEY}",\n];\n`);

    const { exitCode, report } = await run();

    expect(exitCode).toBe(0);
    expect(report).toMatchObject({ migrated: 1, failed: 0, verificationPassed: true });
    expect(fs.readFileSync(file, 'utf-8')).toBe(`const keys = [\n  // the first key\n  process.env.ANTHROPIC_API_KEY,\n];\n`);
  });
});
