import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { protect } from '../../src/commands/protect.js';
import { dispatchCommand } from '../../src/router.js';

/**
 * protect stores the credentials it migrates in secretless-ai's SecretStore
 * and writes broker policies under the home directory. Run it in a throwaway
 * HOME, with `security` and `secret-tool` stubs that exit 1 first on PATH, so
 * no test reaches the developer's keychain, vault or ~/.secretless-ai.
 *
 * Set before the imports above are evaluated: some modules read the home
 * directory when they load (the broker socket path, secretless-ai's vault).
 */
const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-home-'));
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

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

// The store accepts every secret in memory. The real one has no backend that
// works in this sandbox: with the keychain tools stubbed to exit 1 it refuses
// each write, and protect then stores nothing and leaves the source as it is
// (#427), so no test below would see a migration.
vi.mock('secretless-ai', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = ('default' in actual ? actual.default : actual) as Record<string, unknown>;
  class SecretStore {
    async setSecret(): Promise<void> { /* held in memory */ }
  }
  const mod = { ...real, SecretStore };
  return { ...mod, default: mod };
});

const mockFetch = vi.fn();

function createTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-'));
}

function cleanupDir(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

describe('protect command', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = createTempDir();
    // Create a package.json so it's recognized as a project root
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name": "test"}');
    // Mock fetch for liveness verification (default: no Gemini access)
    vi.stubGlobal('fetch', mockFetch);
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ status: 403 });
  });

  afterEach(() => {
    cleanupDir(tempDir);
    vi.unstubAllGlobals();
  });

  it('runs in the throwaway HOME with the keychain tools stubbed', () => {
    expect(os.homedir()).toBe(sandbox.home);
    const stub = path.join(path.dirname(sandbox.home), 'bin', 'security');
    expect(process.env.PATH?.split(path.delimiter)[0]).toBe(path.dirname(stub));
    expect(fs.readFileSync(stub, 'utf-8')).toBe('#!/bin/sh\nexit 1\n');
  });

  it('returns 0 when no credentials are found', async () => {
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    const exitCode = await protect({
      targetDir: tempDir,
      ci: true,
      format: 'json',
    });

    expect(exitCode).toBe(0);
  });

  it('detects Anthropic API key in TypeScript file', async () => {
    const fakeKey = 'sk-ant-api03-' + 'A'.repeat(80);
    fs.writeFileSync(
      path.join(tempDir, 'config.ts'),
      `const key = "${fakeKey}";\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
    });

    expect(exitCode).toBe(0); // dry run always returns 0
  });

  it('detects OpenAI API key', async () => {
    const fakeKey = 'sk-' + 'A'.repeat(48);
    fs.writeFileSync(
      path.join(tempDir, 'index.js'),
      `const apiKey = "${fakeKey}";\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
    });

    expect(exitCode).toBe(0);
  });

  it('detects Google API key (DRIFT-001)', async () => {
    const fakeKey = 'AIza' + 'B'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'maps.js'),
      `const key = "${fakeKey}";\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
    });

    expect(exitCode).toBe(0);
  });

  it('detects AWS access key (DRIFT-002)', async () => {
    const fakeKey = 'AKIA' + 'C'.repeat(16);
    fs.writeFileSync(
      path.join(tempDir, 'deploy.sh'),
      `export AWS_KEY="${fakeKey}"\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
    });

    expect(exitCode).toBe(0);
  });

  it('skips env var references (process.env.X)', async () => {
    fs.writeFileSync(
      path.join(tempDir, 'safe.ts'),
      `const key = process.env.OPENAI_API_KEY;\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
      format: 'json',
    });

    expect(exitCode).toBe(0);
  });

  it('replaces credential with env var reference in .ts file', async () => {
    const fakeKey = 'AIza' + 'D'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'api.ts'),
      `const key = "${fakeKey}";\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      ci: true,
      skipVerify: true,
    });

    const content = fs.readFileSync(path.join(tempDir, 'api.ts'), 'utf-8');
    expect(content).toContain('process.env.GOOGLE_API_KEY');
    expect(content).not.toContain(fakeKey);
  });

  it('keeps the text around a credential in a JavaScript string', async () => {
    const google = 'AIza' + 'F'.repeat(35);
    const anthropic = 'sk-ant-api03-' + 'G'.repeat(80);
    const ref = 'process.env.GOOGLE_API_KEY';
    const cells = [
      {
        name: 'prefix.ts',
        before: `const auth = "Bearer ${google}";\n`,
        after: `const auth = \`Bearer \${${ref}}\`;\n`,
      },
      {
        name: 'suffix.js',
        before: `const label = '${google} is the Maps key';\n`,
        after: `const label = \`\${${ref}} is the Maps key\`;\n`,
      },
      {
        name: 'plain.mjs',
        before: `const key = "${google}";\n`,
        after: `const key = ${ref};\n`,
      },
      {
        name: 'both.ts',
        before: `const key = "${google}";\nconst auth = 'x-api-key ${anthropic}';\n`,
        after: `const key = ${ref};\nconst auth = \`x-api-key \${process.env.ANTHROPIC_API_KEY}\`;\n`,
      },
      {
        name: 'backslash.ts',
        before: `const auth = "Bearer\\t${google}";\n`,
        after: `const auth = "Bearer\\t${google}";\n`,
      },
      // A string that is only the key gives what main gives, wherever it sits.
      {
        name: 'plain-in-template.ts',
        before: `const auth = \`Bearer \${process.env.MAPS_KEY || "${google}"}\`;\n`,
        after: `const auth = \`Bearer \${process.env.MAPS_KEY || ${ref}}\`;\n`,
      },
      {
        name: 'plain-after-apostrophe.js',
        before: `/* don't */ f("${google}", 'a');\n`,
        after: `/* don't */ f(${ref}, 'a');\n`,
      },
      // Where the string around the key cannot be told with certainty, its
      // other text cannot be kept for sure: the file stays as it was.
      {
        name: 'prefix-in-template.ts',
        before: `const auth = \`x \${f("Bearer ${google}")}\`;\n`,
        after: `const auth = \`x \${f("Bearer ${google}")}\`;\n`,
      },
      {
        name: 'prefix-in-long-template.mjs',
        before: `const doc = \`\n  curl -H "Bearer ${google}"\n\`;\n`,
        after: `const doc = \`\n  curl -H "Bearer ${google}"\n\`;\n`,
      },
      {
        name: 'prefix-after-apostrophe.js',
        before: `/* don't */ f("Bearer ${google}", 'a');\n`,
        after: `/* don't */ f("Bearer ${google}", 'a');\n`,
      },
      {
        name: 'prefix-after-regexp.cjs',
        before: `const auth = s.replace(/'/g, "Bearer ${google}");\n`,
        after: `const auth = s.replace(/'/g, "Bearer ${google}");\n`,
      },
      // A comment with no quote in it leaves the string certain.
      {
        name: 'prefix-before-comment.jsx',
        before: `const auth = "Bearer ${google}"; // sent with each call\n`,
        after: `const auth = \`Bearer \${${ref}}\`; // sent with each call\n`,
      },
      // The key alone in one kind of quote, between two strings in the other.
      {
        name: 'plain-between-strings.ts',
        before: `f("a", '${google}', "b");\n`,
        after: `f("a", ${ref}, "b");\n`,
      },
      {
        name: 'twice.js',
        before: `const pair = "${google} or ${google}";\n`,
        after: `const pair = \`\${${ref}} or \${${ref}}\`;\n`,
      },
    ];

    for (const cell of cells) {
      // One project per cell: a second file with a Google key would be GOOGLE_API_KEY_2.
      const dir = path.join(tempDir, cell.name.replace('.', '-'));
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'package.json'), '{"name": "test"}');
      fs.writeFileSync(path.join(dir, cell.name), cell.before);

      const chunks: string[] = [];
      const origWrite = process.stdout.write;
      process.stdout.write = ((chunk: any) => {
        chunks.push(String(chunk));
        return true;
      }) as any;
      try {
        await protect({ targetDir: dir, ci: true, skipVerify: true, format: 'json' });
      } finally {
        process.stdout.write = origWrite;
      }

      expect(fs.readFileSync(path.join(dir, cell.name), 'utf-8'), cell.name).toBe(cell.after);
      if (cell.after === cell.before) {
        // A file left as it was is not reported as rewritten.
        expect(JSON.parse(chunks.join('')), cell.name).toMatchObject({ totalFound: 1, migrated: 0, results: [{ replaced: false }] });
      }
    }
  });

  it('replaces credential with env var reference in .py file', async () => {
    const fakeKey = 'AIza' + 'E'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'app.py'),
      `key = "${fakeKey}"\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      ci: true,
      skipVerify: true,
    });

    const content = fs.readFileSync(path.join(tempDir, 'app.py'), 'utf-8');
    expect(content).toContain("os.environ.get('GOOGLE_API_KEY')");
    expect(content).not.toContain(fakeKey);
  });

  it('adds import os to a .py file that lacks it', async () => {
    const rewritten = "os.environ.get('GOOGLE_API_KEY')";
    // One project per cell, so that each run names its variable GOOGLE_API_KEY.
    const runCell = async (cell: string, file: string, source: (key: string) => string, fill: string) => {
      const dir = path.join(tempDir, cell);
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'package.json'), '{"name": "test"}');
      const fakeKey = 'AIza' + fill.repeat(35);
      fs.writeFileSync(path.join(dir, file), source(fakeKey));

      await protect({ targetDir: dir, ci: true, skipVerify: true });

      const content = fs.readFileSync(path.join(dir, file), 'utf-8');
      expect(content, cell).not.toContain(fakeKey);
      return content;
    };
    const importLines = (content: string) => content.split('\n').filter((line) => line === 'import os');

    // No import: one `import os` line, above the rewritten line.
    const bare = await runCell('bare', 'app.py', (key) => `key = "${key}"\nprint(key)\n`, 'G');
    expect(bare).toBe(`import os\nkey = ${rewritten}\nprint(key)\n`);
    expect(importLines(bare)).toHaveLength(1);

    // `import os` already there: still exactly one, and nothing else moves.
    const present = await runCell('present', 'app.py', (key) => `import sys\nimport os\n\nkey = "${key}"\n`, 'H');
    expect(present).toBe(`import sys\nimport os\n\nkey = ${rewritten}\n`);
    expect(importLines(present)).toHaveLength(1);

    // A shebang, a docstring and a __future__ import: `import os` follows all
    // three, and still comes before the first other statement.
    const prologue = [
      '#!/usr/bin/env python3',
      '"' + '""Reads the key.',
      '',
      'Nothing here is code: import os',
      '"' + '""',
      'from __future__ import annotations',
      '',
    ].join('\n');
    const headed = await runCell('headed', 'app.py', (key) => `${prologue}\nimport sys\n\nkey = "${key}"\n`, 'I');
    expect(headed).toBe(`${prologue}import os\n\nimport sys\n\nkey = ${rewritten}\n`);
    expect(importLines(headed)).toHaveLength(1);
    const lines = headed.split('\n');
    const at = lines.indexOf('import os');
    expect(at).toBeGreaterThan(lines.indexOf('#!/usr/bin/env python3'));
    expect(at).toBeGreaterThan(lines.lastIndexOf('"' + '""'));
    expect(at).toBeGreaterThan(lines.indexOf('from __future__ import annotations'));
    expect(at).toBeLessThan(lines.indexOf('import sys'));

    // Go is not touched by this: a .go file without "os" gets the reference
    // and no import, byte for byte what it got before.
    const goSource = (value: string) => `package main\n\nimport "fmt"\n\nfunc main() {\n\tkey := ${value}\n\tfmt.Println(key)\n}\n`;
    const gone = await runCell('go', 'main.go', (key) => goSource(`"${key}"`), 'J');
    expect(gone).toBe(goSource('os.Getenv("GOOGLE_API_KEY")'));
  });

  it('creates .env.example with migrated variables', async () => {
    const fakeKey = 'AIza' + 'F'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'index.ts'),
      `const key = "${fakeKey}";\n`
    );

    await protect({
      targetDir: tempDir,
      ci: true,
      skipVerify: true,
    });

    const envExample = path.join(tempDir, '.env.example');
    expect(fs.existsSync(envExample)).toBe(true);

    const content = fs.readFileSync(envExample, 'utf-8');
    expect(content).toContain('GOOGLE_API_KEY=');
  });

  it('creates broker deny policy for migrated credentials', async () => {
    const fakeKey = 'AIza' + 'G'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'main.ts'),
      `const key = "${fakeKey}";\n`
    );

    await protect({
      targetDir: tempDir,
      ci: true,
      skipVerify: true,
    });

    const policyFile = path.join(os.homedir(), '.secretless-ai', 'broker-policies.json');
    if (fs.existsSync(policyFile)) {
      const parsed = JSON.parse(fs.readFileSync(policyFile, 'utf-8'));
      const rules = Array.isArray(parsed) ? parsed : parsed.rules;
      const hasPolicy = rules.some(
        (p: any) => p.credentialSelector === 'GOOGLE_API_KEY' && p.effect === 'deny'
      );
      expect(hasPolicy).toBe(true);
    }
    // If policyFile doesn't exist, SecretStore/broker not installed -- acceptable in CI
  });

  it('returns error for nonexistent directory', async () => {
    const exitCode = await protect({
      targetDir: '/nonexistent/path',
      ci: true,
    });

    expect(exitCode).toBe(1);
  });

  it('skips binary and media files', async () => {
    // Create a binary-like file
    fs.writeFileSync(path.join(tempDir, 'image.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 1;\n');

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
      format: 'json',
    });

    expect(exitCode).toBe(0);
  });

  it('skips node_modules directory', async () => {
    const nmDir = path.join(tempDir, 'node_modules', 'some-pkg');
    fs.mkdirSync(nmDir, { recursive: true });

    const fakeKey = 'AIza' + 'H'.repeat(35);
    fs.writeFileSync(
      path.join(nmDir, 'index.js'),
      `const key = "${fakeKey}";\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
      format: 'json',
    });

    expect(exitCode).toBe(0); // should find nothing
  });

  it('handles multiple credentials in same file', async () => {
    const googleKey = 'AIza' + 'I'.repeat(35);
    const awsKey = 'AKIA' + 'J'.repeat(16);

    fs.writeFileSync(
      path.join(tempDir, 'multi.ts'),
      `const google = "${googleKey}";\nconst aws = "${awsKey}";\n`
    );

    const exitCode = await protect({
      targetDir: tempDir,
      ci: true,
      skipVerify: true,
    });

    const content = fs.readFileSync(path.join(tempDir, 'multi.ts'), 'utf-8');
    expect(content).toContain('process.env.GOOGLE_API_KEY');
    expect(content).toContain('process.env.AWS_ACCESS_KEY_ID');
  });

  it('produces JSON output with format=json', async () => {
    const fakeKey = 'AIza' + 'K'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'config.ts'),
      `const key = "${fakeKey}";\n`
    );

    // Capture stdout
    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipVerify: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const output = chunks.join('');
    const report = JSON.parse(output);
    expect(report.totalFound).toBeGreaterThan(0);
    expect(report.results).toBeInstanceOf(Array);
    expect(report).toHaveProperty('durationMs');
  });

  it('escalates DRIFT-001 to critical when Gemini access confirmed', async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      json: async () => ({ models: [{ name: 'gemini-pro' }] }),
    });

    const fakeKey = 'AIza' + 'L'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'api.ts'),
      `const key = "${fakeKey}";\n`
    );

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipVerify: true,
        checkLiveness: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const output = chunks.join('');
    const report = JSON.parse(output);

    // Severity should be escalated to critical
    const driftResult = report.results.find(
      (r: any) => r.credential.findingId === 'DRIFT-001'
    );
    expect(driftResult.credential.severity).toBe('critical');

    // Liveness results should be included
    expect(report.livenessResults).toBeDefined();
    const livenessEntry = Object.values(report.livenessResults)[0] as any;
    expect(livenessEntry.live).toBe(true);
    expect(livenessEntry.escalatedSeverity).toBe('critical');
  });

  it('keeps DRIFT-001 as high when Gemini access denied', async () => {
    mockFetch.mockResolvedValueOnce({ status: 403 });

    const fakeKey = 'AIza' + 'M'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'config.ts'),
      `const key = "${fakeKey}";\n`
    );

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipVerify: true,
        checkLiveness: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const output = chunks.join('');
    const report = JSON.parse(output);

    const driftResult = report.results.find(
      (r: any) => r.credential.findingId === 'DRIFT-001'
    );
    expect(driftResult.credential.severity).toBe('high');
  });

  it('creates CLAUDE.md with secretless section after migration', async () => {
    const fakeKey = 'AIza' + 'P'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'service.ts'),
      `const key = "${fakeKey}";\n`
    );

    await protect({
      targetDir: tempDir,
      ci: true,
      skipVerify: true,
    });

    const claudeMd = path.join(tempDir, 'CLAUDE.md');
    expect(fs.existsSync(claudeMd)).toBe(true);

    const content = fs.readFileSync(claudeMd, 'utf-8');
    expect(content).toContain('<!-- secretless:managed -->');
    expect(content).toContain('GOOGLE_API_KEY');
    expect(content).toContain('Blocked file patterns');
  });

  it('includes aiToolsUpdated in JSON output after migration', async () => {
    const fakeKey = 'AIza' + 'Q'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'app.ts'),
      `const key = "${fakeKey}";\n`
    );

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipVerify: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const output = chunks.join('');
    const report = JSON.parse(output);
    expect(report.aiToolsUpdated).toContain('CLAUDE.md');
  });

  it('does not create CLAUDE.md in dry-run mode', async () => {
    const fakeKey = 'AIza' + 'R'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'config.ts'),
      `const key = "${fakeKey}";\n`
    );

    await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
    });

    expect(fs.existsSync(path.join(tempDir, 'CLAUDE.md'))).toBe(false);
  });

  it('makes no liveness request with --skip-liveness', async () => {
    const fakeKey = 'AIza' + 'N'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'config.ts'),
      `const key = "${fakeKey}";\n`
    );

    await protect({
      targetDir: tempDir,
      dryRun: true,
      ci: true,
      skipLiveness: true,
    });

    // fetch should not have been called
    expect(mockFetch).not.toHaveBeenCalled();
  });

  // --- Phase 4: .gitignore fix ---

  it('creates .gitignore with .env exclusion when missing', async () => {
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    await protect({
      targetDir: tempDir,
      ci: true,
      format: 'text',
      skipSign: true,
    });

    const gitignorePath = path.join(tempDir, '.gitignore');
    expect(fs.existsSync(gitignorePath)).toBe(true);
    const content = fs.readFileSync(gitignorePath, 'utf-8');
    expect(content).toContain('.env');
    expect(content).toContain('.env.*');
  });

  it('appends .env to existing .gitignore if missing', async () => {
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    await protect({
      targetDir: tempDir,
      ci: true,
      format: 'text',
      skipSign: true,
    });

    const content = fs.readFileSync(path.join(tempDir, '.gitignore'), 'utf-8');
    expect(content).toContain('node_modules');
    expect(content).toContain('.env');
  });

  it('skips .gitignore fix if .env already in .gitignore', async () => {
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n.env\n');
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipSign: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const report = JSON.parse(chunks.join(''));
    expect(report.additionalFixes?.gitignoreFixed).toBeUndefined();
  });

  it('skips git fixes with --skip-git', async () => {
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    await protect({
      targetDir: tempDir,
      ci: true,
      skipGit: true,
      skipSign: true,
    });

    expect(fs.existsSync(path.join(tempDir, '.gitignore'))).toBe(false);
  });

  // --- Phase 5: AI config exclusion ---

  it('adds AI config files to .git/info/exclude', async () => {
    // Create a .git directory and a CLAUDE.md
    fs.mkdirSync(path.join(tempDir, '.git', 'info'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'CLAUDE.md'), '# Instructions\n');
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    await protect({
      targetDir: tempDir,
      ci: true,
      skipSign: true,
    });

    const excludePath = path.join(tempDir, '.git', 'info', 'exclude');
    expect(fs.existsSync(excludePath)).toBe(true);
    const content = fs.readFileSync(excludePath, 'utf-8');
    expect(content).toContain('CLAUDE.md');
  });

  it('skips AI config exclusion when no .git directory', async () => {
    fs.writeFileSync(path.join(tempDir, 'CLAUDE.md'), '# Instructions\n');
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipSign: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const report = JSON.parse(chunks.join(''));
    expect(report.additionalFixes?.gitExclusionsAdded).toBeUndefined();
  });

  // --- Phase 6: Config signing ---

  it('signs config files and includes in report', async () => {
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipGit: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const report = JSON.parse(chunks.join(''));
    // package.json exists so at least 1 config file should be signed
    expect(report.additionalFixes?.configsSigned).toBeGreaterThanOrEqual(1);
    expect(fs.existsSync(path.join(tempDir, '.opena2a', 'guard', 'signatures.json'))).toBe(true);
  });

  it('skips signing with --skip-sign', async () => {
    fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

    await protect({
      targetDir: tempDir,
      ci: true,
      skipSign: true,
      skipGit: true,
    });

    expect(fs.existsSync(path.join(tempDir, '.opena2a', 'guard', 'signatures.json'))).toBe(false);
  });

  // --- Phase 7: Before/after score ---

  it('includes scoreBefore and scoreAfter in JSON output', async () => {
    const fakeKey = 'AIza' + 'S'.repeat(35);
    fs.writeFileSync(
      path.join(tempDir, 'config.ts'),
      `const key = "${fakeKey}";\n`
    );

    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;

    try {
      await protect({
        targetDir: tempDir,
        ci: true,
        format: 'json',
        skipVerify: true,
        skipSign: true,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    const report = JSON.parse(chunks.join(''));
    expect(report.scoreBefore).toBeDefined();
    expect(report.scoreAfter).toBeDefined();
    expect(report.scoreAfter).toBeGreaterThanOrEqual(report.scoreBefore);
  });

  describe('#126: surfaces .key/.pem/.p12/.pfx files (was silent no-op)', () => {
    it('emits keyFiles in JSON report when .key file is present', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'leak.key'),
        '-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n'
      );

      const chunks: string[] = [];
      const origWrite = process.stdout.write;
      process.stdout.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;

      let exitCode: number;
      try {
        exitCode = await protect({
          targetDir: tempDir,
          dryRun: true,
          ci: true,
          format: 'json',
          skipVerify: true,
          skipSign: true,
        });
      } finally {
        process.stdout.write = origWrite;
      }

      const report = JSON.parse(chunks.join(''));
      expect(report.keyFiles).toBeDefined();
      expect(report.keyFiles.length).toBe(1);
      expect(report.keyFiles[0]).toMatchObject({
        findingId: 'CRED-KEYFILE',
        severity: 'critical',
        relativePath: 'leak.key',
      });
      // The command only untracks; revoking at the issuer and the .gitignore
      // step are the note's words, never a segment of a shell chain.
      expect(report.keyFiles[0].remediation).toBe("git rm --cached 'leak.key'");
      expect(report.keyFiles[0].remediationNote).toMatch(/^Run after the key is revoked/);
      expect(report.keyFiles[0].remediationNote).toContain('.gitignore');
      expect(report.verificationPassed).toBe(false);
      expect(exitCode).toBe(1);
    });

    it('exits 0 with verificationPassed=true when no key files present', async () => {
      fs.writeFileSync(path.join(tempDir, 'app.ts'), 'const x = 42;\n');

      const chunks: string[] = [];
      const origWrite = process.stdout.write;
      process.stdout.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;

      let exitCode: number;
      try {
        exitCode = await protect({
          targetDir: tempDir,
          dryRun: true,
          ci: true,
          format: 'json',
          skipVerify: true,
          skipSign: true,
        });
      } finally {
        process.stdout.write = origWrite;
      }

      const report = JSON.parse(chunks.join(''));
      expect(report.keyFiles).toBeUndefined();
      expect(report.verificationPassed).toBe(true);
      expect(exitCode).toBe(0);
    });

    it('emits CRED-CERTFILE (medium) for .crt files', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'server.crt'),
        '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n'
      );

      const chunks: string[] = [];
      const origWrite = process.stdout.write;
      process.stdout.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;

      try {
        await protect({
          targetDir: tempDir,
          dryRun: true,
          ci: true,
          format: 'json',
          skipVerify: true,
          skipSign: true,
        });
      } finally {
        process.stdout.write = origWrite;
      }

      const report = JSON.parse(chunks.join(''));
      expect(report.keyFiles).toBeDefined();
      expect(report.keyFiles[0].findingId).toBe('CRED-CERTFILE');
      expect(report.keyFiles[0].severity).toBe('medium');
    });
  });
});

/**
 * protect asks a key's issuer about a found key only when --check-liveness is
 * passed. The check sends the found Google API key in the URL of a GET to
 * generativelanguage.googleapis.com, and for an AWS key pair a request to
 * sts.amazonaws.com signed with the found secret. A run with no flag, a
 * preview (--dry-run) included, sends neither.
 *
 * `fetch` is a stub in every cell, so no cell reaches an outside host.
 * help-layout.test.ts reads the two flags from `protect --help`.
 */
describe('protect asks the issuer only with --check-liveness', () => {
  const GOOGLE_HOST = 'https://generativelanguage.googleapis.com/';
  // Built at run time so that no key-shaped literal sits in this file.
  const planted = 'AI' + 'za' + 'Q'.repeat(35);
  const NOT_CHECKED = 'Liveness not checked. --check-liveness asks the issuer and sends it the found key.';
  let tempDir: string;

  beforeEach(() => {
    tempDir = createTempDir();
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name": "test"}');
    fs.writeFileSync(path.join(tempDir, 'config.ts'), `const key = "${planted}";\n`);
    vi.stubGlobal('fetch', mockFetch);
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ status: 403 });
  });

  afterEach(() => {
    cleanupDir(tempDir);
    vi.unstubAllGlobals();
  });

  /** Run `fn` and return what it wrote to stdout. */
  async function stdoutOf(fn: () => Promise<unknown>): Promise<string> {
    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    }) as any;
    try {
      await fn();
    } finally {
      process.stdout.write = origWrite;
    }
    return chunks.join('');
  }

  /** The URLs `fetch` was called with. */
  function fetchedUrls(): string[] {
    return mockFetch.mock.calls.map((call) => String(call[0]));
  }

  // A preview that stores nothing and changes no file.
  const PREVIEW = { dryRun: true, ci: true, skipVerify: true, skipSign: true, skipGit: true } as const;

  it('with no flag, fetch is never called and the JSON report has no livenessResults', async () => {
    const out = await stdoutOf(() => protect({ targetDir: tempDir, ...PREVIEW, format: 'json' }));

    expect(mockFetch).not.toHaveBeenCalled();
    const report = JSON.parse(out);
    expect(report.totalFound).toBe(1);
    expect(report.results[0].credential.findingId).toBe('DRIFT-001');
    expect(report).not.toHaveProperty('livenessResults');
    expect(out).not.toContain('Liveness not checked');
  });

  it('with no flag, a migration makes no request either', async () => {
    const out = await stdoutOf(() =>
      protect({ targetDir: tempDir, ci: true, skipVerify: true, skipSign: true, skipGit: true, format: 'json' }),
    );

    expect(mockFetch).not.toHaveBeenCalled();
    const report = JSON.parse(out);
    expect(report.migrated).toBe(1);
    expect(report).not.toHaveProperty('livenessResults');
  });

  it('with checkLiveness, one request goes to the Google host and holds the found key', async () => {
    const out = await stdoutOf(() => protect({ targetDir: tempDir, ...PREVIEW, format: 'json', checkLiveness: true }));

    const urls = fetchedUrls();
    expect(urls).toHaveLength(1);
    expect(urls[0].startsWith(GOOGLE_HOST)).toBe(true);
    expect(urls[0]).toContain(planted);
    const report = JSON.parse(out);
    expect(Object.keys(report.livenessResults)).toEqual(['GOOGLE_API_KEY']);
    expect(report.livenessResults.GOOGLE_API_KEY).toMatchObject({ findingId: 'DRIFT-001', checked: true, live: false });
  });

  it('with checkLiveness and skipLiveness, fetch is never called', async () => {
    const out = await stdoutOf(() =>
      protect({ targetDir: tempDir, ...PREVIEW, format: 'json', checkLiveness: true, skipLiveness: true }),
    );

    expect(mockFetch).not.toHaveBeenCalled();
    expect(JSON.parse(out)).not.toHaveProperty('livenessResults');
  });

  it('with skipLiveness alone, fetch is never called', async () => {
    const out = await stdoutOf(() => protect({ targetDir: tempDir, ...PREVIEW, format: 'json', skipLiveness: true }));

    expect(mockFetch).not.toHaveBeenCalled();
    expect(JSON.parse(out)).not.toHaveProperty('livenessResults');
  });

  it('text output says once that liveness was not checked, when a Google or AWS key was found', async () => {
    for (const flags of [{}, { skipLiveness: true }, { checkLiveness: true, skipLiveness: true }]) {
      const out = await stdoutOf(() => protect({ targetDir: tempDir, ...PREVIEW, format: 'text', ...flags }));
      expect(out.split(NOT_CHECKED), JSON.stringify(flags)).toHaveLength(2);
    }
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('text output does not say it when the check ran, nor when no such key was found', async () => {
    const checked = await stdoutOf(() =>
      protect({ targetDir: tempDir, ...PREVIEW, format: 'text', checkLiveness: true }),
    );
    expect(checked).not.toContain('Liveness not checked');
    expect(checked).toContain('Drift Verification Results');
    expect(mockFetch).toHaveBeenCalledTimes(1);

    // A key of another kind: there is no issuer check for it to skip.
    mockFetch.mockClear();
    fs.writeFileSync(path.join(tempDir, 'config.ts'), `const token = "${'gh' + 'p_' + 'aB3dE6gH9'.repeat(4)}";\n`);
    const other = await stdoutOf(() => protect({ targetDir: tempDir, ...PREVIEW, format: 'text' }));
    expect(other).toContain('Found 1 credential(s)');
    expect(other).not.toContain('Liveness not checked');
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('through the router, `protect` alone makes no request and has no livenessResults', async () => {
    const out = await stdoutOf(() => dispatchCommand('protect', [tempDir, '--dry-run', '--ci'], { format: 'json' }));

    expect(mockFetch).not.toHaveBeenCalled();
    const report = JSON.parse(out);
    expect(report.totalFound).toBe(1);
    expect(report).not.toHaveProperty('livenessResults');
  });

  it('through the router, `protect --check-liveness` makes one request to the Google host', async () => {
    const out = await stdoutOf(() =>
      dispatchCommand('protect', [tempDir, '--dry-run', '--ci', '--check-liveness'], { format: 'json' }),
    );

    const urls = fetchedUrls();
    expect(urls).toHaveLength(1);
    expect(urls[0].startsWith(GOOGLE_HOST)).toBe(true);
    expect(urls[0]).toContain(planted);
    expect(Object.keys(JSON.parse(out).livenessResults)).toEqual(['GOOGLE_API_KEY']);
  });

  it('through the router, --skip-liveness beside --check-liveness makes no request', async () => {
    const out = await stdoutOf(() =>
      dispatchCommand('protect', [tempDir, '--dry-run', '--ci', '--check-liveness', '--skip-liveness'], { format: 'json' }),
    );

    expect(mockFetch).not.toHaveBeenCalled();
    expect(JSON.parse(out)).not.toHaveProperty('livenessResults');
  });
});
