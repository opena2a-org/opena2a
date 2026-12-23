import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { protect, type ProtectOptions } from '../../src/commands/protect.js';

/**
 * protect on a project whose source file holds a whole PEM private key (#270).
 *
 * No key is committed here: each test generates one and deletes it with its
 * project. Every run compares everything protect prints with the body lines
 * of that key, and the source file with what it was before.
 *
 * protect stores what it migrates under the home directory, so it runs in a
 * throwaway HOME with `security` and `secret-tool` stubs that exit 1 first on
 * PATH (the same sandbox as protect.test.ts). No test reaches the developer's
 * keychain, vault or shell profile.
 */
const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-pemkey-home-'));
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
  return { root, saved };
});

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

function generatedKey(): string {
  return crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  }).privateKey;
}

/** The base64 lines of a PEM block: the key itself, without the marker lines. */
function bodyLines(pem: string): string[] {
  return pem.split('\n').filter(line => line.length >= 20 && !line.startsWith('-'));
}

// A made-up value with the shape of a provider API key, assembled here so
// that no token-shaped literal is in this file.
const API_KEY = 'sk-ant-' + 'api03-' + 'Zq7mW2'.repeat(8);

describe('protect reports a PEM private key written into a source file', () => {
  let projectDir: string;
  let pem: string;
  let source: string;
  /** Everything protect wrote, to stdout and to stderr. */
  let out: string;
  /** What it wrote to stdout alone: the JSON report, in JSON mode. */
  let stdout: string;

  beforeEach(() => {
    projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-pemkey-'));
    pem = generatedKey();
    source = `'use strict';\nconst signingKey = \`${pem}\`;\nmodule.exports = { signingKey };\n`;
    fs.writeFileSync(path.join(projectDir, 'app.js'), source);
    out = '';
    stdout = '';
    const toStdout = (chunk: unknown): boolean => { stdout += String(chunk); out += String(chunk); return true; };
    const toStderr = (chunk: unknown): boolean => { out += String(chunk); return true; };
    vi.spyOn(process.stdout, 'write').mockImplementation(toStdout as typeof process.stdout.write);
    vi.spyOn(process.stderr, 'write').mockImplementation(toStderr as typeof process.stderr.write);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(projectDir, { recursive: true, force: true });
  });

  const run = (options: Partial<ProtectOptions>) =>
    protect({ targetDir: projectDir, ci: true, skipSign: true, skipGit: true, skipLiveness: true, ...options });

  function expectNoKeyMaterial(): void {
    expect(bodyLines(pem).length).toBeGreaterThan(0);
    for (const line of bodyLines(pem)) expect(out).not.toContain(line);
  }

  it('lists the key as a finding in the JSON report and exits 1', async () => {
    const exitCode = await run({ dryRun: true, format: 'json' });

    const report = JSON.parse(stdout);
    expect(report.embeddedKeys).toEqual([
      expect.objectContaining({
        findingId: 'CRED-PEMKEY',
        severity: 'critical',
        label: 'PRIVATE KEY',
        relativePath: 'app.js',
        filePath: path.join(projectDir, 'app.js'),
        line: 2,
      }),
    ]);
    expect(report.verificationPassed).toBe(false);
    expect(exitCode).toBe(1);
    expectNoKeyMaterial();
  });

  it('prints the finding with its place in text mode and exits 1', async () => {
    const exitCode = await run({ dryRun: true });

    expect(out).toContain('Private keys written in text files');
    expect(out).toContain('CRED-PEMKEY');
    expect(out).toContain('app.js:2');
    expect(out).not.toContain('No hardcoded credentials detected');
    expect(exitCode).toBe(1);
    expectNoKeyMaterial();
  });

  it('leaves the source file as it was when it runs for real', async () => {
    const exitCode = await run({ format: 'json' });

    expect(exitCode).toBe(1);
    expect(fs.readFileSync(path.join(projectDir, 'app.js'), 'utf-8')).toBe(source);
    expect(fs.readdirSync(projectDir)).toEqual(['app.js']);
    expectNoKeyMaterial();
  });

  it('removes control characters of a file name before printing it', async () => {
    fs.renameSync(path.join(projectDir, 'app.js'), path.join(projectDir, 'a\x1b[2Jb.js'));

    await run({ dryRun: true });

    expect(out).toContain('a[2Jb.js:2');
    expect(out).not.toContain('\x1b[2J');
  });

  it('reports the key beside a credential it previews, and still exits 1', async () => {
    fs.writeFileSync(path.join(projectDir, 'client.js'), `const client = new Client({ apiKey: "${API_KEY}" });\n`);

    const exitCode = await run({ dryRun: true, format: 'json' });

    const report = JSON.parse(stdout);
    expect(report.totalFound).toBe(1);
    expect(report.embeddedKeys).toHaveLength(1);
    expect(exitCode).toBe(1);
    expectNoKeyMaterial();
  });

  it('migrates the other credential, leaves the key block in place and exits 1', async () => {
    fs.writeFileSync(path.join(projectDir, 'client.js'), `const client = new Client({ apiKey: "${API_KEY}" });\n`);

    const exitCode = await run({ format: 'json' });

    const report = JSON.parse(stdout);
    expect(report.migrated).toBe(1);
    expect(report.embeddedKeys).toEqual([
      expect.objectContaining({ findingId: 'CRED-PEMKEY', relativePath: 'app.js', line: 2 }),
    ]);
    expect(report.verificationPassed).toBe(false);
    expect(exitCode).toBe(1);
    expect(fs.readFileSync(path.join(projectDir, 'client.js'), 'utf-8')).not.toContain(API_KEY);
    expect(fs.readFileSync(path.join(projectDir, 'app.js'), 'utf-8')).toBe(source);
    expect(out).not.toContain(API_KEY);
    expectNoKeyMaterial();
  });

  it('reports nothing for a file that only names the marker lines', async () => {
    const dashes = '-'.repeat(5);
    fs.writeFileSync(
      path.join(projectDir, 'app.js'),
      `const isKey = (pem) => pem.startsWith('${dashes}BEGIN PRIVATE KEY${dashes}') && pem.includes('${dashes}END PRIVATE KEY${dashes}');\n`,
    );

    const exitCode = await run({ dryRun: true, format: 'json' });

    const report = JSON.parse(stdout);
    expect(report.embeddedKeys).toBeUndefined();
    expect(report.verificationPassed).toBe(true);
    expect(exitCode).toBe(0);
  });
});
