/**
 * The parity contracts release-smoke-corpus.ts applies to a fixture.
 *
 * The harness runs for real, from a copy in a temporary package whose
 * dist/index.js and HMA_CLI_PATH are stubs that print a prepared report, over a
 * corpus of one fixture. So these tests need no build and no corpus checkout.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const HARNESS = path.join(CLI_ROOT, 'scripts', 'release-smoke-corpus.ts');
const NODE_MODULES = path.resolve(CLI_ROOT, '..', '..', 'node_modules');

type Parity = 'byte-identical-to-hma' | 'structurally-equivalent';

const finding = { checkId: 'GIT-001', severity: 'medium', passed: false, fix: 'run secure --fix' };
const report = (over: Record<string, unknown> = {}) =>
  JSON.stringify({ timestamp: '2026-01-01T00:00:00.000Z', score: 90, findings: [finding], ...over }, null, 2) + '\n';

let root: string;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'corpus-parity-'));
  for (const dir of ['scripts', 'dist', 'corpus/repo/benign/one']) {
    fs.mkdirSync(path.join(root, dir), { recursive: true });
  }
  fs.copyFileSync(HARNESS, path.join(root, 'scripts', 'release-smoke-corpus.ts'));
  fs.symlinkSync(NODE_MODULES, path.join(root, 'node_modules'), 'junction');
  fs.writeFileSync(
    path.join(root, 'corpus', 'corpus-manifest.yaml'),
    'corpusName: test\ncorpusVersion: 0.0.0\nconsumers:\n  - name: opena2a-cli\n    surfaces: [repo]\n',
  );
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function runHarness(parity: Parity, opena2a: string | Buffer, hma: string | Buffer) {
  fs.writeFileSync(
    path.join(root, 'corpus/repo/benign/one/manifest.yaml'),
    `fixture: one\nsurface: repo\nintent: benign\nexpected:\n  opena2aCli:\n    parity: ${parity}\n`,
  );
  const stub = (file: string, output: string | Buffer) => {
    fs.writeFileSync(`${file}.out`, output);
    fs.writeFileSync(file, `process.stdout.write(require('fs').readFileSync(__filename + '.out'));\n`);
    return file;
  };
  stub(path.join(root, 'dist', 'index.js'), opena2a);
  const r = spawnSync(process.execPath, ['--import', 'tsx', 'scripts/release-smoke-corpus.ts'], {
    cwd: root,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      OPENA2A_CORPUS_PATH: path.join(root, 'corpus'),
      HMA_CLI_PATH: stub(path.join(root, 'hma.js'), hma),
      // Bakes the golden, so the parity contract is all that can fail.
      OPENA2A_CORPUS_UPDATE_GOLDEN: '1',
    },
  });
  return { status: r.status, output: r.stdout + r.stderr };
}

describe('release-smoke-corpus parity contracts', { timeout: 60_000 }, () => {
  const renamed = report({ findings: [{ ...finding, fix: 'opena2a secure --fix' }] });

  it('byte-identical-to-hma fails on a byte that changes no score, finding or severity, and shows it', () => {
    const r = runHarness('byte-identical-to-hma', renamed, report());
    expect(r.output).toContain('FAIL repo/benign/one');
    expect(r.output).toMatch(/output bytes differ at line \d+: .*opena2a secure --fix.*run secure --fix/);
    expect(r.status).toBe(1);
  });

  it('byte-identical-to-hma fails on a nested timestamp and on a missing final newline', () => {
    const nested = (at: string) => report({ findings: [{ ...finding, timestamp: at }] });
    expect(runHarness('byte-identical-to-hma', nested('a'), nested('b')).status).toBe(1);
    expect(runHarness('byte-identical-to-hma', report().trimEnd(), report()).output).toContain('<end of output>');
  });

  it('byte-identical-to-hma fails on bytes that decode to the same UTF-8 text', () => {
    const withByte = (byte: number) => {
      const b = Buffer.from(report({ note: '#' }));
      b[b.indexOf('#')] = byte;
      return b;
    };
    expect(runHarness('byte-identical-to-hma', withByte(0xfe), withByte(0xff)).status).toBe(1);
  });

  it('byte-identical-to-hma passes when only the run timestamp differs', () => {
    const r = runHarness('byte-identical-to-hma', report({ timestamp: '2026-01-01T00:00:09.000Z' }), report());
    expect(r.output).toContain('ok   repo/benign/one');
    expect(r.status).toBe(0);
  });

  it('structurally-equivalent ignores a fix string and still fails on a score', () => {
    expect(runHarness('structurally-equivalent', renamed, report()).status).toBe(0);
    const r = runHarness('structurally-equivalent', report({ score: 80 }), report());
    expect(r.output).toContain('score mismatch: opena2a=80 hma=90');
    expect(r.status).toBe(1);
  });
});
