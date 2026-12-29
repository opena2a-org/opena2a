/**
 * Consent, queue and salt are read and written under OPENA2A_HOME when it is
 * set, else under ~/.opena2a. Each cell runs in a child process, so a path
 * built when the module loads is built under the cell's own environment:
 * HOME and USERPROFILE name directory A, OPENA2A_HOME names directory B.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ts from 'typescript';
import { useScratchHome } from './scratch-home.js';

const SRC = join(__dirname, '..', 'src');

const PRINT_CONSENT = 'console.log(String(isContributeEnabled()));';
const QUEUE_AND_TOKEN = `
  queueEvent({ type: 'scan_ping', tool: 'test-tool', toolVersion: '1.0.0', timestamp: '2026-01-01T00:00:00.000Z' });
  console.log(String(/^[a-f0-9]{64}$/.test(getContributorToken())));
`;

const scratch = useScratchHome();
let compiled: string;
let a: string;
let b: string;

beforeAll(() => {
  // The child loads the source as it is now, not a build that may be older.
  compiled = mkdtempSync(join(tmpdir(), 'contribute-compiled-'));
  for (const name of readdirSync(SRC).filter((f) => f.endsWith('.ts'))) {
    const { outputText } = ts.transpileModule(readFileSync(join(SRC, name), 'utf-8'), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    });
    writeFileSync(join(compiled, name.replace(/\.ts$/, '.js')), outputText);
  }
});

afterAll(() => {
  rmSync(compiled, { recursive: true, force: true });
});

beforeEach(() => {
  a = scratch('a');
  b = scratch('b');
  mkdirSync(a);
  mkdirSync(b);
});

/** Run `body` in a child process where any request fails the run; returns what it printed. */
function run(body: string, opena2aHome: string | undefined): string {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: a, USERPROFILE: a };
  delete env.OPENA2A_HOME;
  if (opena2aHome !== undefined) env.OPENA2A_HOME = opena2aHome;
  const script = `
    globalThis.fetch = () => { console.error('a request was made'); process.exit(3); };
    const { isContributeEnabled, queueEvent, getContributorToken } = require(${JSON.stringify(join(compiled, 'index.js'))});
    ${body}
  `;
  const child = spawnSync(process.execPath, ['-e', script], { env, cwd: scratch(), encoding: 'utf-8' });
  expect(child.status, child.stderr).toBe(0);
  return child.stdout.trim();
}

function writeConsent(dir: string, enabled: boolean): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'config.json'), JSON.stringify({ contribute: { enabled } }));
}

describe('with OPENA2A_HOME set', () => {
  it('cell 1: sharing on under OPENA2A_HOME and no file under the real home prints true', () => {
    writeConsent(b, true);
    expect(run(PRINT_CONSENT, b)).toBe('true');
  });

  it('cell 2: sharing off under OPENA2A_HOME and on under the real home prints false', () => {
    writeConsent(join(a, '.opena2a'), true);
    writeConsent(b, false);
    expect(run(PRINT_CONSENT, b)).toBe('false');
  });

  it('no file under OPENA2A_HOME is sharing off, whatever the real home holds', () => {
    writeConsent(join(a, '.opena2a'), true);
    expect(run(PRINT_CONSENT, b)).toBe('false');
  });

  it('the queue and the salt are written there and nothing under the real home', () => {
    expect(run(QUEUE_AND_TOKEN, b)).toBe('true');
    expect(readdirSync(b).sort()).toEqual(['contribute-queue.json', 'contributor-salt']);
    expect(readdirSync(a)).toEqual([]);
  });

  it('a directory that does not exist yet is created, and spaces around the value are trimmed', () => {
    const missing = join(b, 'not', 'there');
    expect(run(QUEUE_AND_TOKEN, `  ${missing}  `)).toBe('true');
    expect(readdirSync(missing).sort()).toEqual(['contribute-queue.json', 'contributor-salt']);
    expect(readdirSync(a)).toEqual([]);
  });

  it('the variable is read on each call, not when the module loads', () => {
    writeConsent(b, true);
    const body = `
      const before = isContributeEnabled();
      process.env.OPENA2A_HOME = ${JSON.stringify(b)};
      console.log([before, isContributeEnabled()].join(' '));
    `;
    expect(run(body, undefined)).toBe('false true');
  });
});

describe('with OPENA2A_HOME unset or blank', () => {
  for (const [what, value] of [['unset', undefined], ['empty', ''], ['only spaces', '   ']] as const) {
    it(`${what}: consent, queue and salt are the files under ~/.opena2a`, () => {
      const real = join(a, '.opena2a');
      writeConsent(real, true);
      expect(run(PRINT_CONSENT, value)).toBe('true');
      expect(run(QUEUE_AND_TOKEN, value)).toBe('true');
      expect(readdirSync(real).sort()).toEqual(['config.json', 'contribute-queue.json', 'contributor-salt']);
      expect(readdirSync(b)).toEqual([]);
      expect(existsSync(scratch('.opena2a'))).toBe(false);
    });
  }
});
