/**
 * detect, mcp audit, mcp verify and verify print `opena2a check <package>`
 * under a Blocked or Warning registry answer; each one's --help names that
 * command, so the next step a user is shown is one the help documents.
 *
 * Runs each --help from the build.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { TRUST_NEXT_STEP_HELP, trustNextStep } from '../../src/util/trust-answer.js';

const CLI_PATH = resolve(__dirname, '../../dist/index.js');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

let base: string;

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'opena2a-trust-help-'));
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

function help(args: string[]): string {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args, '--help'], {
    encoding: 'utf8',
    timeout: 60_000,
    input: '',
    cwd: base,
    env: {
      ...process.env,
      NODE_OPTIONS: '',
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: base,
      XDG_CONFIG_HOME: join(base, '.config'),
    },
  });
  expect(res.status, res.stderr).toBe(0);
  // Wrapped help may break a line anywhere between words.
  return (res.stdout ?? '').replace(STRIP_ANSI, '').replace(/\s+/g, ' ');
}

describe('the next step for a Blocked or Warning answer is in --help', () => {
  it('is the command the four commands print', () => {
    expect(trustNextStep('my-pkg')).toBe(TRUST_NEXT_STEP_HELP.replace('<package>', 'my-pkg'));
  });

  for (const args of [['detect'], ['mcp', 'audit'], ['mcp', 'verify'], ['verify']]) {
    it(`opena2a ${args.join(' ')} --help names ${TRUST_NEXT_STEP_HELP}`, () => {
      const out = help(args);
      expect(out).toContain(TRUST_NEXT_STEP_HELP);
      expect(out).toMatch(/Blocked or Warning/);
    });
  }

  it('opena2a --help lists the check command and names it the same way', () => {
    const out = help([]);
    expect(out).toMatch(/ check \[options\] \[target\] /);
    expect(out).toContain(TRUST_NEXT_STEP_HELP);
  });
});
