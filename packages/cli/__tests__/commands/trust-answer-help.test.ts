/**
 * The next step a Blocked or Warning trust answer prints is a command the
 * tool's own --help names.
 *
 * `detect --registry`, `mcp audit`, `mcp verify` and `verify` print
 * `Next: opena2a check <the package>` under such an answer. Each of the four
 * names that command in its --help, and `opena2a check` is a command the CLI
 * registers. Exercises the built `dist/index.js`, because help is assembled
 * by the command-line parser.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { TRUST_NEXT_STEP_USAGE, trustNextStep } from '../../src/util/trust-answer.js';

const CLI_PATH = resolve(__dirname, '../../dist/index.js');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

let root: string;
let env: NodeJS.ProcessEnv;

function help(args: string[]): string {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args, '--help'], {
    cwd: root,
    encoding: 'utf8',
    timeout: 60_000,
    env,
  });
  expect(res.status).toBe(0);
  // Help is wrapped to the terminal's width; the command is read as words.
  return (res.stdout ?? '').replace(STRIP_ANSI, '').replace(/\s+/g, ' ');
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'opena2a-trust-help-'));
  const home = join(root, 'home');
  mkdirSync(home);
  env = {
    PATH: process.env.PATH,
    HOME: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    OPENA2A_TELEMETRY: 'off',
    NO_COLOR: '1',
  };
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('the next step of a Blocked or Warning trust answer is in --help', () => {
  it('the printed next step is the usage form with the package name in it', () => {
    expect(TRUST_NEXT_STEP_USAGE).toBe('opena2a check <package>');
    expect(trustNextStep('some-package')).toBe(TRUST_NEXT_STEP_USAGE.replace('<package>', 'some-package'));
  });

  it.each([
    ['detect', ['detect']],
    ['mcp audit', ['mcp', 'audit']],
    ['mcp verify', ['mcp', 'verify']],
    ['verify', ['verify']],
  ])('opena2a %s --help names it', (_command, args) => {
    const text = help(args);
    expect(text).toContain(TRUST_NEXT_STEP_USAGE);
    expect(text).toMatch(/Blocked or Warning/);
  });

  it('opena2a --help lists check, and check answers its own --help', () => {
    expect(help([])).toContain(`$ ${TRUST_NEXT_STEP_USAGE}`);
    expect(help(['check'])).toMatch(/Usage: opena2a check\b/);
  });
});
