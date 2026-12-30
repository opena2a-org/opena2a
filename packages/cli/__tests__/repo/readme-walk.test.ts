/**
 * packages/cli/README.md is the README npm publishes with opena2a-cli. A walk
 * of 0.10.13 ran its commands in order and two exited 1:
 *
 *   line 7    npx opena2a-cli review
 *             With no target, `review` scores whatever the working directory
 *             holds, and exits 1 for a score below 50.
 *   line 39   opena2a "find leaked credentials"
 *             The quotes make it one argument, which 0.10.13 reads as the name
 *             of a command it does not have. The build in this workspace takes
 *             the quoted phrase too; an installed 0.10.13 does not.
 *
 * This suite takes the two commands, and the lines the README prints before
 * the first one in its block, from the README's text. A shell runs them as
 * written in a fresh directory, and each must exit 0.
 *
 * On the PATH, `opena2a` and `npx opena2a-cli` start this workspace's build.
 * Any other `npx` package exits 1, so `review` reports its HackMyAgent scan as
 * not run instead of downloading it, and a preload fails every connection.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const README = fs.readFileSync(path.join(CLI_ROOT, 'README.md'), 'utf-8');

/** The command lines of each ```bash block, in reading order, comments included. */
const BLOCKS = [...README.matchAll(/^```bash\n([\s\S]*?)^```/gm)].map((m) =>
  m[1].split('\n').filter((line) => line.trim() !== ''),
);

const STARTS_CLI = /^(npx opena2a-cli|opena2a)(\s|$)/;

/** The block with the first command that starts the CLI, and that command's place in it. */
const firstBlock = BLOCKS.find((block) => block.some((line) => STARTS_CLI.test(line))) ?? [];
const firstIndex = firstBlock.findIndex((line) => STARTS_CLI.test(line));
/** Line 7 of the 0.10.13 README, and what its block tells the reader to run before it. */
const FIRST = firstBlock[firstIndex];
const BEFORE_FIRST = firstBlock.slice(0, firstIndex);
/** Line 39 of the 0.10.13 README: the natural-language example. */
const NATURAL = BLOCKS.flat().filter((line) => /#.*natural language/i.test(line));

const OFFLINE_PRELOAD = `
require('node:net').Socket.prototype.connect = function () {
  const error = Object.assign(new Error('this test runs offline'), { code: 'ENETUNREACH' });
  process.nextTick(() => this.destroy(error));
  return this;
};
`;

let base: string;
let cwd: string;
let env: NodeJS.ProcessEnv;

beforeEach(() => {
  base = fs.mkdtempSync(path.join(tmpdir(), 'readme-walk-'));
  const dir = (name: string): string => {
    const full = path.join(base, name);
    fs.mkdirSync(full);
    return full;
  };
  cwd = dir('cwd');
  const bin = dir('bin');
  const home = dir('home');
  const script = (name: string, body: string) =>
    fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  const cli = `exec '${process.execPath}' '${CLI_PATH}' "$@"`;
  script('opena2a', cli);
  script('npx', `[ "$1" = opena2a-cli ] || exit 1\nshift\n${cli}`);
  // `review` opens its report in a browser; here nothing opens.
  script('open', 'exit 0');
  script('xdg-open', 'exit 0');
  const preload = path.join(base, 'offline.cjs');
  fs.writeFileSync(preload, OFFLINE_PRELOAD);
  env = {
    PATH: [bin, path.dirname(process.execPath), '/usr/bin', '/bin', '/usr/sbin', '/sbin'].join(':'),
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    OPENA2A_HOME: dir('opena2a-home'),
    TMPDIR: dir('tmp'),
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    NODE_OPTIONS: `--require ${JSON.stringify(preload)}`,
  };
});

afterEach(() => {
  fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

/** Runs a README line as written and expects exit code 0; returns its stdout. */
function expectExitZero(line: string): string {
  const res = spawnSync('/bin/sh', ['-c', line], { cwd, env, encoding: 'utf8', timeout: 90000 });
  expect(res.status, `${line}\n${res.stdout}\n${res.stderr}`).toBe(0);
  return res.stdout;
}

describe('the README commands the walk of opena2a-cli 0.10.13 failed at', () => {
  it('are both in the README', () => {
    expect(FIRST).toMatch(/^npx opena2a-cli review\b/);
    expect(NATURAL).toHaveLength(1);
    expect(NATURAL[0]).toMatch(STARTS_CLI);
  });

  it('the first command exits 0 in an empty directory, after the lines above it', () => {
    BEFORE_FIRST.forEach(expectExitZero);
    expect(expectExitZero(FIRST)).toMatch(/Score: \d+\/100/);
  }, 120000);

  it('the first command exits 0 beside a project that scores below 50', () => {
    // `review` with no target would score this neighbour too, and exit 1.
    const other = path.join(cwd, 'other-project');
    fs.mkdirSync(other);
    fs.writeFileSync(path.join(other, 'package.json'), '{"name":"other-project","version":"1.0.0"}\n');
    // The shape of a key, assembled here so this file holds none; it opens nothing.
    const keyShaped = ['sk', 'ant', 'api03', 'A'.repeat(85)].join('-');
    fs.writeFileSync(path.join(other, 'agent.js'), `const key = "${keyShaped}";\n`);

    BEFORE_FIRST.forEach(expectExitZero);
    expect(expectExitZero(FIRST)).toMatch(/Score: \d+\/100/);
  }, 120000);

  it('the natural-language example passes its words unquoted, the form 0.10.13 also runs', () => {
    // Exit code 0 from this build does not show it: a quoted phrase exits 0 here and 1 in 0.10.13.
    expect(NATURAL[0].replace(/\s#.*$/, '')).not.toMatch(/["']/);
  });

  it('the natural-language example exits 0 in an empty directory and names a command', () => {
    expect(expectExitZero(NATURAL[0])).toMatch(/Matched: opena2a \S+/);
  }, 120000);
});
