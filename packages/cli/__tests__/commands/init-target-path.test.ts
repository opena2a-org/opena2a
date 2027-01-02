/**
 * What `opena2a init <path>` does before it can show a finding: the path it
 * was given is not there, is a file, or is an empty folder.
 *
 * The README's quick start reads `npx opena2a-cli init my-agent`, where
 * `my-agent` stands for the reader's own project folder. Pasted as it stands,
 * or with the folder mistyped, it is the first thing a newcomer sees of the
 * CLI. A path init cannot scan is refused in one message that names it, with
 * a code other than 0 and no assessment: a score printed for a path that was
 * never read would look like a result.
 *
 * Every case runs the built command (dist/index.js, so `npm run build`
 * first) from a temporary folder with the path typed as the README types it,
 * once for the text output and once for `--json`.
 *
 * Nothing leaves the machine: telemetry and the Registry advisory request,
 * the one request init makes, are off. HOME is a temporary folder too, so
 * the command reads and writes nothing of the machine that runs the suite.
 *
 * __tests__/commands/init-exit-code-policy.test.ts holds the exit code for
 * the findings init shows. __tests__/commands/init.test.ts holds the missing
 * path for the value `init()` returns in this process; this file holds what
 * the command prints, exits with and leaves on disk.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');

/** Two runs of the command per case, each well under this. */
const CASE_TIMEOUT_MS = 90_000;

/** The path as the README's quick start types it. */
const TYPED = 'my-agent';

/**
 * The code init exits with for a path it cannot scan. It is 1, the code the
 * CLI already exits with for a wrong argument (`opena2a init --no-such-option`
 * and a second positional argument both exit 1), and the code init's built-in
 * help gives for "the directory does not exist". 2 is not used here: for init
 * it means an unsupported `--format`.
 */
const WRONG_TARGET_EXIT = 1;

/** A line of a Node.js stack trace, and the two marks of an uncaught error. */
const STACK_FRAME = /^\s+at\s.+(:\d+:\d+|\(.*\))\s*$/m;
const UNCAUGHT = /node:internal|\b[A-Za-z]*Error:/;

/** The heading of the assessment's Findings block, and its score line. */
const FINDINGS_HEADING = /^\s*Findings\s*$/m;
const SCORE_LINE = /Security Score/i;

interface Run {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  /** Both channels, for what must appear on neither. */
  all: string;
}

let scratch: string;
let home: string;
let tmp: string;
/** The folder the command is typed in. The typed path is looked for here. */
let cwd: string;
let folders = 0;

function runInit(args: string[]): Run {
  // A clean environment: no variable of the shell that runs the suite reaches
  // the command, and nothing is written under the real home.
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: home,
    USERPROFILE: home,
    TMPDIR: tmp,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_ADVISORIES: 'off',
  };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const result = spawnSync(process.execPath, [CLI_PATH, 'init', ...args], {
    cwd,
    env,
    encoding: 'utf-8',
    timeout: CASE_TIMEOUT_MS / 2,
  });
  if (result.error) throw result.error;
  return {
    code: result.status,
    signal: result.signal,
    stdout: result.stdout,
    stderr: result.stderr,
    all: `${result.stdout}\n${result.stderr}`,
  };
}

/** Every entry below a folder, relative to it, a folder with a trailing slash. */
function entries(dir: string): string[] {
  const found: string[] = [];
  const walk = (rel: string): void => {
    for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const child = path.posix.join(rel, entry.name);
      if (entry.isDirectory()) {
        found.push(`${child}/`);
        walk(child);
      } else {
        found.push(child);
      }
    }
  };
  walk('');
  return found.sort();
}

/** The lines of a run's stderr that hold text. */
function stderrLines(run: Run): string[] {
  return run.stderr.split('\n').filter(line => line.trim() !== '');
}

function expectNoStackTrace(run: Run): void {
  expect(run.signal, run.all).toBeNull();
  expect(run.all).not.toMatch(STACK_FRAME);
  expect(run.all).not.toMatch(UNCAUGHT);
}

function expectNoAssessment(run: Run): void {
  expect(run.all).not.toMatch(FINDINGS_HEADING);
  expect(run.all).not.toMatch(SCORE_LINE);
}

/** The document `--json` prints for a refused path: an error, and no report. */
function expectErrorDocument(run: Run, error: string, directory: string): void {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(run.stdout) as Record<string, unknown>;
  } catch {
    throw new Error(`init --json printed no document (exit ${run.code}):\n${run.all}`);
  }
  expect(parsed.error).toBe(error);
  expect(parsed.directory).toBe(directory);
  expect(String(parsed.message)).toContain(TYPED);
  expect(parsed).not.toHaveProperty('securityScore');
  expect(parsed).not.toHaveProperty('findings');
}

describe('init on the path it is given, before any finding', () => {
  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      throw new Error(`${CLI_PATH} is missing: run \`npm run build\` before this suite`);
    }
    // realpath: the command names the path as resolved, and /tmp is a link on macOS.
    scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-init-target-')));
    home = path.join(scratch, 'home');
    tmp = path.join(scratch, 'tmp');
    fs.mkdirSync(home);
    fs.mkdirSync(tmp);
  });

  afterAll(() => {
    if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
  });

  beforeEach(() => {
    cwd = path.join(scratch, `typed-in-${++folders}`);
    fs.mkdirSync(cwd);
  });

  it('case 1, the path does not exist: one message names it as not found, init exits 1 and creates nothing', () => {
    const target = path.join(cwd, TYPED);

    const run = runInit([TYPED]);

    // The message: the path as typed, in the folder it was looked for in.
    expect(run.stderr.split('\n')[0]).toBe(`Directory not found: ${target}`);
    expect(stderrLines(run).filter(line => /not found/i.test(line))).toHaveLength(1);
    expect(run.stdout).toBe('');
    expect(run.code, run.all).toBe(WRONG_TARGET_EXIT);
    expect(run.code).not.toBe(0);
    expectNoStackTrace(run);
    expectNoAssessment(run);

    const json = runInit([TYPED, '--json']);
    expect(json.code, json.all).toBe(WRONG_TARGET_EXIT);
    expect(json.stderr).toBe('');
    expectErrorDocument(json, 'directory-not-found', target);
    expectNoStackTrace(json);

    // Nothing at the path, and nothing beside it.
    expect(fs.existsSync(target)).toBe(false);
    expect(entries(cwd)).toEqual([]);
  }, CASE_TIMEOUT_MS);

  it('case 2, the path is a regular file: one message says a folder is expected, init exits 1 and creates nothing', () => {
    const target = path.join(cwd, TYPED);
    const content = 'a file, where a folder was meant\n';
    fs.writeFileSync(target, content);

    const run = runInit([TYPED]);

    expect(run.stderr.split('\n')[0]).toBe(`Not a directory: ${target}`);
    expect(stderrLines(run).filter(line => /not a directory/i.test(line))).toHaveLength(1);
    expect(stderrLines(run).filter(line => /expects a folder/.test(line))).toHaveLength(1);
    // The file is there, so the run does not call it missing.
    expect(run.stderr).not.toMatch(/not found/i);
    expect(run.stdout).toBe('');
    expect(run.code, run.all).toBe(WRONG_TARGET_EXIT);
    expect(run.code).not.toBe(0);
    expectNoStackTrace(run);
    expectNoAssessment(run);

    const json = runInit([TYPED, '--json']);
    expect(json.code, json.all).toBe(WRONG_TARGET_EXIT);
    expect(json.stderr).toBe('');
    expectErrorDocument(json, 'not-a-directory', target);
    expectNoStackTrace(json);

    // The file as it was, and nothing beside it.
    expect(fs.readFileSync(target, 'utf-8')).toBe(content);
    expect(entries(cwd)).toEqual([TYPED]);
  }, CASE_TIMEOUT_MS);

  it('case 3, the path is an empty folder: init ends without a stack trace and leaves the folder empty', () => {
    const target = path.join(cwd, TYPED);
    fs.mkdirSync(target);

    const run = runInit([TYPED]);

    expect(run.code, run.all).toBe(0);
    expectNoStackTrace(run);
    expect(run.stderr).not.toMatch(/not found|not a directory/i);
    // The control of cases 1 and 2: a run that does assess a folder prints
    // the heading and the score line those cases look for and do not find.
    expect(run.stdout).toMatch(FINDINGS_HEADING);
    expect(run.stdout).toMatch(SCORE_LINE);

    const json = runInit([TYPED, '--json']);
    expect(json.code, json.all).toBe(0);
    expectNoStackTrace(json);
    expect(JSON.parse(json.stdout)).toHaveProperty('securityScore');

    expect(fs.readdirSync(target)).toEqual([]);
    expect(entries(cwd)).toEqual([`${TYPED}/`]);
  }, CASE_TIMEOUT_MS);
});
