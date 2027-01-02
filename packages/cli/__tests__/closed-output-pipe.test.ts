/**
 * A reader that stops early (`opena2a identity create ... | head -1`) closes
 * its end of the pipe, and the CLI's next write fails with EPIPE. With no
 * listener on process.stdout or process.stderr that was an uncaught error: a
 * stack trace on stderr and exit 1, whatever the command had done.
 *
 * The rule held here (src/util/closed-output.ts, installed by the entry):
 *   - no stack trace and no "EPIPE" or "broken pipe" text on stderr;
 *   - the exit code is the one the command settles on, so a step that exits 1
 *     still exits 1 under `| head`: never 141 (a signal), never a forced 0;
 *   - the command runs to its end with later writes dropped, so the files it
 *     writes are finished.
 *
 * Every case runs the built command (dist/index.js, so `npm run build`
 * first), once with both readers open to learn the code the command settles
 * on, then with one pipe destroyed by the test right after the spawn, which
 * is before the command's first byte: the read end is closed in that call,
 * and the child has not loaded its first module yet. No sleep is needed.
 *
 * Nothing leaves the machine: telemetry is off and none of the commands makes
 * a request. HOME, TMPDIR and the working directory are temporary folders, so
 * the commands read and write nothing of the machine that runs the suite.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const CLI_PATH = path.resolve(__dirname, '../dist/index.js');

/** Two or three runs of the command per case, each well under this. */
const CASE_TIMEOUT_MS = 90_000;

/** What an unhandled EPIPE leaves on stderr: the code, its text, a stack frame. */
const CLOSED_PIPE_NOISE = /EPIPE|broken pipe|\n\s+at /i;

/** 128 + SIGPIPE: the status a shell reports for a step the signal ended. */
const SIGPIPE_STATUS = 141;

type Stream = 'stdout' | 'stderr';

interface Run {
  code: number | null;
  signal: NodeJS.Signals | null;
  /** Empty for a stream the test destroyed. */
  stdout: string;
  stderr: string;
  /** The home the command ran in, kept until the suite ends. */
  home: string;
}

let scratch: string;
let folders = 0;

beforeAll(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-closed-output-'));
});

afterAll(() => {
  fs.rmSync(scratch, { recursive: true, force: true });
});

/** A home of its own for one run; it is the working directory as well. */
function freshHome(): { home: string; env: Record<string, string> } {
  const home = path.join(scratch, `home-${++folders}`);
  const tmp = path.join(scratch, `tmp-${folders}`);
  fs.mkdirSync(home);
  fs.mkdirSync(tmp);
  // A clean environment: no variable of the shell that runs the suite reaches
  // the command, and nothing is written under the real home.
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    TMPDIR: tmp,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_ADVISORIES: 'off',
  };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  return { home, env };
}

/** Run the command; `closed` names the pipe destroyed before the first byte. */
function run(args: string[], closed?: Stream): Promise<Run> {
  const { home, env } = freshHome();
  return new Promise<Run>((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd: home,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: CASE_TIMEOUT_MS / 3,
    });
    const text: Record<Stream, string> = { stdout: '', stderr: '' };
    for (const name of ['stdout', 'stderr'] as const) {
      const stream = child[name];
      if (name === closed) {
        stream.destroy();
        continue;
      }
      stream.setEncoding('utf8');
      stream.on('data', (chunk: string) => {
        text[name] += chunk;
      });
    }
    child.on('error', reject);
    child.on('close', (code, signal) => {
      resolve({ code, signal, stdout: text.stdout, stderr: text.stderr, home });
    });
  });
}

/** The identity `identity create` writes under a home, or undefined. */
function storedIdentityName(home: string): string | undefined {
  const file = path.join(home, '.opena2a', 'aim-core', 'identity.json');
  if (!fs.existsSync(file)) return undefined;
  return (JSON.parse(fs.readFileSync(file, 'utf8')) as { agentName?: string }).agentName;
}

interface Case {
  title: string;
  args: string[];
  /** The code the command settles on. */
  code: number;
  /** What the command prints on the stream the case closes, when it prints there. */
  prints?: RegExp;
  /** What it prints on the other stream, which still has its reader. */
  other?: RegExp;
  /** The agent name of the identity the command writes, when it writes one. */
  writesIdentity?: string;
}

const STDOUT_CLOSED: Case[] = [
  {
    title: 'identity create, which settles on 0 and writes files',
    args: ['identity', 'create', '--name', 'pipe-agent'],
    code: 0,
    prints: /Identity created[\s\S]*Stored in:/,
    writesIdentity: 'pipe-agent',
  },
  {
    title: 'identity check on a capability no policy allows, which settles on 1',
    args: ['identity', 'check', 'db:write'],
    code: 1,
    prints: /DENIED/,
  },
];

const STDERR_CLOSED: Case[] = [
  {
    title: 'identity create, which settles on 0 and writes files',
    args: ['identity', 'create', '--name', 'pipe-agent'],
    code: 0,
    other: /Identity created[\s\S]*Stored in:/,
    writesIdentity: 'pipe-agent',
  },
  {
    title: 'protect --dry-run, which prints its first line on stderr and settles on 0',
    args: ['protect', '--dry-run'],
    code: 0,
    prints: /DRY RUN/,
    other: /No hardcoded credentials detected\./,
  },
  {
    title: 'identity with no subcommand, which prints its usage on stderr and settles on 1',
    args: ['identity'],
    code: 1,
    prints: /Usage: opena2a identity <subcommand>/,
  },
];

function closedPipeCases(closedStream: Stream, cases: Case[]): void {
  const otherStream: Stream = closedStream === 'stdout' ? 'stderr' : 'stdout';
  for (const c of cases) {
    it(c.title, async () => {
      // With both readers: the code the command settles on, and what it prints.
      const open = await run(c.args);
      expect(open.signal).toBeNull();
      expect(open.code).toBe(c.code);
      expect(open.stderr).not.toMatch(CLOSED_PIPE_NOISE);
      if (c.prints) expect(open[closedStream]).toMatch(c.prints);
      if (c.other) expect(open[otherStream]).toMatch(c.other);

      const closed = await run(c.args, closedStream);
      expect(closed.signal).toBeNull();
      expect(closed.code).toBe(open.code);
      // stderr is empty here when it is the stream the case closed.
      expect(closed.stderr).not.toMatch(CLOSED_PIPE_NOISE);
      // The stream that kept its reader still carries the command's output.
      if (c.other) expect(closed[otherStream]).toMatch(c.other);
      // The command ran to its end: what it writes is on disk.
      if (c.writesIdentity) {
        expect(storedIdentityName(open.home)).toBe(c.writesIdentity);
        expect(storedIdentityName(closed.home)).toBe(c.writesIdentity);
      }
    }, CASE_TIMEOUT_MS);
  }
}

describe('a closed output pipe ends the CLI without a stack trace', () => {
  it('dist/index.js exists', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  describe('stdout destroyed before the first byte', () => {
    closedPipeCases('stdout', STDOUT_CLOSED);
  });

  describe('stderr destroyed before the first byte', () => {
    closedPipeCases('stderr', STDERR_CLOSED);
  });
});

const HAS_BASH = spawnSync('bash', ['-c', 'exit 0'], { stdio: 'ignore' }).status === 0;

/**
 * `<cli> <command> | head -1` in bash, which exits with the CLI's own status
 * (PIPESTATUS[0]), not head's. The command line reaches bash as arguments,
 * so no path is pasted into the script.
 */
function runUnderHead(args: string[]): { status: number | null; stdout: string; stderr: string; home: string } {
  const { home, env } = freshHome();
  const result = spawnSync(
    'bash',
    ['-c', '"$@" | head -1; exit "${PIPESTATUS[0]}"', 'bash', process.execPath, CLI_PATH, ...args],
    { cwd: home, env, encoding: 'utf8', timeout: CASE_TIMEOUT_MS / 3 },
  );
  if (result.error) throw result.error;
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, home };
}

describe.skipIf(!HAS_BASH)('under `| head -1` in bash, PIPESTATUS[0] is the code the command settles on', () => {
  it('identity create exits 0, prints its first line and writes the identity', () => {
    const piped = runUnderHead(['identity', 'create', '--name', 'pipe-agent']);
    expect(piped.stderr).not.toMatch(CLOSED_PIPE_NOISE);
    expect(piped.status).not.toBe(SIGPIPE_STATUS);
    expect(piped.status).toBe(0);
    expect(piped.stdout).toBe('Identity created\n');
    expect(storedIdentityName(piped.home)).toBe('pipe-agent');
  }, CASE_TIMEOUT_MS);

  it('identity check on a capability no policy allows exits 1, not 0', () => {
    const piped = runUnderHead(['identity', 'check', 'db:write']);
    expect(piped.stderr).not.toMatch(CLOSED_PIPE_NOISE);
    expect(piped.status).not.toBe(SIGPIPE_STATUS);
    expect(piped.status).toBe(1);
    expect(piped.stdout).toMatch(/^DENIED/);
  }, CASE_TIMEOUT_MS);
});
