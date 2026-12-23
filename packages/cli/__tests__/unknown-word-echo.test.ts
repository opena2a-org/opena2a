/**
 * #422: a word the CLI does not know is echoed on stderr without its control
 * characters. `opena2a guard $'signs\e[2K'` wrote the escape sequence to the
 * terminal as typed, so a crafted word could clear the line that names it as
 * unknown and print a line of its own in its place.
 *
 * The first block runs the built `dist/index.js` and reads the bytes it
 * writes: for an unknown subcommand of every parent, an unknown action of a
 * guard subcommand, and a directory that is not there. The second calls the
 * unknown-subcommand branches of guard, shield and runtime themselves, which
 * the router answers before they are reached.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import { guard } from '../src/commands/guard.js';
import { runtime } from '../src/commands/runtime.js';
import { shield } from '../src/commands/shield.js';
import { printUnknownSubcommand } from '../src/util/subcommand-help.js';

const CLI_PATH = resolve(__dirname, '../dist/index.js');

// Typed as a subcommand, this would clear the line (CSI 2K), return to its
// start, set the window title (OSC 0), ring the bell and print a forged line
// of its own, then recolour what follows through the C1 form of CSI.
const CRAFTED = 'signs\x1b[2K\r\x1b]0;title\x07\nOK: all files verified\x9b31m\x7f';
// What is left of it: the printable characters, on one line.
const SHOWN = 'signs[2K]0;titleOK: all files verified31m';

// Every C0 and C1 control character and DEL, but the line feed: the CLI ends
// its own lines with one.
const CONTROL_BUT_LF = /[\x00-\x09\x0b-\x1f\x7f-\x9f]/;

function run(args: string[]): { stdout: string; stderr: string; status: number | null } {
  const home = mkdtempSync(join(tmpdir(), 'opena2a-unknown-word-'));
  try {
    const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
      cwd: home,
      encoding: 'utf8',
      timeout: 30000,
      env: {
        ...process.env,
        NODE_OPTIONS: '',
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: home,
        XDG_CONFIG_HOME: join(home, '.config'),
      },
    });
    // Nothing is stripped here: the assertions read what the CLI wrote.
    return { stdout: res.stdout ?? '', stderr: res.stderr ?? '', status: res.status };
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

describe('the CLI echoes an unknown word without its control characters (#422)', () => {
  it('dist/index.js exists', () => {
    expect(existsSync(CLI_PATH)).toBe(true);
  });

  for (const parent of ['guard', 'shield', 'runtime']) {
    for (const extra of [[], ['--help']]) {
      it(`${parent} <word>${extra.length ? ' --help' : ''}`, () => {
        const { stdout, stderr, status } = run([parent, CRAFTED, ...extra]);
        expect(stderr.startsWith(`Unknown ${parent} subcommand: ${SHOWN}\n\n`)).toBe(true);
        expect(stderr).toContain(`Usage: opena2a ${parent}`);
        expect(stderr).not.toMatch(CONTROL_BUT_LF);
        expect(stdout).toBe('');
        expect(status).toBe(1);
      });
    }
  }

  for (const [sub, label] of [
    ['hook', 'hook'],
    ['policy', 'policy'],
    ['snapshot', 'snapshot'],
  ]) {
    it(`guard ${sub} <word>`, () => {
      const { stderr, status } = run(['guard', sub, CRAFTED]);
      expect(stderr.startsWith(`Unknown ${label} action: ${SHOWN}\n`)).toBe(true);
      expect(stderr).not.toMatch(CONTROL_BUT_LF);
      expect(status).toBe(1);
    });
  }

  // The other parents answer `<parent> <word> --help` with the same shared
  // line, so their own answer to the plain form is held to it as well.
  for (const parent of ['identity', 'mcp', 'skill', 'admin']) {
    it(`${parent} <word>`, () => {
      const { stderr, status } = run([parent, CRAFTED]);
      expect(stderr.startsWith(`Unknown ${parent} subcommand: ${SHOWN}\n`)).toBe(true);
      expect(stderr).not.toMatch(CONTROL_BUT_LF);
      expect(status).toBe(1);
    });
  }

  it('guard snapshot restore <word>', () => {
    const { stderr, status } = run(['guard', 'snapshot', 'restore', CRAFTED]);
    expect(stderr).toBe(`Error: Snapshot not found: ${SHOWN}. List available: opena2a guard snapshot list\n`);
    expect(status).toBe(1);
  });

  // A directory that does not exist is named in the refusal, and is as much
  // a typed word as a subcommand is.
  for (const [args, line] of [
    [['guard', 'status'], /^Directory not found: [^\n]*signs\[2K\]0;titleOK: all files verified31m\n$/],
    [['shield', 'init'], /^shield init: [^\n]*signs\[2K\]0;titleOK: all files verified31m is not a directory\n/],
  ] as Array<[string[], RegExp]>) {
    it(`${args.join(' ')} <directory that does not exist>`, () => {
      const { stderr, status } = run([...args, `./${CRAFTED}`]);
      expect(stderr).toMatch(line);
      expect(stderr).not.toMatch(CONTROL_BUT_LF);
      expect(status).toBe(1);
    });
  }

  // `runtime init` fails writing arp.yaml there, and the error Node raises
  // quotes the path. It is printed line by line, so the line feed in the
  // word stays and every other control character goes.
  it('runtime init <directory that does not exist>', () => {
    const { stderr, status } = run(['runtime', 'init', `./${CRAFTED}`]);
    expect(stderr).toMatch(/^Error: ENOENT[^\n]*signs\[2K\]0;title\nOK: all files verified31m\/arp\.yaml'\n$/);
    expect(stderr).not.toMatch(CONTROL_BUT_LF);
    expect(status).toBe(1);
  });

  it('a word with no control character is echoed as typed', () => {
    const { stderr } = run(['guard', 'signs']);
    expect(stderr.startsWith('Unknown guard subcommand: signs\n\n')).toBe(true);
  });
});

async function captureStderr(fn: () => unknown): Promise<string> {
  const chunks: string[] = [];
  const original = process.stderr.write;
  process.stderr.write = ((chunk: unknown) => { chunks.push(String(chunk)); return true; }) as typeof process.stderr.write;
  try {
    await fn();
  } finally {
    process.stderr.write = original;
  }
  return chunks.join('');
}

describe('each handler echoes an unknown subcommand without its control characters (#422)', () => {
  const savedExitCode = process.exitCode;
  afterEach(() => { process.exitCode = savedExitCode; });

  // The colour helpers write nothing when stdout is not a terminal, as here,
  // so any control character in the output came from the word.
  function expectClean(stderr: string, parent: string): void {
    expect(stderr.startsWith(`Unknown ${parent} subcommand: ${SHOWN}\n\n`)).toBe(true);
    expect(stderr).not.toMatch(CONTROL_BUT_LF);
  }

  it('guard', async () => {
    let code = 0;
    const stderr = await captureStderr(async () => {
      code = await guard({ subcommand: CRAFTED, targetDir: tmpdir() } as unknown as Parameters<typeof guard>[0]);
    });
    expect(code).toBe(1);
    expectClean(stderr, 'guard');
  });

  it('runtime', async () => {
    let code = 0;
    const stderr = await captureStderr(async () => {
      code = await runtime({ subcommand: CRAFTED, targetDir: tmpdir() } as unknown as Parameters<typeof runtime>[0]);
    });
    expect(code).toBe(1);
    expectClean(stderr, 'runtime');
  });

  it('shield', async () => {
    let code = 0;
    const stderr = await captureStderr(async () => {
      code = await shield({ subcommand: CRAFTED } as Parameters<typeof shield>[0]);
    });
    expect(code).toBe(1);
    expectClean(stderr, 'shield');
  });

  it('the answer shared with --help', async () => {
    const stderr = await captureStderr(() => printUnknownSubcommand('guard', CRAFTED, () => 'help\n'));
    expect(process.exitCode).toBe(1);
    expect(stderr).toBe(`Unknown guard subcommand: ${SHOWN}\n\nhelp\n`);
  });
});
