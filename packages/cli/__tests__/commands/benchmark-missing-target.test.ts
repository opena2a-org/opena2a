/**
 * `benchmark` on a target it cannot scan must not print a rating.
 *
 * The HardeningScanner resolves on a missing directory instead of throwing, so
 * a mistyped path in a CI step used to print `Rating: Partial` and
 * `L1: 100%` and exit 0: a passing gate over a run that read nothing. A target
 * that does not exist, is not a directory or cannot be read is refused before
 * any scan, with exit 2 (a command error, distinct from findings) and no score
 * on either channel.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

const L1_IDS = ['CRED-002', 'CRED-003', 'CRED-004', 'PERM-001', 'PERM-002'];

const CATEGORIES = [
  {
    id: 5, name: 'Credential Protection', description: '',
    controls: [
      { id: 'C5a', name: 'x', category: 'cred', level: 'L1', scored: true, description: '', checkIds: ['CRED-002', 'CRED-003', 'CRED-004'] },
    ],
  },
  {
    id: 2, name: 'Capability & Authorization', description: '',
    controls: [{ id: 'C2', name: 'x', category: 'cap', level: 'L1', scored: true, description: '', checkIds: ['PERM-001', 'PERM-002'] }],
  },
];

/** Records every scan the command starts, so a refusal can prove none ran. */
const scanner = vi.hoisted(() => ({ scan: vi.fn(async () => ({ findings: [] as unknown[] })) }));
const credentialScan = vi.hoisted(() => ({ calls: 0, dirs: [] as string[] }));

vi.mock('hackmyagent', () => ({
  OASB_1_NAME: 'OASB-1',
  OASB_1_VERSION: '1.0',
  OASB_1_CATEGORIES: CATEGORIES,
  getControlsForLevel: (lvl: string) =>
    CATEGORIES.flatMap(c => c.controls).filter(c => (lvl === 'L1' ? c.level === 'L1' : true)),
  getCheckIdsForLevel: () => L1_IDS,
  calculateRating: (l1: number) => (l1 === 100 ? 'Certified' : l1 >= 90 ? 'Passing' : 'Not Passing'),
  HardeningScanner: class {
    scan = scanner.scan;
  },
}));

vi.mock('../../src/util/credential-patterns.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/credential-patterns.js')>();
  return {
    ...actual,
    scanCredentialsWithCoverage: async (dir: string) => {
      credentialScan.calls += 1;
      credentialScan.dirs.push(dir);
      return { matches: [], filesScanned: 0, placeholdersSkipped: 0, skippedDirs: [] };
    },
  };
});

const { benchmark } = await import('../../src/commands/benchmark.js');

function captureOutput(fn: () => Promise<number>): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const stdoutChunks: string[] = [];
  const stderrChunks: string[] = [];
  const origStdout = process.stdout.write;
  const origStderr = process.stderr.write;
  process.stdout.write = ((chunk: any) => { stdoutChunks.push(String(chunk)); return true; }) as any;
  process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;

  return fn().then(exitCode => {
    process.stdout.write = origStdout;
    process.stderr.write = origStderr;
    return { exitCode, stdout: stdoutChunks.join(''), stderr: stderrChunks.join('') };
  }).catch(err => {
    process.stdout.write = origStdout;
    process.stderr.write = origStderr;
    throw err;
  });
}

let tmp: string;

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(tmpdir(), 'bench-target-'));
  scanner.scan.mockClear();
  credentialScan.calls = 0;
  credentialScan.dirs = [];
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('benchmark refuses a target it cannot scan', () => {
  it('a missing directory exits 2, names the target and prints no score', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a benchmark: ${target} does not exist, so nothing was scanned.\n`
      + `  Verify: ls -ld ${target}\n`,
    );
    expect(r.stdout).not.toContain('Rating:');
    expect(r.stdout).not.toContain('%');
    expect(r.stderr).not.toContain('%');
    expect(scanner.scan).not.toHaveBeenCalled();
    expect(credentialScan.calls).toBe(0);
  });

  it('a relative missing target is shown resolved', async () => {
    const cwd = process.cwd();
    process.chdir(tmp);
    try {
      const r = await captureOutput(() => benchmark({ targetDir: 'typo-dir' }));
      expect(r.exitCode).toBe(2);
      const shown = path.join(process.cwd(), 'typo-dir');
      expect(r.stderr).toContain(`opena2a benchmark: ${shown} does not exist, so nothing was scanned.\n`);
    } finally {
      process.chdir(cwd);
    }
  });

  it('a file exits 2 with the not-a-directory line', async () => {
    const target = path.join(tmp, 'afile');
    fs.writeFileSync(target, 'not a directory\n');
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a benchmark: ${target} is not a directory, so nothing was scanned.\n`
      + `  Verify: ls -ld ${target}\n`,
    );
    expect(r.stdout).toBe('');
    expect(scanner.scan).not.toHaveBeenCalled();
  });

  it('a path below a file exits 2 as missing', async () => {
    fs.writeFileSync(path.join(tmp, 'afile'), 'x');
    const target = path.join(tmp, 'afile', 'sub');
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toContain(`opena2a benchmark: ${target} does not exist, so nothing was scanned.\n`);
    expect(scanner.scan).not.toHaveBeenCalled();
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'an unreadable directory exits 2 with the could-not-be-read line',
    async () => {
      const target = path.join(tmp, 'locked');
      fs.mkdirSync(target);
      fs.chmodSync(target, 0o000);
      try {
        const r = await captureOutput(() => benchmark({ targetDir: target }));
        expect(r.exitCode).toBe(2);
        expect(r.stderr).toBe(
          `opena2a benchmark: ${target} could not be read, so nothing was scanned.\n`
          + `  Verify: ls -ld ${target}\n`,
        );
        expect(r.stdout).toBe('');
        expect(scanner.scan).not.toHaveBeenCalled();
      } finally {
        fs.chmodSync(target, 0o700);
      }
    },
  );

  // Mode 444 lists and cannot be entered: readdir succeeds, so only the
  // search-permission probe refuses it.
  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'a directory without search permission exits 2 with the could-not-be-read line and no scan',
    async () => {
      const target = path.join(tmp, 'listed-not-entered');
      fs.mkdirSync(target);
      fs.writeFileSync(path.join(target, 'SOUL.md'), '# Agent\n');
      fs.chmodSync(target, 0o444);
      try {
        for (const options of [{ targetDir: target }, { targetDir: target, ci: true }, { targetDir: target, format: 'json' }]) {
          const r = await captureOutput(() => benchmark(options));
          expect(r.exitCode).toBe(2);
          expect(r.stderr).toBe(
            `opena2a benchmark: ${target} could not be read, so nothing was scanned.\n`
            + `  Verify: ls -ld ${target}\n`,
          );
          expect(r.stdout).toBe('');
        }
        expect(scanner.scan).not.toHaveBeenCalled();
        expect(credentialScan.calls).toBe(0);
      } finally {
        fs.chmodSync(target, 0o700);
      }
    },
  );

  it('shows a control character in the target as an escape and gives Verify the <dir> placeholder', async () => {
    const target = path.join(tmp, 'my dir\x1b[31mx');
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).not.toContain('\x1b');
    expect(r.stderr).toBe(
      `opena2a benchmark: $'${tmp}/my dir\\e[31mx' does not exist, so nothing was scanned.\n`
      + '  Verify: ls -ld <dir>\n',
    );
  });

  it('shows a bidi override (U+202E) in the target as \\u202e, never raw', async () => {
    const rlo = String.fromCodePoint(0x202e);
    const target = path.join(tmp, `report${rlo}gnp.txt`);
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).not.toContain(rlo);
    expect(r.stderr).toBe(
      `opena2a benchmark: $'${tmp}/report\\u202egnp.txt' does not exist, so nothing was scanned.\n`
      + '  Verify: ls -ld <dir>\n',
    );
    expect(scanner.scan).not.toHaveBeenCalled();
  });

  it('shows a zero-width space (U+200B) in the target as \\u200b, never raw', async () => {
    const zwsp = String.fromCodePoint(0x200b);
    const target = path.join(tmp, `my${zwsp}dir`);
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).not.toContain(zwsp);
    expect(r.stderr).toBe(
      `opena2a benchmark: $'${tmp}/my\\u200bdir' does not exist, so nothing was scanned.\n`
      + '  Verify: ls -ld <dir>\n',
    );
  });

  it('prints a target that needs quoting in the same quoted form on both lines', async () => {
    const target = path.join(tmp, 'my dir');
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a benchmark: '${target}' does not exist, so nothing was scanned.\n`
      + `  Verify: ls -ld '${target}'\n`,
    );
  });

  it("quotes an embedded single quote as '\\''", async () => {
    const target = path.join(tmp, "it's");
    const r = await captureOutput(() => benchmark({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toContain(`  Verify: ls -ld '${tmp}/it'\\''s'\n`);
  });

  it('exit 2 does not depend on --ci or the CI environment', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const prev = process.env.CI;
    process.env.CI = 'true';
    try {
      const r = await captureOutput(() => benchmark({ targetDir: target, ci: true }));
      expect(r.exitCode).toBe(2);
      expect(r.stdout).toBe('');
    } finally {
      if (prev === undefined) delete process.env.CI;
      else process.env.CI = prev;
    }
  });

  it('--format json with a missing target exits 2 and writes no stdout document', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const r = await captureOutput(() => benchmark({ targetDir: target, format: 'json' }));

    expect(r.exitCode).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain(`opena2a benchmark: ${target} does not exist, so nothing was scanned.\n`);
    expect(r.stderr).not.toContain('%');
    expect(scanner.scan).not.toHaveBeenCalled();
  });

  it('positive control: an existing empty directory runs past the check', async () => {
    const r = await captureOutput(() => benchmark({ targetDir: tmp }));

    expect(scanner.scan).toHaveBeenCalledTimes(1);
    expect(scanner.scan).toHaveBeenCalledWith({ targetDir: tmp });
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain('Rating:');
    expect(r.stderr).toBe('');
  });
});

describe('benchmark scans the path its target check looked at', () => {
  it('missing/../ab beside an existing ab is scanned as ab, by both scans', async () => {
    const ab = path.join(tmp, 'ab');
    fs.mkdirSync(ab);
    const given = `${tmp}${path.sep}missing${path.sep}..${path.sep}ab`;
    const r = await captureOutput(() => benchmark({ targetDir: given }));

    expect(r.stderr).toBe('');
    expect(r.exitCode).toBe(0);
    expect(scanner.scan).toHaveBeenCalledTimes(1);
    expect(scanner.scan).toHaveBeenCalledWith({ targetDir: ab });
    expect(credentialScan.dirs).toEqual([ab]);
    expect(r.stdout).toContain('Rating:');
  });

  it('missing/../ab with no ab is refused, and the refusal names ab', async () => {
    const ab = path.join(tmp, 'ab');
    const given = `${tmp}${path.sep}missing${path.sep}..${path.sep}ab`;
    const r = await captureOutput(() => benchmark({ targetDir: given }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a benchmark: ${ab} does not exist, so nothing was scanned.\n`
      + `  Verify: ls -ld ${ab}\n`,
    );
    expect(scanner.scan).not.toHaveBeenCalled();
    expect(credentialScan.calls).toBe(0);
  });

  it.each([['text'], ['json']])('an empty target exits 2 as empty with --format %s, and the current directory is not scanned', async (format) => {
    const cwd = process.cwd();
    process.chdir(tmp);
    try {
      const r = await captureOutput(() => benchmark({ targetDir: '', format }));

      expect(r.exitCode).toBe(2);
      expect(r.stderr).toBe(
        "opena2a benchmark: the target is empty (''), so nothing was scanned.\n"
        + '  Name a directory, or . for the current one: opena2a benchmark .\n',
      );
      expect(r.stdout).toBe('');
      expect(scanner.scan).not.toHaveBeenCalled();
      expect(credentialScan.calls).toBe(0);
    } finally {
      process.chdir(cwd);
    }
  });
});
